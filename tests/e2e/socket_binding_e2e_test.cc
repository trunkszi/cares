#include <arpa/inet.h>
#include <net/if.h>

#include <cares/cares.hpp>
#include <cstdio>
#include <cstring>
#include <uring/uring.hpp>
#include <utility>

#include "local_dns_fixture.hpp"

namespace {

using Resolver = cares::Resolver<>;

int Fail(const char* what) {
  std::fprintf(stderr, "FAIL %s\n", what);
  return 1;
}

cares::SocketBinding UnavailableBinding() {
  cares::ChannelOptions options;
  static_cast<void>(options.SetLocalDevice("t23-no-dns-dev"));
  return {options.local_device, htonl(0xc00002feU)};
}

int SystemConfiguration(uring::Proactor& ring) {
  auto plain = cares::ChannelCore<>::FromSystem();
  auto bound = cares::ChannelCore<>::FromSystem({}, UnavailableBinding());
  if (!plain || !bound) return Fail("system channel");
  char* plain_servers = ares_get_servers_csv(plain->Raw());
  char* bound_servers = ares_get_servers_csv(bound->Raw());
  const bool same_servers = plain_servers != nullptr && bound_servers != nullptr && plain_servers[0] != '\0' &&
                            std::strcmp(plain_servers, bound_servers) == 0;
  ares_free_string(plain_servers);
  ares_free_string(bound_servers);
  if (!same_servers) return Fail("system name servers differ");

  auto sys = Resolver::FromSystem(ring, cares::test::Ipv4Config(), UnavailableBinding());
  if (!sys || !sys->ResolveEndpoints("127.0.0.1", 53, 100)) return Fail("bound system resolver");
  return 0;
}

cares::Result<Resolver> MovedResolver(uring::Proactor& ring, const cares::ChannelOptions& options) {
  auto other_ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, Resolver::RequiredCaps());
  if (!other_ring) return std::unexpected(cares::Error::InvalidArgument());
  auto destination = Resolver::FromSystem(*other_ring, cares::test::Ipv4Config());
  if (!destination) return destination;
  {
    auto original = Resolver::Create(ring, options, cares::test::Ipv4Config());
    if (!original) return original;
    auto moved = std::move(*original);
    *destination = std::move(moved);
  }
  return destination;
}

int MoveAndResolve(uring::Proactor& ring, bool tcp) {
  cares::test::LocalDns dns(cares::test::DnsMode::Answer);
  if (dns.Port() == 0) return Fail("local fixture");
  auto opts = cares::test::MockOptions(dns.Port(), 200, 1);
  opts.servers[0].use_tcp = tcp;
  const auto binding = UnavailableBinding();
  opts.local_device = binding.local_device;
  opts.local_ipv4_be = binding.local_ipv4_be;

  auto destination = MovedResolver(ring, opts);
  if (!destination) return Fail("move bound resolver");

  const auto result = destination->ResolveEndpoints("app.example", 80, 1000);
  const auto expected = cares::IpAddress::FromV4(cares::Ipv4Bytes{192, 0, 2, 10});
  if (!result || result->size() != 1 || (*result)[0].ip != expected) return Fail("query after both moves");
  if (tcp ? (dns.TcpQueries() != 1 || dns.UdpQueries() != 0) : (dns.UdpQueries() != 1 || dns.TcpQueries() != 0)) {
    return Fail("unexpected DNS transport");
  }
  return 0;
}

int RejectInvalidBinding(uring::Proactor& ring) {
  cares::ChannelOptions options;
  options.local_device.bytes[1] = 'x';
  const auto configured = Resolver::Create(ring, options);
  if (configured || configured.error() != cares::Error::InvalidArgument()) return Fail("invalid custom binding accepted");
  const auto system = Resolver::FromSystem(ring, {}, {options.local_device, 0});
  if (system || system.error() != cares::Error::InvalidArgument()) return Fail("invalid system binding accepted");
  return 0;
}

int BindFailureAfterMove(uring::Proactor& ring) {
  cares::test::LocalDns dns(cares::test::DnsMode::Answer);
  if (dns.Port() == 0) return Fail("fixture for non-loopback DNS");
  auto options = cares::test::MockOptions(dns.Port(), 200, 1);
  options.servers[0].ip = cares::IpAddress::FromV4(cares::Ipv4Bytes{192, 0, 2, 53});
  const auto binding = UnavailableBinding();
  if (!options.SetLocalDevice(binding.local_device.as_string_view()) ||
      ::if_nametoindex(binding.local_device.bytes.data()) != 0)
    return Fail("test device must be absent");

  {
    auto resolver = MovedResolver(ring, options);
    if (!resolver) return Fail("non-loopback channel");
    const auto result = resolver->ResolveEndpoints("app.example", 80, 800);
    if (result || result.error() != cares::Error::FromAres(ARES_ECONNREFUSED)) return Fail("device binding error not surfaced");
  }

  if (!options.SetLocalDevice({})) return Fail("clear device");
  options.local_ipv4_be = binding.local_ipv4_be;
  auto resolver = MovedResolver(ring, options);
  if (!resolver) return Fail("source-only channel");
  const auto result = resolver->ResolveEndpoints("app.example", 80, 800);
  if (result || result.error() != cares::Error::FromAres(ARES_ECONNREFUSED)) return Fail("IPv4 binding error not surfaced");
  return 0;
}

int LoopbackAddressFamilies() {
  for (const auto& [ip, expected] : {
           std::pair{"::1", true},
           std::pair{"::ffff:127.255.1.2", true},
           std::pair{"::ffff:128.0.0.1", false},
           std::pair{"::127.0.0.1", false},
       }) {
    sockaddr_in6 address{};
    address.sin6_family = AF_INET6;
    if (::inet_pton(AF_INET6, ip, &address.sin6_addr) != 1) return Fail("parse IPv6 DNS address");
    if (cares::detail::IsLoopbackDnsServer(reinterpret_cast<const sockaddr*>(&address), sizeof(address), AF_INET6) != expected)
      return Fail("IPv6 loopback classification");
  }
  return 0;
}

}  // namespace

int main() {
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, Resolver::RequiredCaps());
  if (!ring) return Fail("io_uring");
  if (int result = SystemConfiguration(*ring); result != 0) return result;
  if (int result = RejectInvalidBinding(*ring); result != 0) return result;
  if (int result = MoveAndResolve(*ring, false); result != 0) return result;
  if (int result = MoveAndResolve(*ring, true); result != 0) return result;
  if (int result = LoopbackAddressFamilies(); result != 0) return result;
  return BindFailureAfterMove(*ring);
}
