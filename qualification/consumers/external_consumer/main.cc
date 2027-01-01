#include <ares.h>

#include <array>
#include <cares/cares.hpp>
#include <cstddef>
#include <cstdio>
#include <span>

#if defined(__EXCEPTIONS) || defined(__cpp_exceptions)
#error "external consumer must build with -fno-exceptions"
#endif
#if defined(__GXX_RTTI) || defined(__cpp_rtti)
#error "external consumer must build with -fno-rtti"
#endif

namespace {

struct[[= cares::notes::QueryRoute("consumer.example.test", cares::DnsType::A)]] ConsumerRoute {};

struct[[= cares::notes::Answer]][[= cares::notes::Type(cares::DnsType::A)]] ConsumerAView {
  cares::IpAddress addr[[= cares::notes::Field(ARES_RR_A_ADDR)]];
  std::uint32_t ttl[[= cares::notes::Ttl]];
};

#if defined(CARES_CONSUMER_NEG_ESCAPE)
struct[[= cares::notes::Answer]][[= cares::notes::Type(cares::DnsType::A)]] BadConsumerView {
  cares::IpAddress addr[[= cares::notes::Field(ARES_RR_AAAA_ADDR)]];
};
#endif

struct RouteHit {
  bool hit{false};
  template <typename Route>
  void operator()(const cares::FirstQuestionWire&) noexcept {
    hit = true;
  }
};

}  // namespace

int main() {
  if (ares_threadsafety() != ARES_FALSE) {
    std::fprintf(stderr, "FAIL threaded c-ares linked\n");
    return 1;
  }
  auto guard = cares::LibraryGuard::Acquire();
  if (!guard || !cares::LibraryGuard::EnsureThreadingDisabled()) {
    std::fprintf(stderr, "FAIL library guard or threading gate\n");
    return 2;
  }

  auto query = cares::DnsRecord::CreateQuery("consumer.example.test", cares::DnsType::A, cares::DnsClass::IN, 0x4242);
  if (!query) return 3;
  const cares::ARecord a_rec{.addr = cares::IpAddress::FromV4({192, 0, 2, 7}), .ttl = 45};
  if (!query->AddRr(cares::RecordSection::Answer, "consumer.example.test", a_rec)) return 4;

  std::array<std::byte, 512> wire{};
  auto written = query->WriteWire(wire);
  if (!written) return 5;

  RouteHit hit{};
  auto routed = cares::QueryTable<ConsumerRoute>::DispatchWireQuestion(std::span<const std::byte>{wire.data(), *written}, hit);
  if (!routed || !hit.hit) return 6;

  auto parsed = cares::DnsRecord::ParseWire(std::span<const std::byte>{wire.data(), *written});
  if (!parsed) return 7;
  auto view = cares::ExtractRecord<ConsumerAView>(parsed->AsRef());
  if (!view || view->ttl != 45u || view->addr != a_rec.addr) return 8;

#if defined(CARES_CONSUMER_NEG_ESCAPE)
  auto bad = cares::ExtractRecord<BadConsumerView>(parsed->AsRef());
  (void)bad;
#endif

  cares::DnsCache<16> cache{};
  const std::array<cares::IpAddress, 1> ips{a_rec.addr};
  cache.InsertPositive("consumer.example.test", ips, 30u, 1000u);
  auto cached = cache.Lookup("consumer.example.test", 443, 2000u);
  if (!cached || !*cached || (*cached)->size() != 1u) return 9;

  std::printf("consumer_ok threadless=1\n");
  return 0;
}
