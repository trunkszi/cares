#include <cares/channel/library_guard.hpp>
#include <cares/resolver/dns_cache.hpp>
#include <cares/types/endpoint.hpp>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace {
std::optional<cares::LibraryGuard> g_fuzz_guard;
}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  if (auto g = cares::LibraryGuard::Acquire()) g_fuzz_guard.emplace(std::move(*g));
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0u || size > 4096u) return 0;
  const std::uint16_t default_port = static_cast<std::uint16_t>(data[0]);
  const std::string_view rest{reinterpret_cast<const char*>(data + 1u), size - 1u};

  const std::size_t split = rest.size() / 2u;
  const std::string_view ep_text = rest.substr(0, split < 300u ? split : 300u);
  const std::string_view hosts_text = rest.substr(split);

  auto ep = cares::ParseEndpoint(ep_text, default_port);
  if (ep) {
    if (ep->port == 0u || ep->host.empty()) __builtin_trap();
    static_cast<void>(cares::ParseIpLiteral(ep->host));
    static_cast<void>(cares::NormalizeHost(ep->host));
  }
  static_cast<void>(cares::ParseIpLiteral(ep_text));
  static_cast<void>(cares::NormalizeHost(ep_text));

  cares::StaticHostTable<16> table{};
  static_cast<void>(table.ParseHosts(hosts_text));
  if (table.Size() > 16u) __builtin_trap();
  static_cast<void>(table.Lookup(ep_text, 443, cares::IpFamily::DualStack));
  return 0;
}
