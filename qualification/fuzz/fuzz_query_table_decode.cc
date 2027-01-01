#include <cares/channel/library_guard.hpp>
#include <cares/query_table/query_table.hpp>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace {

std::optional<cares::LibraryGuard> g_fuzz_guard;

struct[[= cares::notes::QueryRoute("a.example.test", cares::DnsType::A)]] FuzzRouteA {};
struct[[= cares::notes::QueryRoute("v6.example.test", cares::DnsType::AAAA)]] FuzzRouteAaaa {};
struct[[= cares::notes::QueryRoute("mx.example.test", cares::DnsType::MX)]] FuzzRouteMx {};
struct[[= cares::notes::QueryRoute("txt.example.test", cares::DnsType::TXT)]] FuzzRouteTxt {};
struct[[= cares::notes::QueryRoute("svc.example.test", cares::DnsType::SRV)]] FuzzRouteSrv {};

using FuzzTable = cares::QueryTable<FuzzRouteA, FuzzRouteAaaa, FuzzRouteMx, FuzzRouteTxt, FuzzRouteSrv>;

struct FuzzVisitor {
  std::uint64_t hits{0};
  template <typename Route>
  void operator()(const cares::FirstQuestionWire& q) noexcept {
    hits ^= static_cast<std::uint64_t>(q.qtype) ^ q.qname_wire.size();
  }
};

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  if (auto g = cares::LibraryGuard::Acquire()) g_fuzz_guard.emplace(std::move(*g));
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size > 4096u) return 0;
  const auto bytes = std::as_bytes(std::span<const std::uint8_t>{data, size});
  auto first = cares::ParseFirstQuestionWire(bytes);
  FuzzVisitor vis{};
  auto idx = FuzzTable::DispatchWireQuestion(bytes, vis);
  if (idx && !first) __builtin_trap();

  if (first) {
    const cares::DnsQnameWireView view{first->qname_wire};
    if (!view.Equals(view)) __builtin_trap();
    static_cast<void>(view.EqualsPresentation("a.example.test"));
  }

  const std::string_view text{reinterpret_cast<const char*>(data), size < 300u ? size : 300u};
  const auto enc = cares::EncodeQname(text);
  if (enc.ok != 0u && enc.len == 0u) __builtin_trap();
  return 0;
}
