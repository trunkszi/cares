#include <array>
#include <cares/channel/callback_table.hpp>
#include <cares/channel/library_guard.hpp>
#include <cares/channel/timer_state.hpp>
#include <cares/resolver/dns_cache.hpp>
#include <cares/resolver/poll_table.hpp>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace {

std::optional<cares::LibraryGuard> g_fuzz_guard;

struct FuzzCbSink {
  std::uint32_t count{0};
  void OnDns(cares::Result<cares::DnsRecordRef>) noexcept { ++count; }
};

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  if (auto g = cares::LibraryGuard::Acquire()) g_fuzz_guard.emplace(std::move(*g));
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 4u || size > 4096u) return 0;

  cares::CallbackTable<16> callbacks{};
  cares::PollTable<16> polls{2};
  cares::DnsCache<16> cache{};
  FuzzCbSink sink{};
  std::array<cares::QueryHandle, 16> handles{};
  std::uint64_t now_ns = 1'000'000'000ULL;

  for (std::size_t i = 0; i + 4u <= size; i += 4u) {
    const std::uint8_t op = data[i] & 0x0Fu;
    const std::uint8_t a = data[i + 1u];
    const std::uint8_t b = data[i + 2u];
    const std::uint8_t c = data[i + 3u];
    const std::size_t idx = a & 0x0Fu;

    switch (op) {
      case 0: {
        if (auto h = callbacks.AllocateDnsRec(uarch::bind<&FuzzCbSink::OnDns>(sink))) {
          handles[idx] = *h;
          callbacks.BindQid(*h, static_cast<unsigned short>((static_cast<unsigned>(b) << 8u) | c));
        }
        break;
      }
      case 1: {
        static_cast<void>(callbacks.CancelSlot(handles[idx]));
        break;
      }
      case 2: {
        static_cast<void>(callbacks.ReleaseSlot(handles[idx]));
        break;
      }
      case 3: {
        if (void* ctx = callbacks.SlotContextPtr(handles[idx])) {
          cares::CallbackTable<16>::AresDnsRecCallback(ctx, ARES_ETIMEOUT, 1u, nullptr);
        }
        break;
      }
      case 4: {
        callbacks.ReclaimAllAborted();
        for (auto& h : handles) {
          if (void* ctx = callbacks.SlotContextPtr(h)) {
            cares::CallbackTable<16>::AresDnsRecCallback(ctx, ARES_ECANCELLED, 0u, nullptr);
          }
        }
        break;
      }
      case 5: {
        const int fd = (b & 1u) ? (65536 + static_cast<int>(a)) : static_cast<int>(a & 0x1Fu);
        const auto interest = static_cast<cares::SocketInterest>(c & 3u);
        static_cast<void>(polls.OnSocketState(fd, interest));
        break;
      }
      case 6: {
        polls.MarkArmed(static_cast<std::uint16_t>(idx), static_cast<cares::SocketInterest>((b & 3u) == 0u ? 1u : (b & 3u)));
        break;
      }
      case 7: {
        polls.MarkIdle(static_cast<std::uint16_t>(idx));
        break;
      }
      case 8: {
        const auto tok = polls.TokenFor(static_cast<std::uint16_t>(idx));
        ares_fd_events_t ev{};
        const std::uint32_t gen = (b & 1u) ? uring::Generation(tok) : (uring::Generation(tok) ^ 1u);
        const bool ok = polls.DecodePollCqe(static_cast<std::uint16_t>(idx), gen, static_cast<std::int32_t>(c), ev);
        if ((b & 1u) == 0u && ok) __builtin_trap();
        break;
      }
      case 9: {
        const std::int64_t sec = static_cast<std::int64_t>(static_cast<std::int8_t>(a));
        const std::int64_t usec = static_cast<std::int64_t>(b) * 10000 - 50000;
        const auto dl = cares::ComputeTimerDeadline((c & 1u) != 0u, sec, usec);
        if ((c & 1u) == 0u && dl.armed) __builtin_trap();
        break;
      }
      case 10: {
        char name[16] = {'h', static_cast<char>('a' + (a % 26u)), '.', 't', 'e', 's', 't', '\0'};
        const std::array<cares::IpAddress, 1> ips{cares::IpAddress::FromV4({192, 0, 2, b})};
        cache.InsertPositive(name, ips, c, now_ns);
        break;
      }
      case 11: {
        char name[16] = {'h', static_cast<char>('a' + (a % 26u)), '.', 't', 'e', 's', 't', '\0'};
        cache.InsertNegative(name, cares::Error::NotFound(), now_ns);
        break;
      }
      case 12: {
        char name[16] = {'h', static_cast<char>('a' + (a % 26u)), '.', 't', 'e', 's', 't', '\0'};
        static_cast<void>(cache.Lookup(name, 80, now_ns));
        break;
      }
      case 13: {
        char name[16] = {'h', static_cast<char>('a' + (a % 26u)), '.', 't', 'e', 's', 't', '\0'};
        cache.Invalidate(name);
        break;
      }
      default: {
        now_ns += static_cast<std::uint64_t>(b) * 100'000'000ULL;
        break;
      }
    }
    if (callbacks.ActiveCount() > 16u || cache.Size() > 16u) __builtin_trap();
  }
  return 0;
}
