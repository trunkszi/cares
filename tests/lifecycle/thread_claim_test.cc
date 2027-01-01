#include <array>
#include <atomic>
#include <barrier>
#include <cares/error/ares_error.hpp>
#include <cares/resolver/resolver.hpp>
#include <cerrno>
#include <optional>
#include <thread>
#include <uring/uring.hpp>

namespace {

int ConcurrentClaimAdmission() {
  constexpr std::size_t kThreads = 24;
  std::barrier rendezvous{static_cast<std::ptrdiff_t>(kThreads)};
  std::atomic<unsigned> admitted{0};
  std::atomic<unsigned> duplicates_rejected{0};
  std::array<std::jthread, kThreads> threads{};
  for (auto& thread : threads) {
    thread = std::jthread{[&]() noexcept {
      auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
      if (!ring) {
        rendezvous.arrive_and_wait();
        return;
      }
      auto resolver = cares::Resolver<>::FromSystem(*ring);
      if (resolver) {
        admitted.fetch_add(1, std::memory_order_relaxed);
        auto duplicate = cares::Resolver<>::FromSystem(*ring);
        if (!duplicate && duplicate.error() == cares::Error::InvalidArgument()) {
          duplicates_rejected.fetch_add(1, std::memory_order_relaxed);
        }
      }
      // Hold every claim until all threads have attempted admission.
      rendezvous.arrive_and_wait();
    }};
  }
  for (auto& thread : threads) thread.join();
  return admitted.load() == kThreads && duplicates_rejected.load() == kThreads ? 0 : 1;
}

// Regression: destroying a Resolver (including one with an open non-STAYOPEN socket) on a different thread
// must detach its observer before CancelAll (never violating SINGLE_ISSUER) and release its claim without UAF.
int CrossThreadDestroyReleasesClaim() {
  auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return 2;

  // 1. Idle resolver created on main thread, destroyed on worker thread, then re-claimed on main thread.
  {
    std::optional<cares::Resolver<>> slot;
    auto made = cares::Resolver<>::FromSystem(*ring);
    if (!made) return 3;
    slot.emplace(std::move(*made));

    std::jthread destroyer{[&slot]() noexcept { slot.reset(); }};
    destroyer.join();
  }

  // 2. Non-STAYOPEN resolver with an open UDP socket destroyed from a different thread must not touch the ring.
  {
    cares::ChannelOptions options;
    static_cast<void>(options.WithTimeoutMs(500).WithTries(1).WithNdots(1));
    options.flags = ARES_FLAG_NOSEARCH | ARES_FLAG_EDNS;  // No ARES_FLAG_STAYOPEN: ares_cancel closes the socket.
    static_cast<void>(
        options.AddServer(cares::ServerEndpoint{.ip = cares::IpAddress::FromV4({192, 0, 2, 1}), .port = 53, .use_tcp = false}));
    cares::ResolverConfig cfg;
    cfg.family = cares::IpFamily::Ipv4;
    cfg.enable_hosts = false;
    auto made = cares::Resolver<>::Create(*ring, options, cfg);
    if (!made) return 4;
    std::optional<cares::Resolver<>> slot{std::move(*made)};
    struct NopCb {
      void On(cares::Result<cares::EndpointList>) const noexcept {}
    } cb;
    if (!slot->SubmitEndpoints("cross-thread.example", 53, uarch::bind<&NopCb::On>(cb))) return 5;

    std::jthread destroyer{[&slot]() noexcept { slot.reset(); }};
    destroyer.join();
  }

  auto reclaimed = cares::Resolver<>::FromSystem(*ring);
  if (!reclaimed) return 6;
  return 0;
}

// Regression: Error::Message() uses thread-safe strerror_r across concurrent threads.
int ConcurrentErrnoMessageSafe() {
  constexpr std::size_t kThreads = 8;
  std::atomic<bool> ok{true};
  std::array<std::jthread, kThreads> threads{};
  constexpr std::array<int, 5> kValidErrnos{{ENOENT, EAGAIN, ECONNREFUSED, ENOMEM, EINVAL}};
  for (std::size_t t = 0; t < kThreads; ++t) {
    threads[t] = std::jthread{[&, t]() noexcept {
      for (int iter = 0; iter < 500; ++iter) {
        const int code = kValidErrnos[(t + static_cast<std::size_t>(iter)) % kValidErrnos.size()];
        const auto msg = cares::Error::FromErrno(code).Message();
        if (msg.empty() || msg == "unknown error") {
          ok.store(false, std::memory_order_relaxed);
          return;
        }
      }
      if (cares::Error::FromErrno(99999).Message().empty()) {
        ok.store(false, std::memory_order_relaxed);
      }
    }};
  }
  for (auto& thread : threads) thread.join();
  return ok.load() ? 0 : 7;
}

}  // namespace

int main() {
  if (const int rc = ConcurrentClaimAdmission(); rc != 0) return rc;
  if (const int rc = CrossThreadDestroyReleasesClaim(); rc != 0) return rc;
  return ConcurrentErrnoMessageSafe();
}
