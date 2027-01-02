#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cares/cares.hpp>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <optional>
#include <span>
#include <string_view>
#include <uring/uring.hpp>
#include <vector>

#include "driver_common.hpp"

namespace {

struct EpCounter {
  int hits{0};
  bool ok{false};
  cares::Error err{};
  void On(cares::Result<cares::EndpointList> res) noexcept {
    ++hits;
    ok = res.has_value() && !res->empty();
    if (!res) err = res.error();
  }
};

struct ForeignSink {
  int hits{0};
  void OnForeignDeliveries(std::span<const uring::Delivery> ds) noexcept { hits += static_cast<int>(ds.size()); }
};

int RunRingModes(std::uint16_t port, std::uint32_t queries) {
  const int fd_before = cares::qual::CountOpenFds();
  std::uint32_t event_ok = 0;
  std::uint32_t sqpoll_ok = 0;
  std::uint32_t failures = 0;

  {
    auto ring = uring::ProactorBuilder{}.Entries(64).Mode(uring::ProactorMode::EventDriven()).Build();
    if (!ring) return 10;
    {
      auto resolver = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2),
                                                cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
      if (!resolver) return 11;
      for (std::uint32_t i = 0; i < queries; ++i) {
        auto res = resolver->ResolveEndpoints("event.chaos.test", 80, 2000);
        if (res && !res->empty()) ++event_ok;
        else ++failures;
      }
    }
    if (ring->InFlight() != 0u) ++failures;
  }

  {
    auto ring = uring::ProactorBuilder{}.Entries(64).Mode(uring::ProactorMode::SqPoll({.thread_idle_ms = 200})).Build();
    if (!ring) return 12;
    {
      auto resolver = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2),
                                                cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
      if (!resolver) return 13;
      for (std::uint32_t i = 0; i < queries; ++i) {
        auto res = resolver->ResolveEndpoints("sqpoll.chaos.test", 80, 2000);
        if (res && !res->empty()) ++sqpoll_ok;
        else ++failures;
      }
    }
    if (ring->InFlight() != 0u) ++failures;
  }

  const int fd_delta = cares::qual::CountOpenFds() - fd_before;
  std::printf("{\"event_driven_queries\":%u,\"sqpoll_queries\":%u,\"fd_delta\":%d,\"failures\":%u}\n",
              event_ok, sqpoll_ok, fd_delta, failures);
  return (failures == 0u && fd_delta == 0) ? 0 : 14;
}

// Mutated CQE decoder that omits generation verification, simulating a broken generation guard on stale CQEs.
[[nodiscard]] bool DecodeWithoutGenCheck(const cares::PollTable<64>& table, std::uint16_t slot,
                                         std::uint32_t /*stale_gen*/, std::uint32_t revents,
                                         ares_fd_events_t& out) noexcept {
  const int fd = table.FdAt(slot);
  if (fd < 0) return false;
  out.fd = static_cast<ares_socket_t>(fd);
  out.events = (revents & 0x0001u) != 0u ? ARES_FD_EVENT_READ : ARES_FD_EVENT_NONE;
  return true;
}

int RunFdHighAba(std::uint16_t port, std::uint32_t cycles, std::uint32_t high_fd_target, bool neg_fd_leak,
                 bool neg_stale_cqe) {
  const int fd_before = cares::qual::CountOpenFds();
  std::uint32_t high_fd_verified = 0;
  std::uint32_t aba_ok = 0;
  std::uint32_t quarantine_holds = 0;
  std::uint32_t failures = 0;

  rlimit rl{};
  const int target_fd = static_cast<int>(high_fd_target);
  bool dup_live = false;
  int raw_sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  int dup_fd = -1;
  if (raw_sock >= 0 && ::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur > static_cast<rlim_t>(target_fd + 64)) {
    dup_fd = ::dup2(raw_sock, target_fd);
    if (dup_fd == target_fd) dup_live = true;
  }

  cares::PollTable<64> table{2};
  const int tested_fd = dup_live ? dup_fd : static_cast<int>(high_fd_target);
  auto slot0 = table.OnSocketState(tested_fd, cares::SocketInterest::Read);
  if (slot0 && table.FdAt(*slot0) == tested_fd) {
    table.MarkArmed(*slot0, cares::SocketInterest::Read);
    const auto tok = table.TokenFor(*slot0);
    ares_fd_events_t ev{};
    if (table.DecodePollCqe(*slot0, uring::Generation(tok), 0x0001, ev) && static_cast<int>(ev.fd) == tested_fd) {
      ++high_fd_verified;
    } else {
      ++failures;
    }
    auto closed = table.OnSocketState(tested_fd, cares::SocketInterest::None);
    auto slot1 = table.OnSocketState(tested_fd, cares::SocketInterest::Read);
    if (closed && slot1 && *slot1 != *slot0) {
      ++quarantine_holds;
    } else {
      ++failures;
    }
    // Baseline uses real PollTable::DecodePollCqe on stale tok; --neg-stale-cqe omits the generation check.
    const bool stale_accepted = neg_stale_cqe
                                    ? DecodeWithoutGenCheck(table, *slot0, uring::Generation(tok), 0x0001, ev)
                                    : table.DecodePollCqe(*slot0, uring::Generation(tok), 0x0001, ev);
    if (stale_accepted) ++failures;
    table.MarkIdle(*slot0);
    if (slot1) {
      table.MarkClosed(*slot1);
      table.MarkIdle(*slot1);
    }
  } else {
    ++failures;
  }

  if (dup_fd >= 0) static_cast<void>(::close(dup_fd));
  if (raw_sock >= 0) static_cast<void>(::close(raw_sock));

  std::vector<int> live_socks;
  live_socks.reserve(24);
  for (int i = 0; i < 24; ++i) {
    const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
      ++failures;
      break;
    }
    live_socks.push_back(s);
    auto slot = table.OnSocketState(s, cares::SocketInterest::Read);
    if (!slot || table.FdAt(*slot) != s) ++failures;
  }
  for (const int s : live_socks) {
    auto cl = table.OnSocketState(s, cares::SocketInterest::None);
    if (cl) table.MarkIdle(*cl);
    static_cast<void>(::close(s));
  }

  for (std::uint32_t c = 0; c < cycles; ++c) {
    const int s1 = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s1 < 0) {
      ++failures;
      break;
    }
    auto sl1 = table.OnSocketState(s1, cares::SocketInterest::Read);
    if (!sl1) {
      static_cast<void>(::close(s1));
      ++failures;
      break;
    }
    table.MarkArmed(*sl1, cares::SocketInterest::Read);
    const auto old_gen = uring::Generation(table.TokenFor(*sl1));
    static_cast<void>(table.OnSocketState(s1, cares::SocketInterest::None));
    static_cast<void>(::close(s1));
    table.MarkIdle(*sl1);

    const int s2 = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    auto sl2 = table.OnSocketState(s2, cares::SocketInterest::Read);
    if (!sl2) {
      static_cast<void>(::close(s2));
      ++failures;
      break;
    }
    const auto new_gen = uring::Generation(table.TokenFor(*sl2));
    ares_fd_events_t stale_ev{};
    const bool stale_ok = neg_stale_cqe
                              ? DecodeWithoutGenCheck(table, *sl2, old_gen, 0x0001, stale_ev)
                              : table.DecodePollCqe(*sl2, old_gen, 0x0001, stale_ev);
    if (new_gen != old_gen && !stale_ok) ++aba_ok;
    else ++failures;
    static_cast<void>(table.OnSocketState(s2, cares::SocketInterest::None));
    table.MarkIdle(*sl2);
    static_cast<void>(::close(s2));
  }

  if (port != 0) {
    auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring) return 20;
    {
      auto resolver = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 400, 1),
                                                cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
      if (!resolver) return 21;
      auto res = resolver->ResolveEndpoints("aba.chaos.test", 80, 1500);
      if (!res || res->empty()) ++failures;
    }
    if (ring->InFlight() != 0u) ++failures;
  }

  int leaked_fd = -1;
  if (neg_fd_leak) {
    leaked_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  }
  const int fd_delta = cares::qual::CountOpenFds() - fd_before;
  if (leaked_fd >= 0) static_cast<void>(::close(leaked_fd));

  std::printf("{\"high_fd_verified\":%u,\"aba_cycles\":%u,\"quarantine_holds\":%u,\"fd_delta\":%d,\"failures\":%u}\n",
              high_fd_verified, aba_ok, quarantine_holds, fd_delta, failures);
  return (failures == 0u && fd_delta == 0) ? 0 : 22;
}

int RunTimerBackpressure(std::uint16_t port, std::uint16_t drop_port, std::uint32_t timeout_ms) {
  const int fd_before = cares::qual::CountOpenFds();
  std::uint32_t non_thrash_steps = 0;
  std::uint32_t blackhole_timeouts = 0;
  std::uint32_t bp_recoveries = 0;
  std::uint32_t failures = 0;

  {
    auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring) return 30;
    {
      const std::uint32_t eff_timeout = timeout_ms < 250u ? 250u : timeout_ms;
      auto resolver = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(drop_port, eff_timeout, 1),
                                                cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
      if (!resolver) return 31;
      EpCounter cap{};
      auto h = resolver->SubmitEndpoints("blackhole.chaos.test", 53, uarch::bind<&EpCounter::On>(cap));
      if (!h) return 32;
      resolver->StepDriver();
      const auto initial = ring->InFlight();
      for (int i = 0; i < 16; ++i) {
        const timespec pause{.tv_sec = 0, .tv_nsec = 2'000'000};
        ::nanosleep(&pause, nullptr);
        resolver->StepDriver();
        if (resolver->Phase() == cares::DriverPhase::Idle && ring->InFlight() == initial) ++non_thrash_steps;
        else ++failures;
      }
      uring::SingleDispatcher<cares::Resolver<>> disp{*resolver};
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{eff_timeout + 1000u};
      while (cap.hits == 0 && std::chrono::steady_clock::now() < deadline) {
        static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{40}, disp));
        resolver->StepDriver();
      }
      if (cap.hits == 1 && cap.err == cares::Error::Timeout()) ++blackhole_timeouts;
      else ++failures;
    }
    if (ring->InFlight() != 0u) ++failures;
  }

  {
    auto ring = uring::Proactor::Create(8, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring) return 33;
    {
      ForeignSink sink{};
      auto cfg = cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false);
      cfg.foreign_observer = uarch::bind<&ForeignSink::OnForeignDeliveries>(sink);
      auto resolver = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2), cfg);
      if (!resolver) return 34;

      EpCounter cap{};
      if (!resolver->SubmitEndpoints("bp.chaos.test", 80, uarch::bind<&EpCounter::On>(cap))) return 35;

      std::size_t armed = 0;
      for (std::size_t i = 0; i < 512; ++i) {
        auto tok = ring->ArmOneShot(static_cast<std::uint8_t>(3), uring::ops::PrepareNop());
        if (!tok) break;
        ++armed;
      }
      resolver->StepDriver();
      const bool hit_bp = resolver->Phase() == cares::DriverPhase::FlushSocketSubmissions;
      struct DualDisp {
        cares::Resolver<>* r{nullptr};
        ForeignSink* f{nullptr};
        [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery> ds) const noexcept {
          for (const auto& d : ds) {
            const std::span<const uring::Delivery> one{&d, 1};
            if (r->CanRoute(uring::Subsystem(d.completion.token))) r->OnCompletions(one);
            else f->OnForeignDeliveries(one);
          }
          return {};
        }
      } disp{&*resolver, &sink};
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{1500};
      while ((cap.hits == 0 || resolver->Phase() != cares::DriverPhase::Idle) && std::chrono::steady_clock::now() < deadline) {
        static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{25}, disp));
        resolver->StepDriver();
      }
      if (hit_bp && cap.hits == 1 && cap.ok && sink.hits == static_cast<int>(armed)) ++bp_recoveries;
      else ++failures;
    }
    if (ring->InFlight() != 0u) ++failures;
  }

  const int fd_delta = cares::qual::CountOpenFds() - fd_before;
  std::printf("{\"non_thrash_steps\":%u,\"blackhole_timeouts\":%u,\"backpressure_recoveries\":%u,\"fd_delta\":%d,\"failures\":%u}\n",
              non_thrash_steps, blackhole_timeouts, bp_recoveries, fd_delta, failures);
  return (failures == 0u && fd_delta == 0) ? 0 : 36;
}

int RunSharedReentrancy(std::uint16_t port, std::uint32_t rounds, bool neg_reentrant_accept) {
  const int fd_before = cares::qual::CountOpenFds();
  std::uint32_t foreign_deliveries = 0;
  std::uint32_t reentrant_ops = 0;
  std::uint32_t failures = 0;

  // 1. Two live Resolvers sharing one Proactor: r1->ResolveEndpoints genuinely fires r1's ForeignBatchObserver for r2's CQEs.
  {
    auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring) return 40;
    {
      struct Observer {
        cares::Resolver<>* peer{nullptr};
        std::uint32_t foreign_hits{0};
        void OnForeignDeliveries(std::span<const uring::Delivery> ds) noexcept {
          foreign_hits += static_cast<std::uint32_t>(ds.size());
          if (peer != nullptr) peer->OnCompletions(ds);
        }
      } obs1{}, obs2{};

      auto cfg1 = cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false);
      cfg1.subsystem_id = 2;
      cfg1.foreign_observer = uarch::bind<&Observer::OnForeignDeliveries>(obs1);
      auto cfg2 = cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false);
      cfg2.subsystem_id = 3;
      cfg2.foreign_observer = uarch::bind<&Observer::OnForeignDeliveries>(obs2);

      auto r1 = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2), cfg1);
      auto r2 = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2), cfg2);
      if (!r1 || !r2) return 41;
      obs1.peer = &*r2;
      obs2.peer = &*r1;

      if (r1->TrySetForeignBatchObserver({}).has_value()) ++failures;

      // Arm r2's active query and let loopback UDP reply arrive in the shared ring CQ before r1 drives ResolveEndpoints.
      EpCounter c2{};
      if (!r2->SubmitEndpoints("sib2.chaos.test", 80, uarch::bind<&EpCounter::On>(c2))) ++failures;
      r2->StepDriver();
      static_cast<void>(ring->Submit());
      const timespec pause{.tv_sec = 0, .tv_nsec = 5'000'000};
      ::nanosleep(&pause, nullptr);

      auto r1_res = r1->ResolveEndpoints("sib1.chaos.test", 80, 2000);
      if (!r1_res || r1_res->empty()) ++failures;

      // Pump r2 to publish its completed callback if r1's foreign observer forwarded the ready poll CQE.
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{1500};
      uring::SingleDispatcher<cares::Resolver<>> disp2{*r2};
      while (c2.hits == 0 && std::chrono::steady_clock::now() < deadline) {
        r2->StepDriver();
        if (c2.hits != 0) break;
        static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{25}, disp2));
      }
      if (c2.hits == 1 && c2.ok && obs1.foreign_hits >= 1u) {
        foreign_deliveries += obs1.foreign_hits;
      } else {
        ++failures;
      }
    }
    if (ring->InFlight() != 0u) ++failures;
  }

  // 2. Reentrant callback: verify ResolveEndpoints fails with kInvalid (RejectReentrant), plus submit/cancel/destroy.
  for (std::uint32_t i = 0; i < rounds; ++i) {
    auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring) return 42;
    {
      auto created = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 1),
                                               cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
      if (!created) return 43;
      std::optional<cares::Resolver<>> slot{std::move(*created)};
      struct Reenter {
        std::optional<cares::Resolver<>>* owner{nullptr};
        bool destroy{false};
        bool neg_reentrant_accept{false};
        bool ok{false};
        void On(cares::Result<cares::DnsRecordRef>) noexcept {
          if (owner == nullptr || !owner->has_value()) return;
          (*owner)->StepDriver();
          auto blocked = (*owner)->ResolveEndpoints("blocked.chaos.test", 80, 100);
          const bool real_rejected =
              !blocked && blocked.error() == cares::Error::FromUring(uring::UringErrorCode::kInvalid);
          const bool rejected_reentrant = neg_reentrant_accept ? false : real_rejected;
          if (!rejected_reentrant) return;
          if (destroy) {
            (*owner)->CancelAll();
            owner->reset();
          } else {
            EpCounter inner{};
            auto fast = (*owner)->SubmitEndpoints("127.0.0.1:8080", 80, uarch::bind<&EpCounter::On>(inner));
            if (fast && inner.hits == 1) (*owner)->CancelAll();
          }
          ok = true;
        }
      } cb{&slot, (i & 1u) != 0u, neg_reentrant_accept, false};
      static_cast<void>(
          slot->SubmitQuery("reenter.onion", cares::DnsClass::IN, cares::DnsType::A, uarch::bind<&Reenter::On>(cb)));
      if (cb.ok) ++reentrant_ops;
      else ++failures;
    }
    if (ring->InFlight() != 0u) ++failures;
  }

  const int fd_delta = cares::qual::CountOpenFds() - fd_before;
  std::printf("{\"sibling_resolvers\":2,\"foreign_deliveries\":%u,\"reentrant_ops\":%u,\"fd_delta\":%d,\"failures\":%u}\n",
              foreign_deliveries, reentrant_ops, fd_delta, failures);
  return (failures == 0u && fd_delta == 0) ? 0 : 22;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  const std::string_view cmd{argv[1]};
  std::uint16_t port = 0;
  std::uint16_t drop_port = 0;
  std::uint32_t queries = 16;
  std::uint32_t cycles = 64;
  std::uint32_t high_fd = 70000;
  std::uint32_t timeout_ms = 250;
  std::uint32_t rounds = 16;
  bool neg_fd_leak = false;
  bool neg_stale_cqe = false;
  bool neg_reentrant_accept = false;

  for (int i = 2; i < argc; ++i) {
    const std::string_view arg{argv[i]};
    if (arg == "--port" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], port)) return 2;
    } else if (arg == "--drop-port" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], drop_port)) return 2;
    } else if (arg == "--queries" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], queries)) return 2;
    } else if (arg == "--cycles" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], cycles)) return 2;
    } else if (arg == "--high-fd" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], high_fd)) return 2;
    } else if (arg == "--timeout-ms" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], timeout_ms)) return 2;
    } else if (arg == "--rounds" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], rounds)) return 2;
    } else if (arg == "--neg-fd-leak") {
      neg_fd_leak = true;
    } else if (arg == "--neg-stale-cqe") {
      neg_stale_cqe = true;
    } else if (arg == "--neg-reentrant-accept") {
      neg_reentrant_accept = true;
    } else {
      return 2;
    }
  }

  if (cmd == "ring-modes") return RunRingModes(port, queries);
  if (cmd == "fd-high-aba") return RunFdHighAba(port, cycles, high_fd, neg_fd_leak, neg_stale_cqe);
  if (cmd == "timer-backpressure") return RunTimerBackpressure(port, drop_port, timeout_ms);
  if (cmd == "shared-reentrancy") return RunSharedReentrancy(port, rounds, neg_reentrant_accept);
  return 2;
}
