#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <optional>
#include <span>
#include <uring/uring.hpp>

#include "../e2e/local_dns_fixture.hpp"

namespace {

struct Counter {
  int hits{0};
  bool ok{false};
  void On(cares::Result<cares::EndpointList> res) noexcept {
    ++hits;
    ok = res.has_value() && !res->empty();
  }
};

struct RawCounter {
  int hits{0};
  bool ok{false};
  void On(cares::Result<cares::DnsRecordRef> res) noexcept {
    ++hits;
    ok = res.has_value() && res->IsValid();
  }
};

int Fail(const char* what) {
  std::fprintf(stderr, "FAIL %s\n", what);
  return 1;
}

int CancelBeforeCallback() {
  cares::test::LocalDns dns(cares::test::DnsMode::Drop);
  if (dns.Port() == 0) return Fail("bind");
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring");
  auto made = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 1000, 1), cares::test::Ipv4Config());
  if (!made) return Fail("resolver");
  Counter counter;
  auto handle = made->SubmitEndpoints("app.example", 53, uarch::bind<&Counter::On>(counter));
  if (!handle) return Fail("submit");
  made->StepDriver();
  uring::SingleDispatcher<cares::Resolver<>> dispatcher{*made};
  static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{40}, dispatcher));
  if (!made->CancelQuery(*handle)) return Fail("cancel");
  if (made->CancelQuery(*handle)) return Fail("double cancel");
  made->StepDriver();
  static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{40}, dispatcher));
  if (counter.hits != 0) return Fail("callback ran");
  return 0;
}

int DestroyWhileInFlight() {
  cares::test::LocalDns dns(cares::test::DnsMode::Drop);
  if (dns.Port() == 0) return Fail("bind");
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring");
  {
    auto made = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 1000, 1), cares::test::Ipv4Config());
    if (!made) return Fail("resolver");
    Counter counter;
    auto handle = made->SubmitEndpoints("app.example", 53, uarch::bind<&Counter::On>(counter));
    if (!handle) return Fail("submit");
    made->StepDriver();
    uring::SingleDispatcher<cares::Resolver<>> dispatcher{*made};
    static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{40}, dispatcher));
    if (counter.hits != 0) return Fail("early callback");
  }
  return 0;
}

int CancelOnEarlyExitPaths() {
  cares::test::LocalDns dns(cares::test::DnsMode::Answer);
  if (dns.Port() == 0) return Fail("bind early");
  dns.SetDropReplies(true);
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring early");
  auto made = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 180, 3), cares::test::Ipv4Config());
  if (!made) return Fail("resolver early");
  uring::SingleDispatcher<cares::Resolver<>> dispatcher{*made};

  // 1. Fast-path sentinel handle must not cancel an active slot-0 raw query.
  RawCounter raw_counter;
  auto raw_h =
      made->SubmitQuery("slot0.example", cares::DnsClass::IN, cares::DnsType::A, uarch::bind<&RawCounter::On>(raw_counter));
  if (!raw_h) return Fail("submit raw");
  Counter fast_counter;
  auto fast_h = made->SubmitEndpoints("127.0.0.1:8080", 80, uarch::bind<&Counter::On>(fast_counter));
  if (!fast_h || fast_counter.hits != 1) return Fail("fast hit");
  if (made->CancelQuery(cares::QueryHandle{})) return Fail("invalid handle cancel");
  if (made->CancelQuery(*fast_h)) return Fail("fast handle cancel");
  if (!made->CancelQuery(*raw_h)) return Fail("raw handle cancel");
  if (raw_counter.hits != 0) return Fail("raw callback ran");

  // 2. ResolveEndpoints / ResolveWire / Resolve<T> early-exit on caller deadline shorter than c-ares timeout.
  const auto t0 = std::chrono::steady_clock::now();
  auto ep_res = made->ResolveEndpoints("early.example", 80, 50);
  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  if (ep_res || ep_res.error() != cares::Error::Timeout() || elapsed_ms >= 800) return Fail("early endpoint timeout");
  if (made->ActiveQueryCount() == 0u) return Fail("expected cancelled slot still active after endpoint timeout");

  auto wire_res = made->ResolveWire("early-wire.example", cares::DnsType::A, 40);
  if (wire_res || wire_res.error() != cares::Error::Timeout()) return Fail("early wire timeout");
  if (made->ActiveQueryCount() == 0u) return Fail("expected cancelled slot still active after wire timeout");

  auto typed_res = made->Resolve<cares::ARecord>("early-typed.example", cares::DnsType::A, 40);
  if (typed_res || typed_res.error() != cares::Error::Timeout()) return Fail("early typed timeout");
  if (made->ActiveQueryCount() == 0u) return Fail("expected cancelled slot still active after typed timeout");

  // Resume replies so c-ares retries complete and naturally reclaim all cancelled slots without invoking expired delegates.
  dns.SetDropReplies(false);
  const auto drain_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{900};
  while (made->ActiveQueryCount() != 0u && std::chrono::steady_clock::now() < drain_deadline) {
    made->StepDriver();
    if (made->ActiveQueryCount() == 0u) break;
    static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{25}, dispatcher));
  }
  if (raw_counter.hits != 0) return Fail("cancelled raw callback ran during natural drain");
  if (made->ActiveQueryCount() != 0u) return Fail("active after natural retry drain");
  return 0;
}

struct ForeignCollector {
  int hits{0};
  std::uint8_t id{0};
  void OnForeignDeliveries(std::span<const uring::Delivery> deliveries) noexcept {
    hits += static_cast<int>(deliveries.size());
    if (!deliveries.empty()) id = uring::Subsystem(deliveries.front().completion.token);
  }
};

struct AcceptAll {
  [[nodiscard]] static uring::Result<void> DispatchBatch(std::span<const uring::Delivery>) noexcept { return {}; }
};

int SharedProactorForeignCqeSurvivesResolverQuiesce() {
  cares::test::LocalDns dns(cares::test::DnsMode::Drop);
  if (dns.Port() == 0) return Fail("bind foreign");
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring foreign");
  ForeignCollector collector;
  uring::abi::KernelTimespec timeout{0, 1'000'000};
  {
    auto made = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 2000, 1), cares::test::Ipv4Config());
    if (!made) return Fail("resolver foreign");
    made->BindForeignRouter(&collector);
    if (!made->ForeignObserver()) return Fail("observer unbound");
    Counter counter;
    auto handle = made->SubmitEndpoints("foreign.example", 53, uarch::bind<&Counter::On>(counter));
    if (!handle) return Fail("submit foreign");
    made->StepDriver();
    if (made->ActiveQueryCount() == 0) return Fail("query idle");
    auto armed = ring->ArmOneShot(static_cast<std::uint8_t>(3), uring::ops::PrepareTimeout(&timeout, 0));
    if (!armed) return Fail("arm foreign");
    // DrainOwnIdle returns once cares arms are idle, so the foreign CQE must already sit in the CQ.
    if (!ring->Backend().SubmitAndWait(1) || ring->Backend().Cq().Available() == 0) return Fail("foreign cqe not queued");
  }
  if (collector.hits != 1 || collector.id != 3) {
    if (ring->InFlight() != 0) {
      AcceptAll drain;
      static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{50}, drain));
    }
    return Fail("foreign cqe lost");
  }
  if (ring->InFlight() != 0) return Fail("foreign op still in flight");
  return 0;
}

int BlockingTimeoutDoesNotCancelConcurrentAsyncQuery() {
  cares::test::LocalDns dns(cares::test::DnsMode::Answer);
  if (dns.Port() == 0) return Fail("bind concurrent");
  dns.SetDropReplies(true);
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring concurrent");
  auto made = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 160, 4), cares::test::Ipv4Config());
  if (!made) return Fail("resolver concurrent");
  uring::SingleDispatcher<cares::Resolver<>> dispatcher{*made};

  // 1. Async B waits for retry while cancelled A's natural wire reply arrives first.
  Counter b_counter;
  auto b_h = made->SubmitEndpoints("b-pending.example", 80, uarch::bind<&Counter::On>(b_counter));
  if (!b_h) return Fail("submit B");
  made->StepDriver();
  static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{30}, dispatcher));

  dns.SetDropReplies(false);
  Counter a_counter;
  auto a_h = made->SubmitEndpoints("a-cancelled.example", 80, uarch::bind<&Counter::On>(a_counter));
  if (!a_h) return Fail("submit A");
  made->StepDriver();
  if (!made->CancelQuery(*a_h)) return Fail("cancel A");

  const auto deadline1 = std::chrono::steady_clock::now() + std::chrono::milliseconds{900};
  while (b_counter.hits == 0 && std::chrono::steady_clock::now() < deadline1) {
    made->StepDriver();
    if (b_counter.hits != 0) break;
    static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{25}, dispatcher));
  }
  if (a_counter.hits != 0) return Fail("cancelled A callback fired");
  if (b_counter.hits != 1 || !b_counter.ok) return Fail("pending B was killed after cancelled A reply arrived");
  if (made->ActiveQueryCount() != 0u) return Fail("active after B completion");

  // 2. Blocking deadline timeout while concurrent async query is waiting for retry.
  dns.SetDropReplies(true);
  Counter async_counter;
  auto async_h = made->SubmitEndpoints("survive.example", 80, uarch::bind<&Counter::On>(async_counter));
  if (!async_h) return Fail("submit concurrent async");
  made->StepDriver();
  static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{20}, dispatcher));

  auto timed_out = made->ResolveEndpoints("short-deadline.example", 80, 35);
  if (timed_out || timed_out.error() != cares::Error::Timeout()) return Fail("short deadline did not timeout");
  if (async_counter.hits != 0) return Fail("concurrent async fired while replies dropped");
  if (made->ActiveQueryCount() == 0u) return Fail("concurrent async query was cancelled by blocking timeout");

  dns.SetDropReplies(false);
  const auto deadline2 = std::chrono::steady_clock::now() + std::chrono::milliseconds{900};
  while ((async_counter.hits == 0 || made->ActiveQueryCount() != 0u) && std::chrono::steady_clock::now() < deadline2) {
    made->StepDriver();
    if (async_counter.hits != 0 && made->ActiveQueryCount() == 0u) break;
    static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{25}, dispatcher));
  }
  if (async_counter.hits != 1 || !async_counter.ok) return Fail("concurrent async query did not complete");
  if (made->ActiveQueryCount() != 0u) return Fail("active after concurrent async completion");

  // 3. Raw async SubmitQuery stays live across a blocking ResolveEndpoints timeout.
  dns.SetDropReplies(true);
  RawCounter raw_concurrent;
  auto raw_h = made->SubmitQuery("raw-concurrent.example", cares::DnsClass::IN, cares::DnsType::A,
                                 uarch::bind<&RawCounter::On>(raw_concurrent));
  if (!raw_h) return Fail("submit raw concurrent");
  made->StepDriver();
  static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{20}, dispatcher));

  auto blocking_res = made->ResolveEndpoints("blocking-timeout.example", 80, 40);
  if (blocking_res || blocking_res.error() != cares::Error::Timeout()) return Fail("blocking timeout failed");
  if (raw_concurrent.hits != 0) return Fail("raw concurrent fired early or was cancelled");

  dns.SetDropReplies(false);
  const auto deadline3 = std::chrono::steady_clock::now() + std::chrono::milliseconds{900};
  while ((raw_concurrent.hits == 0 || made->ActiveQueryCount() != 0u) && std::chrono::steady_clock::now() < deadline3) {
    made->StepDriver();
    if (raw_concurrent.hits != 0 && made->ActiveQueryCount() == 0u) break;
    static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{25}, dispatcher));
  }
  if (raw_concurrent.hits != 1 || !raw_concurrent.ok) return Fail("raw concurrent query did not complete");
  if (made->ActiveQueryCount() != 0u) return Fail("active after raw concurrent completion");
  return 0;
}

int DestroyDuringReentrantDrive() {
  cares::test::LocalDns dns(cares::test::DnsMode::Drop);
  if (dns.Port() == 0) return Fail("bind reenter");
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring reenter");
  auto created = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 1500, 1), cares::test::Ipv4Config());
  if (!created) return Fail("resolver reenter");
  std::optional<cares::Resolver<>> made{std::move(*created)};
  Counter counter;
  auto handle = made->SubmitEndpoints("reenter.example", 53, uarch::bind<&Counter::On>(counter));
  if (!handle) return Fail("submit reenter");
  made->StepDriver();
  uring::abi::KernelTimespec poke{0, 1'000'000};
  if (!ring->ArmOneShot(static_cast<std::uint8_t>(3), uring::ops::PrepareTimeout(&poke, 0))) return Fail("poke arm");
  struct ReenterDestroy {
    std::optional<cares::Resolver<>>* slot{nullptr};
    int hits{0};
    [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery> deliveries) noexcept {
      ++hits;
      if (slot != nullptr && slot->has_value()) {
        (*slot)->OnCompletions(deliveries);
        slot->reset();
      }
      return {};
    }
  } killer;
  killer.slot = &made;
  auto waited = ring->WaitCompletions(1, std::chrono::milliseconds{200}, killer);
  if (!waited && waited.error() != uring::UringErrorCode::kTimedOut && waited.error() != uring::UringErrorCode::kNoEntry) {
    return Fail("reenter wait");
  }
  if (killer.hits == 0 || made.has_value()) return Fail("resolver survived reentrant drive");
  AcceptAll drain;
  const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds{400};
  while (ring->InFlight() != 0 && std::chrono::steady_clock::now() < end) {
    static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{25}, drain));
  }
  return 0;
}

// Regression: repeated StepDriver calls against a pending query must preserve one live timer without dual-slot self-cancel.
int RepeatedStepDriverKeepsTimerLive() {
  cares::test::LocalDns dns(cares::test::DnsMode::Drop);
  if (dns.Port() == 0) return Fail("bind timer_live");
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring timer_live");
  auto made = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 180, 1), cares::test::Ipv4Config());
  if (!made) return Fail("resolver timer_live");
  struct Capture {
    int hits{0};
    cares::Error err{};
    void On(cares::Result<cares::EndpointList> res) noexcept {
      ++hits;
      if (!res) err = res.error();
    }
  } capture;
  auto handle = made->SubmitEndpoints("keep-timer.example", 53, uarch::bind<&Capture::On>(capture));
  if (!handle) return Fail("submit timer_live");
  made->StepDriver();
  const auto initial_inflight = ring->InFlight();
  if (initial_inflight < 2u || initial_inflight > 2u) return Fail("initial timer+poll inflight");

  // Step repeatedly while remaining timeout shrinks; absolute deadline must prevent TIMEOUT_REMOVE thrashing.
  for (int i = 0; i < 15; ++i) {
    const timespec pause{.tv_sec = 0, .tv_nsec = 2'000'000};
    nanosleep(&pause, nullptr);
    made->StepDriver();
    if (made->Phase() != cares::DriverPhase::Idle) return Fail("phase not idle during repeat step");
    if (ring->InFlight() != initial_inflight) return Fail("timer thrashed or self-cancelled on repeat step");
  }

  // Now wait solely for the already-armed timer CQE without calling StepDriver first.
  uring::SingleDispatcher<cares::Resolver<>> dispatcher{*made};
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{600};
  while (capture.hits == 0 && std::chrono::steady_clock::now() < deadline) {
    static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{50}, dispatcher));
    made->StepDriver();
  }
  if (capture.hits != 1 || capture.err != cares::Error::Timeout()) return Fail("preserved timer never fired timeout");
  return 0;
}

// Regression: FlushSockets backpressure (kSqRingFull) keeps pending work armed and retries once SQ drains.
int FlushSocketsBackpressureRetry() {
  cares::test::LocalDns dns(cares::test::DnsMode::Answer);
  if (dns.Port() == 0) return Fail("bind bp");
  auto ring = uring::Proactor::Create(8, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring bp");
  ForeignCollector collector;
  auto cfg = cares::test::Ipv4Config();
  cfg.foreign_observer = uarch::bind<&ForeignCollector::OnForeignDeliveries>(collector);
  auto made = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 500, 2), cfg);
  if (!made) return Fail("resolver bp");

  Counter counter;
  auto handle = made->SubmitEndpoints("bp.example", 80, uarch::bind<&Counter::On>(counter));
  if (!handle) return Fail("submit bp");

  // Saturate SQ + deferred pool with foreign NOP ops so FlushSockets hits kSqRingFull.
  std::size_t foreign_armed = 0;
  for (std::size_t i = 0; i < 512; ++i) {
    auto tok = ring->ArmOneShot(static_cast<std::uint8_t>(3), uring::ops::PrepareNop());
    if (!tok) break;
    ++foreign_armed;
  }
  if (foreign_armed == 0) return Fail("no foreign ops armed");

  made->StepDriver();
  if (made->Phase() != cares::DriverPhase::FlushSocketSubmissions) return Fail("bp did not keep FlushSocketSubmissions phase");

  // Drain foreign NOP completions via dispatcher that routes subsystem 3 to collector and subsystem 2 to resolver.
  struct DualDispatch {
    cares::Resolver<>* resolver{nullptr};
    ForeignCollector* foreign{nullptr};
    [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery> ds) const noexcept {
      for (const auto& d : ds) {
        const auto id = uring::Subsystem(d.completion.token);
        const std::span<const uring::Delivery> one{&d, 1};
        if (resolver->CanRoute(id))
          resolver->OnCompletions(one);
        else
          foreign->OnForeignDeliveries(one);
      }
      return {};
    }
  } dispatcher{&*made, &collector};

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{1000};
  while ((counter.hits == 0 || made->Phase() != cares::DriverPhase::Idle) && std::chrono::steady_clock::now() < deadline) {
    static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds{25}, dispatcher));
    made->StepDriver();
  }
  if (collector.hits != static_cast<int>(foreign_armed)) return Fail("bp foreign ops lost");
  if (counter.hits != 1 || !counter.ok) return Fail("bp query failed after SQ drained");
  if (made->Phase() != cares::DriverPhase::Idle) return Fail("bp phase not idle after retry");
  return 0;
}

// Regression: ArmOneShot failure faults the driver, Pump() reports error instead of Ok, and Steal() never leaves pool_==null.
int FaultPropagationAndPumpError() {
  cares::test::LocalDns dns(cares::test::DnsMode::Drop);
  if (dns.Port() == 0) return Fail("bind fault");
  auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring fault");
  auto made = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 500, 1), cares::test::Ipv4Config());
  if (!made) return Fail("resolver fault");

  Counter counter;
  auto handle = made->SubmitEndpoints("fault.example", 80, uarch::bind<&Counter::On>(counter));
  if (!handle) return Fail("submit fault");
  if (!ring->BeginDrain()) return Fail("begin drain");
  made->StepDriver();
  if (made->Phase() != cares::DriverPhase::Faulted) return Fail("StepDriver did not fault on BeginDrain");

  auto pumped = made->ResolveEndpoints("after-fault.example", 80, 500);
  if (pumped.has_value() || pumped.error() == cares::Error::Timeout()) return Fail("Pump did not report fault error");

  // Moving a faulted resolver must not produce a live proactor_ with pool_ == nullptr.
  cares::Resolver<> moved{std::move(*made)};
  if (moved.Phase() != cares::DriverPhase::Faulted) return Fail("moved faulted phase lost");
  auto rejected = moved.SubmitEndpoints("post-move.example", 80, uarch::bind<&Counter::On>(counter));
  if (rejected.has_value() || rejected.error() != cares::Error::InvalidArgument()) return Fail("moved faulted accepted submit");
  return 0;
}

// Regression: ResolveEndpoints(..., timeout_ms=0) drains already-queued synchronous completions before reporting timeout.
int ZeroTimeoutDrainsSyncCompletion() {
  cares::test::LocalDns dns(cares::test::DnsMode::Drop);
  if (dns.Port() == 0) return Fail("bind zero_to");
  auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring zero_to");
  {
    auto v4 = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 500, 1), cares::test::Ipv4Config());
    if (!v4) return Fail("resolver zero_to");

    auto res4 = v4->ResolveEndpoints("sync-drain.onion", 80, 0);
    if (res4.has_value() || !res4.error().IsNotFound()) return Fail("zero timeout v4 masked sync NotFound");
    if (v4->ActiveQueryCount() != 0) return Fail("zero timeout v4 leaked active query");
  }
  auto dual = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 500, 1), cares::test::DualConfig());
  if (!dual) return Fail("resolver dual zero_to");
  auto res_dual = dual->ResolveEndpoints("dual-sync.onion", 80, 0);
  if (res_dual.has_value() || !res_dual.error().IsNotFound()) return Fail("zero timeout dual masked sync NotFound");
  if (dual->ActiveQueryCount() != 0) return Fail("zero timeout dual leaked active query");
  return 0;
}

// Regression: TrySet/TryBind reject clearing while siblings share the ring; Set/Bind always unbind safely and fault if shared.
int ObserverClearGuardWithSibling() {
  cares::test::LocalDns dns(cares::test::DnsMode::Drop);
  if (dns.Port() == 0) return Fail("bind obs_guard");
  auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring obs_guard");
  ForeignCollector c1;
  ForeignCollector c2;
  auto cfg1 = cares::test::Ipv4Config();
  cfg1.subsystem_id = 2;
  cfg1.foreign_observer = uarch::bind<&ForeignCollector::OnForeignDeliveries>(c1);
  auto cfg2 = cares::test::Ipv4Config();
  cfg2.subsystem_id = 3;
  cfg2.foreign_observer = uarch::bind<&ForeignCollector::OnForeignDeliveries>(c2);

  auto r1 = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 500, 1), cfg1);
  if (!r1) return Fail("r1 obs_guard");
  {
    auto r2 = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 500, 1), cfg2);
    if (!r2) return Fail("r2 obs_guard");
    if (r1->TrySetForeignBatchObserver({}).has_value() || !r1->ForeignObserver()) {
      return Fail("TrySet cleared observer with sibling");
    }
    if (r1->TryBindForeignRouter<ForeignCollector>(nullptr).has_value() || !r1->ForeignObserver()) {
      return Fail("TryBind unbound router with sibling");
    }
    if (r1->Phase() != cares::DriverPhase::Idle) return Fail("Try clear faulted unexpectedly");
    // Replacing with another non-null observer while sharing is still allowed.
    if (!r1->TryBindForeignRouter(&c2) || !r1->ForeignObserver()) return Fail("rebind observer with sibling failed");

    // Unchecked SetForeignBatchObserver({}) / BindForeignRouter(nullptr) must ALWAYS unbind to avoid dangling pointers
    // and transition that resolver to Faulted while a sibling still shares the ring.
    r2->BindForeignRouter<ForeignCollector>(nullptr);
    if (r2->ForeignObserver()) return Fail("unchecked unbind left dangling observer");
    if (r2->Phase() != cares::DriverPhase::Faulted) return Fail("unchecked unbind with sibling did not fault");
  }
  // Once sibling r2 is destroyed, clearing the observer succeeds without faulting.
  if (!r1->TryBindForeignRouter<ForeignCollector>(nullptr) || r1->ForeignObserver()) {
    return Fail("clear observer after sibling exit failed");
  }
  if (r1->Phase() != cares::DriverPhase::Idle) return Fail("clear observer after sibling exit faulted");
  return 0;
}

// Regression: reentrant StepDriver/CancelAll inside a raw SubmitQuery callback must remain safe.
int ReentrantRawSubmitCallbackSafe() {
  cares::test::LocalDns dns(cares::test::DnsMode::Drop);
  if (dns.Port() == 0) return Fail("bind reenter_raw");
  auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return Fail("ring reenter_raw");
  auto made = cares::Resolver<>::Create(*ring, cares::test::MockOptions(dns.Port(), 500, 1), cares::test::Ipv4Config());
  if (!made) return Fail("resolver reenter_raw");
  Counter pending;
  auto live = made->SubmitEndpoints("pending-reenter.example", 80, uarch::bind<&Counter::On>(pending));
  if (!live) return Fail("submit pending");

  struct ReenterCb {
    cares::Resolver<>* resolver{nullptr};
    int hits{0};
    void On(cares::Result<cares::DnsRecordRef>) noexcept {
      ++hits;
      resolver->StepDriver();
      resolver->CancelAll();
    }
  } cb{&*made};
  static_cast<void>(
      made->SubmitQuery("reenter-raw.onion", cares::DnsClass::IN, cares::DnsType::A, uarch::bind<&ReenterCb::On>(cb)));
  if (cb.hits != 1) return Fail("raw sync callback did not run");
  if (made->ActiveQueryCount() != 0) return Fail("deferred CancelAll did not clear pending query");
  if (made->Phase() != cares::DriverPhase::Idle) return Fail("phase corrupted after reentrant callback");
  return 0;
}

// Regression: PollTable::OnSocketState capacity exhaustion faults the driver instead of silently hanging.
int OnSocketStateOverflowFaults() {
  cares::test::LocalDns dns(cares::test::DnsMode::Truncate);
  if (dns.Port() == 0) return Fail("bind overflow");
  auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<64, 1>::RequiredCaps());
  if (!ring) return Fail("ring overflow");
  // MaxSockets = 1 with STAYOPEN + Truncate forces c-ares to open a TCP socket while the UDP socket stays open.
  auto made = cares::Resolver<64, 1>::Create(*ring, cares::test::MockOptions(dns.Port(), 1000, 1), cares::test::Ipv4Config());
  if (!made) return Fail("resolver overflow");
  auto res = made->ResolveEndpoints("overflow.example", 80, 1000);
  if (res.has_value() || res.error() != cares::Error::CapacityExhausted())
    return Fail("overflow did not report capacity error");
  if (made->Phase() != cares::DriverPhase::Faulted) return Fail("overflow did not fault resolver");
  return 0;
}

}  // namespace

int main() {
  if (const int failed = CancelBeforeCallback(); failed != 0) return failed;
  if (const int failed = DestroyDuringReentrantDrive(); failed != 0) return failed;
  if (const int failed = DestroyWhileInFlight(); failed != 0) return failed;
  if (const int failed = CancelOnEarlyExitPaths(); failed != 0) return failed;
  if (const int failed = SharedProactorForeignCqeSurvivesResolverQuiesce(); failed != 0) return failed;
  if (const int failed = BlockingTimeoutDoesNotCancelConcurrentAsyncQuery(); failed != 0) return failed;
  if (const int failed = RepeatedStepDriverKeepsTimerLive(); failed != 0) return failed;
  if (const int failed = FlushSocketsBackpressureRetry(); failed != 0) return failed;
  if (const int failed = FaultPropagationAndPumpError(); failed != 0) return failed;
  if (const int failed = ZeroTimeoutDrainsSyncCompletion(); failed != 0) return failed;
  if (const int failed = ObserverClearGuardWithSibling(); failed != 0) return failed;
  if (const int failed = ReentrantRawSubmitCallbackSafe(); failed != 0) return failed;
  return OnSocketStateOverflowFaults();
}
