#include <array>
#include <cares/channel/timer_state.hpp>
#include <cares/resolver/resolver_detail.hpp>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <span>
#include <uring/uring.hpp>

namespace {

int g_failed = 0;

void Check(bool ok, const char* name) {
  if (!ok) {
    std::fprintf(stderr, "FAIL %s\n", name);
    ++g_failed;
  }
}

void MissingTimeoutDisarmed() {
  const auto missing = cares::ComputeTimerDeadline(false, -1, -1);
  Check(!missing.armed && missing.relative_ns == 0, "missing");
  const auto due = cares::ComputeTimerDeadline(true, 0, 0);
  Check(due.armed && due.relative_ns == 0, "due_now");
}

void TimevalToNs() {
  const auto delay = cares::ComputeTimerDeadline(true, 1, 1);
  Check(delay.armed, "armed");
  Check(delay.relative_ns == 1'000'000'000ULL + 1'000ULL, "1s1us");
  const auto two = cares::ComputeTimerDeadline(true, 1, 2);
  Check(two.relative_ns == 1'000'000'000ULL + 2'000ULL, "1s2us");
}

void OverdueClampsToZero() {
  const auto sec = cares::ComputeTimerDeadline(true, -1, 10);
  const auto usec = cares::ComputeTimerDeadline(true, 2, -1);
  Check(sec.armed && sec.relative_ns == 0, "neg_sec");
  Check(usec.armed && usec.relative_ns == 0, "neg_usec");
}

void UsecNormalizes() {
  const auto delay = cares::ComputeTimerDeadline(true, 0, 1'000'001);
  Check(delay.armed, "armed");
  Check(delay.relative_ns == 1'000'000'000ULL + 1'000ULL, "carry");
  const auto ceiling = cares::ComputeTimerDeadline(true, std::numeric_limits<std::int64_t>::max(), 0);
  Check(ceiling.armed && ceiling.relative_ns == std::numeric_limits<std::uint64_t>::max(), "ceiling");
}

void SumSaturates() {
  constexpr std::int64_t kSec = 18446744073LL;
  constexpr std::int64_t kUsec = 709552LL;
  const auto overflow = cares::ComputeTimerDeadline(true, kSec, kUsec);
  Check(overflow.armed && overflow.relative_ns == std::numeric_limits<std::uint64_t>::max(), "sum");
  const auto carry = cares::ComputeTimerDeadline(true, std::numeric_limits<std::int64_t>::max(), 1'000'000);
  Check(carry.armed && carry.relative_ns == std::numeric_limits<std::uint64_t>::max(), "carry_sec");
}

// Regression: ReconcileTimers tracks saturating absolute deadlines without self-cancelling across repeated steps.
void ReconcileTimersAbsoluteNoThrash() {
  Check(cares::detail::SaturatingAddNs(std::numeric_limits<std::uint64_t>::max() - 10, 100) ==
            std::numeric_limits<std::uint64_t>::max(),
        "saturating_add");

  auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16,
                                      uring::caps::RequiredCaps::For<uring::abi::kOpTimeout, uring::abi::kOpTimeoutRemove>());
  Check(ring.has_value(), "ring");
  if (!ring) return;

  std::array<cares::detail::TimerArm, 2> timers{};
  const std::uint64_t t0 = 10'000'000'000ULL;
  // Initial 500ms relative deadline -> absolute 10.5s.
  auto r0 = cares::detail::ReconcileTimers(&*ring, 2, std::span{timers},
                                           cares::TimerDeadline{.armed = true, .relative_ns = 500'000'000ULL}, true, t0);
  Check(r0.has_value(), "arm_initial");
  Check(timers[0].timeout_live && !timers[0].cancel_requested && timers[0].armed_ns == t0 + 500'000'000ULL, "armed_abs");
  Check(!timers[1].timeout_live && !timers[1].remove_live, "slot1_idle");
  const auto orig_token = timers[0].timeout_token;

  // Repeated steps advancing monotonic time with shrinking relative_ns must keep slot 0 alive with zero cancels.
  for (std::uint64_t step = 1; step <= 10; ++step) {
    const std::uint64_t elapsed = step * 10'000'000ULL;
    auto rx = cares::detail::ReconcileTimers(&*ring, 2, std::span{timers},
                                             cares::TimerDeadline{.armed = true, .relative_ns = 500'000'000ULL - elapsed}, true,
                                             t0 + elapsed);
    Check(rx.has_value(), "repeat_step_ok");
    Check(timers[0].timeout_live && !timers[0].cancel_requested && timers[0].timeout_token.raw() == orig_token.raw(),
          "slot0_preserved");
    Check(!timers[1].timeout_live && !timers[1].remove_live, "slot1_still_idle");
  }

  // A genuinely earlier deadline arms slot 1 FIRST and cancels slot 0.
  auto r_short = cares::detail::ReconcileTimers(&*ring, 2, std::span{timers},
                                                cares::TimerDeadline{.armed = true, .relative_ns = 100'000'000ULL}, true,
                                                t0 + 100'000'000ULL);
  Check(r_short.has_value(), "arm_shorter");
  Check(timers[1].timeout_live && !timers[1].cancel_requested, "slot1_live");
  Check(timers[0].cancel_requested && timers[0].remove_live, "slot0_cancelling");

  // While slot 0 is still cancelling, an even shorter deadline must NOT cancel the last live timer in slot 1.
  auto r_busy = cares::detail::ReconcileTimers(&*ring, 2, std::span{timers},
                                               cares::TimerDeadline{.armed = true, .relative_ns = 50'000'000ULL}, true,
                                               t0 + 100'000'000ULL);
  Check(!r_busy.has_value() && cares::detail::IsTransientError(r_busy.error()), "busy_transient");
  Check(timers[1].timeout_live && !timers[1].cancel_requested, "slot1_not_self_cancelled");

  // Cleanly cancel & drain test timers before ring destruction.
  struct Sink {
    std::array<cares::detail::TimerArm, 2>* timers{nullptr};
    [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery> ds) const noexcept {
      for (const auto& d : ds) {
        static_cast<void>(cares::detail::MatchTimerCqe(*timers, d.completion.token, d.completion.result));
      }
      return {};
    }
  } sink{&timers};
  static_cast<void>(cares::detail::DrainOwnIdle(&*ring, 2, {}, std::span{timers}, sink));

  // Propagate fatal ArmOneShot(TIMEOUT) failure when proactor is shutting down.
  Check(ring->BeginDrain().has_value(), "begin_drain");
  auto r_fail = cares::detail::ReconcileTimers(&*ring, 2, std::span{timers},
                                               cares::TimerDeadline{.armed = true, .relative_ns = 200'000'000ULL}, true, t0);
  Check(!r_fail.has_value() && !cares::detail::IsTransientError(r_fail.error()), "fatal_arm_propagated");
}

}  // namespace

int main() {
  MissingTimeoutDisarmed();
  TimevalToNs();
  OverdueClampsToZero();
  UsecNormalizes();
  SumSaturates();
  ReconcileTimersAbsoluteNoThrash();
  if (g_failed != 0) {
    std::fprintf(stderr, "timer_state_test failed %d\n", g_failed);
    return 1;
  }
  std::fprintf(stdout, "ok timer_state_test\n");
  return 0;
}
