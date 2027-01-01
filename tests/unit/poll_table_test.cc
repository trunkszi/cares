#include <ares.h>

#include <array>
#include <cares/resolver/poll_table.hpp>
#include <cares/resolver/resolver_detail.hpp>
#include <cstdio>
#include <limits>
#include <span>

namespace {

int AcquireFirstZeroSlot() {
  cares::PollTable<4> table;
  const auto first = table.OnSocketState(11, cares::SocketInterest::Read);
  const auto second = table.OnSocketState(12, cares::SocketInterest::Write);
  if (!first.has_value() || *first != 0) return __LINE__;
  if (!second.has_value() || *second != 1) return __LINE__;
  const auto word = table.SlotAt(0);
  if (table.FdAt(0) != 11 || table.FdAt(1) != 12) return __LINE__;
  if (word.get<^^cares::PollSlotSpec::phase>() != cares::PollPhase::Idle) return __LINE__;
  if (table.ActiveMask().count() != 2 || table.DirtyMask().count() != 2) return __LINE__;
  return 0;
}

int ReleaseReusesLowest() {
  cares::PollTable<4> table;
  const auto first = table.OnSocketState(1, cares::SocketInterest::Read);
  const auto second = table.OnSocketState(2, cares::SocketInterest::Read);
  if (!first || !second) return __LINE__;
  const auto generation = table.SlotAt(*first).get<^^cares::PollSlotSpec::generation>();
  table.MarkClosed(*first);
  if (table.SlotAt(*first).get<^^cares::PollSlotSpec::in_use>()) return __LINE__;
  if (table.SlotAt(*first).get<^^cares::PollSlotSpec::generation>() == generation) return __LINE__;
  const auto reused = table.OnSocketState(9, cares::SocketInterest::Read);
  if (!reused.has_value() || *reused != *first) return __LINE__;
  if (table.ActiveMask().count() != 2) return __LINE__;
  return 0;
}

int TokenRoundTrip() {
  cares::PollTable<4> table;
  const auto slot = table.OnSocketState(4, cares::SocketInterest::ReadWrite);
  if (!slot) return __LINE__;
  const auto token = table.TokenFor(*slot);
  const auto generation = table.SlotAt(*slot).get<^^cares::PollSlotSpec::generation>();
  if (uring::Slot(token) != *slot || uring::Generation(token) != generation) return __LINE__;
  if (uring::Subsystem(token) != cares::kPollSubsystemId) return __LINE__;
  if (table.TokenFor(30).raw() != uring::kNullToken.raw()) return __LINE__;
  return 0;
}

int CqeRejectsStale() {
  cares::PollTable<4> table;
  const auto slot = table.OnSocketState(5, cares::SocketInterest::Read);
  if (!slot) return __LINE__;
  const auto generation = table.SlotAt(*slot).get<^^cares::PollSlotSpec::generation>();
  table.MarkClosed(*slot);
  if (table.OnPollCqe(*slot, generation, 0x1).has_value()) return __LINE__;
  const auto again = table.OnSocketState(5, cares::SocketInterest::Read);
  if (!again || table.OnPollCqe(*again, generation, 0x1).has_value()) return __LINE__;
  const auto live = table.SlotAt(*again).get<^^cares::PollSlotSpec::generation>();
  const auto event = table.OnPollCqe(*again, live, 0x1);
  if (!event || (event->events & ARES_FD_EVENT_READ) == 0) return __LINE__;
  if (table.OnPollCqe(30, live, 0x1).has_value()) return __LINE__;
  return 0;
}

int FullReturnsExhausted() {
  cares::PollTable<2> table;
  if (!table.OnSocketState(1, cares::SocketInterest::Read) || !table.OnSocketState(2, cares::SocketInterest::Read)) {
    return __LINE__;
  }
  const auto full = table.OnSocketState(3, cares::SocketInterest::Read);
  if (full.has_value() || full.error() != cares::Error::CapacityExhausted()) return __LINE__;
  if (table.OnSocketState(-1, cares::SocketInterest::Read).has_value()) return __LINE__;
  return 0;
}

int RearmSetsPhase() {
  cares::PollTable<4> table;
  const auto slot = table.OnSocketState(8, cares::SocketInterest::Read);
  if (!slot) return __LINE__;
  table.MarkArmed(*slot, cares::SocketInterest::Read);
  if (table.SlotAt(*slot).get<^^cares::PollSlotSpec::phase>() != cares::PollPhase::Armed) return __LINE__;
  if (table.DirtyMask().count() != 0) return __LINE__;
  const auto retarget = table.OnSocketState(8, cares::SocketInterest::Write);
  if (!retarget || *retarget != *slot) return __LINE__;
  if (table.SlotAt(*slot).get<^^cares::PollSlotSpec::phase>() != cares::PollPhase::Rearming) return __LINE__;
  if (table.DirtyMask().count() != 1) return __LINE__;
  return 0;
}

int HighFdAndCustomSubsystem() {
  cares::PollTable<4> table;
  const auto border = table.OnSocketState(0xFFFF, cares::SocketInterest::Read);
  const auto wide = table.OnSocketState(0x10000, cares::SocketInterest::Read);
  const auto high = table.OnSocketState(1'000'000, cares::SocketInterest::Write);
  const auto max_fd = table.OnSocketState(std::numeric_limits<int>::max(), cares::SocketInterest::ReadWrite);
  if (!border || !wide || !high || !max_fd) return __LINE__;
  if (table.FdAt(*border) != 0xFFFF || table.FdAt(*wide) != 0x10000 || table.FdAt(*high) != 1'000'000 ||
      table.FdAt(*max_fd) != std::numeric_limits<int>::max()) {
    return __LINE__;
  }
  const auto gen_wide = table.SlotAt(*wide).get<^^cares::PollSlotSpec::generation>();
  const auto ev_wide = table.OnPollCqe(*wide, gen_wide, 0x1);
  if (!ev_wide || ev_wide->fd != 0x10000 || (ev_wide->events & ARES_FD_EVENT_READ) == 0) return __LINE__;
  const auto gen_max = table.SlotAt(*max_fd).get<^^cares::PollSlotSpec::generation>();
  const auto ev_max = table.OnPollCqe(*max_fd, gen_max, 0x4);
  if (!ev_max || ev_max->fd != std::numeric_limits<int>::max() || (ev_max->events & ARES_FD_EVENT_WRITE) == 0) return __LINE__;
  const auto neg = table.OnSocketState(-1, cares::SocketInterest::Read);
  if (neg.has_value() || neg.error() != cares::Error::InvalidArgument()) return __LINE__;
  table.SetSubsystemId(7);
  if (table.SubsystemId() != 7) return __LINE__;
  const auto token = table.TokenFor(*high);
  if (uring::Subsystem(token) != 7 || uring::Member(token) != 0) return __LINE__;
  const auto tagged = table.TokenFor(*high, 3, 9);
  if (uring::Subsystem(tagged) != 9 || uring::Member(tagged) != 3) return __LINE__;
  return 0;
}

// Regression: closing an armed slot must quarantine it until kernel CQEs settle so rapid reopen cannot overwrite PollArm.
int QuarantineBlocksReuseUntilIdle() {
  cares::PollTable<2> table;
  const auto first = table.OnSocketState(70001, cares::SocketInterest::Read);
  if (!first || *first != 0) return __LINE__;
  table.MarkArmed(*first, cares::SocketInterest::Read);
  if (!table.QuarantinedMask().test(0)) return __LINE__;
  table.MarkClosed(*first);
  if (table.ActiveMask().test(0) || !table.QuarantinedMask().test(0)) return __LINE__;

  // Rapid reopen must skip quarantined slot 0 and allocate slot 1.
  const auto second = table.OnSocketState(70002, cares::SocketInterest::Read);
  if (!second || *second != 1) return __LINE__;
  // Both slots are unavailable (slot 0 quarantined, slot 1 active).
  const auto full = table.OnSocketState(70003, cares::SocketInterest::Read);
  if (full.has_value() || full.error() != cares::Error::CapacityExhausted()) return __LINE__;

  // Once kernel CQE settles and MarkIdle clears quarantine, slot 0 becomes reusable.
  table.MarkIdle(0);
  if (table.QuarantinedMask().test(0)) return __LINE__;
  const auto third = table.OnSocketState(70003, cares::SocketInterest::Read);
  if (!third || *third != 0 || table.FdAt(0) != 70003) return __LINE__;
  return 0;
}

// Regression: HandlePollCqe flushes the accumulated batch instead of dropping ready events at MaxSockets.
int HandlePollCqeFlushesFullBatch() {
  cares::PollTable<2> table;
  const auto s0 = table.OnSocketState(80001, cares::SocketInterest::Read);
  const auto s1 = table.OnSocketState(80002, cares::SocketInterest::Write);
  if (!s0 || !s1) return __LINE__;
  table.MarkArmed(*s0, cares::SocketInterest::Read);
  table.MarkArmed(*s1, cares::SocketInterest::Write);

  std::array<cares::detail::PollArm, 2> arms{};
  arms[0] = {.fd = 80001,
             .poll_live = true,
             .armed_interest = cares::SocketInterest::Read,
             .generation = cares::detail::Generation(table.SlotAt(0)),
             .poll = uring::MakeToken(0, 0, 2, 1)};
  arms[1] = {.fd = 80002,
             .poll_live = true,
             .armed_interest = cares::SocketInterest::Write,
             .generation = cares::detail::Generation(table.SlotAt(1)),
             .poll = uring::MakeToken(1, 0, 2, 1)};

  std::array<ares_fd_events_t, 2> ready{};
  std::uint16_t ready_count = 0;
  std::size_t flush_calls = 0;
  std::size_t flushed_total = 0;
  auto flush = [&](std::span<const ares_fd_events_t> batch) noexcept {
    ++flush_calls;
    flushed_total += batch.size();
  };

  // Fill ready[0] and ready[1].
  ready_count = cares::detail::HandlePollCqe(std::span{arms}, &table, std::span{ready}, ready_count, arms[0].poll, 0x1, flush);
  ready_count = cares::detail::HandlePollCqe(std::span{arms}, &table, std::span{ready}, ready_count, arms[1].poll, 0x4, flush);
  if (ready_count != 2 || flush_calls != 0) return __LINE__;
  if (table.QuarantinedMask().count() != 0) return __LINE__;

  // Re-arm slot 0 and deliver a 3rd event while ready_count == MaxSockets (2).
  table.MarkArmed(0, cares::SocketInterest::Read);
  arms[0].poll_live = true;
  arms[0].fd = 80001;
  arms[0].poll = uring::MakeToken(0, 0, 2, 2);
  ready_count = cares::detail::HandlePollCqe(std::span{arms}, &table, std::span{ready}, ready_count, arms[0].poll, 0x1, flush);
  if (flush_calls != 1 || flushed_total != 2) return __LINE__;
  if (ready_count != 1 || ready[0].fd != 80001 || (ready[0].events & ARES_FD_EVENT_READ) == 0) return __LINE__;
  return 0;
}

int CqeMapsWriteAndError() {
  cares::PollTable<4> table;
  const auto low = table.OnSocketState(1, cares::SocketInterest::Read);
  const auto high = table.OnSocketState(2, cares::SocketInterest::Write);
  if (!low || !high) return __LINE__;
  table.MarkArmed(*low, cares::SocketInterest::Read);
  table.MarkArmed(*high, cares::SocketInterest::Write);
  const auto generation = table.SlotAt(*high).get<^^cares::PollSlotSpec::generation>();
  const auto wrote = table.OnPollCqe(*high, generation, 0x4);
  if (!wrote || (wrote->events & ARES_FD_EVENT_WRITE) == 0 || wrote->fd != 2) return __LINE__;
  const auto failed = table.OnPollCqe(*high, generation, -1);
  if (!failed || (failed->events & ARES_FD_EVENT_READ) == 0) return __LINE__;
  table.MarkClosed(*low);
  if (table.ActiveMask().count() != 1) return __LINE__;
  return 0;
}

}  // namespace

int main() {
  const std::array<int, 10> tests{{AcquireFirstZeroSlot(), ReleaseReusesLowest(), TokenRoundTrip(), CqeRejectsStale(),
                                   FullReturnsExhausted(), RearmSetsPhase(), CqeMapsWriteAndError(), HighFdAndCustomSubsystem(),
                                   QuarantineBlocksReuseUntilIdle(), HandlePollCqeFlushesFullBatch()}};
  for (int line : tests) {
    if (line != 0) {
      std::fprintf(stderr, "poll_table_test failed at line %d\n", line);
      return line;
    }
  }
  return 0;
}
