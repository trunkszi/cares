/** @file @brief One live resolver per `(proactor, subsystem id)` on a shared ring. */
#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <thread>

namespace cares::detail {

struct ProactorClaim {
  const void* proactor{nullptr};
  std::thread::id owner_thread{};
  std::uint8_t subsystem_id{0};
  bool observer_ready{false};
};

inline constexpr std::size_t kProactorClaimCap = 256;

struct ProactorClaimRegistry {
  std::atomic_flag lock{};
  std::array<ProactorClaim, kProactorClaimCap> slots{};

  static void CpuRelax() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
    asm volatile("yield" ::: "memory");
#endif
  }

  struct Guard {
    std::atomic_flag* flag{nullptr};
    explicit Guard(std::atomic_flag* f) noexcept : flag(f) {
      while (flag->test_and_set(std::memory_order_acquire)) {
        while (flag->test(std::memory_order_relaxed)) {
          CpuRelax();
        }
      }
    }
    ~Guard() { flag->clear(std::memory_order_release); }
    Guard(const Guard&) = delete ("claim lock guard is scoped");
    Guard& operator=(const Guard&) = delete ("claim lock guard is scoped");
  };
};

[[nodiscard]] inline ProactorClaimRegistry& ProactorClaims() noexcept {
  static ProactorClaimRegistry registry;
  return registry;
}

/**
 * @brief Reserves `(proactor, subsystem_id)` for the calling thread.
 * A second resolver on the same proactor is admitted only on the same owner thread
 * and only when every live claim, including the newcomer, already has a foreign-batch
 * observer. Stores `observer_ready` by value so cross-thread moves/destroys cannot UAF.
 */
[[nodiscard]] inline bool ClaimProactor(const void* proactor, std::uint8_t subsystem_id, bool observer_ready) noexcept {
  if (proactor == nullptr) return false;
  auto& registry = ProactorClaims();
  ProactorClaimRegistry::Guard guard{&registry.lock};
  const auto self = std::this_thread::get_id();
  ProactorClaim* free_slot = nullptr;
  bool shares = false;
  for (auto& slot : registry.slots) {
    if (slot.proactor == nullptr) {
      if (free_slot == nullptr) free_slot = &slot;
      continue;
    }
    if (slot.proactor != proactor) continue;
    if (slot.owner_thread != self) return false;
    if (slot.subsystem_id == subsystem_id) return false;
    if (!slot.observer_ready) return false;
    shares = true;
  }
  if (shares && !observer_ready) return false;
  if (free_slot == nullptr) return false;
  *free_slot = ProactorClaim{
      .proactor = proactor,
      .owner_thread = self,
      .subsystem_id = subsystem_id,
      .observer_ready = observer_ready,
  };
  return true;
}

/**
 * @brief Updates the observer flag for an existing claim.
 * Rejects clearing (`observer_ready == false`) while sibling resolvers share `proactor` without mutating.
 */
[[nodiscard]] inline bool UpdateProactorObserver(const void* proactor, std::uint8_t subsystem_id,
                                                 bool observer_ready) noexcept {
  if (proactor == nullptr) return false;
  auto& registry = ProactorClaims();
  ProactorClaimRegistry::Guard guard{&registry.lock};
  ProactorClaim* target = nullptr;
  bool shares = false;
  for (auto& slot : registry.slots) {
    if (slot.proactor != proactor) continue;
    if (slot.subsystem_id == subsystem_id)
      target = &slot;
    else
      shares = true;
  }
  if (target == nullptr) return false;
  if (!observer_ready && shares) return false;
  target->observer_ready = observer_ready;
  return true;
}

/**
 * @brief Unconditionally updates the observer flag for an existing claim (never leaves a dangling observer).
 * Returns `false` when clearing (`observer_ready == false`) happened while sibling resolvers share `proactor`.
 */
[[nodiscard]] inline bool ForceUpdateProactorObserver(const void* proactor, std::uint8_t subsystem_id,
                                                      bool observer_ready) noexcept {
  if (proactor == nullptr) return false;
  auto& registry = ProactorClaims();
  ProactorClaimRegistry::Guard guard{&registry.lock};
  ProactorClaim* target = nullptr;
  bool shares = false;
  for (auto& slot : registry.slots) {
    if (slot.proactor != proactor) continue;
    if (slot.subsystem_id == subsystem_id)
      target = &slot;
    else
      shares = true;
  }
  if (target == nullptr) return false;
  target->observer_ready = observer_ready;
  return observer_ready || !shares;
}

/**
 * @brief Transfers an existing claim to the calling thread without releasing it.
 * Fails if a sibling resolver on the same proactor is owned by a different thread.
 */
[[nodiscard]] inline bool TransferProactorClaim(const void* proactor, std::uint8_t subsystem_id) noexcept {
  if (proactor == nullptr) return false;
  auto& registry = ProactorClaims();
  ProactorClaimRegistry::Guard guard{&registry.lock};
  const auto self = std::this_thread::get_id();
  ProactorClaim* target = nullptr;
  for (auto& slot : registry.slots) {
    if (slot.proactor != proactor) continue;
    if (slot.subsystem_id == subsystem_id)
      target = &slot;
    else if (slot.owner_thread != self)
      return false;
  }
  if (target == nullptr) return false;
  target->owner_thread = self;
  return true;
}

[[nodiscard]] inline bool IsProactorOwnerThread(const void* proactor, std::uint8_t subsystem_id) noexcept {
  if (proactor == nullptr) return false;
  auto& registry = ProactorClaims();
  ProactorClaimRegistry::Guard guard{&registry.lock};
  const auto self = std::this_thread::get_id();
  for (const auto& slot : registry.slots) {
    if (slot.proactor == proactor && slot.subsystem_id == subsystem_id) return slot.owner_thread == self;
  }
  return false;
}

/// Id 0 and 255 are reserved. Id 1 is the socket subsystem and cannot host a resolver.
[[nodiscard]] inline bool SubsystemOk(std::uint8_t id) noexcept { return id != 0 && id != 1 && id != 255; }

inline void ReleaseProactor(const void* proactor, std::uint8_t subsystem_id) noexcept {
  if (proactor == nullptr) return;
  auto& registry = ProactorClaims();
  ProactorClaimRegistry::Guard guard{&registry.lock};
  for (auto& slot : registry.slots) {
    if (slot.proactor == proactor && slot.subsystem_id == subsystem_id) slot = {};
  }
}

}  // namespace cares::detail
