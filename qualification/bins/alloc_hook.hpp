#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <new>

namespace cares::qual {

inline std::atomic<bool> g_track_allocs{false};
inline std::atomic<std::uint64_t> g_hot_allocs{0};

inline void ResetAllocCounter() noexcept { g_hot_allocs.store(0u, std::memory_order_release); }
inline void BeginAllocTracking() noexcept {
  g_hot_allocs.store(0u, std::memory_order_release);
  g_track_allocs.store(true, std::memory_order_release);
}
inline std::uint64_t EndAllocTracking() noexcept {
  g_track_allocs.store(false, std::memory_order_release);
  return g_hot_allocs.load(std::memory_order_acquire);
}

}  // namespace cares::qual

#if defined(CARES_QUAL_WRAP_ALLOC) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)

extern "C" {
void* __real_malloc(std::size_t size) noexcept;
void* __real_calloc(std::size_t nmemb, std::size_t size) noexcept;
void* __real_realloc(void* ptr, std::size_t size) noexcept;
void __real_free(void* ptr) noexcept;

void* __wrap_malloc(std::size_t size) noexcept {
  if (cares::qual::g_track_allocs.load(std::memory_order_relaxed)) {
    cares::qual::g_hot_allocs.fetch_add(1u, std::memory_order_relaxed);
  }
  return __real_malloc(size);
}

void* __wrap_calloc(std::size_t nmemb, std::size_t size) noexcept {
  if (cares::qual::g_track_allocs.load(std::memory_order_relaxed)) {
    cares::qual::g_hot_allocs.fetch_add(1u, std::memory_order_relaxed);
  }
  return __real_calloc(nmemb, size);
}

void* __wrap_realloc(void* ptr, std::size_t size) noexcept {
  if (cares::qual::g_track_allocs.load(std::memory_order_relaxed)) {
    cares::qual::g_hot_allocs.fetch_add(1u, std::memory_order_relaxed);
  }
  return __real_realloc(ptr, size);
}

void __wrap_free(void* ptr) noexcept { __real_free(ptr); }
}

void* operator new(std::size_t size) {
  if (cares::qual::g_track_allocs.load(std::memory_order_relaxed)) {
    cares::qual::g_hot_allocs.fetch_add(1u, std::memory_order_relaxed);
  }
  void* p = __real_malloc(size == 0u ? 1u : size);
  if (p == nullptr) std::abort();
  return p;
}

void* operator new(std::size_t size, std::align_val_t align) {
  if (cares::qual::g_track_allocs.load(std::memory_order_relaxed)) {
    cares::qual::g_hot_allocs.fetch_add(1u, std::memory_order_relaxed);
  }
  const std::size_t a = static_cast<std::size_t>(align);
  const std::size_t rounded = ((size == 0u ? 1u : size) + a - 1u) & ~(a - 1u);
  void* p = std::aligned_alloc(a, rounded);
  if (p == nullptr) std::abort();
  return p;
}

void operator delete(void* ptr) noexcept { __real_free(ptr); }
void operator delete(void* ptr, std::size_t) noexcept { __real_free(ptr); }
void operator delete(void* ptr, std::align_val_t) noexcept { __real_free(ptr); }
void operator delete(void* ptr, std::size_t, std::align_val_t) noexcept { __real_free(ptr); }

#endif
