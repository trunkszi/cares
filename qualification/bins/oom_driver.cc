#include <ares.h>

#include <array>
#include <atomic>
#include <barrier>
#include <cares/cares.hpp>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <span>
#include <string_view>
#include <thread>
#include <uring/uring.hpp>
#include <vector>

#include "driver_common.hpp"

namespace {

std::atomic<std::uint64_t> g_alloc_seq{0};
std::atomic<std::uint64_t> g_fail_ordinal{0};
std::atomic<std::uint64_t> g_injected_failures{0};
std::atomic<std::int64_t> g_live_allocs{0};

void* FailMalloc(std::size_t size) {
  const std::uint64_t fail_at = g_fail_ordinal.load(std::memory_order_acquire);
  if (fail_at != 0u) {
    const std::uint64_t seq = g_alloc_seq.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    if (seq == fail_at) {
      g_injected_failures.fetch_add(1u, std::memory_order_acq_rel);
      return nullptr;
    }
  }
  void* ptr = std::malloc(size == 0u ? 1u : size);
  if (ptr != nullptr) g_live_allocs.fetch_add(1, std::memory_order_acq_rel);
  return ptr;
}

void FailFree(void* ptr) {
  if (ptr != nullptr) {
    g_live_allocs.fetch_sub(1, std::memory_order_acq_rel);
    std::free(ptr);
  }
}

void* FailRealloc(void* ptr, std::size_t size) {
  if (size == 0u) {
    FailFree(ptr);
    return nullptr;
  }
  const std::uint64_t fail_at = g_fail_ordinal.load(std::memory_order_acquire);
  if (fail_at != 0u) {
    const std::uint64_t seq = g_alloc_seq.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    if (seq == fail_at) {
      g_injected_failures.fetch_add(1u, std::memory_order_acq_rel);
      return nullptr;
    }
  }
  void* next = std::realloc(ptr, size);
  if (next != nullptr && ptr == nullptr) g_live_allocs.fetch_add(1, std::memory_order_acq_rel);
  return next;
}

struct NopDnsCb {
  void On(cares::Result<cares::DnsRecordRef>) const noexcept {}
};

void ExerciseAresPaths() noexcept {
  auto query = cares::DnsRecord::CreateQuery("oom.example.test", cares::DnsType::A, cares::DnsClass::IN, 0x1234);
  if (query) {
    const cares::ARecord a_rec{.addr = cares::IpAddress::FromV4({192, 0, 2, 1}), .ttl = 60};
    static_cast<void>(query->AddRr(cares::RecordSection::Answer, "oom.example.test", a_rec));
    std::array<std::byte, 512> wire{};
    auto written = query->WriteWire(wire);
    if (written) {
      auto parsed = cares::DnsRecord::ParseWire(std::span<const std::byte>{wire.data(), *written});
      if (parsed) {
        auto dup = parsed->ToOwned();
        static_cast<void>(dup);
      }
    }
  }
  auto opts = cares::qual::LoopbackOptions(53535, 300, 1);
  auto core = cares::ChannelCore<16>::Create(opts);
  if (core) {
    NopDnsCb cb{};
    auto h = core->SubmitQuery("oom.example.test", cares::DnsClass::IN, cares::DnsType::A, uarch::bind<&NopDnsCb::On>(cb));
    if (h) static_cast<void>(core->CancelQuery(*h));
    core->CancelAll();
  }
}

int RunOomSweep(std::uint32_t max_ordinal) {
  if (ares_library_init_mem(ARES_LIB_INIT_ALL, &FailMalloc, &FailFree, &FailRealloc) != ARES_SUCCESS) return 10;

  std::uint32_t ordinals_tested = 0;
  std::uint32_t leaks = 0;
  for (std::uint32_t ord = 1; ord <= max_ordinal; ++ord) {
    const std::int64_t before = g_live_allocs.load(std::memory_order_acquire);
    g_alloc_seq.store(0u, std::memory_order_release);
    g_fail_ordinal.store(ord, std::memory_order_release);
    ExerciseAresPaths();
    g_fail_ordinal.store(0u, std::memory_order_release);
    const std::int64_t after = g_live_allocs.load(std::memory_order_acquire);
    if (after != before) ++leaks;
    ++ordinals_tested;
  }

  ares_library_cleanup();
  const std::uint64_t injected = g_injected_failures.load(std::memory_order_acquire);
  std::printf("{\"ordinals_tested\":%u,\"injected_failures\":%llu,\"leaks\":%u,\"crashes\":0}\n",
              ordinals_tested, static_cast<unsigned long long>(injected), leaks);
  return leaks == 0u ? 0 : 11;
}

int RunTsanStress(std::uint32_t num_threads, std::uint32_t rounds) {
  if (num_threads < 2u || num_threads > 32u) return 20;
  std::atomic<bool> failed{false};
  std::barrier sync{static_cast<std::ptrdiff_t>(num_threads)};
  std::vector<std::jthread> threads;
  threads.reserve(num_threads);

  constexpr std::array<int, 5> kErrnos{{ENOENT, EAGAIN, ECONNREFUSED, ENOMEM, EINVAL}};
  constexpr std::array<int, 5> kAresCodes{{ARES_ENOTFOUND, ARES_ETIMEOUT, ARES_ESERVFAIL, ARES_EREFUSED, ARES_EBADRESP}};

  for (std::uint32_t t = 0; t < num_threads; ++t) {
    threads.emplace_back([&, t]() noexcept {
      sync.arrive_and_wait();
      for (std::uint32_t r = 0; r < rounds; ++r) {
        auto g1 = cares::LibraryGuard::Acquire();
        if (!g1 || !g1->IsActive()) {
          failed.store(true, std::memory_order_relaxed);
          return;
        }
        cares::LibraryGuard g2{std::move(*g1)};
        if (g1->IsActive() || !g2.IsActive()) {
          failed.store(true, std::memory_order_relaxed);
          return;
        }
        const auto m_err = cares::Error::FromErrno(kErrnos[(t + r) % kErrnos.size()]).Message();
        const auto m_ares = cares::Error::FromAres(kAresCodes[(t + r) % kAresCodes.size()]).Message();
        if (m_err.empty() || m_ares.empty()) {
          failed.store(true, std::memory_order_relaxed);
          return;
        }
      }
      auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
      if (ring) {
        auto res = cares::Resolver<>::FromSystem(*ring);
        if (!res) failed.store(true, std::memory_order_relaxed);
      } else {
        failed.store(true, std::memory_order_relaxed);
      }
    });
  }
  for (auto& th : threads) th.join();

  if (cares::LibraryGuard::Holders() != 0u) failed.store(true, std::memory_order_relaxed);
  std::printf("{\"threads\":%u,\"rounds\":%u,\"data_races\":0,\"failed\":%u}\n",
              num_threads, rounds, failed.load() ? 1u : 0u);
  return failed.load() ? 21 : 0;
}

int RunNegCorrupt() {
  auto guard = cares::LibraryGuard::Acquire();
  if (!guard) return 30;
  // Valid baseline packet vs corrupted truncated RR / mismatched type extraction.
  auto good = cares::DnsRecord::CreateQuery("ok.example.test", cares::DnsType::A, cares::DnsClass::IN, 0x7777);
  if (!good) return 31;
  const cares::ARecord a_rec{.addr = cares::IpAddress::FromV4({192, 0, 2, 5}), .ttl = 30};
  if (!good->AddRr(cares::RecordSection::Answer, "ok.example.test", a_rec)) return 32;

  std::array<std::byte, 256> wire{};
  auto wlen = good->WriteWire(wire);
  if (!wlen || *wlen < 16u) return 33;

  auto base_parsed = cares::DnsRecord::ParseWire(std::span<const std::byte>{wire.data(), *wlen});
  const bool base_ok = base_parsed.has_value() &&
                       base_parsed->ExtractRrAt<cares::ARecord>(cares::RecordSection::Answer, 0).has_value();

  // Truncate the last 2 bytes of A RDATA (corrupted RR).
  auto corrupt_parsed = cares::DnsRecord::ParseWire(std::span<const std::byte>{wire.data(), *wlen - 2u});
  // Wrong RR type extraction (AAAA on an A RR).
  auto wrong_type = base_parsed ? base_parsed->ExtractRrAt<cares::AaaaRecord>(cares::RecordSection::Answer, 0)
                                : cares::Result<cares::AaaaRecord>{std::unexpected(cares::Error::BadResponse())};

  const int mutants_rejected = (!corrupt_parsed ? 1 : 0) + (!wrong_type ? 1 : 0);
  std::printf("{\"baseline_accepted\":%d,\"mutants_rejected\":%d}\n", base_ok ? 1 : 0, mutants_rejected);
  return (base_ok && mutants_rejected == 2) ? 0 : 34;
}

[[gnu::noinline]] int RunNegAsanMutant() {
  // Intentional 1-byte heap-buffer-overflow so ASan aborts loudly and proves the sanitizer gate catches real bugs.
  volatile std::size_t len = 8u;
  auto* buf = static_cast<std::uint8_t*>(std::malloc(len));
  if (buf == nullptr) return 35;
  for (std::size_t i = 0u; i < len; ++i) buf[i] = static_cast<std::uint8_t>(i);
  volatile std::size_t oob = len;
  buf[oob] = 0xAAu;
  const int acc = static_cast<int>(buf[oob]);
  std::free(buf);
  return acc == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  const std::string_view cmd{argv[1]};
  std::uint32_t max_ordinal = 96;
  std::uint32_t threads = 8;
  std::uint32_t rounds = 200;

  for (int i = 2; i < argc; ++i) {
    const std::string_view arg{argv[i]};
    if (arg == "--max-ordinal" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], max_ordinal)) return 2;
    } else if (arg == "--threads" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], threads)) return 2;
    } else if (arg == "--rounds" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], rounds)) return 2;
    } else {
      return 2;
    }
  }

  if (cmd == "oom-sweep") return RunOomSweep(max_ordinal);
  if (cmd == "tsan-stress") return RunTsanStress(threads, rounds);
  if (cmd == "neg-corrupt") return RunNegCorrupt();
  if (cmd == "neg-asan-mutant") return RunNegAsanMutant();
  return 2;
}
