#include <ares.h>

#include <algorithm>
#include <array>
#include <cares/cares.hpp>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <span>
#include <string_view>
#include <uring/uring.hpp>
#include <vector>

#include "alloc_hook.hpp"
#include "driver_common.hpp"

namespace {

struct[[= cares::notes::QueryRoute("a.example.test", cares::DnsType::A)]] RouteA {};
struct[[= cares::notes::QueryRoute("v6.example.test", cares::DnsType::AAAA)]] RouteAaaa {};
struct[[= cares::notes::QueryRoute("mx.example.test", cares::DnsType::MX)]] RouteMx {};
struct[[= cares::notes::QueryRoute("txt.example.test", cares::DnsType::TXT)]] RouteTxt {};

struct[[= cares::notes::Answer]][[= cares::notes::Type(cares::DnsType::A)]] MicroAView {
  cares::IpAddress addr[[= cares::notes::Field(ARES_RR_A_ADDR)]];
  std::uint32_t ttl[[= cares::notes::Ttl]];
};

struct RouteVisitor {
  std::uint64_t acc{0};
  template <typename Route>
  void operator()(const cares::FirstQuestionWire& q) noexcept {
    acc += static_cast<std::uint64_t>(q.qtype) + q.qname_wire.size();
  }
};

struct HotFixture {
  std::array<std::byte, 512> wire{};
  std::size_t wire_len{0};
  cares::DnsRecord rec{};
  cares::StaticHostTable<64> hosts{};
  cares::DnsCache<256> cache{};
  cares::PollTable<16> polls{2};
  std::array<cares::detail::PollArm, 16> arms{};
  std::array<cares::detail::TimerArm, 2> timers{};
  cares::ParsedEndpoint parsed_host{};
  cares::ParsedEndpoint parsed_lit{};
  cares::ParsedEndpoint parsed_cache{};

  [[nodiscard]] bool Init() noexcept {
    auto q = cares::DnsRecord::CreateQuery("a.example.test", cares::DnsType::A, cares::DnsClass::IN, 0x1001);
    if (!q) return false;
    const cares::ARecord a_rec{.addr = cares::IpAddress::FromV4({192, 0, 2, 10}), .ttl = 120};
    if (!q->AddRr(cares::RecordSection::Answer, "a.example.test", a_rec)) return false;
    auto w = q->WriteWire(wire);
    if (!w) return false;
    wire_len = *w;
    rec = std::move(*q);
    if (!hosts.Insert("static.example.test", a_rec.addr)) return false;
    const std::array<cares::IpAddress, 1> ips{a_rec.addr};
    cache.InsertPositive("cached.example.test", ips, 300u, cares::detail::NowNs());
    auto ph = cares::ParseEndpoint("static.example.test:443", 80);
    auto pl = cares::ParseEndpoint("192.0.2.10:443", 80);
    auto pc = cares::ParseEndpoint("cached.example.test:443", 80);
    if (!ph || !pl || !pc) return false;
    parsed_host = *ph;
    parsed_lit = *pl;
    parsed_cache = *pc;
    return true;
  }
};

[[gnu::always_inline]] inline void BarrierU64(std::uint64_t& value) noexcept {
  asm volatile("" : "+r"(value) : : "memory");
}

int RunMicro(std::uint32_t iters, bool neg_alloc) {
  auto guard = cares::LibraryGuard::Acquire();
  if (!guard) return 10;
  HotFixture fx{};
  if (!fx.Init()) return 11;
  const std::span<const std::byte> pkt{fx.wire.data(), fx.wire_len};
  const cares::DnsRecordRef ref = fx.rec.AsRef();
  using Table = cares::QueryTable<RouteA, RouteAaaa, RouteMx, RouteTxt>;

  RouteVisitor vis{};
  std::uint64_t checksum = 0;

  // Warm up caches and branch predictors prior to timed region.
  for (std::uint32_t i = 0; i < 2000u; ++i) {
    if (auto idx = Table::DispatchWireQuestion(pkt, vis); idx) checksum += *idx + 1u;
    if (auto ex = cares::ExtractRecord<MicroAView>(ref); ex) checksum += ex->ttl;
    static_cast<void>(cares::detail::FlushPollSlots<16>(nullptr, 2, &fx.polls, std::span{fx.arms}, false));
    static_cast<void>(cares::detail::LookupFastPath(fx.parsed_host, cares::IpFamily::Ipv4, true, fx.hosts, &fx.cache));
  }
  BarrierU64(checksum);

  cares::qual::BeginAllocTracking();

  const std::uint64_t t0 = cares::qual::SteadyNowNs();
  for (std::uint32_t i = 0; i < iters; ++i) {
    if (auto idx = Table::DispatchWireQuestion(pkt, vis); idx) checksum += *idx + 1u;
  }
  const std::uint64_t t1 = cares::qual::SteadyNowNs();

  for (std::uint32_t i = 0; i < iters; ++i) {
    if (auto ex = cares::ExtractRecord<MicroAView>(ref); ex) checksum += ex->ttl;
  }
  const std::uint64_t t2 = cares::qual::SteadyNowNs();

  for (std::uint32_t i = 0; i < iters; ++i) {
    asm volatile("" : : "r"(fx.arms.data()), "r"(&fx.polls) : "memory");
    auto flushed = cares::detail::FlushPollSlots<16>(nullptr, 2, &fx.polls, std::span{fx.arms}, false);
    checksum += flushed.has_value() ? 1u : 0u;
  }
  const std::uint64_t t3 = cares::qual::SteadyNowNs();

  // Verify zero-alloc fast-path lookups outside the flush_unchanged timer.
  for (std::uint32_t i = 0; i < 1024u; ++i) {
    const auto& ep = (i % 3u == 0u) ? fx.parsed_lit : ((i % 3u == 1u) ? fx.parsed_host : fx.parsed_cache);
    auto hit = cares::detail::LookupFastPath(ep, cares::IpFamily::Ipv4, true, fx.hosts, &fx.cache);
    if (hit && *hit && !(*hit)->empty()) checksum += (*hit)->front().port;
  }

  if (neg_alloc) {
    // Exercise both C std::malloc (--wrap) and C++ operator new, escaped with compiler barriers.
    void* cp = std::malloc(64u);
    asm volatile("" : "+r"(cp) : : "memory");
    if (cp != nullptr) {
      *static_cast<std::uint8_t*>(cp) = 1u;
      checksum += *static_cast<std::uint8_t*>(cp);
      std::free(cp);
    }
    void* pp = ::operator new(64u);
    asm volatile("" : "+r"(pp) : : "memory");
    *static_cast<std::uint8_t*>(pp) = 2u;
    checksum += *static_cast<std::uint8_t*>(pp);
    ::operator delete(pp);
  }

  const std::uint64_t allocs = cares::qual::EndAllocTracking();
  checksum += vis.acc;
  BarrierU64(checksum);

  const double qt_ns = static_cast<double>(t1 - t0) / static_cast<double>(iters);
  const double ex_ns = static_cast<double>(t2 - t1) / static_cast<double>(iters);
  const double fl_ns = static_cast<double>(t3 - t2) / static_cast<double>(iters);
  std::printf("{\"operations\":%u,\"hotpath_allocs\":%llu,\"query_table_ns_per_op\":%.3f,\"record_extract_ns_per_op\":%.3f,\"flush_unchanged_ns_per_op\":%.3f,\"checksum\":%llu}\n",
              iters, static_cast<unsigned long long>(allocs), qt_ns, ex_ns, fl_ns,
              static_cast<unsigned long long>(checksum));
  return allocs == 0u ? 0 : 12;
}

int RunTmaPoint(std::uint32_t iters) {
  auto guard = cares::LibraryGuard::Acquire();
  if (!guard) return 20;
  HotFixture fx{};
  if (!fx.Init()) return 21;
  const std::span<const std::byte> pkt{fx.wire.data(), fx.wire_len};
  const cares::DnsRecordRef ref = fx.rec.AsRef();
  using Table = cares::QueryTable<RouteA, RouteAaaa, RouteMx, RouteTxt>;

  RouteVisitor vis{};
  std::uint64_t checksum = 0;

  for (std::uint32_t i = 0; i < 2000u; ++i) {
    if (auto idx = Table::DispatchWireQuestion(pkt, vis); idx) checksum += *idx + 1u;
    if (auto ex = cares::ExtractRecord<MicroAView>(ref); ex) checksum += ex->ttl;
  }
  BarrierU64(checksum);

  cares::qual::BeginAllocTracking();
  const std::uint64_t t0 = cares::qual::SteadyNowNs();
  for (std::uint32_t i = 0; i < iters; ++i) {
    if (auto idx = Table::DispatchWireQuestion(pkt, vis); idx) checksum += *idx + 1u;
    if (auto hit = cares::detail::LookupFastPath(fx.parsed_host, cares::IpFamily::Ipv4, true, fx.hosts, &fx.cache);
        hit && *hit && !(*hit)->empty()) {
      checksum += (*hit)->front().port;
    }
    if (auto ex = cares::ExtractRecord<MicroAView>(ref); ex) checksum += ex->ttl;
  }
  const std::uint64_t t1 = cares::qual::SteadyNowNs();
  const std::uint64_t allocs = cares::qual::EndAllocTracking();
  checksum += vis.acc;
  BarrierU64(checksum);

  const std::uint64_t elapsed = t1 - t0;
  const double ns_op = static_cast<double>(elapsed) / static_cast<double>(iters);
  std::printf("{\"iters\":%u,\"elapsed_ns\":%llu,\"ns_per_op\":%.3f,\"hotpath_allocs\":%llu,\"checksum\":%llu}\n",
              iters, static_cast<unsigned long long>(elapsed), ns_op, static_cast<unsigned long long>(allocs),
              static_cast<unsigned long long>(checksum));
  return allocs == 0u ? 0 : 22;
}

double QuantileUs(const std::vector<double>& sorted_us, double q) noexcept {
  if (sorted_us.empty()) return 0.0;
  const auto rank = static_cast<std::size_t>(std::ceil(q * static_cast<double>(sorted_us.size())));
  const std::size_t idx = rank == 0u ? 0u : std::min(sorted_us.size() - 1u, rank - 1u);
  return sorted_us[idx];
}

int RunE2e(std::string_view mode, std::uint16_t port, std::uint32_t samples, std::uint32_t target_qps) {
  const bool use_sqpoll = (mode == "sqpoll");
  const bool is_tcp = (mode == "tcp");
  auto ring = use_sqpoll
                  ? uring::ProactorBuilder{}.Entries(128).Mode(uring::ProactorMode::SqPoll({.thread_idle_ms = 500})).Build()
                  : uring::ProactorBuilder{}.Entries(128).Mode(uring::ProactorMode::EventDriven()).Build();
  if (!ring) return 30;
  auto opts = cares::qual::LoopbackOptions(port, 1000, 2, false, false);
  auto resolver = cares::Resolver<64, 16>::Create(*ring, opts, cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
  if (!resolver) return 31;

  struct SlotState {
    std::vector<double>* lats{nullptr};
    std::uint32_t* done{nullptr};
    std::uint32_t* errors{nullptr};
    std::uint32_t* inflight{nullptr};
    std::uint64_t scheduled_ns{0};
    std::uint64_t submit_ns{0};
    bool busy{false};
    void On(cares::Result<cares::EndpointList> res) noexcept {
      const std::uint64_t now = cares::qual::SteadyNowNs();
      const std::uint64_t raw = now > submit_ns ? (now - submit_ns) : 1u;
      const std::uint64_t co = now > scheduled_ns ? (now - scheduled_ns) : raw;
      const std::uint64_t lat = co > raw ? co : raw;
      if (res && !res->empty()) lats->push_back(static_cast<double>(lat) / 1000.0);
      else ++(*errors);
      ++(*done);
      --(*inflight);
      busy = false;
    }
  };

  constexpr std::size_t kMaxConc = 16u;
  std::array<SlotState, kMaxConc> slots{};
  std::vector<double> lats;
  lats.reserve(samples);
  std::uint32_t done = 0;
  std::uint32_t errors = 0;
  std::uint32_t inflight = 0;
  for (auto& s : slots) {
    s.lats = &lats;
    s.done = &done;
    s.errors = &errors;
    s.inflight = &inflight;
  }

  uring::SingleDispatcher<cares::Resolver<64, 16>> disp{*resolver};
  for (int w = 0; w < 16; ++w) {
    auto warm = resolver->ResolveEndpoints(is_tcp ? "tc.bench.test" : "a.bench.test", 80, 2000);
    if (!warm) return 32;
  }

  const std::uint64_t interval_ns = target_qps > 0u ? (1'000'000'000ULL / static_cast<std::uint64_t>(target_qps)) : 0u;
  const std::uint64_t t_start = cares::qual::SteadyNowNs();
  std::uint32_t launched = 0;
  const char* qname = is_tcp ? "tc.bench.test" : "a.bench.test";

  while (done < samples) {
    const std::uint64_t now = cares::qual::SteadyNowNs();
    while (launched < samples && inflight < kMaxConc) {
      const std::uint64_t sched = t_start + static_cast<std::uint64_t>(launched) * interval_ns;
      if (interval_ns > 0u && now < sched) break;
      std::size_t idx = kMaxConc;
      for (std::size_t i = 0; i < kMaxConc; ++i) {
        if (!slots[i].busy) {
          idx = i;
          break;
        }
      }
      if (idx == kMaxConc) break;
      slots[idx].scheduled_ns = sched;
      slots[idx].submit_ns = cares::qual::SteadyNowNs();
      slots[idx].busy = true;
      auto h = resolver->SubmitEndpoints(qname, 80, uarch::bind<&SlotState::On>(slots[idx]));
      if (h) {
        ++launched;
        ++inflight;
      } else {
        slots[idx].busy = false;
        ++errors;
        ++launched;
        ++done;
      }
    }
    resolver->StepDriver();
    if (done >= samples) break;
    if (use_sqpoll) {
      static_cast<void>(ring->Tick(disp));
    } else {
      std::chrono::nanoseconds wait_ns = std::chrono::milliseconds{2};
      if (launched < samples && inflight < kMaxConc && interval_ns > 0u) {
        const std::uint64_t next_sched = t_start + static_cast<std::uint64_t>(launched) * interval_ns;
        const std::uint64_t cur = cares::qual::SteadyNowNs();
        if (next_sched > cur) {
          wait_ns = std::chrono::nanoseconds{std::min<std::uint64_t>(next_sched - cur, 2'000'000ULL)};
        } else {
          wait_ns = std::chrono::nanoseconds{10'000ULL};
        }
      }
      static_cast<void>(ring->WaitCompletions(1, wait_ns, disp));
    }
  }
  const std::uint64_t t_end = cares::qual::SteadyNowNs();
  const double secs = static_cast<double>(t_end - t_start) / 1e9;
  const double qps = secs > 0.0 ? static_cast<double>(lats.size()) / secs : 0.0;
  std::sort(lats.begin(), lats.end());
  const double p50 = QuantileUs(lats, 0.50);
  const double p99 = QuantileUs(lats, 0.99);
  const double p999 = QuantileUs(lats, 0.999);
  std::printf("{\"samples\":%zu,\"throughput_qps\":%.2f,\"p50_us\":%.3f,\"p99_us\":%.3f,\"p999_us\":%.3f,\"errors\":%u}\n",
              lats.size(), qps, p50, p99, p999, errors);
  return errors == 0u ? 0 : 33;
}

struct SoakHist {
  std::array<std::uint64_t, 3001> buckets{};
  std::uint64_t total{0};
  double max_us{0.0};

  void Record(double us) noexcept {
    if (us > max_us) max_us = us;
    std::size_t idx = 3000u;
    if (us < 1000.0) {
      idx = us <= 0.0 ? 0u : static_cast<std::size_t>(us);
    } else if (us < 11000.0) {
      idx = 1000u + static_cast<std::size_t>((us - 1000.0) / 10.0);
    } else if (us < 111000.0) {
      idx = 2000u + static_cast<std::size_t>((us - 11000.0) / 100.0);
    }
    ++buckets[idx];
    ++total;
  }

  [[nodiscard]] double Quantile(double q) const noexcept {
    if (total == 0u) return 0.0;
    const auto target = static_cast<std::uint64_t>(std::ceil(q * static_cast<double>(total)));
    std::uint64_t acc = 0u;
    for (std::size_t i = 0; i < buckets.size(); ++i) {
      acc += buckets[i];
      if (acc >= target) {
        if (i < 1000u) return static_cast<double>(i) + 0.5;
        if (i < 2000u) return 1000.0 + static_cast<double>(i - 1000u) * 10.0 + 5.0;
        if (i < 3000u) return 11000.0 + static_cast<double>(i - 2000u) * 100.0 + 50.0;
        return max_us;
      }
    }
    return max_us;
  }
};

int RunSoak(std::uint16_t port, std::uint16_t tcp_port, std::uint32_t seconds) {
  const int fd_before = cares::qual::CountOpenFds();
  const double rss_before = cares::qual::ReadRssMib();
  std::uint64_t ops = 0;
  std::uint32_t errors = 0;
  SoakHist hist{};
  std::uint64_t t_start = 0;
  std::uint64_t t_end = 0;

  {
    auto ring = uring::ProactorBuilder{}.Entries(64).Mode(uring::ProactorMode::EventDriven()).Build();
    if (!ring) return 40;
    auto r_udp = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2),
                                           cares::qual::BaseResolverConfig(cares::IpFamily::DualStack, false));
    if (!r_udp) return 41;

    auto ring_tcp = uring::ProactorBuilder{}.Entries(64).Mode(uring::ProactorMode::EventDriven()).Build();
    if (!ring_tcp) return 42;
    auto r_tcp = cares::Resolver<>::Create(*ring_tcp, cares::qual::LoopbackOptions(tcp_port, 500, 2),
                                           cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
    if (!r_tcp) return 43;

    const auto expect_v4 = cares::IpAddress::FromV4({192, 0, 2, 42});
    t_start = cares::qual::SteadyNowNs();
    const std::uint64_t deadline = t_start + static_cast<std::uint64_t>(seconds) * 1'000'000'000ULL;
    while (cares::qual::SteadyNowNs() < deadline) {
      const std::uint64_t q0 = cares::qual::SteadyNowNs();
      const std::uint64_t step = ops & 3u;
      bool ok = false;
      if (step == 0u) {
        auto res = r_udp->Resolve<cares::ARecord>("a.soak.test", cares::DnsType::A, 2000);
        ok = res.has_value() && res->addr == expect_v4;
      } else if (step == 1u) {
        auto res = r_udp->Resolve<cares::AaaaRecord>("v6.soak.test", cares::DnsType::AAAA, 2000);
        ok = res.has_value() && res->addr.IsV6();
      } else if (step == 2u) {
        auto res = r_udp->Resolve<cares::TxtRecord>("txt.soak.test", cares::DnsType::TXT, 2000);
        ok = res.has_value() && !res->View().empty();
      } else {
        auto res = r_tcp->Resolve<cares::ARecord>("tc.soak.test", cares::DnsType::A, 2000);
        ok = res.has_value() && res->addr == expect_v4;
      }
      const std::uint64_t q1 = cares::qual::SteadyNowNs();
      if (ok) {
        hist.Record(static_cast<double>(q1 > q0 ? (q1 - q0) : 1u) / 1000.0);
      } else {
        ++errors;
      }
      ++ops;
    }
    t_end = cares::qual::SteadyNowNs();
  }

  const int fd_delta = cares::qual::CountOpenFds() - fd_before;
  const double rss_delta = std::max(0.0, cares::qual::ReadRssMib() - rss_before);
  const double secs = t_end > t_start ? static_cast<double>(t_end - t_start) / 1e9 : 0.0;
  const double qps = secs > 0.0 ? static_cast<double>(ops) / secs : 0.0;
  std::printf(
      "{\"seconds\":%u,\"operations\":%llu,\"throughput_qps\":%.2f,\"p50_us\":%.3f,\"p99_us\":%.3f,\"rss_delta_mib\":%.3f,\"fd_delta\":%d,\"errors\":%u}\n",
      seconds, static_cast<unsigned long long>(ops), qps, hist.Quantile(0.50), hist.Quantile(0.99), rss_delta, fd_delta,
      errors);
  return (errors == 0u && fd_delta == 0) ? 0 : 44;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  const std::string_view cmd{argv[1]};
  std::string_view mode = "event";
  std::uint16_t port = 0;
  std::uint16_t tcp_port = 0;
  std::uint32_t iters = 200000;
  std::uint32_t samples = 4000;
  std::uint32_t target_qps = 4000;
  std::uint32_t seconds = 15;
  bool neg_alloc = false;

  for (int i = 2; i < argc; ++i) {
    const std::string_view arg{argv[i]};
    if (arg == "--mode" && i + 1 < argc) mode = argv[++i];
    else if (arg == "--port" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], port)) return 2;
    } else if (arg == "--tcp-port" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], tcp_port)) return 2;
    } else if (arg == "--iters" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], iters)) return 2;
    } else if (arg == "--samples" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], samples)) return 2;
    } else if (arg == "--target-qps" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], target_qps)) return 2;
    } else if (arg == "--seconds" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], seconds)) return 2;
    } else if (arg == "--neg-alloc") {
      neg_alloc = true;
    } else {
      return 2;
    }
  }

  if (cmd == "micro") return RunMicro(iters, neg_alloc);
  if (cmd == "tma-point") return RunTmaPoint(iters);
  if (cmd == "e2e") return RunE2e(mode, port, samples, target_qps);
  if (cmd == "soak") return RunSoak(port, tcp_port == 0 ? port : tcp_port, seconds);
  return 2;
}
