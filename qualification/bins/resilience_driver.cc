#include <ares.h>

#include <array>
#include <cares/cares.hpp>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>
#include <uring/uring.hpp>
#include <vector>

#include "alloc_hook.hpp"
#include "driver_common.hpp"

namespace {

struct EpCounter {
  int hits{0};
  void On(cares::Result<cares::EndpointList>) noexcept { ++hits; }
};

int RunFailover(std::uint16_t blackhole, std::uint16_t refused, std::uint16_t servfail, std::uint16_t healthy,
                std::uint32_t timeout_ms) {
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return 10;

  std::uint32_t successes = 0;
  std::uint32_t blackhole_ok = 0;
  std::uint32_t refused_ok = 0;
  std::uint32_t servfail_ok = 0;
  std::uint32_t failures = 0;
  const std::uint32_t eff_to = timeout_ms < 250u ? 250u : timeout_ms;
  const auto expect_ip = cares::IpAddress::FromV4({192, 0, 2, 42});

  auto test_pair = [&](std::uint16_t bad_port, const char* qname) -> bool {
    cares::ChannelOptions opts{};
    static_cast<void>(opts.WithTimeoutMs(eff_to).WithTries(2).WithNdots(1));
    opts.flags = ARES_FLAG_NOSEARCH | ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN;
    const auto lo = cares::IpAddress::FromV4({127, 0, 0, 1});
    static_cast<void>(opts.AddServer({.ip = lo, .port = bad_port, .use_tcp = false}));
    static_cast<void>(opts.AddServer({.ip = lo, .port = healthy, .use_tcp = false}));
    auto r = cares::Resolver<>::Create(*ring, opts, cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
    if (!r) return false;
    auto res = r->ResolveEndpoints(qname, 443, 4000);
    return res.has_value() && !res->empty() && (*res)[0].ip == expect_ip;
  };

  if (test_pair(blackhole, "bh.failover.test")) {
    ++successes;
    ++blackhole_ok;
  } else {
    ++failures;
  }
  if (test_pair(refused, "ref.failover.test")) {
    ++successes;
    ++refused_ok;
  } else {
    ++failures;
  }
  if (test_pair(servfail, "sf.failover.test")) {
    ++successes;
    ++servfail_ok;
  } else {
    ++failures;
  }

  {
    cares::ChannelOptions opts{};
    static_cast<void>(opts.WithTimeoutMs(eff_to).WithTries(2).WithNdots(1));
    opts.flags = ARES_FLAG_NOSEARCH | ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN;
    const auto lo = cares::IpAddress::FromV4({127, 0, 0, 1});
    static_cast<void>(opts.AddServer({.ip = lo, .port = blackhole, .use_tcp = false}));
    static_cast<void>(opts.AddServer({.ip = lo, .port = refused, .use_tcp = false}));
    static_cast<void>(opts.AddServer({.ip = lo, .port = servfail, .use_tcp = false}));
    static_cast<void>(opts.AddServer({.ip = lo, .port = healthy, .use_tcp = false}));
    auto r = cares::Resolver<>::Create(*ring, opts, cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
    if (r) {
      auto res = r->ResolveEndpoints("chain.failover.test", 443, 5000);
      if (res && !res->empty() && (*res)[0].ip == expect_ip) ++successes;
      else ++failures;
    } else {
      ++failures;
    }
  }

  std::printf("{\"failover_successes\":%u,\"blackhole_bypassed\":%u,\"refused_bypassed\":%u,\"servfail_bypassed\":%u,\"failures\":%u}\n",
              successes, blackhole_ok, refused_ok, servfail_ok, failures);
  return failures == 0u ? 0 : 11;
}

int RunCacheContract(std::uint16_t servfail_port, bool neg_cache_servfail) {
  std::uint32_t ttl_clamps = 0;
  std::uint32_t zero_ttl_uncached = 0;
  std::uint32_t evictions = 0;
  std::uint32_t servfail_uncached = 0;
  std::uint32_t failures = 0;

  constexpr std::uint64_t kSec = 1'000'000'000ULL;
  const std::array<cares::IpAddress, 1> ip1{cares::IpAddress::FromV4({192, 0, 2, 1})};
  const std::array<cares::IpAddress, 1> ip2{cares::IpAddress::FromV4({192, 0, 2, 2})};

  cares::DnsCache<4> cache(cares::DnsCacheConfig{.min_ttl_sec = 5, .max_ttl_sec = 60, .negative_ttl_sec = 10});

  cache.InsertPositive("min.cache.test", ip1, 1u, 100u * kSec);
  if (cache.Lookup("min.cache.test", 80, 104u * kSec).has_value() &&
      !cache.Lookup("min.cache.test", 80, 105u * kSec).has_value()) {
    ++ttl_clamps;
  } else {
    ++failures;
  }

  cache.InsertPositive("max.cache.test", ip1, 999u, 200u * kSec);
  if (cache.Lookup("max.cache.test", 80, 259u * kSec).has_value() &&
      !cache.Lookup("max.cache.test", 80, 260u * kSec).has_value()) {
    ++ttl_clamps;
  } else {
    ++failures;
  }

  cache.InsertNegative("nx.cache.test", cares::Error::NotFound(), 300u * kSec);
  auto neg_hit = cache.Lookup("nx.cache.test", 80, 309u * kSec);
  if (neg_hit && !*neg_hit && neg_hit->error().IsNotFound() && !cache.Lookup("nx.cache.test", 80, 310u * kSec)) {
    ++ttl_clamps;
  } else {
    ++failures;
  }

  cache.InsertPositive("zero.cache.test", ip1, 0u, 400u * kSec);
  if (!cache.Lookup("zero.cache.test", 80, 400u * kSec).has_value()) ++zero_ttl_uncached;
  else ++failures;

  cache.Clear();
  cache.InsertPositive("k1.evict.test", ip1, 30u, 10u * kSec);
  cache.InsertPositive("k2.evict.test", ip1, 30u, 11u * kSec);
  cache.InsertPositive("k3.evict.test", ip1, 30u, 12u * kSec);
  cache.InsertPositive("k4.evict.test", ip1, 30u, 13u * kSec);
  cache.InsertPositive("k5.evict.test", ip2, 30u, 14u * kSec);
  if (cache.Size() == 4u && cache.Lookup("k5.evict.test", 80, 15u * kSec).has_value() &&
      !cache.Lookup("k1.evict.test", 80, 15u * kSec).has_value()) {
    ++evictions;
  } else {
    ++failures;
  }

  struct FakeNode {
    std::array<char, 256> host{};
    std::uint8_t host_len{0};
    std::array<cares::IpAddress, 16> addresses{};
    std::uint8_t address_count{0};
    std::uint32_t min_ttl{0xffffffffu};
    cares::DualStackWord state{};
    cares::Error error{};
  };
  cares::DnsCache<16> neg_cache{};
  FakeNode sf_node{};
  const std::string_view sf_host = "sf.neg.test";
  std::memcpy(sf_node.host.data(), sf_host.data(), sf_host.size());
  sf_node.host_len = static_cast<std::uint8_t>(sf_host.size());
  sf_node.state = cares::detail::MarkNodeError(sf_node.state);
  sf_node.error = cares::Error::FromAres(ARES_ESERVFAIL);
  cares::detail::StoreNodeInCache(sf_node, true, &neg_cache);
  if (neg_cache_servfail) {
    // Mutate admission before the exact same invariant check so baseline & mutant share one gate.
    neg_cache.InsertNegative(sf_host, cares::Error::FromAres(ARES_ESERVFAIL), cares::detail::NowNs());
  }
  bool e2e_sf_ok = true;
  if (servfail_port != 0) {
    auto ring = uring::Proactor::Create(32, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring) {
      e2e_sf_ok = false;
    } else {
      auto r = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(servfail_port, 250, 1),
                                         cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, true));
      if (!r) {
        e2e_sf_ok = false;
      } else {
        auto first = r->ResolveEndpoints("e2e-sf.cache.test", 80, 1500);
        auto second = r->ResolveEndpoints("e2e-sf.cache.test", 80, 1500);
        const auto expect = cares::IpAddress::FromV4({192, 0, 2, 55});
        if (first.has_value() || !second.has_value() || second->empty() || (*second)[0].ip != expect) {
          e2e_sf_ok = false;
        }
      }
    }
  }
  if (neg_cache.Size() == 0u && e2e_sf_ok) ++servfail_uncached;
  else ++failures;

  cares::StaticHostTable<16> hosts{};
  if (!hosts.Insert("static.fast.test", ip1[0])) ++failures;
  const auto parsed_static = cares::ParseEndpoint("static.fast.test:443", 80);
  const auto parsed_lit = cares::ParseEndpoint("192.0.2.99:8443", 80);
  cares::qual::BeginAllocTracking();
  for (int i = 0; i < 1000; ++i) {
    auto h1 = cares::detail::LookupFastPath(*parsed_static, cares::IpFamily::Ipv4, true, hosts, &neg_cache);
    auto h2 = cares::detail::LookupFastPath(*parsed_lit, cares::IpFamily::Ipv4, true, hosts, &neg_cache);
    if (!h1 || !*h1 || !h2 || !*h2) ++failures;
  }
  const std::uint64_t fast_allocs = cares::qual::EndAllocTracking();

  std::printf("{\"ttl_clamps_verified\":%u,\"zero_ttl_uncached\":%u,\"evictions_verified\":%u,\"servfail_uncached\":%u,\"static_fastpath_allocs\":%llu,\"failures\":%u}\n",
              ttl_clamps, zero_ttl_uncached, evictions, servfail_uncached, static_cast<unsigned long long>(fast_allocs), failures);
  return (failures == 0u && fast_allocs == 0u && servfail_uncached >= 1u) ? 0 : 12;
}

int RunDualStackStorm(std::uint16_t healthy_port, std::uint16_t v4_sf_port, std::uint16_t v4_nx_port,
                      std::uint32_t storm_submits) {
  const int fd_before = cares::qual::CountOpenFds();
  std::uint32_t partial_ok = 0;
  std::uint32_t submitted = 0;
  std::uint32_t post_healthy = 0;
  std::uint32_t failures = 0;

  // 1. V4 SERVFAIL + V6 OK must NOT be cached in cares::DnsCache (peer verifies Call 2 re-queries A on wire;
  //    c-ares's internal RR qcache may serve the AAAA answer from Call 1, so either v6_first or v6_second is valid).
  {
    auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring) return 20;
    auto r_sf = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(v4_sf_port, 250, 1),
                                          cares::qual::BaseResolverConfig(cares::IpFamily::DualStack, true));
    if (!r_sf) return 21;
    const auto v6_first = cares::IpAddress::FromV6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99});
    const auto v6_second = cares::IpAddress::FromV6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x9a});
    auto a1 = r_sf->ResolveEndpoints("partial-sf.res.test", 443, 2000);
    auto a2 = r_sf->ResolveEndpoints("partial-sf.res.test", 443, 2000);
    if (a1 && a1->size() == 1u && (*a1)[0].ip == v6_first &&
        a2 && a2->size() == 1u && ((*a2)[0].ip == v6_first || (*a2)[0].ip == v6_second)) {
      ++partial_ok;
    } else {
      ++failures;
    }
  }
  // 2. V4 NXDOMAIN + V6 OK MUST be cached (2nd query returns cached 2001:db8::98, not wire 2001:db8::9b).
  {
    auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring) return 22;
    auto r_nx = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(v4_nx_port, 250, 1),
                                          cares::qual::BaseResolverConfig(cares::IpFamily::DualStack, true));
    if (!r_nx) return 23;
    const auto v6_cached = cares::IpAddress::FromV6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x98});
    auto a1 = r_nx->ResolveEndpoints("partial-nx.res.test", 443, 2000);
    auto a2 = r_nx->ResolveEndpoints("partial-nx.res.test", 443, 2000);
    if (a1 && a1->size() == 1u && (*a1)[0].ip == v6_cached && a2 && a2->size() == 1u && (*a2)[0].ip == v6_cached) {
      ++partial_ok;
    } else {
      ++failures;
    }
  }

  {
    auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring) return 24;
    auto r = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(healthy_port, 300, 2),
                                       cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
    if (!r) return 25;
    EpCounter cb{};
    constexpr std::uint32_t kWave = 32u;
    std::vector<cares::QueryHandle> handles;
    handles.reserve(kWave);
    while (submitted < storm_submits) {
      handles.clear();
      const std::uint32_t batch = (storm_submits - submitted) < kWave ? (storm_submits - submitted) : kWave;
      for (std::uint32_t i = 0; i < batch; ++i) {
        auto h = r->SubmitEndpoints("storm.res.test", 80, uarch::bind<&EpCounter::On>(cb));
        if (h) {
          handles.push_back(*h);
          ++submitted;
        }
      }
      r->StepDriver();
      for (std::size_t i = 0; i < handles.size(); i += 2u) {
        static_cast<void>(r->CancelQuery(handles[i]));
      }
      r->CancelAll();
      r->StepDriver();
    }
    if (r->ActiveQueryCount() != 0u) ++failures;
    auto ok = r->ResolveEndpoints("post-storm.res.test", 80, 2000);
    if (ok && !ok->empty() && (*ok)[0].ip == cares::IpAddress::FromV4({192, 0, 2, 42})) ++post_healthy;
    else ++failures;
  }

  const int fd_delta = cares::qual::CountOpenFds() - fd_before;
  std::printf("{\"partial_dual_stack_ok\":%u,\"storm_submits\":%u,\"post_storm_healthy\":%u,\"fd_delta\":%d,\"failures\":%u}\n",
              partial_ok, submitted, post_healthy, fd_delta, failures);
  return (failures == 0u && fd_delta == 0) ? 0 : 26;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  const std::string_view cmd{argv[1]};
  std::uint16_t blackhole = 0;
  std::uint16_t refused = 0;
  std::uint16_t servfail = 0;
  std::uint16_t healthy = 0;
  std::uint16_t v4_sf = 0;
  std::uint16_t v4_nx = 0;
  std::uint32_t timeout_ms = 250;
  std::uint32_t submits = 128;
  bool neg_cache_servfail = false;

  for (int i = 2; i < argc; ++i) {
    const std::string_view arg{argv[i]};
    if (arg == "--blackhole" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], blackhole)) return 2;
    } else if (arg == "--refused" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], refused)) return 2;
    } else if (arg == "--servfail" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], servfail)) return 2;
    } else if (arg == "--healthy" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], healthy)) return 2;
    } else if (arg == "--v4-servfail" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], v4_sf)) return 2;
    } else if (arg == "--v4-nxdomain" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], v4_nx)) return 2;
    } else if (arg == "--timeout-ms" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], timeout_ms)) return 2;
    } else if (arg == "--submits" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], submits)) return 2;
    } else if (arg == "--neg-cache-servfail") {
      neg_cache_servfail = true;
    } else {
      return 2;
    }
  }

  if (cmd == "failover") return RunFailover(blackhole, refused, servfail, healthy, timeout_ms);
  if (cmd == "cache-contract") return RunCacheContract(servfail, neg_cache_servfail);
  if (cmd == "dual-stack-storm") return RunDualStackStorm(healthy, v4_sf, v4_nx, submits);
  return 2;
}
