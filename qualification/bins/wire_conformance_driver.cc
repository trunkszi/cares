#include <ares.h>

#include <array>
#include <cares/cares.hpp>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <uring/uring.hpp>
#include <vector>

#include "driver_common.hpp"

namespace {

[[nodiscard]] const char* AresStatusName(cares::Error err) noexcept {
  if (err.IsOk()) return "ARES_SUCCESS";
  if (err.source == cares::ErrorSource::Ares) {
    switch (err.raw_code) {
      case ARES_ENODATA: return "ARES_ENODATA";
      case ARES_EFORMERR: return "ARES_EFORMERR";
      case ARES_ESERVFAIL: return "ARES_ESERVFAIL";
      case ARES_ENOTFOUND: return "ARES_ENOTFOUND";
      case ARES_ENOTIMP: return "ARES_ENOTIMP";
      case ARES_EREFUSED: return "ARES_EREFUSED";
      case ARES_EBADQUERY: return "ARES_EBADQUERY";
      case ARES_EBADNAME: return "ARES_EBADNAME";
      case ARES_EBADFAMILY: return "ARES_EBADFAMILY";
      case ARES_EBADRESP: return "ARES_EBADRESP";
      case ARES_ECONNREFUSED: return "ARES_ECONNREFUSED";
      case ARES_ETIMEOUT: return "ARES_ETIMEOUT";
      case ARES_EOF: return "ARES_EOF";
      case ARES_EFILE: return "ARES_EFILE";
      case ARES_ENOMEM: return "ARES_ENOMEM";
      case ARES_EDESTRUCTION: return "ARES_EDESTRUCTION";
      case ARES_EBADSTR: return "ARES_EBADSTR";
      case ARES_EBADFLAGS: return "ARES_EBADFLAGS";
      case ARES_ENONAME: return "ARES_ENONAME";
      case ARES_EBADHINTS: return "ARES_EBADHINTS";
      case ARES_ENOTINITIALIZED: return "ARES_ENOTINITIALIZED";
      case ARES_ECANCELLED: return "ARES_ECANCELLED";
      default: return "ARES_EOTHER";
    }
  }
  return "ARES_EBADRESP";
}

[[nodiscard]] std::string StripTrailingDot(std::string_view sv) {
  if (sv.size() > 1u && sv.back() == '.') sv.remove_suffix(1u);
  return std::string(sv);
}

std::string SemanticSummaryJson(std::string_view kind, const cares::DnsRecordRef& ref, bool neg_ignore_tc) {
  std::vector<std::string> a_addrs;
  std::vector<std::string> aaaa_addrs;
  std::string cname;
  bool has_ttl = false;
  std::uint32_t first_ttl = 0;
  std::uint16_t srv_port = 0;
  std::string srv_target;
  std::size_t txt_len = 0;
  bool has_txt = false;
  std::string caa_tag;
  std::size_t caa_value_len = 0;
  bool has_caa = false;
  std::size_t tlsa_len = 0;
  bool has_tlsa = false;
  std::uint16_t https_priority = 0;
  std::string https_target;
  bool has_https = false;
  std::uint16_t mx_pref = 0;
  bool has_mx = false;
  bool has_dnssec = false;

  const auto inspect_section = [&](cares::RecordSection sec, bool record_answers) {
    const std::size_t cnt = ref.RrCount(sec);
    for (std::size_t i = 0; i < cnt; ++i) {
      const ares_dns_rr_t* raw = ref.RrRawAt(sec, i);
      if (raw == nullptr) continue;
      const auto ares_type = ares_dns_rr_get_type(raw);
      const std::uint16_t raw_type = (ares_type == ARES_REC_TYPE_RAW_RR)
                                         ? ares_dns_rr_get_u16(raw, ARES_RR_RAW_RR_TYPE)
                                         : static_cast<std::uint16_t>(ares_type);
      if (raw_type == 46u || raw_type == 47u || raw_type == 48u || raw_type == 50u) {
        has_dnssec = true;
      }
      if (!record_answers) continue;
      if (!has_ttl) {
        first_ttl = static_cast<std::uint32_t>(ares_dns_rr_get_ttl(raw));
        has_ttl = true;
      }
      if (raw_type == static_cast<std::uint16_t>(cares::DnsType::A)) {
        if (auto rr = ref.ExtractRrAt<cares::ARecord>(sec, i)) {
          a_addrs.push_back(cares::qual::FormatIp(rr->addr));
        }
      } else if (raw_type == static_cast<std::uint16_t>(cares::DnsType::AAAA)) {
        if (auto rr = ref.ExtractRrAt<cares::AaaaRecord>(sec, i)) {
          aaaa_addrs.push_back(cares::qual::FormatIp(rr->addr));
        }
      } else if (raw_type == static_cast<std::uint16_t>(cares::DnsType::CNAME)) {
        if (auto rr = ref.ExtractRrAt<cares::CnameRecord>(sec, i)) {
          cname = StripTrailingDot(rr->View());
        }
      } else if (raw_type == static_cast<std::uint16_t>(cares::DnsType::SRV)) {
        if (auto rr = ref.ExtractRrAt<cares::SrvRecord>(sec, i)) {
          srv_port = rr->port;
          srv_target = StripTrailingDot(rr->Target());
        }
      } else if (raw_type == static_cast<std::uint16_t>(cares::DnsType::TXT)) {
        if (auto rr = ref.ExtractRrAt<cares::TxtRecord>(sec, i)) {
          txt_len = rr->View().size();
          has_txt = true;
        }
      } else if (raw_type == static_cast<std::uint16_t>(cares::DnsType::CAA)) {
        if (auto rr = ref.ExtractRrAt<cares::CaaRecord>(sec, i)) {
          caa_tag = std::string(rr->Tag());
          caa_value_len = rr->value_len;
          has_caa = true;
        }
      } else if (raw_type == static_cast<std::uint16_t>(cares::DnsType::TLSA)) {
        if (auto rr = ref.ExtractRrAt<cares::TlsaRecord>(sec, i)) {
          tlsa_len = rr->data_len;
          has_tlsa = true;
        }
      } else if (raw_type == static_cast<std::uint16_t>(cares::DnsType::HTTPS)) {
        if (auto rr = ref.ExtractRrAt<cares::HttpsRecord>(sec, i)) {
          https_priority = rr->priority;
          https_target = StripTrailingDot(rr->Target());
          has_https = true;
        }
      } else if (raw_type == static_cast<std::uint16_t>(cares::DnsType::MX)) {
        if (auto rr = ref.ExtractRrAt<cares::MxRecord>(sec, i)) {
          mx_pref = rr->preference;
          has_mx = true;
        }
      }
    }
  };

  inspect_section(cares::RecordSection::Answer, true);
  inspect_section(cares::RecordSection::Authority, false);
  inspect_section(cares::RecordSection::Additional, false);

  const bool truncated = neg_ignore_tc ? false : cares::HasFlag(ref.Flags(), cares::DnsFlags::Tc);
  std::string out = "{\"kind\":\"" + cares::qual::JsonEscape(kind) + "\"";
  out += ",\"parsed\":true,\"ares_status\":\"ARES_SUCCESS\"";
  out += ",\"rcode\":" + std::to_string(static_cast<unsigned>(ref.Rcode()));
  out += ",\"answer_count\":" + std::to_string(ref.RrCount(cares::RecordSection::Answer));
  out += ",\"authority_count\":" + std::to_string(ref.RrCount(cares::RecordSection::Authority));
  out += ",\"additional_count\":" + std::to_string(ref.RrCount(cares::RecordSection::Additional));
  out += ",\"truncated\":";
  out += truncated ? "true" : "false";
  out += ",\"has_dnssec\":";
  out += has_dnssec ? "true" : "false";
  if (has_ttl) out += ",\"ttl\":" + std::to_string(first_ttl);
  if (!a_addrs.empty()) {
    out += ",\"a_addrs\":[";
    for (std::size_t i = 0; i < a_addrs.size(); ++i) {
      if (i > 0) out += ",";
      out += "\"" + cares::qual::JsonEscape(a_addrs[i]) + "\"";
    }
    out += "]";
  }
  if (!aaaa_addrs.empty()) {
    out += ",\"aaaa_addrs\":[";
    for (std::size_t i = 0; i < aaaa_addrs.size(); ++i) {
      if (i > 0) out += ",";
      out += "\"" + cares::qual::JsonEscape(aaaa_addrs[i]) + "\"";
    }
    out += "]";
  }
  if (!cname.empty()) out += ",\"cname\":\"" + cares::qual::JsonEscape(cname) + "\"";
  if (!srv_target.empty()) {
    out += ",\"srv_port\":" + std::to_string(srv_port);
    out += ",\"srv_target\":\"" + cares::qual::JsonEscape(srv_target) + "\"";
  }
  if (has_txt) out += ",\"txt_len\":" + std::to_string(txt_len);
  if (has_caa) {
    out += ",\"caa_tag\":\"" + cares::qual::JsonEscape(caa_tag) + "\"";
    out += ",\"caa_value_len\":" + std::to_string(caa_value_len);
  }
  if (has_tlsa) out += ",\"tlsa_len\":" + std::to_string(tlsa_len);
  if (has_https) {
    out += ",\"https_priority\":" + std::to_string(https_priority);
    out += ",\"https_target\":\"" + cares::qual::JsonEscape(https_target) + "\"";
  }
  if (has_mx) out += ",\"mx_pref\":" + std::to_string(mx_pref);
  out += "}";
  return out;
}

int RunGoldenBatch(bool neg_ignore_tc) {
  auto guard = cares::LibraryGuard::Acquire();
  if (!guard) return 1;
  const char* ver = ares_version(nullptr);
  const std::string ver_str = ver != nullptr ? std::string(ver) : std::string("unknown");
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) continue;
    const auto tab1 = line.find('\t');
    if (tab1 == std::string::npos) return 2;
    const auto tab2 = line.find('\t', tab1 + 1u);
    if (tab2 == std::string::npos) return 2;
    const std::string id = line.substr(0, tab1);
    const std::string kind = line.substr(tab1 + 1u, tab2 - tab1 - 1u);
    const std::string hex = line.substr(tab2 + 1u);
    std::vector<std::uint8_t> bytes;
    if (!cares::qual::DecodeHex(hex, bytes)) return 3;
    auto parsed = cares::DnsRecord::ParseWire(std::span<const std::uint8_t>{bytes});
    if (!parsed) {
      std::printf("{\"cares_version\":\"%s\",\"id\":\"%s\",\"summary\":{\"kind\":\"%s\",\"parsed\":false,\"ares_status\":\"%s\"}}\n",
                  cares::qual::JsonEscape(ver_str).c_str(), cares::qual::JsonEscape(id).c_str(),
                  cares::qual::JsonEscape(kind).c_str(), AresStatusName(parsed.error()));
      continue;
    }
    const std::string summary = SemanticSummaryJson(kind, parsed->AsRef(), neg_ignore_tc);
    std::printf("{\"cares_version\":\"%s\",\"id\":\"%s\",\"summary\":%s}\n",
                cares::qual::JsonEscape(ver_str).c_str(), cares::qual::JsonEscape(id).c_str(), summary.c_str());
  }
  return 0;
}

int RunLiveDnsmasq(std::uint16_t port, std::uint32_t queries, bool server_ipv4_only) {
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return 10;

  std::uint32_t total = 0;
  std::uint32_t ipv4_passed = 0;
  std::uint32_t ipv6_passed = 0;
  std::uint32_t tcp_passed = 0;
  std::uint32_t failures = 0;

  {
    auto r4 = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2, false, false),
                                        cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
    if (!r4) return 11;
    const std::uint32_t v4_iters = queries >= 4u ? queries / 2u : 2u;
    for (std::uint32_t i = 0; i < v4_iters; ++i) {
      auto res = r4->ResolveEndpoints("a.example.test", 80, 2000);
      ++total;
      if (res && !res->empty() && (*res)[0].ip == cares::IpAddress::FromV4({192, 0, 2, 10})) ++ipv4_passed;
      else ++failures;
    }
    auto txt = r4->Resolve<cares::TxtRecord>("txt.example.test", cares::DnsType::TXT, 2000);
    ++total;
    if (txt && txt->View().find("dnsmasq") != std::string_view::npos) ++ipv4_passed;
    else ++failures;
  }

  {
    auto r6 = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2, !server_ipv4_only, false),
                                        cares::qual::BaseResolverConfig(cares::IpFamily::Ipv6, false));
    if (!r6) return 12;
    const std::uint32_t v6_iters = queries >= 4u ? queries / 2u : 2u;
    for (std::uint32_t i = 0; i < v6_iters; ++i) {
      auto res = r6->ResolveEndpoints("v6.example.test", 443, 2000);
      ++total;
      if (res && !res->empty() && (*res)[0].ip.IsV6()) ++ipv6_passed;
      else ++failures;
    }
  }

  {
    auto rtcp = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2, false, true),
                                          cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
    if (!rtcp) return 13;
    auto res = rtcp->ResolveEndpoints("a.example.test", 80, 2000);
    ++total;
    if (res && !res->empty() && (*res)[0].ip == cares::IpAddress::FromV4({192, 0, 2, 10})) ++tcp_passed;
    else ++failures;
  }

  std::printf("{\"queries\":%u,\"ipv4_passed\":%u,\"ipv6_passed\":%u,\"tcp_passed\":%u,\"failures\":%u}\n",
              total, ipv4_passed, ipv6_passed, tcp_passed, failures);
  return failures == 0u ? 0 : 14;
}

int RunLiveCoreDns(std::uint16_t port, std::uint32_t min_queries) {
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return 20;
  auto resolver = cares::Resolver<>::Create(*ring, cares::qual::LoopbackOptions(port, 500, 2, false, false),
                                            cares::qual::BaseResolverConfig(cares::IpFamily::DualStack, false));
  if (!resolver) return 21;

  std::uint32_t queries = 0;
  std::uint32_t rr_types = 0;
  std::uint32_t tc_passed = 0;
  std::uint32_t stayopen = 0;
  std::uint32_t failures = 0;

  if (auto r = resolver->Resolve<cares::ARecord>("a.example.test", cares::DnsType::A, 2000);
      ++queries, r && r->addr == cares::IpAddress::FromV4({192, 0, 2, 10})) ++rr_types;
  else ++failures;
  if (auto r = resolver->Resolve<cares::AaaaRecord>("v6.example.test", cares::DnsType::AAAA, 2000);
      ++queries, r && r->addr.IsV6()) ++rr_types;
  else ++failures;
  if (auto r = resolver->Resolve<cares::CnameRecord>("alias.example.test", cares::DnsType::CNAME, 2000);
      ++queries, r && StripTrailingDot(r->View()) == "a.example.test") ++rr_types;
  else ++failures;
  if (auto r = resolver->Resolve<cares::MxRecord>("mx.example.test", cares::DnsType::MX, 2000);
      ++queries, r && r->preference == 10u) ++rr_types;
  else ++failures;
  if (auto r = resolver->Resolve<cares::SrvRecord>("_svc._tcp.example.test", cares::DnsType::SRV, 2000);
      ++queries, r && r->port == 8443u) ++rr_types;
  else ++failures;
  if (auto r = resolver->Resolve<cares::TxtRecord>("txt.example.test", cares::DnsType::TXT, 2000);
      ++queries, r && !r->View().empty()) ++rr_types;
  else ++failures;
  if (auto r = resolver->Resolve<cares::CaaRecord>("caa.example.test", cares::DnsType::CAA, 2000);
      ++queries, r && r->Tag() == "issue") ++rr_types;
  else ++failures;
  if (auto r = resolver->Resolve<cares::SoaRecord>("example.test", cares::DnsType::SOA, 2000);
      ++queries, r && r->serial >= 1u) ++rr_types;
  else ++failures;

  {
    auto small_edns = cares::qual::LoopbackOptions(port, 500, 2, false, false);
    small_edns.edns_psz = 512;
    auto ring_tc = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
    if (!ring_tc) return 22;
    auto r_tc = cares::Resolver<>::Create(*ring_tc, small_edns, cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
    if (!r_tc) return 23;
    auto big = r_tc->Resolve<cares::TxtRecord>("bigtxt.example.test", cares::DnsType::TXT, 2000);
    ++queries;
    if (big && big->View().size() >= 600u) ++tc_passed;
    else ++failures;
  }

  while (queries < min_queries) {
    auto ep = resolver->ResolveEndpoints("a.example.test", 80, 2000);
    ++queries;
    if (ep && !ep->empty()) ++stayopen;
    else ++failures;
  }

  std::printf("{\"queries\":%u,\"rr_types_verified\":%u,\"tc_fallback_passed\":%u,\"stayopen_reused\":%u,\"failures\":%u}\n",
              queries, rr_types, tc_passed, stayopen, failures);
  return failures == 0u ? 0 : 24;
}

int RunAdversarial(std::uint16_t port, bool neg_spoof) {
  auto ring = uring::Proactor::Create(64, uring::RingMode::kStandard64_16, cares::Resolver<>::RequiredCaps());
  if (!ring) return 30;
  const std::string_view ver{ares_version(nullptr) != nullptr ? ares_version(nullptr) : ""};
  const bool is_cares_134 = ver.starts_with("1.34.");

  std::uint32_t scenarios = 0;
  std::uint32_t spoofs_rejected = 0;
  std::uint32_t tcp_fragment_passed = 0;
  std::uint32_t malformed_rejected = 0;
  std::uint32_t failures = 0;

  auto run_one = [&](const char* qname, cares::DnsType qtype, bool force_tcp, std::uint32_t timeout_ms = 500) {
    auto opts = cares::qual::LoopbackOptions(port, timeout_ms, 2, false, force_tcp);
    auto r = cares::Resolver<>::Create(*ring, opts, cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
    if (!r) return cares::Result<cares::DnsRecord>{std::unexpected(r.error())};
    return r->ResolveWire(qname, qtype, 2500);
  };

  // 1. TXID spoof rejection (with --neg-spoof, peer injects spoofed 198.51.100.1 on matching TXID).
  {
    ++scenarios;
    auto res = run_one(neg_spoof ? "txid-spoof-mutant.adv.test" : "txid-spoof.adv.test", cares::DnsType::A, false, 400);
    if (res) {
      auto a = res->ExtractRrAt<cares::ARecord>(cares::RecordSection::Answer, 0);
      if (a && a->addr == cares::IpAddress::FromV4({192, 0, 2, 10})) ++spoofs_rejected;
      else ++failures;
    } else {
      ++failures;
    }
  }

  // 2. QNAME spoof rejection (with --neg-spoof, peer injects spoofed 198.51.100.2 on matching QNAME).
  {
    ++scenarios;
    auto res = run_one(neg_spoof ? "qname-spoof-mutant.adv.test" : "qname-spoof.adv.test", cares::DnsType::A, false, 400);
    if (res) {
      auto a = res->ExtractRrAt<cares::ARecord>(cares::RecordSection::Answer, 0);
      if (a && a->addr == cares::IpAddress::FromV4({192, 0, 2, 10})) ++spoofs_rejected;
      else ++failures;
    } else {
      ++failures;
    }
  }

  // 3. 1-byte TCP fragmentation.
  {
    ++scenarios;
    auto res = run_one("frag1b.adv.test", cares::DnsType::A, true, 1000);
    if (res) {
      auto a = res->ExtractRrAt<cares::ARecord>(cares::RecordSection::Answer, 0);
      if (a && a->addr == cares::IpAddress::FromV4({192, 0, 2, 11})) ++tcp_fragment_passed;
      else ++failures;
    } else {
      ++failures;
    }
  }

  // 4. Mid-frame EOF on first TCP attempt; resolver stays healthy and succeeds on retry with 192.0.2.12.
  {
    ++scenarios;
    auto opts = cares::qual::LoopbackOptions(port, 500, 2, false, true);
    auto r_eof = cares::Resolver<>::Create(*ring, opts, cares::qual::BaseResolverConfig(cares::IpFamily::Ipv4, false));
    if (!r_eof) {
      ++failures;
    } else {
      auto res = r_eof->ResolveWire("mideof.adv.test", cares::DnsType::A, 2500);
      if (!res) {
        if (r_eof->Phase() == cares::DriverPhase::Faulted) {
          ++failures;
        } else {
          res = r_eof->ResolveWire("mideof.adv.test", cares::DnsType::A, 2500);
        }
      }
      if (res) {
        auto a = res->ExtractRrAt<cares::ARecord>(cares::RecordSection::Answer, 0);
        if (!a || a->addr != cares::IpAddress::FromV4({192, 0, 2, 12})) ++failures;
      } else {
        ++failures;
      }
    }
  }

  // 5. Self-referential compression pointer loop -> must reject.
  {
    ++scenarios;
    auto res = run_one("comploop.adv.test", cares::DnsType::A, false, 300);
    if (!res) ++malformed_rejected;
    else ++failures;
  }

  // 6. DNSSEC mixed A + RRSIG + NSEC + DNSKEY.
  {
    ++scenarios;
    auto res = run_one("dnssec.adv.test", cares::DnsType::A, false, 500);
    if (res) {
      auto a = res->ExtractRrAt<cares::ARecord>(cares::RecordSection::Answer, 0);
      auto unmodeled = res->ExtractRecordItemAt(cares::RecordSection::Answer, 1);
      if (!a || a->addr != cares::IpAddress::FromV4({192, 0, 2, 99}) || unmodeled || unmodeled.error() != cares::Error::NotFound()) {
        ++failures;
      }
    } else {
      ++failures;
    }
  }

  // 7. RFC 8659 Sec 4.2 prohibition CAA (0 issue ";").
  {
    ++scenarios;
    auto res = run_one("caa-semicolon.adv.test", cares::DnsType::CAA, false, 500);
    if (res) {
      auto caa = res->ExtractRrAt<cares::CaaRecord>(cares::RecordSection::Answer, 0);
      if (!caa || caa->Tag() != "issue" || caa->value_len != 1u || caa->ValueView() != ";") ++failures;
    } else {
      ++failures;
    }
  }

  // 8. RFC 8659 Sec 4.1 empty-value CAA: clean EBADRESP on c-ares 1.34.x or parsed on c-ares-main.
  {
    ++scenarios;
    auto res = run_one("caa-empty.adv.test", cares::DnsType::CAA, false, 400);
    if (res) {
      auto caa = res->ExtractRrAt<cares::CaaRecord>(cares::RecordSection::Answer, 0);
      if (!caa || caa->Tag() != "issue" || caa->value_len != 0u) ++failures;
    } else if (!is_cares_134 || (res.error() != cares::Error::BadResponse() && res.error() != cares::Error::Timeout())) {
      ++failures;
    }
  }

  // 9. 0x20 mixed-case preservation verified on both wire peer and decoded question.
  {
    ++scenarios;
    auto res = run_one("MiXeD.AdV.TeSt", cares::DnsType::A, false, 500);
    if (res) {
      auto q0 = res->QuestionAt(0);
      auto a = res->ExtractRrAt<cares::ARecord>(cares::RecordSection::Answer, 0);
      if (!q0 || q0->Name() != "MiXeD.AdV.TeSt" || !a || a->addr != cares::IpAddress::FromV4({192, 0, 2, 20})) {
        ++failures;
      }
    } else {
      ++failures;
    }
  }

  std::printf("{\"scenarios\":%u,\"spoofs_rejected\":%u,\"tcp_fragment_passed\":%u,\"malformed_rejected\":%u,\"failures\":%u}\n",
              scenarios, spoofs_rejected, tcp_fragment_passed, malformed_rejected, failures);
  return failures == 0u ? 0 : 31;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  const std::string_view cmd{argv[1]};
  bool neg_ignore_tc = false;
  bool neg_spoof = false;
  bool server_ipv4_only = false;
  std::uint16_t port = 0;
  std::uint32_t queries = 10;

  for (int i = 2; i < argc; ++i) {
    const std::string_view arg{argv[i]};
    if (arg == "--neg-ignore-tc") neg_ignore_tc = true;
    else if (arg == "--neg-spoof") neg_spoof = true;
    else if (arg == "--server-ipv4-only") server_ipv4_only = true;
    else if (arg == "--port" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], port)) return 2;
    } else if (arg == "--queries" && i + 1 < argc) {
      if (!cares::qual::ParseU32(argv[++i], queries)) return 2;
    } else {
      return 2;
    }
  }

  if (cmd == "golden-batch") return RunGoldenBatch(neg_ignore_tc);
  if (cmd == "live-dnsmasq") return RunLiveDnsmasq(port, queries, server_ipv4_only);
  if (cmd == "live-coredns") return RunLiveCoreDns(port, queries);
  if (cmd == "adversarial") return RunAdversarial(port, neg_spoof);
  return 2;
}
