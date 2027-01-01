#include <array>
#include <cares/channel/library_guard.hpp>
#include <cares/record/dns_record.hpp>
#include <cares/record/record_extract.hpp>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace {

std::optional<cares::LibraryGuard> g_fuzz_guard;

struct[[= cares::notes::Answer]][[= cares::notes::Type(cares::DnsType::A)]] FuzzAView {
  cares::IpAddress addr[[= cares::notes::Field(ARES_RR_A_ADDR)]];
  std::uint32_t ttl[[= cares::notes::Ttl]];
};

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  if (auto g = cares::LibraryGuard::Acquire()) g_fuzz_guard.emplace(std::move(*g));
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size > 65535u) return 0;
  const std::span<const std::uint8_t> wire{data, size};
  auto parsed = cares::DnsRecord::ParseWire(wire);
  if (!parsed) return 0;

  const auto ref = parsed->AsRef();
  const std::size_t qcnt = ref.QuestionCount();
  for (std::size_t i = 0; i < qcnt && i < 8u; ++i) {
    static_cast<void>(ref.QuestionAt(i));
  }

  for (const auto sec : {cares::RecordSection::Answer, cares::RecordSection::Authority, cares::RecordSection::Additional}) {
    const std::size_t rcnt = ref.RrCount(sec);
    for (std::size_t i = 0; i < rcnt && i < 16u; ++i) {
      static_cast<void>(ref.ExtractRecordItemAt(sec, i));
    }
  }
  static_cast<void>(cares::ExtractRecord<FuzzAView>(ref));

  std::array<std::uint8_t, 4096> out{};
  auto written = ref.WriteWire(out);
  if (written && *written > 0u) {
    auto reparsed = cares::DnsRecord::ParseWire(std::span<const std::uint8_t>{out.data(), *written});
    if (reparsed) {
      // RFC 6891 OPT extended RCODE (>= 16) requires OPT in Additional; c-ares 1.34.9 may
      // drop out-of-section OPT extended RCODE on rewrite, while header ID and 4-bit RCODE
      // must always round-trip identically.
      const bool base_rcode = static_cast<unsigned>(ref.Rcode()) < 16u;
      if (reparsed->Id() != ref.Id() || (base_rcode && reparsed->Rcode() != ref.Rcode())) __builtin_trap();
    }
  }
  return 0;
}
