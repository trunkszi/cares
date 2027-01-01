// expected-error: field key does not belong to the record type
#include <array>
#include <cares/record/record_extract.hpp>
#include <cstdint>

struct[[= cares::notes::Answer]][[= cares::notes::Type(cares::DnsType::HTTPS)]] HttpsParamsView {
  std::array<std::uint8_t, 64> params[[= cares::notes::Field(ARES_RR_HTTPS_PARAMS)]];
};

int main() { return cares::ExtractRecord<HttpsParamsView>(cares::DnsRecordRef{}).has_value() ? 0 : 1; }
