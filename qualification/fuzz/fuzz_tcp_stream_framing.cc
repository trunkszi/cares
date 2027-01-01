#include <algorithm>
#include <array>
#include <cares/channel/library_guard.hpp>
#include <cares/query_table/query_table.hpp>
#include <cares/record/dns_record.hpp>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>

namespace {

std::optional<cares::LibraryGuard> g_fuzz_guard;

struct FrameStats {
  std::uint32_t frames{0};
  std::uint32_t parsed_ok{0};
  std::uint32_t q_ok{0};
};

FrameStats DecodeFramedStream(std::span<const std::uint8_t> stream, std::size_t chunk_size) noexcept {
  FrameStats stats{};
  std::array<std::uint8_t, 4096> buf{};
  std::size_t fill = 0u;
  std::size_t pos = 0u;

  while (pos < stream.size()) {
    const std::size_t step = std::min(chunk_size, stream.size() - pos);
    const std::size_t take = std::min(step, buf.size() - fill);
    if (take == 0u) break;
    std::memcpy(buf.data() + fill, stream.data() + pos, take);
    fill += take;
    pos += take;

    while (fill >= 2u) {
      const std::size_t frame_len = (static_cast<std::size_t>(buf[0]) << 8u) | static_cast<std::size_t>(buf[1]);
      if (frame_len == 0u || frame_len > buf.size() - 2u) return stats;
      if (fill < 2u + frame_len) break;
      ++stats.frames;
      const std::span<const std::uint8_t> msg{buf.data() + 2u, frame_len};
      if (cares::DnsRecord::ParseWire(msg)) ++stats.parsed_ok;
      if (cares::ParseFirstQuestionWire(std::as_bytes(msg))) ++stats.q_ok;
      const std::size_t consumed = 2u + frame_len;
      const std::size_t rem = fill - consumed;
      if (rem > 0u) std::memmove(buf.data(), buf.data() + consumed, rem);
      fill = rem;
    }
  }
  return stats;
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  if (auto g = cares::LibraryGuard::Acquire()) g_fuzz_guard.emplace(std::move(*g));
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 2u || size > 4096u) return 0;
  const std::size_t chunk = (static_cast<std::size_t>(data[0]) % 32u) + 1u;
  const std::span<const std::uint8_t> payload{data + 1u, size - 1u};
  const auto whole = DecodeFramedStream(payload, payload.size());
  const auto chunked = DecodeFramedStream(payload, chunk);
  if (whole.frames != chunked.frames || whole.parsed_ok != chunked.parsed_ok || whole.q_ok != chunked.q_ok) {
    __builtin_trap();
  }
  return 0;
}
