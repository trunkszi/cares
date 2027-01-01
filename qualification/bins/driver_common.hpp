#pragma once

#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cares/cares.hpp>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace cares::qual {

[[nodiscard]] inline std::uint64_t SteadyNowNs() noexcept {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}

[[nodiscard]] inline int HexNibble(char ch) noexcept {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

[[nodiscard]] inline bool DecodeHex(std::string_view hex, std::vector<std::uint8_t>& out) noexcept {
  out.clear();
  if ((hex.size() & 1u) != 0u) return false;
  out.reserve(hex.size() / 2u);
  for (std::size_t i = 0; i < hex.size(); i += 2u) {
    const int hi = HexNibble(hex[i]);
    const int lo = HexNibble(hex[i + 1u]);
    if (hi < 0 || lo < 0) return false;
    out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
  }
  return true;
}

[[nodiscard]] inline std::string JsonEscape(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 4u);
  for (const char ch : text) {
    const auto byte = static_cast<unsigned char>(ch);
    if (ch == '"' || ch == '\\') {
      out.push_back('\\');
      out.push_back(ch);
    } else if (byte < 0x20u || byte > 0x7eu) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(byte));
      out.append(buf);
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

[[nodiscard]] inline std::string FormatIp(const cares::IpAddress& ip) {
  std::array<char, INET6_ADDRSTRLEN> buf{};
  const std::size_t len = ip.FormatTo(buf);
  return std::string(buf.data(), len);
}

[[nodiscard]] inline int CountOpenFds() noexcept {
  DIR* dir = ::opendir("/proc/self/fd");
  if (dir == nullptr) return -1;
  int count = 0;
  while (const dirent* ent = ::readdir(dir)) {
    if (ent->d_name[0] == '.') continue;
    ++count;
  }
  ::closedir(dir);
  return count - 1;
}

[[nodiscard]] inline double ReadRssMib() noexcept {
  std::FILE* file = std::fopen("/proc/self/status", "re");
  if (file == nullptr) return 0.0;
  char line[256];
  double mib = 0.0;
  while (std::fgets(line, sizeof(line), file) != nullptr) {
    if (std::strncmp(line, "VmRSS:", 6) == 0) {
      const char* cur = line + 6;
      while (*cur == ' ' || *cur == '\t') ++cur;
      unsigned long long kib = 0;
      if (std::sscanf(cur, "%llu", &kib) == 1) {
        mib = static_cast<double>(kib) / 1024.0;
      }
      break;
    }
  }
  std::fclose(file);
  return mib;
}

[[nodiscard]] inline bool ParseU32(std::string_view text, std::uint32_t& out) noexcept {
  if (text.empty()) return false;
  std::uint32_t value = 0;
  const auto res = std::from_chars(text.data(), text.data() + text.size(), value);
  if (res.ec != std::errc{} || res.ptr != text.data() + text.size()) return false;
  out = value;
  return true;
}

[[nodiscard]] inline bool ParseU16(std::string_view text, std::uint16_t& out) noexcept {
  std::uint32_t val = 0;
  if (!ParseU32(text, val) || val > 65535u) return false;
  out = static_cast<std::uint16_t>(val);
  return true;
}

[[nodiscard]] inline cares::ChannelOptions LoopbackOptions(std::uint16_t port, std::uint32_t timeout_ms = 500,
                                                           std::uint32_t tries = 2, bool ipv6 = false,
                                                           bool force_tcp = false) noexcept {
  cares::ChannelOptions opts{};
  static_cast<void>(opts.WithTimeoutMs(timeout_ms).WithTries(tries).WithNdots(1));
  opts.flags = ARES_FLAG_NOSEARCH | ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN;
  if (force_tcp) opts.flags |= ARES_FLAG_USEVC;
  const cares::IpAddress ip = ipv6 ? cares::IpAddress::FromV6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
                                   : cares::IpAddress::FromV4({127, 0, 0, 1});
  static_cast<void>(opts.AddServer(cares::ServerEndpoint{.ip = ip, .port = port, .use_tcp = force_tcp}));
  return opts;
}

[[nodiscard]] inline cares::ResolverConfig BaseResolverConfig(cares::IpFamily family = cares::IpFamily::Ipv4,
                                                              bool enable_cache = false) noexcept {
  cares::ResolverConfig cfg{};
  cfg.family = family;
  cfg.enable_hosts = false;
  cfg.enable_cache = enable_cache;
  return cfg;
}

}  // namespace cares::qual
