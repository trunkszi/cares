#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>

#include "driver_common.hpp"

namespace {

std::atomic<bool> g_stop{false};

void OnSignal(int) noexcept { g_stop.store(true, std::memory_order_release); }

enum class ResponderMode : std::uint8_t {
  Normal = 0,
  TcFallback = 1,
  Mixed = 2,
};

struct QuestionInfo {
  bool ok{false};
  std::uint16_t qtype{0};
  std::size_t qend{0};
  bool force_tc_label{false};
};

[[nodiscard]] QuestionInfo ParseQuestion(const std::uint8_t* pkt, std::size_t len) noexcept {
  if (len < 12u) return {};
  std::size_t off = 12u;
  bool tc_label = false;
  if (off + 3u < len && pkt[off] == 2u && pkt[off + 1u] == 't' && pkt[off + 2u] == 'c') {
    tc_label = true;
  }
  while (off < len) {
    const std::uint8_t lab = pkt[off];
    if (lab == 0u) {
      ++off;
      break;
    }
    if ((lab & 0xC0u) == 0xC0u) {
      if (off + 2u > len) return {};
      off += 2u;
      break;
    }
    if (off + 1u + lab > len) return {};
    off += 1u + static_cast<std::size_t>(lab);
  }
  if (off + 4u > len) return {};
  const auto qtype = static_cast<std::uint16_t>((static_cast<std::uint16_t>(pkt[off]) << 8u) | pkt[off + 1u]);
  return QuestionInfo{.ok = true, .qtype = qtype, .qend = off + 4u, .force_tc_label = tc_label};
}

[[nodiscard]] std::size_t BuildReply(const std::uint8_t* query, std::size_t qlen, std::uint8_t* out, std::size_t cap,
                                     ResponderMode mode, bool is_tcp) noexcept {
  const auto q = ParseQuestion(query, qlen);
  if (!q.ok || q.qend > cap) return 0;

  const bool send_tc = !is_tcp && (mode == ResponderMode::TcFallback || (mode == ResponderMode::Mixed && q.force_tc_label));
  const bool want_a = q.qtype == 1u;
  const bool want_aaaa = q.qtype == 28u;
  const bool want_txt = q.qtype == 16u;
  const bool has_answer = !send_tc && (want_a || want_aaaa || want_txt);
  std::size_t rdlen = 0;
  if (want_a) rdlen = 4u;
  else if (want_aaaa) rdlen = 16u;
  else if (want_txt) rdlen = 13u;

  const std::size_t total = q.qend + (has_answer ? 12u + rdlen : 0u);
  if (total > cap) return 0;

  std::memcpy(out, query, q.qend);
  std::uint8_t f0 = static_cast<std::uint8_t>(0x84u | (query[2] & 0x01u));
  if (send_tc) f0 = static_cast<std::uint8_t>(f0 | 0x02u);
  out[2] = f0;
  out[3] = 0x80u;
  out[4] = 0u;
  out[5] = 1u;
  out[6] = 0u;
  out[7] = has_answer ? 1u : 0u;
  out[8] = out[9] = out[10] = out[11] = 0u;
  if (!has_answer) return q.qend;

  std::uint8_t* rr = out + q.qend;
  rr[0] = 0xC0u;
  rr[1] = 0x0Cu;
  rr[2] = static_cast<std::uint8_t>(q.qtype >> 8u);
  rr[3] = static_cast<std::uint8_t>(q.qtype & 0xFFu);
  rr[4] = 0u;
  rr[5] = 1u;
  rr[6] = 0u;
  rr[7] = 0u;
  rr[8] = 0u;
  rr[9] = 0u;  // TTL=0 prevents c-ares internal qcache from bypassing loopback wire I/O.
  rr[10] = static_cast<std::uint8_t>(rdlen >> 8u);
  rr[11] = static_cast<std::uint8_t>(rdlen & 0xFFu);
  if (want_a) {
    rr[12] = 192u;
    rr[13] = 0u;
    rr[14] = 2u;
    rr[15] = 42u;
  } else if (want_aaaa) {
    static constexpr std::array<std::uint8_t, 16> kV6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42};
    std::memcpy(rr + 12, kV6.data(), kV6.size());
  } else if (want_txt) {
    rr[12] = 12u;
    std::memcpy(rr + 13, "fast-dns-ok!", 12u);
  }
  return total;
}

bool SetNonBlocking(int fd) noexcept {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

struct TcpConn {
  int fd{-1};
  std::array<std::uint8_t, 2048> in_buf{};
  std::size_t in_len{0};
};

constexpr std::size_t kMaxConns = 64;

void CloseConn(int epfd, TcpConn& conn) noexcept {
  if (conn.fd >= 0) {
    static_cast<void>(::epoll_ctl(epfd, EPOLL_CTL_DEL, conn.fd, nullptr));
    static_cast<void>(::close(conn.fd));
    conn.fd = -1;
    conn.in_len = 0;
  }
}

void HandleTcpReadable(int epfd, TcpConn& conn, ResponderMode mode) noexcept {
  for (;;) {
    if (conn.in_len >= conn.in_buf.size()) {
      CloseConn(epfd, conn);
      return;
    }
    const ssize_t n = ::recv(conn.fd, conn.in_buf.data() + conn.in_len, conn.in_buf.size() - conn.in_len, 0);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      if (errno == EINTR) continue;
      CloseConn(epfd, conn);
      return;
    }
    if (n == 0) {
      CloseConn(epfd, conn);
      return;
    }
    conn.in_len += static_cast<std::size_t>(n);
    while (conn.in_len >= 2u) {
      const std::size_t frame_len =
          (static_cast<std::size_t>(conn.in_buf[0]) << 8u) | static_cast<std::size_t>(conn.in_buf[1]);
      if (frame_len == 0u || frame_len > 1500u) {
        CloseConn(epfd, conn);
        return;
      }
      if (conn.in_len < 2u + frame_len) break;
      std::array<std::uint8_t, 1026> resp{};
      const std::size_t rlen = BuildReply(conn.in_buf.data() + 2u, frame_len, resp.data() + 2u, resp.size() - 2u, mode, true);
      if (rlen > 0u) {
        resp[0] = static_cast<std::uint8_t>(rlen >> 8u);
        resp[1] = static_cast<std::uint8_t>(rlen & 0xFFu);
        std::size_t sent = 0u;
        const std::size_t total = rlen + 2u;
        while (sent < total) {
          const ssize_t w = ::send(conn.fd, resp.data() + sent, total - sent, MSG_NOSIGNAL);
          if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
              pollfd pfd{.fd = conn.fd, .events = POLLOUT, .revents = 0};
              if (::poll(&pfd, 1, 100) > 0 && (pfd.revents & POLLOUT) != 0) continue;
            }
            CloseConn(epfd, conn);
            return;
          }
          sent += static_cast<std::size_t>(w);
        }
      }
      const std::size_t consumed = 2u + frame_len;
      const std::size_t rem = conn.in_len - consumed;
      if (rem > 0u) std::memmove(conn.in_buf.data(), conn.in_buf.data() + consumed, rem);
      conn.in_len = rem;
    }
  }
}

}  // namespace

int main(int argc, char** argv) {
  std::uint16_t port = 0;
  ResponderMode mode = ResponderMode::Normal;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg{argv[i]};
    if (arg == "--port" && i + 1 < argc) {
      if (!cares::qual::ParseU16(argv[++i], port)) return 2;
    } else if (arg == "--mode" && i + 1 < argc) {
      const std::string_view val{argv[++i]};
      if (val == "normal") mode = ResponderMode::Normal;
      else if (val == "tc-fallback") mode = ResponderMode::TcFallback;
      else if (val == "mixed") mode = ResponderMode::Mixed;
      else return 2;
    } else {
      return 2;
    }
  }

  static_cast<void>(::signal(SIGTERM, OnSignal));
  static_cast<void>(::signal(SIGINT, OnSignal));
  static_cast<void>(::signal(SIGPIPE, SIG_IGN));

  int udp_fd = -1;
  int tcp_fd = -1;
  sockaddr_in bind_addr{};
  std::uint16_t bound_port = 0;
  for (int attempt = 0; attempt < 16 && bound_port == 0; ++attempt) {
    udp_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) return 3;
    const int one = 1;
    static_cast<void>(::setsockopt(udp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)));
    bind_addr = {};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_addr.sin_port = htons(port);
    if (::bind(udp_fd, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) != 0) {
      static_cast<void>(::close(udp_fd));
      udp_fd = -1;
      if (port != 0) return 4;
      continue;
    }
    socklen_t alen = sizeof(bind_addr);
    if (::getsockname(udp_fd, reinterpret_cast<sockaddr*>(&bind_addr), &alen) != 0) {
      static_cast<void>(::close(udp_fd));
      udp_fd = -1;
      continue;
    }
    tcp_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (tcp_fd < 0) {
      static_cast<void>(::close(udp_fd));
      return 5;
    }
    static_cast<void>(::setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)));
    if (::bind(tcp_fd, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) != 0 || ::listen(tcp_fd, 64) != 0) {
      static_cast<void>(::close(udp_fd));
      static_cast<void>(::close(tcp_fd));
      udp_fd = tcp_fd = -1;
      if (port != 0) return 6;
      continue;
    }
    bound_port = ntohs(bind_addr.sin_port);
  }
  if (bound_port == 0 || udp_fd < 0 || tcp_fd < 0) return 7;
  if (!SetNonBlocking(udp_fd) || !SetNonBlocking(tcp_fd)) return 8;

  const int epfd = ::epoll_create1(EPOLL_CLOEXEC);
  if (epfd < 0) return 9;
  epoll_event ev{};
  ev.events = EPOLLIN;
  ev.data.u64 = 0u;
  if (::epoll_ctl(epfd, EPOLL_CTL_ADD, udp_fd, &ev) != 0) return 10;
  ev.data.u64 = 1u;
  if (::epoll_ctl(epfd, EPOLL_CTL_ADD, tcp_fd, &ev) != 0) return 11;

  std::array<TcpConn, kMaxConns> conns{};
  std::array<epoll_event, 64> events{};
  std::array<std::uint8_t, 1024> qbuf{};
  std::array<std::uint8_t, 1024> rbuf{};

  std::printf("READY %u\n", static_cast<unsigned>(bound_port));
  std::fflush(stdout);

  while (!g_stop.load(std::memory_order_acquire)) {
    const int n = ::epoll_wait(epfd, events.data(), static_cast<int>(events.size()), 50);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < n; ++i) {
      const std::uint64_t tag = events[static_cast<std::size_t>(i)].data.u64;
      if (tag == 0u) {
        for (;;) {
          sockaddr_in peer{};
          socklen_t plen = sizeof(peer);
          const ssize_t r = ::recvfrom(udp_fd, qbuf.data(), qbuf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
          if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
          }
          if (r <= 0) continue;
          const std::size_t rlen = BuildReply(qbuf.data(), static_cast<std::size_t>(r), rbuf.data(), rbuf.size(), mode, false);
          if (rlen > 0u) {
            static_cast<void>(::sendto(udp_fd, rbuf.data(), rlen, 0, reinterpret_cast<const sockaddr*>(&peer), plen));
          }
        }
      } else if (tag == 1u) {
        for (;;) {
          const int cfd = ::accept4(tcp_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
          }
          const int nodelay = 1;
          static_cast<void>(::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay)));
          std::size_t slot = kMaxConns;
          for (std::size_t s = 0; s < kMaxConns; ++s) {
            if (conns[s].fd < 0) {
              slot = s;
              break;
            }
          }
          if (slot == kMaxConns) {
            static_cast<void>(::close(cfd));
            continue;
          }
          conns[slot].fd = cfd;
          conns[slot].in_len = 0u;
          epoll_event cev{};
          cev.events = EPOLLIN;
          cev.data.u64 = 2u + slot;
          if (::epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &cev) != 0) {
            static_cast<void>(::close(cfd));
            conns[slot].fd = -1;
          }
        }
      } else {
        const std::size_t slot = static_cast<std::size_t>(tag - 2u);
        if (slot < kMaxConns && conns[slot].fd >= 0) {
          HandleTcpReadable(epfd, conns[slot], mode);
        }
      }
    }
  }

  for (auto& conn : conns) CloseConn(epfd, conn);
  static_cast<void>(::close(epfd));
  static_cast<void>(::close(udp_fd));
  static_cast<void>(::close(tcp_fd));
  return 0;
}
