/** @file @brief Linux socket functions for channels with an egress binding. */
#pragma once

#include <ares.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cares/channel/options.hpp>
#include <cerrno>
#include <cstring>

namespace cares::detail {

[[nodiscard]] inline bool IsLoopbackDnsServer(const sockaddr* address, ares_socklen_t length, sa_family_t family) noexcept {
  if (family == AF_INET && length >= sizeof(sockaddr_in)) {
    sockaddr_in ipv4{};
    std::memcpy(&ipv4, address, sizeof(ipv4));
    return (ntohl(ipv4.sin_addr.s_addr) >> 24) == 127;
  }
  if (family == AF_INET6 && length >= sizeof(sockaddr_in6)) {
    sockaddr_in6 ipv6{};
    std::memcpy(&ipv6, address, sizeof(ipv6));
    return IN6_IS_ADDR_LOOPBACK(&ipv6.sin6_addr) ||
           (IN6_IS_ADDR_V4MAPPED(&ipv6.sin6_addr) && ipv6.sin6_addr.s6_addr[12] == 127);
  }
  return false;
}

[[nodiscard]] inline ares_socket_t OpenBoundSocket(int family, int type, int protocol, void*) noexcept {
  const int fd = ::socket(family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, protocol);
  if (fd < 0 || type != SOCK_STREAM) return fd;
  const int enabled = 1;
  if (::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) == 0) return fd;
  const int error = errno;
  ::close(fd);
  errno = error;
  return ARES_SOCKET_BAD;
}

[[nodiscard]] inline int SetBoundSocketOption(ares_socket_t fd, ares_socket_opt_t option, const void* value,
                                              ares_socklen_t length, void*) noexcept {
  switch (option) {
    case ARES_SOCKET_OPT_SENDBUF_SIZE:
      return ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, value, length);
    case ARES_SOCKET_OPT_RECVBUF_SIZE:
      return ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, value, length);
    case ARES_SOCKET_OPT_BIND_DEVICE:
      return ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, value, length);
    case ARES_SOCKET_OPT_TCP_FASTOPEN:
#ifdef TCP_FASTOPEN_CONNECT
      if (length == sizeof(ares_bool_t)) {
        ares_bool_t enabled{};
        std::memcpy(&enabled, value, sizeof(enabled));
        const int setting = enabled == ARES_TRUE;
        return ::setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &setting, sizeof(setting));
      }
#endif
      break;
  }
  errno = ENOSYS;
  return -1;
}

[[nodiscard]] inline int ConnectBoundSocket(ares_socket_t fd, const sockaddr* address, ares_socklen_t length, unsigned int,
                                            void* context) noexcept {
  sa_family_t family{};
  if (address == nullptr || length < sizeof(family)) {
    errno = EINVAL;
    return -1;
  }
  std::memcpy(&family, address, sizeof(family));
  const auto& binding = *static_cast<const SocketBinding*>(context);
  // c-ares can choose a different destination on each retry.
  if (!IsLoopbackDnsServer(address, length, family)) {
    if (!binding.local_device.is_empty() &&
        ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, binding.local_device.bytes.data(), IFNAMSIZ) != 0)
      return -1;
    if (family == AF_INET && binding.local_ipv4_be != 0) {
      sockaddr_in source{};
      source.sin_family = AF_INET;
      source.sin_addr.s_addr = binding.local_ipv4_be;
      if (::bind(fd, reinterpret_cast<const sockaddr*>(&source), sizeof(source)) != 0) return -1;
    }
  }

  // Retry only the connection so the socket is bound once.
  int result = ::connect(fd, address, length);
  if (result >= 0 || errno != EINTR) return result;
  do {
    result = ::connect(fd, address, length);
  } while (result < 0 && errno == EINTR);
  if (result < 0 && errno == EISCONN) return 0;
  if (result < 0 && errno == EALREADY) errno = EINPROGRESS;
  return result;
}

inline constexpr ares_socket_functions_ex kBoundSocketFunctions{
    .version = 1,
    .flags = ARES_SOCKFUNC_FLAG_NONBLOCKING,
    .asocket = OpenBoundSocket,
    .aclose = [](ares_socket_t fd, void*) noexcept { return ::close(fd); },
    .asetsockopt = SetBoundSocketOption,
    .aconnect = ConnectBoundSocket,
    .arecvfrom = [](ares_socket_t fd, void* buffer, size_t size, int flags, sockaddr* address, ares_socklen_t* length,
                    void*) noexcept { return ::recvfrom(fd, buffer, size, flags, address, length); },
    .asendto = [](ares_socket_t fd, const void* buffer, size_t size, int flags, const sockaddr* address, ares_socklen_t length,
                  void*) noexcept { return ::sendto(fd, buffer, size, flags, address, length); },
    .agetsockname = [](ares_socket_t fd, sockaddr* address, ares_socklen_t* length,
                       void*) noexcept { return ::getsockname(fd, address, length); },
    .abind = [](ares_socket_t fd, unsigned int, const sockaddr* address, socklen_t length,
                void*) noexcept { return ::bind(fd, address, length); },
    .aif_nametoindex = [](const char* name, void*) noexcept { return ::if_nametoindex(name); },
    .aif_indextoname = [](unsigned int index, char* name, size_t size, void*) noexcept -> const char* {
      return size >= IFNAMSIZ ? ::if_indextoname(index, name) : nullptr;
    },
};

}  // namespace cares::detail
