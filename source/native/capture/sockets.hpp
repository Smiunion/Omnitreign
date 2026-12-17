#pragma once
#include "packets.hpp"
#include "../core/json.hpp"
#include <array>
#include <optional>
#include <tuple>

namespace omnitreign::capture {
struct TcpBytes {
  uint64_t in, out;
};
// Only the sampler uses these keys. Never put them in GameSockets::evidence.
struct GameTcpConnection {
  uint32_t pid{}, state{}, port{}, remote_port{}, scope{}, remote_scope{};
  bool ipv6{};
  std::array<uint8_t, 16> local{}, remote{};
  auto key() const {
    return std::tie(pid, ipv6, local, port, scope, remote, remote_port, remote_scope);
  }
  bool operator<(const GameTcpConnection &other) const { return key() < other.key(); }
  std::optional<TcpBytes> counters() const;
};
struct GameSockets {
  std::vector<GameTcpConnection> game_tcp;
  std::vector<SocketBinding> udp;
  std::vector<std::string> local_addresses, remote_addresses;
  // Exclude Steam's transient UDP bindings only when rechecking routes.
  std::vector<std::string> route_addresses;
  void add_udp_binding(const std::string &local, unsigned port, bool steam);
  Json evidence;
  unsigned target_sockets = 0, game_udp_sockets = 0;
  bool game_present = false;
};
GameSockets game_sockets(bool observe_tcp = false);
} // namespace omnitreign::capture
