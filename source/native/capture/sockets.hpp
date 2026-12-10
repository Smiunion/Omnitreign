#pragma once
#include "packets.hpp"
#include "../core/json.hpp"

namespace omnitreign::capture {
struct GameSockets {
  std::vector<SocketBinding> udp;
  std::vector<std::string> local_addresses, remote_addresses;
  Json evidence;
  unsigned target_sockets = 0, game_udp_sockets = 0;
  bool game_present = false;
};
GameSockets game_sockets();
} // namespace omnitreign::capture
