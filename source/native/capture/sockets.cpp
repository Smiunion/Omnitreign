#include "sockets.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstring>
#include <map>
#include <stdexcept>

namespace omnitreign::capture {
namespace {
std::map<DWORD, std::string> process_names() {
  std::map<DWORD, std::string> result;
  const auto handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (handle == INVALID_HANDLE_VALUE)
    throw std::runtime_error("无法枚举游戏和 Steam 进程");
  PROCESSENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  if (Process32FirstW(handle, &entry))
    do {
      const auto &source = entry.szExeFile;
      int n = WideCharToMultiByte(CP_UTF8, 0, source, -1, nullptr, 0, nullptr,
                                  nullptr);
      if (n > 1) {
        std::string name(n, '\0');
        WideCharToMultiByte(CP_UTF8, 0, source, -1, name.data(), n, nullptr,
                            nullptr);
        name.pop_back();
        result.emplace(entry.th32ProcessID, std::move(name));
      }
    } while (Process32NextW(handle, &entry));
  CloseHandle(handle);
  return result;
}
std::string address(int family, const void *ptr) {
  char text[INET6_ADDRSTRLEN]{};
  if (!InetNtopA(family, const_cast<void *>(ptr), text, sizeof(text)))
    return {};
  return text;
}
bool concrete(const std::string &ip) {
  return !ip.empty() && ip != "0.0.0.0" && ip != "::";
}
void add_unique(std::vector<std::string> &values, const std::string &ip) {
  if (concrete(ip) &&
      std::find(values.begin(), values.end(), ip) == values.end())
    values.push_back(ip);
}
} // namespace
std::optional<TcpBytes> GameTcpConnection::counters() const {
  TCP_ESTATS_DATA_RW_v0 rw{};
  TCP_ESTATS_DATA_ROD_v0 data{};
  auto read = [&](auto get, auto &row) {
    return get(&row, TcpConnectionEstatsData, reinterpret_cast<PUCHAR>(&rw), 0, sizeof(rw),
               nullptr, 0, 0, reinterpret_cast<PUCHAR>(&data), 0, sizeof(data));
  };
  ULONG status;
  if (ipv6) {
    MIB_TCP6ROW row{};
    row.State = MIB_TCP_STATE(state);
    std::memcpy(&row.LocalAddr, local.data(), 16);
    std::memcpy(&row.RemoteAddr, remote.data(), 16);
    row.dwLocalScopeId = scope;
    row.dwRemoteScopeId = remote_scope;
    row.dwLocalPort = port;
    row.dwRemotePort = remote_port;
    status = read(GetPerTcp6ConnectionEStats, row);
  } else {
    MIB_TCPROW row{};
    row.dwState = state;
    std::memcpy(&row.dwLocalAddr, local.data(), 4);
    std::memcpy(&row.dwRemoteAddr, remote.data(), 4);
    row.dwLocalPort = port;
    row.dwRemotePort = remote_port;
    status = read(GetPerTcpConnectionEStats, row);
  }
  // The ROD fields are undefined when collection is off. Never enable it.
  if (status != NO_ERROR || rw.EnableCollection != TRUE)
    return std::nullopt;
  return TcpBytes{data.DataBytesIn, data.DataBytesOut};
}
void GameSockets::add_udp_binding(const std::string &local, unsigned port, bool steam) {
  if (steam && port == 27036) return;
  ++target_sockets;
  if (!steam) {
    ++game_udp_sockets;
    add_unique(route_addresses, local);
  }
  // Steam can bind all adapters at once in the lobby. Keep those sockets
  // for packet attribution and initial selection, not as evidence of a move.
  add_unique(local_addresses, local);
  udp.push_back(SocketBinding{concrete(local) ? local : "", "", uint16_t(port), 0, 17});
}
GameSockets game_sockets(bool observe_tcp) {
  GameSockets out;
  const auto procs = process_names();
  Json rows = Json::Array{}, names = Json::Object{};
  auto target = [&](DWORD pid) { return names.contains(std::to_string(pid)); };
  auto loop = [](const std::string &a) {
    return a == "::1" || a.rfind("127.", 0) == 0;
  };
  for (const auto &[pid, name] : procs) {
    if (!_stricmp(name.c_str(), "nightreign.exe")) {
      names[std::to_string(pid)] = "nightreign.exe";
      out.game_present = true;
    }
    if (!_stricmp(name.c_str(), "steam.exe"))
      names[std::to_string(pid)] = "steam.exe";
  }
  struct TcpEndpoint {
    DWORD pid;
    std::string local, remote;
    unsigned port, remote_port;
  };
  std::vector<TcpEndpoint> connections;
  std::map<std::pair<DWORD, unsigned>, Json> local_peers;
  auto add_udp = [&](DWORD pid, std::string local, unsigned port) {
    if (!target(pid))
      return;
    const auto &name = names[std::to_string(pid)].string();
    rows.array().push_back(Json::Object{
        {"pid", double(pid)},
        {"process", name},
        {"protocol", "udp"},
        {"local", Json::Object{{"ip", local}, {"port", int(port)}}},
        {"remote", nullptr},
        {"status", "NONE"}});
    out.add_udp_binding(local, port, name == "steam.exe");
  };
  for (int family : {AF_INET, AF_INET6}) {
    std::vector<unsigned char> buf(8192);
    ULONG size = ULONG(buf.size());
    auto fetch = [&](bool udp) {
      for (int attempt = 0; attempt < 4; ++attempt) {
        size = ULONG(buf.size());
        auto status =
            udp ? GetExtendedUdpTable(buf.data(), &size, FALSE, family,
                                      UDP_TABLE_OWNER_PID, 0)
                : GetExtendedTcpTable(buf.data(), &size, FALSE, family,
                                      TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        if (status == NO_ERROR)
          return true;
        if (status == ERROR_NOT_SUPPORTED || status == ERROR_NO_DATA)
          return false;
        if (status != ERROR_INSUFFICIENT_BUFFER)
          throw std::runtime_error("无法读取 Windows 网络端口表: " +
                                   std::to_string(status));
        buf.resize(size);
      }
      throw std::runtime_error("Windows 网络端口表变化过快");
    };
    if (fetch(true)) {
      if (family == AF_INET) {
        auto t = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID *>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
          const auto &r = t->table[i];
          add_udp(r.dwOwningPid, address(family, &r.dwLocalAddr),
                  ntohs(uint16_t(r.dwLocalPort)));
        }
      } else {
        auto t = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID *>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
          const auto &r = t->table[i];
          add_udp(r.dwOwningPid, address(family, r.ucLocalAddr),
                  ntohs(uint16_t(r.dwLocalPort)));
        }
      }
    }
    if (fetch(false)) {
      auto tcp = [&](DWORD pid, const void *local, const void *remote,
                     DWORD port, DWORD remote_port, DWORD state,
                     DWORD scope = 0, DWORD remote_scope = 0) {
        if (observe_tcp && target(pid) && names[std::to_string(pid)].string() == "nightreign.exe") {
          GameTcpConnection row{pid, state, port, remote_port, scope, remote_scope, family == AF_INET6};
          std::memcpy(row.local.data(), local, row.ipv6 ? 16 : 4);
          std::memcpy(row.remote.data(), remote, row.ipv6 ? 16 : 4);
          out.game_tcp.push_back(row);
        }
        if (target(pid) ||
            (family == AF_INET
                 ? reinterpret_cast<const unsigned char *>(local)[0] == 127
                 : IN6_IS_ADDR_LOOPBACK(
                       reinterpret_cast<const IN6_ADDR *>(local))))
          connections.push_back({pid, address(family, local),
                                 address(family, remote), ntohs(uint16_t(port)),
                                 ntohs(uint16_t(remote_port))});
      };
      if (family == AF_INET) {
        auto t = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID *>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
          const auto &r = t->table[i];
          tcp(r.dwOwningPid, &r.dwLocalAddr, &r.dwRemoteAddr, r.dwLocalPort,
              r.dwRemotePort, r.dwState);
        }
      } else {
        auto t = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID *>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
          const auto &r = t->table[i];
          tcp(r.dwOwningPid, r.ucLocalAddr, r.ucRemoteAddr, r.dwLocalPort,
              r.dwRemotePort, r.dwState, r.dwLocalScopeId, r.dwRemoteScopeId);
        }
      }
    }
  }
  for (const auto &socket : connections) {
    if (!target(socket.pid))
      continue;
    const bool steam =
        names[std::to_string(socket.pid)].string() == "steam.exe";
    std::map<DWORD, Json> matches;
    if (loop(socket.remote))
      for (const auto &peer : connections) {
        if (socket.pid == peer.pid || peer.port != socket.remote_port ||
            peer.remote_port != socket.port || peer.local != socket.remote ||
            peer.remote != socket.local || target(peer.pid))
          continue;
        auto found = procs.find(peer.pid);
        if (found == procs.end())
          continue;
        if (!_stricmp(found->second.c_str(), "steamwebhelper.exe") ||
            !_stricmp(found->second.c_str(), "gameoverlayui.exe"))
          continue;
        matches[peer.pid] = Json::Object{{"pid", double(peer.pid)},
                                         {"port", int(peer.port)},
                                         {"process", found->second}};
      }
    if (!steam) {
      ++out.target_sockets;
      if (matches.size() == 1)
        local_peers[{matches.begin()->first, socket.remote_port}] =
            matches.begin()->second;
    } else if (loop(socket.remote) && matches.size() != 1)
      continue;
    add_unique(out.local_addresses, socket.local);
    add_unique(out.route_addresses, socket.local);
    if (!loop(socket.remote))
      add_unique(out.remote_addresses, socket.remote);
  }
  Json peers = Json::Array{};
  for (const auto &entry : local_peers)
    peers.array().push_back(entry.second);
  out.evidence = Json::Object{{"processes", std::move(names)},
                              {"sockets", std::move(rows)},
                              {"localPeers", std::move(peers)}};
  return out;
}
} // namespace omnitreign::capture
