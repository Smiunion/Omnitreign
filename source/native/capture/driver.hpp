#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace omnitreign::capture {
enum class DriverState {
  ready,
  missing,
  permissionRequired,
  driverStopped,
  fault
};
struct DriverStatus {
  DriverState state = DriverState::missing;
  bool adminOnly = false;
  bool elevated = false;
  std::string message;
};
struct CaptureInterface {
  uint32_t id = 0;
  std::string name, description;
  uint16_t linkType = 0;
  uint32_t snapLength = 262144;
  uint8_t timestampResolution = 6; // PCAPNG if_tsresol: decimal exponent, or
                                   // binary exponent with bit 7 set.
  bool loopback = false;
  uint32_t systemIndex = 0, ipv6Index = 0;
  bool operational = false, physical = false;
  std::vector<std::string> addresses;
  std::vector<std::string> selectionReasons;
  std::map<std::string, uint8_t> addressPrefixes;
};
struct Packet {
  uint32_t interfaceId = 0;
  uint16_t linkType = 0;
  uint8_t timestampResolution = 6;
  uint64_t timestampTicks = 0;
  uint64_t interfaceSequence = 0; // 1-based delivered order on this interface;
                                  // cross-interface callbacks are concurrent.
  uint32_t capturedLength = 0, originalLength = 0;
  std::vector<uint8_t> bytes;
};
// Offline helpers used by the driver and checks; neither opens an adapter.
uint64_t capture_timestamp_ticks(int32_t seconds, int32_t fraction,
                                 uint8_t timestampResolution);
bool capture_filter_accepts(const Packet &packet);
namespace driver_detail {
enum class TailReadAction { deliver, empty, boundary, deadline };
TailReadAction tail_read_action(bool empty, uint64_t packetTicks,
                                uint8_t resolution, uint64_t cutoffNanoseconds,
                                int64_t steadyNow, int64_t steadyDeadline);
} // namespace driver_detail
struct CaptureGap {
  double startEpoch = 0, endEpoch = 0;
  unsigned attempts = 0;
  std::string readError, lastOpenError;
};
struct InterfaceStats {
  uint32_t interfaceId = 0;
  uint64_t packets = 0, received = 0, dropped = 0, interfaceDropped = 0;
  std::string error;
  uint64_t tailPackets = 0;
  bool stopTailComplete = false;
  std::string stopReason;
  std::vector<CaptureGap> gaps;
  std::string statisticsError;
};
struct InterfaceOpenFailure {
  std::string name, error;
};
struct CaptureSnapshot {
  bool running = false;
  std::vector<InterfaceStats> interfaces;
  std::vector<InterfaceOpenFailure> openFailures;
};
struct NoConnectedInterface : std::runtime_error {
  using std::runtime_error::runtime_error;
};
namespace driver_detail {
struct InterfaceOpenError : std::runtime_error {
  using std::runtime_error::runtime_error;
};
uint16_t recording_link_type(int datalink);

// Routing snapshot, independent of the lifetime of the Windows route table.
struct Route {
  size_t candidate;
  int family;
  unsigned prefixLength;
  std::array<uint8_t, 16> network;
  uint64_t metric;
};
// Diagnostics only. This list does not establish Npcap visibility.
std::vector<CaptureInterface> windows_interfaces();
// Apply the recorder's route policy to an already enumerated snapshot.
std::vector<CaptureInterface> select_current_interfaces(
    std::vector<CaptureInterface> candidates, const std::vector<std::string> &bound,
    const std::vector<std::string> &remotes);
std::vector<CaptureInterface> select_interfaces(
    std::vector<CaptureInterface> candidates, const std::vector<Route> &routes,
    const std::vector<std::string> &bound, const std::vector<std::string> &remotes);

// The opener owns its handle and can reject a candidate with InterfaceOpenError.
// Any fatal error releases all handles acquired before it, before readers start.
template <typename Open>
auto open_selected_interfaces(const std::vector<std::string> &names,
                              const std::vector<CaptureInterface> &available,
                              std::vector<InterfaceOpenFailure> &failures,
                              Open open) {
  using Handle = decltype(open(std::declval<CaptureInterface &>()));
  struct Opened {
    CaptureInterface iface;
    Handle handle;
  };
  std::vector<Opened> opened;
  opened.reserve(names.size());
  for (auto it = names.begin(); it != names.end(); ++it)
    if (std::find(names.begin(), it, *it) != it)
      throw std::invalid_argument("Duplicate recording interface");

  for (const auto &name : names) {
    auto it = std::find_if(available.begin(), available.end(),
                           [&](const auto &i) { return i.name == name; });
    if (it == available.end()) {
      failures.push_back({name, "Selected Npcap interface is unavailable"});
      continue;
    }
    if (!it->operational) {
      failures.push_back({name, "Selected Npcap interface is down"});
      continue;
    }
    CaptureInterface iface = *it;
    iface.id = uint32_t(opened.size());
    try {
      auto handle = open(iface);
      opened.push_back({std::move(iface), std::move(handle)});
    } catch (const InterfaceOpenError &e) {
      failures.push_back({name, e.what()});
    }
  }
  if (std::none_of(opened.begin(), opened.end(),
                   [](const auto &i) { return !i.iface.loopback; })) {
    std::string message = "未能打开可解析的非回环采集网卡";
    for (const auto &failure : failures)
      message += "\n" + failure.name + " - " + failure.error;
    throw std::runtime_error(message);
  }
  return opened;
}
} // namespace driver_detail
// Query never opens an interface. Enumeration and start belong only to an
// explicit recording action. Callback runs concurrently on interface workers;
// it must be thread-safe and must not call stop().
class NpcapDriver {
public:
  using PacketCallback = std::function<void(Packet)>;
  NpcapDriver();
  ~NpcapDriver();
  NpcapDriver(const NpcapDriver &) = delete;
  NpcapDriver &operator=(const NpcapDriver &) = delete;
  // start/stop/enumerate/select run on one control thread; snapshot may run
  // concurrently with capture.
  DriverStatus queryStatus() const;
  std::vector<CaptureInterface> enumerateInterfaces();
  std::vector<CaptureInterface>
  selectInterfaces(const std::vector<std::string> &boundAddresses = {},
                   const std::vector<std::string> &remoteAddresses = {},
                   std::vector<CaptureInterface> *available = nullptr);
  std::vector<CaptureInterface> start(const std::vector<std::string> &names,
                                      PacketCallback callback);
  void stop(); // Waits for all callbacks and closes only this driver's handles.
  CaptureSnapshot snapshot() const;

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
struct RecordingSegment {
  std::filesystem::path path;
  uint64_t bytes = 0, packets = 0;
  bool sealed = false;
  uint64_t headerBytes = 0;
};
// Append only packets accepted by the caller's game filter. Thread-safe; no
// cyclic overwrite. Every segment contains its own SHB and full interface
// table. Existing files are never overwritten.
class PcapngWriter {
public:
  PcapngWriter(std::filesystem::path directory,
               std::vector<CaptureInterface> interfaces,
               uint64_t segmentByteLimit = 64ull * 1024 * 1024);
  ~PcapngWriter();
  PcapngWriter(const PcapngWriter &) = delete;
  PcapngWriter &operator=(const PcapngWriter &) = delete;
  void append(const Packet &acceptedPacket);
  void close();
  std::vector<RecordingSegment> segments() const;

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
} // namespace omnitreign::capture
