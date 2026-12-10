#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace omnitreign::capture {
using Bytes = std::vector<std::uint8_t>;
enum class Direction { unknown, inbound, outbound };
struct RawPacket {
  Bytes bytes;
  std::uint32_t link_type = 1, interface_id = 0;
  std::uint64_t frame = 0;
  std::uint64_t input_frame = 0, timestamp_ticks = 0;
  std::uint32_t original_length = 0;
  std::uint8_t timestamp_resolution = 6;
  double epoch = 0;
};
struct SocketBinding {
  std::string local_address, remote_address; // empty local means wildcard
  std::uint16_t local_port = 0, remote_port = 0;
  std::uint8_t protocol = 17;
};
struct NativeFrame {
  enum class Kind { plain, control, cipher };
  Kind kind;
  Bytes bytes;
};
bool has_native_records(const Bytes &payload);
Bytes native_segment(const Bytes &payload,
                     std::vector<NativeFrame> *frames = nullptr);
struct UdpRecord {
  std::uint64_t frame = 0;
  double epoch = 0;
  std::uint32_t interface_id = 0;
  std::string source, destination;
  std::uint16_t source_port = 0, destination_port = 0;
  Direction direction = Direction::unknown;
  std::string direction_source;
  Bytes native_segment;
  bool skip_upload = false;
};
struct PacketBatch {
  std::vector<RawPacket> accepted;
  std::vector<UdpRecord> candidates;
  std::uint64_t acceptedDatagrams = 0;
};
// Original packets are released in input order only after native-record proof.
// Call drain periodically and force it at EOF. Never persist feed input
// directly.
class PacketProcessor {
public:
  using ReplayDatagram = std::function<void(const RawPacket &, const std::string &, unsigned,
                                            const std::string &, unsigned, const Bytes &)>;
  explicit PacketProcessor(std::vector<std::string> local_addresses,
                           ReplayDatagram replay_datagram = {});
  ~PacketProcessor();
  PacketProcessor(PacketProcessor &&) noexcept;
  PacketProcessor &operator=(PacketProcessor &&) noexcept;
  void observe_sockets(const std::vector<SocketBinding> &bindings, double now);
  PacketBatch feed(RawPacket packet, double now);
  PacketBatch drain(double now, bool force = false);

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
} // namespace omnitreign::capture
