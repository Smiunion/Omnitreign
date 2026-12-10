#include "driver.hpp"
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <windows.h>
namespace omnitreign::capture {
namespace {
std::string winError(DWORD code) {
  return "Win32 error " + std::to_string(code);
}
void u16(std::vector<uint8_t> &b, uint16_t v) {
  b.push_back(uint8_t(v));
  b.push_back(uint8_t(v >> 8));
}
void u32(std::vector<uint8_t> &b, uint32_t v) {
  for (int i = 0; i < 4; ++i)
    b.push_back(uint8_t(v >> (8 * i)));
}
void u64(std::vector<uint8_t> &b, uint64_t v) {
  u32(b, uint32_t(v));
  u32(b, uint32_t(v >> 32));
}
void pad(std::vector<uint8_t> &b) {
  while (b.size() % 4)
    b.push_back(0);
}
void option(std::vector<uint8_t> &b, uint16_t code, const std::string &value) {
  if (value.size() > 65535)
    throw std::runtime_error("PCAPNG interface option too long");
  u16(b, code);
  u16(b, uint16_t(value.size()));
  b.insert(b.end(), value.begin(), value.end());
  pad(b);
}
} // namespace
struct PcapngWriter::Impl {
  std::filesystem::path directory;
  std::vector<CaptureInterface> interfaces;
  uint64_t limit;
  FILE *file = nullptr;
  bool closed = false, failed = false;
  mutable std::mutex mutex;
  std::vector<RecordingSegment> segments;
  std::condition_variable flushChanged;
  std::thread flushThread;
  uint64_t pendingFlush = 0;
  void flush() {
    if (!file || !pendingFlush)
      return;
    if (fflush(file) != 0) {
      failed = true;
      throw std::runtime_error("PCAPNG flush failed");
    }
    pendingFlush = 0;
  }
  void periodicFlush() {
    std::unique_lock<std::mutex> lock(mutex);
    while (!closed) {
      flushChanged.wait_for(lock, std::chrono::milliseconds(250),
                            [&] { return closed; });
      if (!closed)
        try {
          flush();
        } catch (const std::exception &) {
          failed = true;
          return;
        }
    }
  }
  void block(uint32_t type, std::vector<uint8_t> body) {
    pad(body);
    std::vector<uint8_t> b;
    u32(b, type);
    u32(b, uint32_t(body.size() + 12));
    b.insert(b.end(), body.begin(), body.end());
    u32(b, uint32_t(body.size() + 12));
    if (fwrite(b.data(), 1, b.size(), file) != b.size()) {
      failed = true;
      throw std::runtime_error("PCAPNG write failed");
    }
    segments.back().bytes += b.size();
    pendingFlush += b.size();
  }
  void seal() {
    if (!file)
      return;
    int flush = fflush(file);
    int closeResult = fclose(file);
    file = nullptr;
    if (flush != 0 || closeResult != 0) {
      failed = true;
      throw std::runtime_error("PCAPNG seal failed");
    }
    pendingFlush = 0;
    segments.back().sealed = !failed;
  }
  void open() {
    char name[64];
    std::snprintf(name, sizeof(name), "traffic-%03zu.pcapng", segments.size());
    auto path = directory / name;
    HANDLE handle =
        CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE)
      throw std::runtime_error("Cannot create recording segment: " +
                               winError(GetLastError()));
    int descriptor = _open_osfhandle(reinterpret_cast<intptr_t>(handle),
                                     _O_BINARY | _O_WRONLY);
    if (descriptor < 0) {
      CloseHandle(handle);
      throw std::runtime_error("Cannot bind recording segment handle");
    }
    file = _fdopen(descriptor, "wb");
    if (!file) {
      _close(descriptor);
      throw std::runtime_error("Cannot open new recording segment");
    }
    segments.push_back({path, 0, 0, false});
    std::vector<uint8_t> b;
    u32(b, 0x1a2b3c4d);
    u16(b, 1);
    u16(b, 0);
    u64(b, ~uint64_t(0));
    block(0x0a0d0d0a, b);
    for (const auto &i : interfaces) {
      b.clear();
      u16(b, i.linkType);
      u16(b, 0);
      u32(b, i.snapLength);
      option(b, 2, i.name);
      if (!i.description.empty())
        option(b, 3, i.description);
      // Standard PCAPNG IDB address options let a standalone file retain the
      // local endpoint information used to determine packet direction.
      for (const auto &address : i.addresses) {
        char data[17]{};
        const auto prefix = i.addressPrefixes.find(address);
        if (InetPtonA(AF_INET, address.c_str(), data) == 1) {
          unsigned bits = prefix != i.addressPrefixes.end() && prefix->second <= 32
                              ? prefix->second : 32;
          for (unsigned bit = 0; bit < bits; ++bit)
            data[4 + bit / 8] |= char(0x80 >> (bit % 8));
          option(b, 4, std::string(data, 8));
        } else if (InetPtonA(AF_INET6, address.c_str(), data) == 1) {
          data[16] = char(prefix != i.addressPrefixes.end() && prefix->second <= 128
                              ? prefix->second : 128);
          option(b, 5, std::string(data, 17));
        }
      }
      u16(b, 9);
      u16(b, 1);
      b.push_back(i.timestampResolution);
      pad(b);
      u16(b, 0);
      u16(b, 0);
      block(1, b);
    }
    segments.back().headerBytes = segments.back().bytes;
  }
};
PcapngWriter::PcapngWriter(std::filesystem::path directory,
                           std::vector<CaptureInterface> interfaces,
                           uint64_t limit)
    : impl_(std::make_unique<Impl>()) {
  if (interfaces.empty())
    throw std::invalid_argument("PCAPNG requires an interface table");
  for (size_t n = 0; n < interfaces.size(); ++n)
    if (interfaces[n].id != n || !interfaces[n].snapLength)
      throw std::invalid_argument("Invalid PCAPNG interface table");
  impl_->directory = std::move(directory);
  impl_->interfaces = std::move(interfaces);
  impl_->limit = limit;
  std::filesystem::create_directories(impl_->directory);
  impl_->flushThread = std::thread([this] { impl_->periodicFlush(); });
}
PcapngWriter::~PcapngWriter() {
  try {
    close();
  } catch (...) {
  }
}
void PcapngWriter::append(const Packet &p) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->closed || impl_->failed)
    throw std::runtime_error("Recording writer is closed or failed");
  if (p.interfaceId >= impl_->interfaces.size())
    throw std::invalid_argument("Unknown packet interface");
  const auto &i = impl_->interfaces[p.interfaceId];
  if (p.linkType != i.linkType ||
      p.timestampResolution != i.timestampResolution ||
      p.bytes.size() != p.capturedLength ||
      p.capturedLength > p.originalLength || p.capturedLength > i.snapLength)
    throw std::invalid_argument("Packet metadata does not match its interface");
  uint64_t size = 32 + ((uint64_t(p.capturedLength) + 3) & ~uint64_t(3));
  try {
    if (impl_->file && impl_->limit && impl_->segments.back().packets &&
        impl_->segments.back().bytes + size > impl_->limit)
      impl_->seal();
    if (!impl_->file)
      impl_->open();
    std::vector<uint8_t> b;
    u32(b, p.interfaceId);
    u32(b, uint32_t(p.timestampTicks >> 32));
    u32(b, uint32_t(p.timestampTicks));
    u32(b, p.capturedLength);
    u32(b, p.originalLength);
    b.insert(b.end(), p.bytes.begin(), p.bytes.end());
    impl_->block(6, std::move(b));
    ++impl_->segments.back().packets;
    if (impl_->pendingFlush >= 1024 * 1024)
      impl_->flush();
  } catch (...) {
    impl_->failed = true;
    throw;
  }
}
void PcapngWriter::close() {
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->closed = true;
  }
  impl_->flushChanged.notify_one();
  if (impl_->flushThread.joinable())
    impl_->flushThread.join();
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->seal();
  if (impl_->failed)
    throw std::runtime_error("Recording writer failed before sealing");
}
std::vector<RecordingSegment> PcapngWriter::segments() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->segments;
}
} // namespace omnitreign::capture
