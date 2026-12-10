#include "driver.hpp"
#define WIN32_LEAN_AND_MEAN
// winsock2 must precede all IP Helper headers.
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
// clang-format on
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>
#include <winsvc.h>

namespace omnitreign::capture {
namespace {
// Npcap's public C ABI. Windows timeval uses two signed 32-bit longs on
// x86/x64.
struct Pcap;
struct PcapAddress;
struct PcapDevice {
  PcapDevice *next;
  char *name;
  char *description;
  PcapAddress *addresses;
  unsigned flags;
};
struct PcapHeader {
  long seconds, fraction;
  unsigned caplen, len;
};
static_assert(sizeof(long) == 4 && sizeof(PcapHeader) == 16,
              "Npcap Windows ABI mismatch");
struct PcapStats {
  unsigned received, dropped, interfaceDropped, captured, sent, networkDropped;
};
static_assert(sizeof(PcapStats) == 6 * sizeof(unsigned),
              "Npcap pcap_stat ABI mismatch");
struct BpfInstruction {
  uint16_t code;
  uint8_t jt, jf;
  uint32_t k;
};
struct BpfProgram {
  unsigned length;
  BpfInstruction *instructions;
};
std::string winError(DWORD code) {
  return "Win32 error " + std::to_string(code);
}
bool elevated() {
  HANDLE token = nullptr;
  TOKEN_ELEVATION info{};
  DWORD size = 0;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    return false;
  bool result =
      GetTokenInformation(token, TokenElevation, &info, sizeof(info), &size) &&
      info.TokenIsElevated;
  CloseHandle(token);
  return result;
}
struct Api {
  HMODULE module = nullptr;
  int(__cdecl *find)(PcapDevice **, char *) = nullptr;
  void(__cdecl *freeDevices)(PcapDevice *) = nullptr;
  Pcap *(__cdecl *create)(const char *, char *) = nullptr;
  int(__cdecl *setSnaplen)(Pcap *, int) = nullptr;
  int(__cdecl *setPromisc)(Pcap *, int) = nullptr;
  int(__cdecl *setTimeout)(Pcap *, int) = nullptr;
  int(__cdecl *setPrecision)(Pcap *, int) = nullptr;
  int(__cdecl *getPrecision)(Pcap *) = nullptr;
  int(__cdecl *activate)(Pcap *) = nullptr;
  Pcap *(__cdecl *openDead)(int, int) = nullptr;
  int(__cdecl *compile)(Pcap *, BpfProgram *, const char *, int,
                        uint32_t) = nullptr;
  int(__cdecl *setFilter)(Pcap *, BpfProgram *) = nullptr;
  void(__cdecl *freeCode)(BpfProgram *) = nullptr;
  unsigned(__cdecl *offlineFilter)(const BpfProgram *, const PcapHeader *,
                                   const unsigned char *) = nullptr;
  int(__cdecl *next)(Pcap *, PcapHeader **, const unsigned char **) = nullptr;
  int(__cdecl *nonblock)(Pcap *, int, char *) = nullptr;
  int(__cdecl *datalink)(Pcap *) = nullptr;
  int(__cdecl *stats)(Pcap *, PcapStats *) = nullptr;
  char *(__cdecl *error)(Pcap *) = nullptr;
  void(__cdecl *close)(Pcap *) = nullptr;
  Api() {
    wchar_t system[MAX_PATH]{};
    if (!GetSystemDirectoryW(system, MAX_PATH))
      throw std::runtime_error("Cannot locate system Npcap directory");
    auto path = std::filesystem::path(system) / L"Npcap" / L"wpcap.dll";
    module = LoadLibraryExW(path.c_str(), nullptr,
                            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
      throw std::runtime_error("Cannot load system Npcap: " +
                               winError(GetLastError()));
    try {
#define LOAD(member, symbol)                                                   \
  {                                                                            \
    auto proc = GetProcAddress(module, symbol);                                \
    static_assert(sizeof(proc) == sizeof(member));                             \
    std::memcpy(&member, &proc, sizeof(member));                               \
    if (!member)                                                               \
      throw std::runtime_error("Npcap missing " symbol);                       \
  }
      LOAD(find, "pcap_findalldevs");
      LOAD(freeDevices, "pcap_freealldevs");
      LOAD(nonblock, "pcap_setnonblock");
      LOAD(create, "pcap_create");
      LOAD(setSnaplen, "pcap_set_snaplen");
      LOAD(setPromisc, "pcap_set_promisc");
      LOAD(setTimeout, "pcap_set_timeout");
      LOAD(activate, "pcap_activate");
      LOAD(openDead, "pcap_open_dead");
      LOAD(compile, "pcap_compile");
      LOAD(setFilter, "pcap_setfilter");
      LOAD(freeCode, "pcap_freecode");
      LOAD(offlineFilter, "pcap_offline_filter");
      {
        auto proc = GetProcAddress(module, "pcap_set_tstamp_precision");
        std::memcpy(&setPrecision, &proc, sizeof(proc));
      }
      {
        auto proc = GetProcAddress(module, "pcap_get_tstamp_precision");
        std::memcpy(&getPrecision, &proc, sizeof(proc));
      }
      LOAD(next, "pcap_next_ex");
      LOAD(datalink, "pcap_datalink");
      LOAD(stats, "pcap_stats");
      LOAD(error, "pcap_geterr");
      LOAD(close, "pcap_close");
#undef LOAD
    } catch (...) {
      FreeLibrary(module);
      module = nullptr;
      throw;
    }
  }
  ~Api() {
    if (module)
      FreeLibrary(module);
  }
};
std::string capture_filter(int datalink) {
  std::string filter = "ip proto 17 or ip6";
  if (datalink == 1)
    for (int depth = 0; depth < 4; ++depth)
      filter = "ip proto 17 or ip6 or (vlan and (" + filter + "))";
  return filter;
}
struct CompiledFilter {
  Api &api;
  BpfProgram code{};
  CompiledFilter(Api &value, Pcap *handle, int datalink) : api(value) {
    auto expression = capture_filter(datalink);
    if (api.compile(handle, &code, expression.c_str(), 1, 0xffffffffu) != 0)
      throw std::runtime_error(std::string("Npcap capture filter: ") +
                               api.error(handle));
  }
  ~CompiledFilter() { api.freeCode(&code); }
};
Pcap *open_capture(Api &api, CaptureInterface &iface) {
  char error[256]{};
  Pcap *handle = api.create(iface.name.c_str(), error);
  if (!handle)
    throw std::runtime_error("Npcap create " + iface.name + ": " + error);
  try {
    auto configure = [&](bool nanos) {
      if (api.setSnaplen(handle, int(iface.snapLength)) != 0 ||
          api.setPromisc(handle, 0) != 0 ||
          api.setTimeout(handle, 100) != 0)
        throw std::runtime_error(std::string("Npcap configure: ") +
                                 api.error(handle));
      bool requested = false;
      if (api.setPrecision && api.getPrecision) {
        requested = nanos && api.setPrecision(handle, 1) == 0;
        if (!requested && api.setPrecision(handle, 0) != 0)
          throw std::runtime_error(
              std::string("Npcap timestamp precision: ") +
              api.error(handle));
      }
      return requested;
    };
    bool requestedNano = configure(true);
    int activated = api.activate(handle);
    if (activated == -12 &&
        requestedNano) { // PCAP_ERROR_TSTAMP_PRECISION_NOTSUP
      api.close(handle);
      handle = api.create(iface.name.c_str(), error);
      if (!handle)
        throw std::runtime_error(std::string("Npcap precision fallback: ") +
                                 error);
      configure(false);
      activated = api.activate(handle);
    }
    if (activated < 0)
      throw std::runtime_error(std::string("Npcap activate: ") +
                               api.error(handle));
    int precision = api.getPrecision ? api.getPrecision(handle) : 0;
    if (precision != 0 && precision != 1)
      throw std::runtime_error("Unsupported Npcap timestamp precision");
    iface.timestampResolution = precision == 1 ? 9 : 6;
    if (api.nonblock(handle, 1, error) != 0)
      throw std::runtime_error(std::string("Npcap nonblocking mode: ") +
                               error);
    int link = api.datalink(handle);
    if (link < 0 || link > 65535)
      throw std::runtime_error("Unsupported Npcap link type");
    iface.linkType = uint16_t(link == 12 ? 101 : link);
    CompiledFilter filter(api, handle, link);
    if (api.setFilter(handle, &filter.code) != 0)
      throw std::runtime_error(std::string("Npcap set capture filter: ") +
                               api.error(handle));
  } catch (...) {
    if (handle)
      api.close(handle);
    handle = nullptr;
    throw;
  }
  return handle;
}
} // namespace
uint64_t capture_timestamp_ticks(int32_t seconds, int32_t fraction,
                                 uint8_t resolution) {
  uint64_t scale = resolution == 9   ? 1000000000ull
                   : resolution == 6 ? 1000000ull
                                     : 0;
  if (!scale || seconds < 0 || fraction < 0 || uint64_t(fraction) >= scale)
    throw std::invalid_argument("Invalid Npcap capture timestamp");
  return uint64_t(seconds) * scale + uint32_t(fraction);
}
bool capture_filter_accepts(const Packet &packet) {
  if (packet.bytes.size() != packet.capturedLength ||
      packet.capturedLength > packet.originalLength)
    throw std::invalid_argument("Invalid offline packet lengths");
  Api api;
  int datalink = packet.linkType == 101 ? 12 : packet.linkType;
  Pcap *handle = api.openDead(datalink, 262144);
  if (!handle)
    throw std::runtime_error("Cannot create offline Npcap filter context");
  try {
    CompiledFilter filter(api, handle, datalink);
    PcapHeader header{0, 0, packet.capturedLength, packet.originalLength};
    bool accepted =
        api.offlineFilter(&filter.code, &header, packet.bytes.data()) != 0;
    api.close(handle);
    return accepted;
  } catch (...) {
    api.close(handle);
    throw;
  }
}
driver_detail::TailReadAction
driver_detail::tail_read_action(bool empty, uint64_t packetTicks,
                                uint8_t resolution, uint64_t cutoffNanoseconds,
                                int64_t steadyNow, int64_t steadyDeadline) {
  if (empty)
    return TailReadAction::empty;
  const auto cutoff =
      resolution == 6 ? cutoffNanoseconds / 1000 : cutoffNanoseconds;
  if (packetTicks > cutoff)
    return TailReadAction::boundary;
  if (steadyNow >= steadyDeadline)
    return TailReadAction::deadline;
  return TailReadAction::deliver;
}
struct NpcapDriver::Impl {
  struct Worker {
    CaptureInterface iface;
    Pcap *handle = nullptr;
    std::thread thread;
    InterfaceStats stats;
  };
  std::unique_ptr<Api> api;
  std::vector<std::unique_ptr<Worker>> workers;
  mutable std::mutex mutex;
  std::condition_variable stopSignal;
  std::atomic<bool> stopRequested{false};
  std::atomic<unsigned> active{0};
  std::atomic<uint64_t> stopEpochNanoseconds{0};
  std::atomic<int64_t> stopDeadlineNanoseconds{0};
  bool reopen(Worker &worker, std::string reason) {
    const auto epoch = [] {
      return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
    };
    std::unique_lock<std::mutex> lock(mutex);
    worker.stats.gaps.push_back({epoch(),0,0,std::move(reason),{}});
    auto &gap=worker.stats.gaps.back();
    lock.unlock();
    api->close(worker.handle);
    worker.handle=nullptr;
    auto delay=std::chrono::milliseconds(500);
    lock.lock();
    while (!stopSignal.wait_for(lock,delay,[this]{return stopRequested.load();})) {
      ++gap.attempts;
      lock.unlock();
      CaptureInterface reopened=worker.iface;
      try {
        auto *replacement=open_capture(*api,reopened);
        if (reopened.linkType!=worker.iface.linkType ||
            reopened.timestampResolution!=worker.iface.timestampResolution) {
          api->close(replacement);
          throw std::runtime_error("Npcap interface format changed");
        }
        lock.lock();
        if (stopRequested) {
          lock.unlock();
          api->close(replacement);
          return false;
        }
        worker.handle=replacement;
        gap.endEpoch=epoch();
        return true;
      } catch (const std::runtime_error &e) {
        lock.lock();
        gap.lastOpenError=e.what();
      }
      delay=std::min(delay*2,std::chrono::milliseconds(8000));
    }
    return false;
  }
};
NpcapDriver::NpcapDriver() : impl_(std::make_unique<Impl>()) {}
NpcapDriver::~NpcapDriver() { stop(); }
DriverStatus NpcapDriver::queryStatus() const {
  DriverStatus s;
  s.elevated = elevated();
  DWORD admin = 0, bytes = sizeof(admin);
  RegGetValueW(HKEY_LOCAL_MACHINE,
               L"SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters",
               L"AdminOnly", RRF_RT_REG_DWORD, nullptr, &admin, &bytes);
  s.adminOnly = admin != 0;
  SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!scm) {
    s.state = DriverState::fault;
    s.message = winError(GetLastError());
    return s;
  }
  SC_HANDLE service = OpenServiceW(scm, L"npcap", SERVICE_QUERY_STATUS);
  DWORD err = GetLastError();
  CloseServiceHandle(scm);
  if (!service) {
    s.state = err == ERROR_SERVICE_DOES_NOT_EXIST ? DriverState::missing
                                                  : DriverState::fault;
    s.message = s.state == DriverState::missing
                    ? "未安装 Npcap, 请在系统设置的功能页中下载并安装"
                    : winError(err);
    return s;
  }
  SERVICE_STATUS_PROCESS state{};
  bytes = 0;
  bool queried = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                                      reinterpret_cast<BYTE *>(&state),
                                      sizeof(state), &bytes) != 0;
  err = GetLastError();
  CloseServiceHandle(service);
  if (!queried) {
    s.state = DriverState::fault;
    s.message = winError(err);
    return s;
  }
  try {
    Api api;
  } catch (const std::exception &e) {
    s.state = DriverState::fault;
    s.message = e.what();
    return s;
  }
  if (state.dwCurrentState != SERVICE_RUNNING) {
    s.state = DriverState::driverStopped;
    s.message = "Npcap 已安装, 驱动尚未运行";
  } else if (s.adminOnly && !s.elevated) {
    s.state = DriverState::permissionRequired;
    s.message = "Npcap 已安装, 开始录制时需要管理员授权";
  } else {
    s.state = DriverState::ready;
    s.message = "Npcap 已安装, 开始录制时检查网卡权限";
  }
  return s;
}
std::vector<CaptureInterface> NpcapDriver::enumerateInterfaces() {
  if (!impl_->api)
    impl_->api = std::make_unique<Api>();
  PcapDevice *list = nullptr;
  char error[256]{};
  if (impl_->api->find(&list, error) != 0)
    throw std::runtime_error(std::string("Npcap enumeration: ") + error);
  std::vector<CaptureInterface> result;
  try {
    for (auto *p = list; p; p = p->next) {
      CaptureInterface i;
      i.id = uint32_t(result.size());
      i.name = p->name ? p->name : "";
      i.description = p->description ? p->description : "";
      i.loopback = (p->flags & 1) != 0;
      result.push_back(std::move(i));
    }
  } catch (...) {
    impl_->api->freeDevices(list);
    throw;
  }
  impl_->api->freeDevices(list);
  ULONG size = 16384;
  std::vector<uint8_t> storage(size);
  auto *adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(storage.data());
  ULONG code =
      GetAdaptersAddresses(AF_UNSPEC,
                           GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                               GAA_FLAG_SKIP_DNS_SERVER,
                           nullptr, adapters, &size);
  if (code == ERROR_BUFFER_OVERFLOW) {
    storage.resize(size);
    adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(storage.data());
    code =
        GetAdaptersAddresses(AF_UNSPEC,
                             GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                 GAA_FLAG_SKIP_DNS_SERVER,
                             nullptr, adapters, &size);
  }
  if (code != NO_ERROR)
    throw std::runtime_error("Cannot query local adapters: " + winError(code));
  auto normalized = [](std::string name) {
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    return name;
  };
  for (auto &i : result) {
    if (i.loopback || i.name == "\\Device\\NPF_Loopback") {
      i.loopback = true;
      i.operational = true;
      i.addresses = {"127.0.0.1", "::1"};
    }
    for (auto *a = adapters; a; a = a->Next) {
      if (normalized(i.name).find(normalized(a->AdapterName)) ==
          std::string::npos)
        continue;
      i.systemIndex = a->IfIndex;
      i.ipv6Index = a->Ipv6IfIndex;
      i.operational = a->OperStatus == IfOperStatusUp;
      MIB_IF_ROW2 row{};
      row.InterfaceLuid = a->Luid;
      if (GetIfEntry2(&row) == NO_ERROR)
        i.physical = row.InterfaceAndOperStatusFlags.HardwareInterface != 0;
      for (auto *u = a->FirstUnicastAddress; u; u = u->Next) {
        char address[INET6_ADDRSTRLEN]{};
        auto *sa = u->Address.lpSockaddr;
        const void *raw =
            sa->sa_family == AF_INET
                ? static_cast<void *>(
                      &reinterpret_cast<sockaddr_in *>(sa)->sin_addr)
            : sa->sa_family == AF_INET6
                ? static_cast<void *>(
                      &reinterpret_cast<sockaddr_in6 *>(sa)->sin6_addr)
                : nullptr;
        if (raw && InetNtopA(sa->sa_family, const_cast<void *>(raw), address,
                             sizeof(address))) {
          i.addresses.push_back(address);
          i.addressPrefixes[address] = u->OnLinkPrefixLength;
        }
      }
    }
  }
  return result;
}
std::vector<CaptureInterface>
NpcapDriver::selectInterfaces(const std::vector<std::string> &bound,
                              const std::vector<std::string> &remotes) {
  auto candidates = enumerateInterfaces();
  PMIB_IPFORWARD_TABLE2 table = nullptr;
  auto code = GetIpForwardTable2(AF_UNSPEC, &table);
  if (code != NO_ERROR)
    throw std::runtime_error("Cannot query active routes: " + winError(code));
  struct Route {
    size_t candidate;
    MIB_IPFORWARD_ROW2 row;
    uint64_t metric;
  };
  std::vector<Route> routes;
  for (ULONG n = 0; n < table->NumEntries; ++n) {
    const auto &row = table->Table[n];
    for (size_t k = 0; k < candidates.size(); ++k) {
      const auto &i = candidates[k];
      if (!i.operational || i.loopback ||
          (row.InterfaceIndex != i.systemIndex &&
           row.InterfaceIndex != i.ipv6Index))
        continue;
      MIB_IPINTERFACE_ROW ip{};
      InitializeIpInterfaceEntry(&ip);
      ip.Family = row.DestinationPrefix.Prefix.si_family;
      ip.InterfaceLuid = row.InterfaceLuid;
      uint64_t metric = row.Metric;
      if (GetIpInterfaceEntry(&ip) == NO_ERROR)
        metric += ip.Metric;
      routes.push_back({k, row, metric});
    }
  }
  FreeMibTable(table);
  auto mark = [&](auto predicate, const std::string &reason) {
    int prefix = -1;
    uint64_t metric = std::numeric_limits<uint64_t>::max();
    for (const auto &r : routes)
      if (predicate(r)) {
        int p = r.row.DestinationPrefix.PrefixLength;
        if (p > prefix || (p == prefix && r.metric < metric)) {
          prefix = p;
          metric = r.metric;
        }
      }
    for (const auto &r : routes)
      if (predicate(r) && r.row.DestinationPrefix.PrefixLength == prefix &&
          r.metric == metric) {
        auto &reasons = candidates[r.candidate].selectionReasons;
        if (std::find(reasons.begin(), reasons.end(), reason) == reasons.end())
          reasons.push_back(reason);
      }
  };
  for (int family : {AF_INET, AF_INET6})
    for (int half : {0, 1})
      mark(
          [&](const Route &r) {
            auto &prefix = r.row.DestinationPrefix;
            if (prefix.Prefix.si_family != family || prefix.PrefixLength > 1)
              return false;
            const auto *bytes = family == AF_INET
                                    ? reinterpret_cast<const uint8_t *>(
                                          &prefix.Prefix.Ipv4.sin_addr)
                                    : reinterpret_cast<const uint8_t *>(
                                          &prefix.Prefix.Ipv6.sin6_addr);
            return prefix.PrefixLength == 0 || int(bytes[0] >> 7) == half;
          },
          "default-or-split-route");
  bool tunnel =
      std::any_of(candidates.begin(), candidates.end(), [](const auto &i) {
        return !i.physical && !i.loopback && !i.selectionReasons.empty();
      });
  if (tunnel)
    for (int family : {AF_INET, AF_INET6})
      mark(
          [&](const Route &r) {
            return candidates[r.candidate].physical &&
                   r.row.DestinationPrefix.Prefix.si_family == family &&
                   r.row.DestinationPrefix.PrefixLength == 0;
          },
          "tunnel-underlay");
  for (auto &i : candidates)
    if (i.operational)
      for (const auto &address : bound)
        if (std::find(i.addresses.begin(), i.addresses.end(), address) !=
            i.addresses.end())
          i.selectionReasons.push_back("target-binding");
  for (const auto &remote : remotes) {
    uint8_t destination[16]{};
    int family = InetPtonA(AF_INET, remote.c_str(), destination) == 1 ? AF_INET
                 : InetPtonA(AF_INET6, remote.c_str(), destination) == 1
                     ? AF_INET6
                     : 0;
    if (!family)
      continue;
    mark(
        [&](const Route &r) {
          const auto &prefix = r.row.DestinationPrefix;
          if (prefix.Prefix.si_family != family)
            return false;
          const auto *bytes = family == AF_INET
                                  ? reinterpret_cast<const uint8_t *>(
                                        &prefix.Prefix.Ipv4.sin_addr)
                                  : reinterpret_cast<const uint8_t *>(
                                        &prefix.Prefix.Ipv6.sin6_addr);
          unsigned bits = prefix.PrefixLength;
          for (unsigned n = 0; n < bits; ++n)
            if ((destination[n / 8] & (128 >> (n % 8))) !=
                (bytes[n / 8] & (128 >> (n % 8))))
              return false;
          return true;
        },
        "target-route");
  }
  bool chosen =
      std::any_of(candidates.begin(), candidates.end(), [](const auto &i) {
        return !i.loopback && !i.selectionReasons.empty();
      });
  if (!chosen || tunnel) {
    bool underlay =
        std::any_of(candidates.begin(), candidates.end(), [](const auto &i) {
          return i.physical && !i.selectionReasons.empty();
        });
    if (!chosen || !underlay)
      for (auto &i : candidates)
        if (i.operational && i.physical)
          i.selectionReasons.push_back("physical-fallback");
  }
  std::vector<CaptureInterface> selected;
  for (auto &i : candidates)
    if (i.operational && (i.loopback || !i.selectionReasons.empty())) {
      if (i.loopback)
        i.selectionReasons.push_back("loopback");
      selected.push_back(std::move(i));
    }
  if (std::none_of(selected.begin(), selected.end(),
                   [](const auto &i) { return !i.loopback; }))
    throw std::runtime_error(
        "Cannot determine a connected recording interface");
  return selected;
}
std::vector<CaptureInterface>
NpcapDriver::start(const std::vector<std::string> &names,
                   PacketCallback callback) {
  stop();
  { std::lock_guard<std::mutex> lock(impl_->mutex); impl_->workers.clear(); }
  if (names.empty() || !callback)
    throw std::invalid_argument(
        "Recording requires selected interfaces and a callback");
  auto available = enumerateInterfaces();
  std::vector<CaptureInterface> selected;
  try {
    for (const auto &name : names) {
      if (std::any_of(selected.begin(), selected.end(),
                      [&](const auto &i) { return i.name == name; }))
        throw std::invalid_argument("Duplicate recording interface");
      auto it = std::find_if(available.begin(), available.end(),
                             [&](const auto &i) { return i.name == name; });
      if (it == available.end())
        throw std::invalid_argument(
            "Selected Npcap interface is unavailable: " + name);
      auto w = std::make_unique<Impl::Worker>();
      w->iface = *it;
      w->iface.id = uint32_t(selected.size());
      w->handle = open_capture(*impl_->api,w->iface);
      w->stats.interfaceId = w->iface.id;
      selected.push_back(w->iface);
      std::lock_guard<std::mutex> lock(impl_->mutex);
      impl_->workers.push_back(std::move(w));
    }
    impl_->stopRequested = false;
    for (auto &worker : impl_->workers) {
      auto *w = worker.get();
      ++impl_->active;
      try {
        w->thread = std::thread([this, w, callback] {
          uint64_t delivered = 0, tailPackets = 0;
          bool tailComplete = false;
          std::string stopReason;
          auto deadlineReached = [&] {
            return std::chrono::duration_cast<std::chrono::nanoseconds>(
                       std::chrono::steady_clock::now().time_since_epoch())
                       .count() >= impl_->stopDeadlineNanoseconds.load();
          };
          auto nextStats = std::chrono::steady_clock::now();
          uint64_t priorReceived=0, priorDropped=0, priorInterfaceDropped=0;
          auto updateStats = [&] {
            if (!w->handle) return;
            PcapStats stats{};
            int code = impl_->api->stats(w->handle, &stats);
            std::lock_guard<std::mutex> lock(impl_->mutex);
            w->stats.packets = delivered;
            if (code == 0) {
              w->stats.statisticsError.clear();
              w->stats.received = priorReceived+stats.received;
              w->stats.dropped = priorDropped+stats.dropped;
              w->stats.interfaceDropped = priorInterfaceDropped+stats.interfaceDropped;
            } else
              w->stats.statisticsError = std::string("Npcap statistics: ") +
                               impl_->api->error(w->handle);
          };
          try {
            for (;;) {
              if (impl_->stopRequested && deadlineReached()) {
                stopReason = "drain_deadline";
                break;
              }
              auto now = std::chrono::steady_clock::now();
              if (now >= nextStats) {
                updateStats();
                nextStats = now + std::chrono::seconds(1);
              }
              PcapHeader *header = nullptr;
              const unsigned char *data = nullptr;
              int code = impl_->api->next(w->handle, &header, &data);
              if (code == 0) {
                if (impl_->stopRequested) {
                  stopReason = "buffer_empty";
                  tailComplete = true;
                  break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
              }
              if (code < 0) {
                const char *detail=impl_->api->error(w->handle);
                std::string reason=detail && *detail ? detail : "Npcap read code "+std::to_string(code);
                updateStats();
                {
                  std::lock_guard<std::mutex> lock(impl_->mutex);
                  priorReceived=w->stats.received;
                  priorDropped=w->stats.dropped;
                  priorInterfaceDropped=w->stats.interfaceDropped;
                }
                if (!impl_->reopen(*w,std::move(reason))) {
                  stopReason="interface_unavailable_at_stop";
                  break;
                }
                nextStats=std::chrono::steady_clock::now();
                continue;
              }
              if (!header || !data || header->caplen > w->iface.snapLength ||
                  header->caplen > header->len)
                throw std::runtime_error("Invalid Npcap packet header");
              Packet p;
              p.interfaceId = w->iface.id;
              p.linkType = w->iface.linkType;
              p.interfaceSequence = delivered + 1;
              p.timestampResolution = w->iface.timestampResolution;
              p.timestampTicks = capture_timestamp_ticks(
                  header->seconds, header->fraction, p.timestampResolution);
              bool draining = impl_->stopRequested.load();
              if (draining) {
                auto action = driver_detail::tail_read_action(
                    false, p.timestampTicks, p.timestampResolution,
                    impl_->stopEpochNanoseconds.load(),
                    std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::steady_clock::now().time_since_epoch())
                        .count(),
                    impl_->stopDeadlineNanoseconds.load());
                if (action == driver_detail::TailReadAction::boundary) {
                  stopReason = "stop_timestamp_boundary";
                  tailComplete = true;
                  break;
                }
                if (action == driver_detail::TailReadAction::deadline) {
                  stopReason = "drain_deadline";
                  break;
                }
              }
              p.capturedLength = header->caplen;
              p.originalLength = header->len;
              p.bytes.assign(data, data + header->caplen);
              callback(std::move(p));
              ++delivered;
              if (draining)
                ++tailPackets;
            }
          } catch (const std::exception &e) {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            w->stats.error = e.what();
            stopReason = "read_or_callback_error";
          } catch (...) {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            w->stats.error = "Packet callback failed";
            stopReason = "callback_error";
          }
          {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            w->stats.tailPackets = tailPackets;
            w->stats.stopTailComplete = tailComplete;
            w->stats.stopReason = stopReason;
          }
          updateStats();
          --impl_->active;
        });
      } catch (...) {
        --impl_->active;
        throw;
      }
    }
  } catch (...) {
    stop();
    throw;
  }
  return selected;
}
void NpcapDriver::stop() {
  impl_->stopEpochNanoseconds =
      uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count());
  impl_->stopDeadlineNanoseconds =
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          (std::chrono::steady_clock::now() + std::chrono::milliseconds(250))
              .time_since_epoch())
          .count();
  { std::lock_guard<std::mutex> lock(impl_->mutex); impl_->stopRequested = true; }
  impl_->stopSignal.notify_all();
  for (auto &w : impl_->workers)
    if (w->thread.joinable())
      w->thread.join();
  // Retain final interface counters/errors for snapshot() until the next start.
  for (auto &w : impl_->workers)
    if (w->handle) {
      impl_->api->close(w->handle);
      w->handle = nullptr;
    }
}
CaptureSnapshot NpcapDriver::snapshot() const {
  CaptureSnapshot s;
  s.running = impl_->active != 0;
  std::lock_guard<std::mutex> lock(impl_->mutex);
  for (const auto &w : impl_->workers)
    s.interfaces.push_back(w->stats);
  return s;
}

} // namespace omnitreign::capture
