#include "recorder.hpp"
#include "sockets.hpp"
#include "lobby_tcp.hpp"
#include "decoder_checkpoint.hpp"
#include "local_decoder.hpp"
#include "settlement.hpp"
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <deque>
#include <fstream>
#include <future>
#include <iomanip>
#include <memory>
#include <cstdio>
#include <io.h>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <thread>
#include <utility>

namespace omnitreign::capture {
using namespace std::chrono_literals;
namespace {
using Clock = std::chrono::steady_clock;
using Object = Json::Object;
Json strings(const std::vector<std::string> &v) {
  return Json::Array(v.begin(), v.end());
}

fs::path steam_log() {
  wchar_t steam[32768];
  DWORD size = sizeof(steam);
  if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath",
                   RRF_RT_REG_SZ, nullptr, steam, &size) == ERROR_SUCCESS && *steam)
    return fs::path(steam) / L"logs/streaming_log.txt";
  return L"C:/Program Files (x86)/Steam/logs/streaming_log.txt";
}

// Match reward_sequence.start_second on the recording PC, before its Steam
// log rotates or a replay is opened in a different time zone.
std::time_t steam_start(const fs::path &path, DWORD pid, double epoch) {
  std::ifstream log(path, std::ios::binary);
  if (!log) return 0;
  const auto target = " process " + std::to_string(pid) + " for gameID 2622380";
  static const std::regex row(
      R"(^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\[[\d.]+\] (Adding|Removing) process \d+ for gameID 2622380\s*$)");
  std::time_t active = 0;
  for (std::string line; std::getline(log, line);) {
    if (line.find(target) == std::string::npos) continue;
    if (line.rfind("\xef\xbb\xbf", 0) == 0) line.erase(0, 3);
    std::smatch match;
    if (!std::regex_match(line, match, row)) continue;
    std::tm local{};
    local.tm_isdst = -1;
    std::istringstream stamp(match[1].str());
    if (!(stamp >> std::get_time(&local, "%Y-%m-%d %H:%M:%S"))) continue;
    const auto day = local.tm_mday;
    const auto when = std::mktime(&local);
    if (when > 0 && when <= epoch && local.tm_mday == day)
      active = match[2] == "Adding" ? when : 0;
  }
  return log.bad() ? 0 : active;
}

uint64_t process_created_us(DWORD pid) {
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!process) return 0;
  FILETIME created{}, exited{}, kernel{}, user{};
  const bool ok = GetProcessTimes(process, &created, &exited, &kernel, &user);
  CloseHandle(process);
  if (!ok) return 0;
  const uint64_t ticks = uint64_t(created.dwHighDateTime) << 32 | created.dwLowDateTime;
  return ticks > 116444736000000000ULL ? (ticks - 116444736000000000ULL) / 10 : 0;
}

DWORD unique_game_pid(const Json &processes) {
  DWORD pid = 0;
  for (const auto &[key, name] : processes.object()) {
    if (name.string() != "nightreign.exe") continue;
    if (pid) return 0;
    const auto end = key.data() + key.size();
    const auto parsed = std::from_chars(key.data(), end, pid);
    if (parsed.ec != std::errc{} || parsed.ptr != end || !pid) return 0;
  }
  return pid;
}

struct GameStart {
  DWORD pid = 0;
  Json value;
  double retry = 0;

  void add(Json &evidence, double epoch, const fs::path &test_log) {
    const auto current = unique_game_pid(evidence["processes"]);
    if (current != pid || (retry && epoch >= retry)) {
      const bool first = current != pid;
      pid = current;
      value = nullptr;
      retry = 0;
      if (!pid) return;
      const auto created = process_created_us(pid);
      const auto second = std::time_t(created / 1000000);
      auto steam = steam_start(test_log.empty() ? steam_log() : test_log, pid, epoch);
      if (steam < second) steam = 0; // A stale log entry can outlive the old PID.
      if (!steam && first) retry = epoch + 2; // Allow a delayed Steam log flush.
      if (second > epoch || (!steam && !created)) return;
      value = Object{{"pid", double(pid)}, {"epoch", double(steam ? steam : second)},
                     {"source", steam ? "steam" : "process"}};
      if (created) value["createdUs"] = double(created);
    }
    if (value.is_object()) evidence["gameStart"] = value;
  }
};

// Share the Python recorder's byte-range lock during upgrades.
struct CaptureLock {
  HANDLE handle = INVALID_HANDLE_VALUE;
  explicit CaptureLock(const fs::path &path) {
    handle = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                         OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    OVERLAPPED lock{};
    if (handle == INVALID_HANDLE_VALUE ||
        !LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0, 1, 0, &lock)) {
      if (handle != INVALID_HANDLE_VALUE)
        CloseHandle(handle);
      throw std::runtime_error("此目录已有采集器在运行, 或目录不可写");
    }
  }
  ~CaptureLock() { CloseHandle(handle); }
};
struct Inbox {
  std::mutex mutex;
  std::condition_variable changed;
  std::deque<Packet> packets;
  size_t bytes = 0;
  bool overrun = false;
  void receive(Packet p) {
    std::lock_guard<std::mutex> l(mutex);
    if (overrun)
      return;
    if (bytes + p.bytes.size() + sizeof(Packet) > 64u * 1024 * 1024) {
      overrun = true;
      changed.notify_one();
      return;
    }
    bytes += p.bytes.size() + sizeof(Packet);
    packets.push_back(std::move(p));
    changed.notify_one();
  }
  std::deque<Packet> take(bool wait) {
    std::unique_lock<std::mutex> l(mutex);
    if (wait)
      changed.wait_for(l, 50ms, [&] { return !packets.empty() || overrun; });
    std::deque<Packet> result;
    result.swap(packets);
    bytes = 0;
    return result;
  }
  bool failed() {
    std::lock_guard<std::mutex> l(mutex);
    return overrun;
  }
};
void require_decoder(bool condition, const char *message) {
  if (!condition) throw std::runtime_error(message);
}

bool integer(const Json &value) {
  const auto number = value.number(-1);
  return value.is_number() && std::isfinite(number) && std::floor(number) == number;
}

struct Decode {
  std::mutex mutex;
  std::condition_variable changed;
  std::deque<Json::Array> queued;
  std::size_t pending_bytes = 0;
  uint64_t decoded_through = 0, decoded_messages = 0;
  std::atomic_bool cancel{false}, initialized{false};
  bool draining = false, complete = false, exhausted = false;
  std::string error, checkpoint_warning;
  Json recovery;
  std::thread thread;
  std::set<std::string> seen;
  std::deque<std::string> recent_events;
  std::vector<RecordingSegment> files;
  fs::path session;
  std::unique_ptr<std::FILE, decltype(&std::fclose)> messages{nullptr, &std::fclose};
  std::atomic_uint64_t maps{0};
  SettlementTracker settlements;
  Json::Array pending_outcomes;

  explicit Decode(const RecordOptions &options)
      : session(options.directory),
        messages(_wfopen((session / L"decoded-maps.jsonl").c_str(), L"ab"), &std::fclose) {
    if (!messages) throw std::runtime_error("无法创建实时解码日志");
    const auto executable = options.test_decoder_executable.empty()
                                ? capture_executable() : options.test_decoder_executable;
    thread = std::thread([this, executable, mode = options.mode] {
      run(executable, mode);
    });
  }

  static std::size_t size_of(const Json::Array &batch) {
    std::size_t bytes = 0;
    for (const auto &packet : batch)
      bytes += std::get<std::string>(packet["udpHex"].value).size() + 256;
    return bytes;
  }

  void run(const fs::path &executable, const std::string &mode) {
    try {
      LocalDecoder decoder(executable);
      DecoderCheckpoint checkpoint(session);
      const bool streaming = mode != "map";
      unsigned number = 0;
      for (;;) {
        Json::Array batch;
        {
          std::unique_lock<std::mutex> lock(mutex);
          changed.wait(lock, [&] { return cancel || draining || !queued.empty(); });
          if (cancel || queued.empty()) break;
          pending_bytes -= size_of(queued.front());
          batch = std::move(queued.front());
          queued.pop_front();
        }
        Json message = Object{{"batch", double(number)}, {"mode", mode},
                              {"packets", std::move(batch)}};
        if (number == 0 && !checkpoint.hints().empty()) message["hints"] = checkpoint.hints();
        const auto response = decoder.transact(message, &cancel);
        require_decoder(response.is_object(), "本地解码批次响应无效");
        const auto failure = response["error"].string();
        if (!failure.empty()) {
          const auto valid_code = failure.size() <= 48 &&
                                  failure.find_first_not_of("abcdefghijklmnopqrstuvwxyz_") == std::string::npos;
          throw std::runtime_error(valid_code ? "本地解码失败: " + failure : "本地解码失败");
        }

        const Json &packets = std::as_const(message)["packets"];
        const bool map_ready = !streaming && response["status"].string() == "map_ready";
        auto through = packets.array().back()["frame"].number();
        Json::Array events;
        if (map_ready) {
          const auto &map = response["map"];
          require_decoder(map.is_object() && integer(map["template"]) && integer(map["seed"]) &&
                              map["sinDomains"].is_array(),
                          "本地地图解码响应不完整");
          through = response["cutoffFrame"].number(-1);
          const auto it = std::find_if(packets.array().begin(), packets.array().end(), [&](const auto &p) {
            return p["frame"].number() == through;
          });
          require_decoder(it != packets.array().end(), "本地解码结束帧不在当前批次");
          events.emplace_back(Object{{"messageType", 30}, {"map", map}, {"captureFrame", (*it)["frame"]},
                                     {"epoch", (*it)["time"]}, {"direction", (*it)["direction"]}});
        } else {
          require_decoder(response["status"].string() == (streaming ? "streaming" : "pending") &&
                              response["nextBatch"].number(-1) == number + 1 &&
                              response["acceptedThroughFrame"].number(-1) == through,
                          "本地解码批次确认无效");
          if (streaming) {
            require_decoder(response["events"].is_array() && response["events"].array().size() <= 4096,
                            "本地解码事件列表无效");
            events = response["events"].array();
          }
        }

        std::map<std::string, unsigned> ordinals;
        for (auto &event : events) {
          if (cancel) break;
          const auto &candidate = std::as_const(event);
          const auto frame = candidate["captureFrame"].number();
          const auto epoch = candidate["epoch"].number();
          const auto direction = candidate["direction"].string();
          const auto control = candidate["connectionControl"].number();
          const bool valid_type = candidate.contains("connectionControl")
              ? streaming && (control == 5 || control == 6) && candidate.object().size() == 5 &&
                    !candidate["connection"].string().empty()
              : integer(candidate["messageType"]);
          require_decoder(candidate.is_object() && valid_type &&
                              integer(candidate["captureFrame"]) && frame > 0 && frame <= through &&
                              std::isfinite(epoch) && epoch > 0 &&
                              (direction == "inbound" || direction == "outbound") &&
                              (!streaming || std::holds_alternative<std::string>(candidate["connection"].value)),
                          "本地解码事件字段无效");
          auto identity = std::get<Json::Object>(event.value);
          for (auto field : {"source", "decodedAt", "utc", "eventId"}) identity.erase(field);
          const auto hash = sha256_text(Json(std::move(identity)).dump());
          event["eventId"] = hash + ":" + std::to_string(ordinals[hash]++);
          if (streaming) event["decodedAt"] = wall_time();
          event["source"] = mode == "rewards" ? "local-rewards" : "local-init";
          event["utc"] = utc_time(epoch);
        }
        for (const auto &event : events) {
          if (cancel) break;
          publish(event);
        }
        if (cancel) break;
        if (checkpoint_warning.empty()) {
          try {
            checkpoint.observe(response["checkpoint"]);
            if (std::any_of(events.begin(), events.end(), [](const Json &row) { return row["map"].is_object(); }))
              checkpoint.save();
          } catch (const std::runtime_error &e) {
            std::lock_guard<std::mutex> lock(mutex);
            checkpoint_warning = e.what();
          }
        }
        {
          std::lock_guard<std::mutex> lock(mutex);
          decoded_through = uint64_t(through);
          const auto &resumed = response["recovery"];
          if (resumed.is_object() && resumed["frame"].is_number() &&
              !resumed["sourceCaptureId"].string().empty())
            recovery = Object{{"sourceCaptureId", resumed["sourceCaptureId"]}, {"frame", resumed["frame"]}};
        }
        if (map_ready) break;
        ++number;
      }
      if (checkpoint_warning.empty()) {
        try {
          checkpoint.save();
        } catch (const std::runtime_error &e) {
          std::lock_guard<std::mutex> lock(mutex);
          checkpoint_warning = e.what();
        }
      }
    } catch (const std::exception &e) {
      std::lock_guard<std::mutex> lock(mutex);
      if (error.empty()) error = e.what();
    }
    {
      std::lock_guard<std::mutex> lock(mutex);
      exhausted = !queued.empty() && !initialized;
      queued.clear();
      pending_bytes = 0;
      complete = true;
    }
    changed.notify_all();
  }

  void append(Json::Array batch, const std::vector<RecordingSegment> &segments) {
    if (batch.empty()) return;
    {
      std::lock_guard<std::mutex> lock(mutex);
      if (cancel || draining || complete || !error.empty()) return;
      files = segments;
      const auto bytes = size_of(batch);
      if (pending_bytes + bytes > 32u * 1024 * 1024) {
        error = "本地解码积压超过上限, 原始录制仍在保存";
        cancel = true;
      } else {
        pending_bytes += bytes;
        queued.push_back(std::move(batch));
      }
    }
    changed.notify_one();
  }

  void end_input_at(uint64_t frame) {
    replace_document(session / L"decode-through.json", Object{{"frame", double(frame)}});
    end_input();
  }

  void end_input() {
    {
      std::lock_guard<std::mutex> lock(mutex);
      draining = true;
    }
    changed.notify_all();
  }

  void finish() {
    end_input();
    {
      std::unique_lock<std::mutex> lock(mutex);
      if (!changed.wait_for(lock, 20s, [&] { return complete; })) {
        if (error.empty()) error = "停录时本地解码尚未完成, 原始录制已保存";
        cancel = true;
      }
    }
    changed.notify_all();
    if (thread.joinable()) thread.join();
  }

  Json diagnostics() {
    std::lock_guard<std::mutex> lock(mutex);
    return Object{{"backend", "local-process"}, {"acceptedThroughFrame", double(decoded_through)},
                  {"decodedMessages", double(decoded_messages)},
                  {"queuedBatches", double(queued.size())}, {"liveDecoding", !complete && !draining},
                  {"complete", complete && error.empty() && !exhausted}, {"recovery", recovery},
                  {"error", error.empty() ? Json() : Json(error)},
                  {"checkpointWarning", checkpoint_warning.empty() ? Json() : Json(checkpoint_warning)}};
  }

  ~Decode() {
    cancel = true;
    {
      std::lock_guard<std::mutex> lock(mutex);
      draining = true;
    }
    changed.notify_all();
    if (thread.joinable()) thread.join();
  }

  void publish(const Json &event) {
    const auto id = event["eventId"].string();
    if (!id.empty() && seen.count(id))
      return;
    Json located = event;
    {
      std::lock_guard<std::mutex> lock(mutex);
      auto frame = uint64_t(event["captureFrame"].number());
      for (const auto &file : files) {
        if (frame && frame <= file.packets) {
          located["sourceFile"] = file.path.filename().u8string();
          located["sourceFileFrame"] = double(frame);
          break;
        }
        if (frame <= file.packets) break;
        frame -= file.packets;
      }
    }
    auto line = located.dump() + '\n';
    if (fwrite(line.data(), 1, line.size(), messages.get()) != line.size() ||
        fflush(messages.get()) != 0 || _commit(_fileno(messages.get())) != 0)
      throw std::runtime_error("实时解码日志写入失败");
    if (!id.empty()) {
      seen.insert(id);
      recent_events.push_back(id);
      if (recent_events.size() > 4096) {
        seen.erase(recent_events.front());
        recent_events.pop_front();
      }
    }
    std::lock_guard<std::mutex> lock(mutex);
    ++decoded_messages;
    if (event["map"].is_object()) {
      ++maps;
      initialized = true;
    }
    auto outcome = settlements.observe(event);
    if (outcome.is_object()) pending_outcomes.push_back(std::move(outcome));
  }

  Json::Array take_outcomes() {
    std::lock_guard<std::mutex> lock(mutex);
    return std::exchange(pending_outcomes, Json::Array{});
  }
};
} // namespace
Json probe_driver() {
  const auto s = NpcapDriver{}.queryStatus();
  return Object{
      {"allowed", s.state == DriverState::ready ||
                      s.state == DriverState::permissionRequired},
      {"npcapInstalled", s.state != DriverState::missing},
      {"requiresElevation", s.state == DriverState::permissionRequired},
      {"adminOnly", s.adminOnly},
      {"elevated", s.elevated},
      {"reason", s.message}};
}
int record(const RecordOptions &opt) {
  if (opt.mode != "rewards" && opt.mode != "map" && opt.mode != "map-full" && opt.mode != "raw")
    throw std::runtime_error("采集模式无效");
  fs::create_directories(opt.directory.parent_path());
  CaptureLock owner(opt.directory.parent_path() / L".mapdigger-cloud.lock");
  if (!fs::create_directory(opt.directory))
    throw std::runtime_error("采集目录已存在, 请重新开始");
  const auto start = Clock::now();
  auto seconds = [&] {
    return std::chrono::duration<double>(Clock::now() - start).count();
  };
  const auto status_file = opt.directory / L"status.json";
  const bool stop_on_victory = opt.stop_after_settlement && (opt.mode == "rewards" || opt.mode == "map-full");
  Json status = Object{{"observer", "native"},
                       {"stopAfterSettlement", stop_on_victory},
                       {"supervisorPid", double(GetCurrentProcessId())},
                       {"state", "starting"}};
  auto report = [&](const std::string &state) {
    status["state"] = state;
    status["utc"] = utc_time(wall_time());
    status["elapsedSeconds"] = seconds();
    replace_document(status_file, status);
  };
  try {
    report("starting");
    auto access = probe_driver();
    if (!access["allowed"].boolean() || access["requiresElevation"].boolean())
      throw std::runtime_error(access["reason"].string());
    auto bindings = game_sockets();
    status["gamePresent"] = bindings.game_present;
    status["gameAtStart"] = bindings.game_present;
    Inbox inbox;
    NpcapDriver driver;
    std::vector<CaptureInterface> available;
    auto ifaces = driver.selectInterfaces(bindings.local_addresses,
                                          bindings.remote_addresses, &available);
    std::vector<std::string> requested;
    for (const auto &i : ifaces)
      requested.push_back(i.name);
    // Compare the same Npcap snapshot that drove the selection. Do not open
    // unrelated adapters or copy their addresses to the recording.
    Json::Array unselected;
    for (const auto &i : available)
      if (i.operational && !i.loopback && std::find(requested.begin(), requested.end(), i.name) == requested.end())
        unselected.emplace_back(Object{{"interface", i.name}, {"physical", i.physical}, {"name", i.description}});
    status["startupUnselected"] = std::move(unselected);
    if (requested.empty())
      throw std::runtime_error("未找到可用采集网卡");
    if (fs::exists(opt.stop_file)) {
      status["reason"] = "stop_requested";
      report("stopped");
      return 0;
    }
    std::unique_ptr<Decode> decoder;
    if (opt.mode != "raw")
      decoder = std::make_unique<Decode>(opt);
    // Keep the requested set even if Npcap opens only some of it.
    auto describe_candidate = [](const CaptureInterface &i) {
      return Object{{"interface", i.name}, {"physical", i.physical},
                    {"loopback", i.loopback}, {"reasons", strings(i.selectionReasons)}};
    };
    Json startup = Json::Array{};
    for (const auto &i : ifaces) startup.array().emplace_back(describe_candidate(i));
    status["startupInterfaces"] = std::move(startup);
    auto opened = driver.start(requested, [&](Packet p) { inbox.receive(std::move(p)); });
    std::vector<std::string> names, addresses;
    for (auto &i : opened) {
      names.push_back(i.name);
      addresses.insert(addresses.end(), i.addresses.begin(), i.addresses.end());
      auto it =
          std::find_if(ifaces.begin(), ifaces.end(), [&](const auto &chosen) {
            return chosen.name == i.name;
          });
      if (it != ifaces.end())
        i.selectionReasons = it->selectionReasons;
    }
    std::sort(addresses.begin(), addresses.end());
    addresses.erase(std::unique(addresses.begin(), addresses.end()), addresses.end());
    Json unopened = Json::Array{};
    for (const auto &failure : driver.snapshot().openFailures)
      unopened.array().emplace_back(Object{{"interface", failure.name}, {"error", failure.error}});
    access["unopenedInterfaces"] = unopened;
    PcapngWriter writer(opt.directory, opened, opt.segment_byte_limit);
    Json interfaces = Json::Array{};
    for (const auto &i : opened)
      interfaces.array().push_back(
          Object{{"interface", i.name},
                 {"name", i.description},
                 {"addresses", strings(i.addresses)},
                 {"linkType", int(i.linkType)},
                 {"timestampResolution", int(i.timestampResolution)},
                 {"reasons", strings(i.selectionReasons)}});
    const auto start_epoch = wall_time();
    const auto archive_name = recording_archive_name(start_epoch);
    Json manifest = Object{
        {"startedUtc", utc_time(start_epoch)},
        {"recordingFile", archive_name},
        {"originalRetention", opt.mode == "raw" ? "keep" : "remove-after-verified-exports-v1"},
        {"workerCreated", worker_creation_time()},
        {"profileLabel", "omnitreign-local"},
        {"captureMode", opt.mode},
        {"captureScope", "game-scoped"},
        {"continuous", true},
        {"observerMode", "external_passive"},
        {"observerVersion", 5},
        {"frameNumbering", "saved-epb-global"},
        {"decodeMaps", bool(decoder)},
        {"decoderBackend",
         !decoder ? "none" : opt.mode == "rewards" ? "local-rewards" : "local-init"},
        {"retainPacketsAfterInitialization", opt.mode == "map-full"},
        {"stopAfterInitialization", opt.mode == "map"},
        {"stopAfterSettlement", stop_on_victory},
        {"interfaceAddressSnapshot",
         Object{{"addresses", strings(addresses)}, {"details", interfaces}}},
        {"interfaces", strings(names)},
        {"preflight", access},
        {"durationLimitSeconds", opt.mode == "map" ? 900 : 0}};
    replace_document(opt.directory / L"manifest.json", manifest);
    status["interfaces"] = interfaces;
    status["selectedInterfaces"] = strings(names);
    std::ofstream directions(opt.directory / L"packet-directions.jsonl",
                             std::ios::binary),
        resolutions(opt.directory / L"packet-direction-resolutions.jsonl",
                    std::ios::binary);
    PacketProcessor processor(addresses);
    processor.observe_sockets(bindings.udp, 0);
    uint64_t input = 0, saved = 0, savedDatagrams = 0, candidates = 0, unknown_direction = 0;
    double deadline = 0, refresh = 0, last_sockets = -100;
    uint64_t framed_candidates = 0;
    double next_route_check = 5, last_match = 0;
    bool route_changed = false;
    std::string route_check_error;
    std::vector<std::string> uncovered;
    std::map<std::string, Json> missed_routes;
    std::vector<uint64_t> matched_by_interface(opened.size());
    std::future<std::vector<CaptureInterface>> route_query;
    std::string reason, previous_sockets;
    bool decode = bool(decoder);
    Json::Array decode_batch;
    auto flush_batch = [&] {
      if (decoder && !decode_batch.empty())
        decoder->append(std::move(decode_batch), writer.segments());
      decode_batch.clear();
    };
    auto consume = [&](PacketBatch batch) {
      if (batch.acceptedDatagrams) {
        savedDatagrams += batch.acceptedDatagrams;
        last_match = seconds();
      }
      for (auto &p : batch.accepted) {
        Packet disk;
        disk.interfaceId = p.interface_id;
        disk.linkType = uint16_t(p.link_type);
        disk.timestampResolution = p.timestamp_resolution;
        disk.timestampTicks = p.timestamp_ticks;
        disk.originalLength = p.original_length;
        disk.capturedLength = uint32_t(p.bytes.size());
        disk.bytes = std::move(p.bytes);
        writer.append(disk);
        ++matched_by_interface.at(p.interface_id);
        ++saved;
        if (!deadline && opt.mode == "map") deadline = seconds() + 900;
      }
      for (const auto &r : batch.candidates) {
        auto dir = r.direction == Direction::outbound  ? "outbound"
                   : r.direction == Direction::inbound ? "inbound"
                                                       : "unknown";
        Json evidence = Object{{"captureFrame", double(r.frame)},
                               {"direction", dir},
                               {"source", r.direction_source},
                               {"interface", int(r.interface_id)}};
        if (r.skip_upload)
          evidence["decodeSkipped"] = true;
        if (r.direction_source == "cross_interface_cipher")
          resolutions << evidence.dump() << '\n';
        else if (r.direction_source == "target_socket_ownership")
          directions << evidence.dump() << '\n';
        if (r.direction == Direction::unknown)
          ++unknown_direction;
        if (!r.skip_upload)
          ++framed_candidates;
        if (decode && !r.skip_upload) {
          decode_batch.push_back(decoder_packet(r));
          ++candidates;
          if (decode_batch.size() >= 128)
            flush_batch();
        }
      }
      if (!directions || !resolutions)
        throw std::runtime_error("无法保存方向证据");
    };
    auto feed = [&](std::deque<Packet> packets) {
      for (auto &p : packets) {
        RawPacket raw;
        raw.frame = ++input;
        raw.input_frame = input;
        raw.interface_id = p.interfaceId;
        raw.link_type = p.linkType;
        raw.timestamp_ticks = p.timestampTicks;
        raw.timestamp_resolution = p.timestampResolution;
        raw.original_length = p.originalLength;
        raw.epoch = double(p.timestampTicks) /
                    std::pow(p.timestampResolution & 128 ? 2. : 10.,
                             p.timestampResolution & 127);
        raw.bytes = std::move(p.bytes);
        consume(processor.feed(std::move(raw), seconds()));
      }
    };
    auto publish_status = [&](const CaptureSnapshot &stats) {
      Json counters = Json::Array{};
      for (const auto &i : stats.interfaces) {
        Json::Array gaps;
        for (const auto &gap : i.gaps)
          gaps.emplace_back(Object{{"startEpoch",gap.startEpoch},{"endEpoch",gap.endEpoch},
              {"attempts",double(gap.attempts)},{"readError",gap.readError},{"lastOpenError",gap.lastOpenError}});
        counters.array().push_back(
            Object{{"interfaceId", int(i.interfaceId)},
                   {"packets", double(i.packets)},
                   {"matchedPackets", double(matched_by_interface.at(i.interfaceId))},
                   {"received", double(i.received)},
                   {"dropped", double(i.dropped)},
                   {"interfaceDropped", double(i.interfaceDropped)},
                   {"tailPackets", double(i.tailPackets)},
                   {"stopTailComplete", i.stopTailComplete},
                   {"stopReason", i.stopReason},
                   {"error", i.error},{"statisticsError",i.statisticsError},{"gaps",std::move(gaps)}});
      }
      status["driverCounters"] = std::move(counters);
      status["mapDecoder"] = decoder ? decoder->diagnostics() : Json(Object{{"backend", "none"}});
      status["mapDecoder"]["counts"] =
          Object{{"packets", double(saved)},
                 {"candidates", double(candidates)},
                 {"unresolvedDirection", double(unknown_direction)},
                 {"mapMessages", decoder ? double(decoder->maps.load()) : 0.}};
      if (!decoder) {
        status["mapDecoder"]["state"] = "local_recording";
        status["mapDecoder"]["liveDecoding"] = false;
      }
      status["networkCapture"] = Object{{"matchedDatagrams", double(savedDatagrams)},
                                        {"candidates", double(framed_candidates)},
                                        {"routeChanged", route_changed},
                                        {"uncoveredInterfaces", strings(uncovered)},
                                        {"unopenedInterfaces", unopened}};
      if (!missed_routes.empty()) {
        Json::Array history;
        for (const auto &[_, info] : missed_routes) history.push_back(info);
        status["networkCapture"]["missedRoutes"] = std::move(history);
      }
      if (savedDatagrams)
        status["networkCapture"]["secondsSinceMatch"] = std::max(0., seconds() - last_match);
      if (!route_check_error.empty())
        status["networkCapture"]["routeCheckError"] = route_check_error;
      status["packetFilter"] = Object{{"savedPackets", double(saved)},
                                      {"savedUdpPackets", double(saved)},
                                      {"savedDatagrams", double(savedDatagrams)},
                                      {"observedPackets", double(input)}};
      Json segments = Json::Array{};
      uint64_t file_bytes = 0;
      for (const auto &seg : writer.segments()) {
        file_bytes += seg.bytes;
        segments.array().push_back(
            Object{{"file", seg.path.filename().u8string()},
                   {"bytes", double(seg.bytes)},
                   {"packets", double(seg.packets)},
                   {"running", !seg.sealed}});
      }
      status["captureBytes"] = double(file_bytes);
      status["captures"] = std::move(segments);
      status["gamePresent"] = bindings.game_present;
      status["ownership"] =
          Object{{"targetSockets", int(bindings.target_sockets)},
                 {"gameUdpSockets", int(bindings.game_udp_sockets)},
                 {"localPeers", bindings.evidence["localPeers"]}};
    };
    unsigned event_sequence = 0;
    auto write_event = [&](const std::string &kind, Json row = Object{}) {
      const auto epoch = wall_time();
      // Local replay clock. Keep this off the packet and decoder paths.
      if (kind == "clock_anchor") {
        LARGE_INTEGER counter{}, frequency{};
        if (QueryPerformanceCounter(&counter) && QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0) {
          row["qpcTicks"] = double(counter.QuadPart);
          row["qpcFrequency"] = double(frequency.QuadPart);
        }
      }
      row["kind"] = kind;
      row["eventSequence"] = double(++event_sequence);
      row["utc"] = utc_time(epoch);
      row["epochNs"] = epoch * 1e9;
      row["monotonicNs"] = std::chrono::duration<double, std::nano>(
                               Clock::now().time_since_epoch())
                               .count();
      append_line(opt.directory / L"events.jsonl", row);
    };
    auto publish_outcomes = [&] {
      if (!decoder) return;
      for (const auto &outcome : decoder->take_outcomes()) {
        status["outcome"] = outcome;
        append_line(opt.directory / L"settlements.jsonl", outcome);
        write_event("expedition_settled", outcome);
        if (reason.empty() && stop_on_victory) {
          reason = "settlement";
          decoder->end_input_at(saved);
          decode = false;
        }
      }
    };
    write_event("capture_supervisor_started");
    write_event("clock_anchor");
    LobbyTcpLog lobby;
    GameStart game_start;
    double last_anchor = seconds(), last_epoch = wall_time();
    while (reason.empty()) {
      if (fs::exists(opt.stop_file) || fs::exists(opt.directory / L"STOP"))
        reason = "stop_requested";
      if (deadline && seconds() >= deadline)
        reason = "duration_limit";
      if (reason.empty() && opt.mode == "map" && decoder->initialized)
        reason = "map_initialized";
      feed(inbox.take(reason.empty()));
      consume(processor.drain(seconds()));
      flush_batch();
      if (inbox.failed()) {
        reason = "capture_error";
        status["error"] = "采集输入缓冲已满, 已停止录制并保留已接收的分片";
        break;
      }
      if (seconds() >= refresh) {
        publish_outcomes();
        auto stats = driver.snapshot();
        for (const auto &i : stats.interfaces)
          if (!i.error.empty())
            status["error"] = i.error;
        if (!stats.running || status.contains("error")) {
          if (!status.contains("error"))
            status["error"] = "Npcap 网卡读取已终止";
          reason = "capture_error";
          break;
        }
        const double elapsed = seconds(), epoch = wall_time();
        if (elapsed - last_anchor >= 10) {
          if (saved)
            write_event("clock_anchor");
          const double deviation =
              (epoch - last_epoch) - (elapsed - last_anchor);
          if (std::abs(deviation) > .1)
            write_event("clock_discontinuity",
                        Object{{"deviationNs", deviation * 1e9}});
          last_anchor = elapsed;
          last_epoch = epoch;
        }
        const bool observe_tcp = opt.lobby_tcp && reason.empty();
        bindings = game_sockets(observe_tcp);
        if (observe_tcp) lobby.sample(opt.directory, bindings);
        processor.observe_sockets(bindings.udp, seconds());
        if (route_query.valid() && route_query.wait_for(0s) == std::future_status::ready) {
          auto previous = uncovered;
          bool was_changed = route_changed;
          try {
            auto current = route_query.get();
            bool covered = false;
            uncovered.clear();
            for (const auto &i : current) {
              if (i.loopback) continue;
              if (std::find(names.begin(), names.end(), i.name) != names.end())
                covered = true;
              else {
                uncovered.push_back(i.name);
                // Keep the reason even after a transient route disappears.
                if (!missed_routes.count(i.name)) missed_routes.emplace(i.name, describe_candidate(i));
              }
            }
            std::sort(uncovered.begin(), uncovered.end());
            // A candidate already reported as unavailable at startup is not a route change.
            route_changed = !covered || std::any_of(uncovered.begin(), uncovered.end(),
                [&](const auto &name) { return std::find(requested.begin(), requested.end(), name) == requested.end(); });
            route_check_error.clear();
          } catch (const NoConnectedInterface &) {
            uncovered.clear();
            route_changed = true;
            route_check_error.clear();
          } catch (const std::runtime_error &e) {
            route_check_error = e.what();
          }
          if (was_changed != route_changed || (route_changed && previous != uncovered))
            write_event("capture_route_changed",
                        Object{{"routeChanged", route_changed}, {"uncoveredInterfaces", strings(uncovered)}});
        }
        if (reason.empty() && !route_query.valid() && elapsed >= next_route_check && bindings.game_present) {
          // Enumeration can block. Use a separate control instance so the recorder keeps draining packets.
          try {
            route_query = std::async(std::launch::async,
                [local = bindings.route_addresses, remote = bindings.remote_addresses] {
                  return NpcapDriver{}.selectInterfaces(local, remote);
                });
          } catch (const std::system_error &e) {
            route_check_error = e.what();
          }
          next_route_check = elapsed + (savedDatagrams && elapsed - last_match < 5 ? 15 : 5);
        }
        auto evidence = bindings.evidence;
        evidence["localAddresses"] = strings(addresses);
        auto key = evidence.dump();
        if (saved &&
            (key != previous_sockets || seconds() - last_sockets >= 2)) {
          previous_sockets = key;
          last_sockets = seconds();
          evidence["epoch"] = wall_time();
          evidence["utc"] = utc_time(evidence["epoch"].number());
          game_start.add(evidence, evidence["epoch"].number(), opt.test_steam_log);
          append_line(opt.directory / L"sockets.jsonl", evidence);
        }
        directions.flush();
        resolutions.flush();
        publish_status(stats);
        report(saved ? "capture_open" : "waiting_for_udp");
        refresh = seconds() + .25;
      }
    }
    driver.stop();
    feed(inbox.take(false));
    consume(processor.drain(seconds(), true));
    flush_batch();
    writer.close();
    const auto final_stats = driver.snapshot();
    if (inbox.failed()) {
      reason = "capture_error";
      status["error"] = "录制缓冲已满, 本次录制缺少部分数据";
    }
    for (const auto &i : final_stats.interfaces) {
      if (!i.gaps.empty())
        status["coverageWarnings"].array().push_back(
            "网卡 " + std::to_string(i.interfaceId) + " 读取曾中断, 起止时间见 driverCounters");
      if (!i.stopReason.empty() && !i.stopTailComplete)
        status["coverageWarnings"].array().push_back(
            "网卡 " + std::to_string(i.interfaceId) +
            " 的尾包未能全部读出: " + i.stopReason);
      if (i.dropped || i.interfaceDropped)
        status["coverageWarnings"].array().push_back(
            "网卡 " + std::to_string(i.interfaceId) +
            " 报告有丢包, 详见 driverCounters");
    }
    if (decoder) decoder->end_input();
    publish_status(final_stats);
    auto parts = writer.segments();
    Json archive;
    if (!parts.empty()) {
      try {
        archive = compress_recording(parts, archive_name);
      } catch (const std::exception &e) {
        status["coverageWarnings"].array().push_back(e.what());
      }
    }
    if (decoder) decoder->finish();
    publish_outcomes();
    publish_status(final_stats);
    // An exact journal length lets a later recording reject an unrelated map.
    if (decoder) {
      const auto identity = decoder->settlements.map_identity();
      std::error_code ec;
      const auto bytes = fs::file_size(opt.directory / L"decoded-maps.jsonl", ec);
      if (!identity.empty() && !ec) {
        status["mapDecoder"]["lastMapIdentity"] = identity;
        status["mapDecoder"]["journalBytes"] = double(bytes);
      }
    }
    status["captureArchives"] = Json::Array{};
    if (archive.is_object()) {
      status["captureArchive"] = archive;
      status["captureArchives"].array().push_back(archive);
      status["captureBytes"] = archive["originalBytes"];
      status["captures"] = Json::Array{Object{{"file", fs::u8path(archive_name).stem().u8string()},
                                              {"bytes", archive["originalBytes"]}, {"packets", double(saved)},
                                              {"running", false}, {"sourceSegments", double(parts.size())}}};
    }
    status["reason"] = reason;
    write_event("clock_anchor");
    write_event("capture_supervisor_stopped", Object{{"reason", reason}});
    report("stopped");
    if (archive.is_object()) {
      bool cleanup_failed = false;
      for (const auto &seg : parts) {
        std::error_code ec;
        fs::remove(seg.path, ec);
        if (ec) {
          cleanup_failed = true;
          status["coverageWarnings"].array().push_back("压缩包已校验, 原分片仍保留: " + seg.path.filename().u8string());
        }
      }
      if (cleanup_failed) report("stopped");
    }
    return reason == "capture_error" ? 1 : 0;
  } catch (const std::exception &error) {
    status["reason"] = "capture_error";
    status["error"] = error.what();
    report("stopped");
    throw;
  }
}
} // namespace omnitreign::capture
