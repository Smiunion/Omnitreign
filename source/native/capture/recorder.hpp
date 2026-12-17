#pragma once
#include "driver.hpp"
#include "session_io.hpp"
namespace omnitreign::capture {
struct RecordOptions {
  fs::path directory, stop_file;
  std::string mode = "rewards";
  fs::path test_decoder_executable;
  bool stop_after_settlement = false;
  bool lobby_tcp = false;
  // Offline driver checks supply synthetic save records without reading the player's save.
  std::function<Json(double)> test_results;
  uint64_t segment_byte_limit = 64ull * 1024 * 1024;
};
Json probe_driver();
int record(const RecordOptions &options);
} // namespace omnitreign::capture
