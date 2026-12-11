#pragma once

#include "common/logging/log_consumer.h"
#include "common/logging/log_layout.h"
#include "core/app_role.h"
#include "logd/local_file_sink.h"
#include "logd/remote_wal_sink.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

namespace abex::logd {

/// Runtime configuration for `LogdRunner` and `abex_logd` CLI.
struct LogdOptions {
  /// POSIX `shm_open` segment name (mutually exclusive with `file_segment_path`).
  std::string shm_name;

  /// File-backed `MAP_SHARED` SHM segment path (mutually exclusive with `shm_name`).
  std::filesystem::path file_segment_path;

  /// Path to the append-only JSONL WAL file.
  std::filesystem::path wal_file = "data/gateway_wal.jsonl";

  /// Path to the rotating operational `spdlog` log file.
  std::filesystem::path log_file = "logs/abex_logd.log";

  /// Mirror operational logs (`TRACE`..`ERROR`) to stdout as well as `log_file`.
  bool log_to_stdout = false;

  /// Rotating operational log file cap and archive count.
  std::size_t log_max_file_bytes = 16u * 1024u * 1024u;
  std::size_t log_max_files = 5;

  /// Minimum operational log level passed to `spdlog`.
  abex::logging::LogLevel min_log_level = abex::logging::LogLevel::TRACE;

  /// Call `fsync` on WAL file when `flush()` is executed.
  bool fsync_wal_on_flush = false;

  /// Idle sleep interval in milliseconds when `ShmLogConsumer` drains 0 records.
  std::uint32_t poll_ms = 5;

  /// Maximum records drained per `poll_batch()` call.
  std::size_t max_records_per_batch = 1024;

  /// When true, `run()` waits for the SHM/file segment to appear if not yet created.
  bool wait_for_segment = true;

  /// Optional non-owning transport for `RemoteWalSink` WAL mirroring.
  ISinkTransport* remote_transport = nullptr;
  RemoteWalSinkOptions remote_options{};
};

/// Parses `abex_logd` CLI flags into `LogdOptions`.
///
/// Supported flags:
/// - `--shm-name <name>`
/// - `--file-seg <path>`
/// - `--wal-file <path>`
/// - `--log-file <path>`
/// - `--poll-ms <uint>`
/// - `--stdout`
/// - `--fsync-wal`
/// - `--no-wait`
/// - `--help` / `-h` (sets `help_requested = true` and returns `true`)
///
/// Validation:
/// - `--shm-name` and `--file-seg` are mutually exclusive.
/// - If neither is specified, defaults `opts.shm_name` to `"/abex_log"`.
[[nodiscard]] bool parse_logd_args(int argc,
                                   char** argv,
                                   LogdOptions& opts,
                                   bool& help_requested,
                                   std::string* err = nullptr);

/// Orchestrates `ShmLogConsumer` -> fan-out to `LocalFileSink` + `RemoteWalSink`.
///
/// Lifecycle & Shutdown Invariants:
/// - `init_sinks()` opens `LocalFileSink` and initializes `RemoteWalSink`.
/// - `attach_consumer()` attaches `ShmLogConsumer` to the configured SHM or
///   file-backed segment.
/// - `init()` performs both `init_sinks()` and `attach_consumer()`.
/// - `poll_once()` drains up to `max_records_per_batch` records across all
///   attached SHM rings, fans out each record to `LocalFileSink` (and WAL records
///   to `RemoteWalSink`), flushes `LocalFileSink` on non-empty batches, and
///   drives `RemoteWalSink::poll_send()`.
/// - `drain_all()` drains all currently committed SHM records until empty and
///   flushes `LocalFileSink`.
/// - `run()` polls until `stop_flag` is signaled, then calls `drain_all()` and
///   flushes sinks before returning.
///
/// Thread-safety:
/// - Driven from a single runner thread; `RemoteWalSink` is decoupled and never
///   blocks `LocalFileSink` or SHM draining.
class LogdRunner {
 public:
  explicit LogdRunner(LogdOptions opts);
  LogdRunner(const LogdRunner&) = delete;
  LogdRunner& operator=(const LogdRunner&) = delete;
  ~LogdRunner();

  /// Opens `LocalFileSink` and initializes `RemoteWalSink` (without yet
  /// requiring the SHM segment to exist).
  [[nodiscard]] bool init_sinks(std::string* err = nullptr);

  /// Attaches `ShmLogConsumer` to the configured SHM or file-backed segment.
  [[nodiscard]] bool attach_consumer(std::string* err = nullptr);

  /// Convenience lifecycle helper calling `init_sinks()` + `attach_consumer()`.
  [[nodiscard]] bool init(std::string* err = nullptr);

  /// Performs one non-blocking poll-and-fanout cycle.
  std::size_t poll_once();

  /// Drains all committed records currently in SHM until every ring is empty.
  std::size_t drain_all();

  /// Runs the consumer loop until `stop_flag` becomes `true` (or immediately
  /// fails if `!opts_.wait_for_segment` and segment cannot be attached).
  /// Performs a final `drain_all()` and `flush()` prior to return.
  [[nodiscard]] bool run(std::atomic<bool>* stop_flag,
                         std::string* err = nullptr);

  /// Flushes sinks and detaches SHM consumer cleanly.
  void shutdown() noexcept;

  [[nodiscard]] bool sinks_initialized() const noexcept {
    return local_sink_.is_open();
  }
  [[nodiscard]] bool consumer_attached() const noexcept {
    return consumer_.is_attached();
  }

  [[nodiscard]] LocalFileSink& local_sink() noexcept { return local_sink_; }
  [[nodiscard]] const LocalFileSink& local_sink() const noexcept {
    return local_sink_;
  }
  [[nodiscard]] RemoteWalSink& remote_sink() noexcept { return remote_sink_; }
  [[nodiscard]] const RemoteWalSink& remote_sink() const noexcept {
    return remote_sink_;
  }
  [[nodiscard]] const abex::logging::ShmLogConsumer& consumer() const noexcept {
    return consumer_;
  }

  [[nodiscard]] std::uint64_t total_records_processed() const noexcept {
    return log_records_processed_ + wal_records_processed_;
  }
  [[nodiscard]] std::uint64_t log_records_processed() const noexcept {
    return log_records_processed_;
  }
  [[nodiscard]] std::uint64_t wal_records_processed() const noexcept {
    return wal_records_processed_;
  }

 private:
  LogdOptions opts_;
  abex::logging::ShmLogConsumer consumer_;
  LocalFileSink local_sink_;
  RemoteWalSink remote_sink_;
  std::uint64_t log_records_processed_{0};
  std::uint64_t wal_records_processed_{0};
};

}  // namespace abex::logd
