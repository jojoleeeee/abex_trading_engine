#pragma once

#include "common/logging/log_consumer.h"
#include "common/logging/log_layout.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace spdlog {
class logger;
}  // namespace spdlog

namespace abex::logd {

/// Single persisted WAL record written as one JSON line in `gateway_wal.jsonl`
/// and mirrored verbatim inside SoupBinTCP `SequencedData` frames.
///
/// Glaze reflection requirement:
/// - Declared in named namespace `abex::logd` with external linkage.
///
/// Invariants:
/// - `wal_seq >= 1` and strictly increases by +1 per persisted WAL record.
/// - `crc32` is the IEEE 802.3 CRC32 computed by `compute_wal_crc32(...)`
///   over `(wal_seq, ts_ns, module, record)`.
struct WalEntry {
  std::uint64_t wal_seq = 0;
  std::uint32_t crc32 = 0;
  std::uint64_t ts_ns = 0;
  std::string module;
  std::string record;
};

/// Updates a running IEEE 802.3 CRC32 checksum (polynomial 0xEDB88320).
/// Pass `0u` as initial `crc` for a new stream; final XOR is applied internally
/// at each step so `crc32_ieee_update(0, a)` followed by
/// `crc32_ieee_update(prev, b)` equals `crc32_ieee(a || b)`.
[[nodiscard]] std::uint32_t crc32_ieee_update(
    std::uint32_t crc,
    std::span<const std::byte> data) noexcept;

/// Computes standard IEEE 802.3 CRC32 over `data`.
[[nodiscard]] std::uint32_t crc32_ieee(
    std::span<const std::byte> data) noexcept;

/// Computes standard IEEE 802.3 CRC32 over `data`.
[[nodiscard]] std::uint32_t crc32_ieee(std::string_view data) noexcept;

/// Computes the canonical IEEE 802.3 CRC32 checksum covering all payload fields
/// of a `WalEntry` (`wal_seq`, `ts_ns`, length-prefixed `module`, and
/// length-prefixed `record`).
[[nodiscard]] std::uint32_t compute_wal_crc32(
    std::uint64_t wal_seq,
    std::uint64_t ts_ns,
    std::string_view module,
    std::string_view record) noexcept;

/// Returns `true` iff `entry.wal_seq >= 1` and `entry.crc32` matches
/// `compute_wal_crc32(entry.wal_seq, entry.ts_ns, entry.module, entry.record)`.
[[nodiscard]] bool verify_wal_crc32(const WalEntry& entry) noexcept;

/// Configuration for `LocalFileSink`.
struct LocalFileSinkOptions {
  /// Rotating operational log file path for `TRACE`..`ERROR` records.
  /// If empty and `log_to_stdout == false`, operational logs are discarded.
  std::filesystem::path log_file = "logs/abex_logd.log";

  /// Append-only JSONL WAL file path for `LogLevel::WAL` records. Must be non-empty.
  std::filesystem::path wal_file = "data/gateway_wal.jsonl";

  /// Also mirror operational logs (`TRACE`..`ERROR`) to stdout.
  bool log_to_stdout = false;

  /// Maximum size in bytes before rotating `log_file`.
  std::size_t log_max_file_bytes = 16u * 1024u * 1024u;

  /// Number of rotated operational log files to retain.
  std::size_t log_max_files = 5;

  /// Minimum operational log severity forwarded to `spdlog`.
  abex::logging::LogLevel min_log_level = abex::logging::LogLevel::TRACE;

  /// When true, `flush()` issues `fsync` on the WAL file descriptor.
  bool fsync_wal_on_flush = false;
};

/// Local persistence sink for `abex_logd` (Sink 1).
///
/// Responsibilities & Contracts:
/// - Routes `LogLevel::TRACE`..`LogLevel::ERROR` records through `spdlog` into
///   a rotating file sink (and optional stdout sink). `abex_logd` / `abex_logd_lib`
///   is the sole component in the codebase linking `spdlog`.
/// - Routes `LogLevel::WAL` records into an append-only JSONL file (`wal_file`),
///   assigning strictly monotonic `wal_seq` (`1, 2, ...`) and IEEE 802.3 `crc32`.
/// - On `open()` of an existing WAL file:
///   - Scans committed lines to resume `next_wal_seq_` at `last_valid_seq + 1`.
///   - Safely truncates a single incomplete trailing JSON line (no trailing `\n`)
///     left by a hard process crash.
///   - Fails fast on mid-file corruption or CRC32 mismatch.
/// - `read_from_seq(next_seq, ...)` sequentially reads and CRC-verifies WAL
///   entries with `wal_seq >= next_seq` for `RemoteWalSink` catch-up or recovery.
///
/// Thread-safety & Lifetime:
/// - Thread-safe across `consume()`, `flush()`, and `read_from_seq()` via
///   an internal mutex guarding WAL file state. `read_from_seq()` reads a
///   snapshot/chunk under the lock and invokes user callbacks outside the lock
///   so slow remote callbacks never block `LocalFileSink` appends.
class LocalFileSink {
 public:
  LocalFileSink() = default;
  LocalFileSink(const LocalFileSink&) = delete;
  LocalFileSink& operator=(const LocalFileSink&) = delete;
  ~LocalFileSink();

  /// Opens the `spdlog` operational sinks and the append-only WAL file.
  /// Creates parent directories automatically if missing.
  [[nodiscard]] bool open(const LocalFileSinkOptions& opts,
                          std::string* err = nullptr);

  /// Flushes all sinks and closes file descriptors cleanly.
  void close() noexcept;

  [[nodiscard]] bool is_open() const noexcept;

  /// Consumes one decoded SHM record (`LogLevel::TRACE`..`ERROR` -> `spdlog`;
  /// `LogLevel::WAL` -> WAL JSONL file).
  /// When `rec.level == LogLevel::WAL` and `out_wal_entry != nullptr`, populates
  /// `*out_wal_entry` with the assigned `wal_seq` and `crc32`.
  [[nodiscard]] bool consume(const abex::logging::LogRecordView& rec,
                             WalEntry* out_wal_entry = nullptr,
                             std::string* err = nullptr);

  /// Flushes operational `spdlog` sinks and optionally `fsync`s the WAL file.
  void flush();

  /// Sequentially reads and CRC-verifies WAL entries with `wal_seq >= next_seq`,
  /// invoking `cb(entry)` for each entry until EOF or `cb` returns `false`.
  /// If `next_seq == 0`, treated as `1`.
  /// Fails on mid-file JSON/CRC corruption; tolerates a trailing incomplete line.
  [[nodiscard]] bool read_from_seq(
      std::uint64_t next_seq,
      const std::function<bool(const WalEntry&)>& cb,
      std::string* err = nullptr) const;

  /// Convenience overload collecting up to `max_entries` into `out`.
  [[nodiscard]] bool read_from_seq(
      std::uint64_t next_seq,
      std::vector<WalEntry>& out,
      std::size_t max_entries = std::numeric_limits<std::size_t>::max(),
      std::string* err = nullptr) const;

  [[nodiscard]] std::uint64_t last_wal_seq() const noexcept;
  [[nodiscard]] std::uint64_t wal_records_written() const noexcept;
  [[nodiscard]] std::uint64_t log_records_written() const noexcept;
  [[nodiscard]] const std::filesystem::path& wal_file_path() const noexcept {
    return opts_.wal_file;
  }
  [[nodiscard]] const std::filesystem::path& log_file_path() const noexcept {
    return opts_.log_file;
  }

 private:
  bool scan_and_recover_existing_wal(std::string* err);
  bool append_wal_record(const abex::logging::LogRecordView& rec,
                         WalEntry* out_wal_entry,
                         std::string* err);
  void emit_operational_log(const abex::logging::LogRecordView& rec);

  LocalFileSinkOptions opts_{};
  mutable std::mutex wal_mutex_;
  int wal_fd_{-1};
  std::uint64_t last_wal_seq_{0};
  std::uint64_t wal_records_written_{0};
  std::uint64_t log_records_written_{0};
  std::shared_ptr<spdlog::logger> logger_;
};

}  // namespace abex::logd
