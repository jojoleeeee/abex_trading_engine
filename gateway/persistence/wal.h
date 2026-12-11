#pragma once

#include "common/logging/log.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/models/order.h"

#include <glaze/glaze.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace abex::persistence {

/// Write-Ahead Log (WAL) durability mode (DESIGN_API.md Section 9.1).
enum class WalMode : std::uint8_t {
  /// Zero-blocking hot-path emit into POSIX SHM SPSC ring consumed out-of-process
  /// by `abex_logd` (survives `abex_gw` `kill -9` with ~20-50ns write latency).
  SHM_ASYNC = 0,

  /// Synchronous single-line JSONL append directly to disk followed by `::fsync(fd)`
  /// on every record (survives whole-machine power loss; used for durability tests
  /// or standalone operation without `abex_logd`).
  SYNC_FSYNC = 1,
};

[[nodiscard]] constexpr std::string_view to_string(WalMode mode) noexcept {
  switch (mode) {
    case WalMode::SHM_ASYNC:
      return "SHM_ASYNC";
    case WalMode::SYNC_FSYNC:
      return "SYNC_FSYNC";
  }
  return "UNKNOWN";
}

/// Logical WAL record categories persisted by `abex_gw`.
enum class WalRecordType : std::uint8_t {
  /// New order intent persisted BEFORE routing to an Order Entry process.
  ORDER_CREATED = 0,

  /// Normalized lifecycle/fill/cancel/reject event applied by OMS.
  ORDER_EVENT = 1,

  /// Startup/periodic exchange reconciliation checkpoint marker.
  RECONCILE_MARK = 2,
};

[[nodiscard]] constexpr std::string_view to_string(WalRecordType type) noexcept {
  switch (type) {
    case WalRecordType::ORDER_CREATED:
      return "ORDER_CREATED";
    case WalRecordType::ORDER_EVENT:
      return "ORDER_EVENT";
    case WalRecordType::RECONCILE_MARK:
      return "RECONCILE_MARK";
  }
  return "UNKNOWN";
}

[[nodiscard]] constexpr std::optional<WalRecordType> parse_wal_record_type(
    std::string_view s) noexcept {
  if (s == "ORDER_CREATED") return WalRecordType::ORDER_CREATED;
  if (s == "ORDER_EVENT") return WalRecordType::ORDER_EVENT;
  if (s == "RECONCILE_MARK") return WalRecordType::RECONCILE_MARK;
  return std::nullopt;
}

/// Payload for `WalRecordType::ORDER_CREATED`.
/// Declared in named namespace `abex::persistence` for glaze reflection.
struct WalOrderCreatedPayload {
  SendOrderCmd cmd;
  std::string fingerprint;
  std::int64_t created_at_ms{0};
};

/// Payload for `WalRecordType::ORDER_EVENT`.
/// Declared in named namespace `abex::persistence` for glaze reflection.
struct WalOrderEventPayload {
  NormalizedEvent event;
};

/// Payload for `WalRecordType::RECONCILE_MARK`.
/// Declared in named namespace `abex::persistence` for glaze reflection.
struct WalReconcileMarkPayload {
  Venue venue{Venue::BINANCE};
  std::int64_t ts_ms{0};
  std::uint64_t open_order_count{0};
  std::string note;
};

/// Canonical single-line JSONL envelope persisted to the WAL.
///
/// Invariants:
/// - `wal_seq` is strictly monotonically increasing (`1, 2, 3, ...`) within a
///   WAL lineage, continuing across `SYNC_FSYNC` reopens after the highest
///   existing `wal_seq`.
/// - `record_type` matches one of `to_string(WalRecordType::*)`.
/// - `payload_json` holds serialized JSON for the corresponding payload struct.
struct WalEntry {
  std::uint64_t wal_seq{0};
  std::int64_t ts_ms{0};
  std::string record_type;
  std::string payload_json;
};

/// Configuration for opening a `WalWriter`.
///
/// Lifetime & Ownership:
/// - In `WalMode::SHM_ASYNC`, `shm_producer` is non-owning and MUST remain open
///   and valid for the entire open lifetime of `WalWriter`.
struct WalConfig {
  WalMode mode{WalMode::SYNC_FSYNC};
  std::filesystem::path wal_path;
  abex::logging::ShmLogProducer* shm_producer{nullptr};
  std::size_t ring_index{0};
  std::string shm_module{"wal"};
  std::uint64_t initial_seq{0};
};

/// Decodes `entry.payload_json` into `WalOrderCreatedPayload`.
/// Returns `false` and populates `err` if `record_type` does not match or JSON
/// deserialization fails.
[[nodiscard]] bool decode_order_created_payload(const WalEntry& entry,
                                                WalOrderCreatedPayload& out,
                                                std::string* err = nullptr);

/// Decodes `entry.payload_json` into `WalOrderEventPayload`.
[[nodiscard]] bool decode_order_event_payload(const WalEntry& entry,
                                              WalOrderEventPayload& out,
                                              std::string* err = nullptr);

/// Decodes `entry.payload_json` into `WalReconcileMarkPayload`.
[[nodiscard]] bool decode_reconcile_mark_payload(const WalEntry& entry,
                                                 WalReconcileMarkPayload& out,
                                                 std::string* err = nullptr);

/// Single-writer Gateway Write-Ahead Log writer supporting `SHM_ASYNC` and
/// `SYNC_FSYNC` durability backends.
///
/// Contracts & Invariants:
/// - Single-writer ownership (`abex_gw` Core thread); NOT thread-safe without
///   external synchronization.
/// - In `WalMode::SYNC_FSYNC`:
///   - Opening an existing non-empty WAL scans valid entries (repairing any
///     trailing torn line) and initializes `last_seq()` to the highest existing
///     `wal_seq` so sequence numbers continue monotonically across restarts.
///   - Fails fast on `open()` if the existing WAL contains mid-file corruption.
///   - Every `append_*` writes one complete JSON line terminated by `'\n'` and
///     calls POSIX `::fsync(fd)` before returning `true`.
/// - In `WalMode::SHM_ASYNC`:
///   - Every `append_*` serializes `WalEntry` JSON and emits it via
///     `ShmLogProducer::emit_wal(ring_index, shm_module, json)` with zero disk
///     syscalls.
/// - Failed `append_*` calls never advance `last_seq()`.
class WalWriter {
 public:
  WalWriter() noexcept = default;
  WalWriter(const WalWriter&) = delete;
  WalWriter& operator=(const WalWriter&) = delete;
  WalWriter(WalWriter&& other) noexcept;
  WalWriter& operator=(WalWriter&& other) noexcept;
  ~WalWriter();

  /// Opens the WAL using `cfg`. Closes any previously open handle first.
  [[nodiscard]] bool open(const WalConfig& cfg, std::string* err = nullptr);

  /// Convenience helper opening in `WalMode::SYNC_FSYNC` mode.
  [[nodiscard]] bool open_sync(const std::filesystem::path& wal_path,
                               std::string* err = nullptr);

  /// Convenience helper opening in `WalMode::SHM_ASYNC` mode.
  [[nodiscard]] bool open_shm(abex::logging::ShmLogProducer* shm_producer,
                              std::size_t ring_index = 0,
                              std::string_view shm_module = "wal",
                              std::uint64_t initial_seq = 0,
                              std::string* err = nullptr);

  /// Appends an `ORDER_CREATED` WAL record and advances `last_seq()` on success.
  [[nodiscard]] bool append_order_created(const SendOrderCmd& cmd,
                                          std::string_view fingerprint,
                                          std::int64_t created_at_ms,
                                          std::string* err = nullptr);

  /// Overload accepting a pre-populated `WalOrderCreatedPayload`.
  [[nodiscard]] bool append_order_created(const WalOrderCreatedPayload& payload,
                                          std::string* err = nullptr);

  /// Appends an `ORDER_EVENT` WAL record using `event.recv_ts_ms` (or current
  /// `realtime_ms()` if zero) as the WAL entry timestamp.
  [[nodiscard]] bool append_order_event(const NormalizedEvent& event,
                                        std::string* err = nullptr);

  /// Appends an `ORDER_EVENT` WAL record with an explicit `ts_ms` timestamp.
  [[nodiscard]] bool append_order_event(const NormalizedEvent& event,
                                        std::int64_t ts_ms,
                                        std::string* err = nullptr);

  /// Overload accepting a pre-populated `WalOrderEventPayload`.
  [[nodiscard]] bool append_order_event(const WalOrderEventPayload& payload,
                                        std::int64_t ts_ms = 0,
                                        std::string* err = nullptr);

  /// Appends a `RECONCILE_MARK` WAL record.
  [[nodiscard]] bool append_reconcile_mark(Venue venue,
                                           std::int64_t ts_ms,
                                           std::uint64_t open_order_count,
                                           std::string_view note = {},
                                           std::string* err = nullptr);

  /// Overload accepting a pre-populated `WalReconcileMarkPayload`.
  [[nodiscard]] bool append_reconcile_mark(const WalReconcileMarkPayload& payload,
                                           std::string* err = nullptr);

  /// Flushes pending OS buffers to disk (`::fsync`) in `SYNC_FSYNC` mode.
  /// No-op returning `true` in `SHM_ASYNC` mode.
  [[nodiscard]] bool flush(std::string* err = nullptr);

  /// Flushes and closes the WAL handle (`SYNC_FSYNC`) or detaches (`SHM_ASYNC`).
  void close() noexcept;

  [[nodiscard]] bool is_open() const noexcept { return open_; }
  [[nodiscard]] WalMode mode() const noexcept { return mode_; }
  [[nodiscard]] std::uint64_t last_seq() const noexcept { return last_seq_; }
  [[nodiscard]] const std::filesystem::path& wal_path() const noexcept {
    return wal_path_;
  }

 private:
  template <typename PayloadT>
  bool append_record(WalRecordType type,
                     std::int64_t ts_ms,
                     const PayloadT& payload,
                     std::string* err);

  bool write_line_sync(std::string_view line_with_nl, std::string* err);

  bool open_{false};
  WalMode mode_{WalMode::SYNC_FSYNC};
  std::filesystem::path wal_path_;
  int fd_{-1};

  abex::logging::ShmLogProducer* shm_producer_{nullptr};
  std::size_t ring_index_{0};
  std::string shm_module_{"wal"};

  std::uint64_t last_seq_{0};
  std::string payload_buf_;
  std::string line_buf_;
};

/// Summary metrics and diagnostics returned by `replay_wal()`.
struct WalReplayStats {
  std::size_t entries_replayed{0};
  bool truncated_trailing_torn_line{false};
  std::uint64_t max_wal_seq{0};
  std::string warning;
};

/// Replay behavior options.
struct WalReplayOptions {
  /// When `true` and the very last non-empty line is torn/incomplete JSON,
  /// truncates the WAL file back to the end of the last valid `\n` boundary
  /// (or `0` if the first non-empty line was torn).
  bool truncate_torn_tail{true};
};

using WalReplayCallback = std::function<void(const WalEntry&)>;

/// Replays a JSONL WAL file from disk (DESIGN_API.md Section 9.3).
///
/// Contracts & Edge Cases:
/// - Missing file: returns `true` with `entries_replayed == 0` (clean startup).
/// - Empty / whitespace-only file: returns `true` with `entries_replayed == 0`.
/// - Line endings: handles both `\n` and `\r\n`.
/// - Format support: accepts clean `WalEntry` JSON lines as well as `logd`
///   wrapped JSON envelopes (unwrapping inner `WalEntry` from `body`, `payload`,
///   `wal_entry`, `entry`, `record`, or `wal` fields).
/// - Hard-crash torn-line recovery: if the very last non-empty line is
///   incomplete or invalid JSON, safely ignores it, truncates the file back to
///   the last valid `\n` boundary when `options.truncate_torn_tail` is `true`,
///   sets `stats->truncated_trailing_torn_line = true`, populates
///   `stats->warning`, and returns `true`.
/// - Mid-file corruption: if ANY non-final (mid-file) non-empty line is
///   corrupt JSON or fails `WalEntry` validation, fails fast without modifying
///   the file, populates `err`, and returns `false`.
[[nodiscard]] bool replay_wal(const std::filesystem::path& wal_path,
                              const WalReplayCallback& cb,
                              WalReplayStats* stats = nullptr,
                              std::string* err = nullptr,
                              WalReplayOptions options = {});

}  // namespace abex::persistence

template <>
struct glz::meta<abex::persistence::WalMode> {
  static constexpr std::string_view name = "abex::persistence::WalMode";
  using enum abex::persistence::WalMode;
  static constexpr auto value =
      enumerate("SHM_ASYNC", SHM_ASYNC, "SYNC_FSYNC", SYNC_FSYNC);
};

template <>
struct glz::meta<abex::persistence::WalRecordType> {
  static constexpr std::string_view name = "abex::persistence::WalRecordType";
  using enum abex::persistence::WalRecordType;
  static constexpr auto value = enumerate("ORDER_CREATED", ORDER_CREATED,
                                          "ORDER_EVENT", ORDER_EVENT,
                                          "RECONCILE_MARK", RECONCILE_MARK);
};
