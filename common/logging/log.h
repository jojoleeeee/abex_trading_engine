#pragma once

#include "common/buffer/spsc_ring.h"
#include "common/logging/log_layout.h"
#include "common/shm/shm_layout.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>

namespace abex::logging {

/// Zero-blocking SHM log & WAL producer writing into one or more SPSC rings.
///
/// Architecture & Invariants:
/// - Does NOT link `spdlog` or perform any disk/stdout I/O on the hot path.
/// - Hosts `1..abex::shm::kMaxRegions` (7) independent `SpscByteRing` regions
///   inside a single `abex::shm::ShmHeader`-validated segment.
/// - Supports three backing modes:
///   1. POSIX `shm_open` + `mmap` (`init_shm_segment`) for multi-process prod/dev.
///   2. File-backed `open` + `mmap` (`init_file_segment`) for portable macOS/Linux
///      tests without requiring `/dev/shm`.
///   3. Caller-supplied memory buffer (`init_memory`) for zero-syscall unit tests.
/// - `close()` unmaps and closes the descriptor WITHOUT unlinking the SHM name
///   or file so out-of-process consumers (`abex_logd` / `ShmLogConsumer`) can
///   drain all committed records even after the producer process dies (`kill -9`).
///
/// Thread-safety:
/// - Initialization (`init_*`) and `close()` are single-owner lifecycle calls.
/// - Once initialized, concurrent threads may call `write()` / `write_with_ts()`
///   simultaneously ONLY if each thread targets a distinct `ring_index`
///   (enforcing `SpscByteRing`'s single-producer contract per ring).
class ShmLogProducer {
 public:
  ShmLogProducer() noexcept = default;
  ShmLogProducer(const ShmLogProducer&) = delete;
  ShmLogProducer& operator=(const ShmLogProducer&) = delete;
  ShmLogProducer(ShmLogProducer&& other) noexcept;
  ShmLogProducer& operator=(ShmLogProducer&& other) noexcept;
  ~ShmLogProducer();

  /// Creates/truncates a POSIX shared memory object via `shm_open` + `mmap`
  /// and initializes `ShmHeader`, `LogHeaderExt`, and `ring_count` rings.
  /// If `region_types` is empty, all rings default to `RegionType::LOG_RING`.
  [[nodiscard]] bool init_shm_segment(
      std::string_view shm_name,
      std::size_t ring_count = 1,
      std::size_t ring_capacity = kDefaultRingCapacity,
      std::span<const abex::shm::RegionType> region_types = {},
      std::string* err = nullptr);

  /// Creates/truncates a file-backed `MAP_SHARED` mapping at `path` and
  /// initializes `ShmHeader`, `LogHeaderExt`, and `ring_count` rings.
  [[nodiscard]] bool init_file_segment(
      const std::filesystem::path& path,
      std::size_t ring_count = 1,
      std::size_t ring_capacity = kDefaultRingCapacity,
      std::span<const abex::shm::RegionType> region_types = {},
      std::string* err = nullptr);

  /// Initializes the SHM logging layout inside a caller-owned byte buffer
  /// (`buffer.size() >= total_shm_bytes(ring_count, ring_capacity)`, 64B aligned).
  [[nodiscard]] bool init_memory(
      std::span<std::byte> buffer,
      std::size_t ring_count = 1,
      std::size_t ring_capacity = kDefaultRingCapacity,
      std::span<const abex::shm::RegionType> region_types = {},
      std::string* err = nullptr);

  /// Unmaps any owned `mmap` region and closes any owned fd without unlinking.
  void close() noexcept;

  /// Explicitly unlinks a named POSIX SHM object created by `init_shm_segment`.
  static void unlink_shm_segment(std::string_view shm_name) noexcept;

  /// Zero-blocking hot-path log write using `abex::realtime_ns()` as timestamp.
  /// Returns `false` if uninitialized, `ring_index` out of range, payload
  /// exceeds `kMaxRecordPayloadBytes`, or the target ring is full (dropped).
  [[nodiscard]] bool write(std::size_t ring_index,
                           LogLevel level,
                           std::string_view module,
                           std::string_view body) noexcept;

  /// Zero-blocking hot-path log write with an explicit nanosecond timestamp.
  [[nodiscard]] bool write_with_ts(std::size_t ring_index,
                                   std::uint64_t ts_ns,
                                   LogLevel level,
                                   std::string_view module,
                                   std::string_view body) noexcept;

  /// Convenience helper emitting a `LogLevel::WAL` record on `ring_index`.
  [[nodiscard]] bool emit_wal(std::size_t ring_index,
                              std::string_view module,
                              std::string_view wal_record) noexcept {
    return write(ring_index, LogLevel::WAL, module, wal_record);
  }

  [[nodiscard]] bool is_open() const noexcept { return header_ != nullptr; }
  [[nodiscard]] std::size_t ring_count() const noexcept { return ring_count_; }
  [[nodiscard]] std::size_t total_size() const noexcept { return total_size_; }
  [[nodiscard]] std::uint64_t epoch_ns() const noexcept { return epoch_ns_; }
  [[nodiscard]] std::uint32_t pid() const noexcept { return pid_; }

  /// Returns total dropped record count reported by ring `ring_index`.
  [[nodiscard]] std::uint64_t dropped(std::size_t ring_index) const noexcept;

 private:
  bool init_at_base(std::byte* base,
                    std::size_t byte_size,
                    std::size_t ring_count,
                    std::size_t ring_capacity,
                    std::span<const abex::shm::RegionType> region_types,
                    std::string* err);

  void* owned_mmap_{nullptr};
  std::size_t owned_mmap_size_{0};
  int owned_fd_{-1};

  abex::shm::ShmHeader* header_{nullptr};
  std::size_t total_size_{0};
  std::size_t ring_count_{0};
  std::uint64_t epoch_ns_{0};
  std::uint32_t pid_{0};
  std::array<abex::SpscByteRing, abex::shm::kMaxRegions> rings_{};
};

/// Registers the process-wide default `ShmLogProducer` used by `abex_log` and
/// `abex_wal_emit`. Caller retains ownership and must clear (`nullptr`) before
/// destroying the producer.
void set_default_producer(ShmLogProducer* producer) noexcept;

/// Returns the currently registered default `ShmLogProducer`, or `nullptr`.
[[nodiscard]] ShmLogProducer* default_producer() noexcept;

/// Sets the calling thread's dedicated ring index for `abex_log` / `abex_wal_emit`.
void set_thread_ring_index(std::size_t ring_index) noexcept;

/// Returns the calling thread's configured ring index (defaults to `0`).
[[nodiscard]] std::size_t thread_ring_index() noexcept;

/// Sets the minimum severity level emitted by `abex_log` (`LogLevel::WAL` is
/// always emitted via `abex_wal_emit`).
void set_min_log_level(LogLevel min_level) noexcept;

/// Returns the current minimum severity filter for `abex_log`.
[[nodiscard]] LogLevel min_log_level() noexcept;

/// Emits a structured log record to `default_producer()` on `thread_ring_index()`.
/// Returns `false` if no producer is registered, filtered by `min_log_level()`,
/// or ring write fails/drops.
bool abex_log(LogLevel level,
              std::string_view module,
              std::string_view body) noexcept;

/// Emits a `LogLevel::WAL` record to `default_producer()` on `thread_ring_index()`.
bool abex_wal_emit(std::string_view module,
                   std::string_view wal_record) noexcept;

}  // namespace abex::logging

/// Macro wrappers evaluating `body` only when a producer is active and severity passes.
#define ABEX_LOG(level, module, body)                                         \
  do {                                                                        \
    if (::abex::logging::default_producer() != nullptr &&                     \
        static_cast<std::uint8_t>(level) >=                                   \
            static_cast<std::uint8_t>(::abex::logging::min_log_level())) {    \
      (void)::abex::logging::abex_log((level), (module), (body));             \
    }                                                                         \
  } while (0)

#define ABEX_WAL_EMIT(module, wal_record)                                     \
  do {                                                                        \
    if (::abex::logging::default_producer() != nullptr) {                     \
      (void)::abex::logging::abex_wal_emit((module), (wal_record));           \
    }                                                                         \
  } while (0)
