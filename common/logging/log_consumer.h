#pragma once

#include "common/buffer/spsc_ring.h"
#include "common/logging/log_layout.h"
#include "common/shm/shm_layout.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <span>
#include <string>
#include <string_view>

namespace abex::logging {

/// Zero-copy view of one decoded SHM log or WAL record passed to `poll_batch`.
///
/// Lifetime:
/// - `module` and `body` point directly into the underlying SHM ring buffer and
///   are valid ONLY for the duration of the `poll_batch` callback invocation.
struct LogRecordView {
  std::size_t ring_index = 0;
  abex::shm::RegionType region_type = abex::shm::RegionType::LOG_RING;
  std::uint64_t ts_ns = 0;
  LogLevel level = LogLevel::INFO;
  std::string_view module;
  std::string_view body;
};

/// Consumer-side SHM reader attaching to an existing logging/WAL segment.
///
/// Architecture & Invariants:
/// - Attaches via POSIX `shm_open` (`attach_shm_segment`), file-backed `mmap`
///   (`attach_file_segment`), or caller-supplied memory (`attach_memory`).
/// - Validates `abex::shm::ShmHeader` (magic, version, header_size, total_size,
///   non-overlapping regions) and `LogHeaderExt` (`epoch_ns != 0`, matching
///   `created_epoch_ns` when populated).
/// - Attaches to all `LOG_RING` and `WAL_RING` regions in the segment (must find
///   at least one).
/// - Drains committed records in round-robin across attached rings even after
///   the producer process has closed or terminated (`kill -9`).
/// - Uses `PROT_READ | PROT_WRITE` on `mmap` because `SpscByteRing` updates the
///   consumer-owned `tail` atomic cache line.
///
/// Thread-safety:
/// - Single-consumer per attached segment (`poll_batch` is NOT thread-safe).
class ShmLogConsumer {
 public:
  ShmLogConsumer() noexcept = default;
  ShmLogConsumer(const ShmLogConsumer&) = delete;
  ShmLogConsumer& operator=(const ShmLogConsumer&) = delete;
  ShmLogConsumer(ShmLogConsumer&& other) noexcept;
  ShmLogConsumer& operator=(ShmLogConsumer&& other) noexcept;
  ~ShmLogConsumer();

  /// Attaches to an existing POSIX SHM segment created by `ShmLogProducer`.
  [[nodiscard]] bool attach_shm_segment(std::string_view shm_name,
                                        std::string* err = nullptr);

  /// Attaches to an existing file-backed `MAP_SHARED` segment at `path`.
  [[nodiscard]] bool attach_file_segment(const std::filesystem::path& path,
                                         std::string* err = nullptr);

  /// Attaches to an already-mapped or in-memory SHM segment buffer.
  [[nodiscard]] bool attach_memory(std::span<std::byte> buffer,
                                   std::string* err = nullptr);

  /// Unmaps any owned `mmap` region and closes any owned fd.
  void detach() noexcept;

  /// Drains up to `max_records` across all attached rings in round-robin order,
  /// invoking `cb(const LogRecordView&)` for each valid record before advancing
  /// the ring consumer tail.
  /// Returns the number of valid records delivered to `cb`.
  template <typename Callback>
  std::size_t poll_batch(
      Callback&& cb,
      std::size_t max_records = std::numeric_limits<std::size_t>::max()) {
    struct Trampoline {
      static void invoke(void* ctx, const LogRecordView& rec) {
        (*static_cast<std::remove_reference_t<Callback>*>(ctx))(rec);
      }
    };
    return poll_batch_raw(&Trampoline::invoke, &cb, max_records);
  }

  [[nodiscard]] bool is_attached() const noexcept { return header_ != nullptr; }
  [[nodiscard]] std::size_t ring_count() const noexcept { return ring_count_; }
  [[nodiscard]] std::uint64_t epoch_ns() const noexcept { return epoch_ns_; }
  [[nodiscard]] std::uint32_t producer_pid() const noexcept {
    return producer_pid_;
  }

  /// Sum of dropped record counters across all attached rings.
  [[nodiscard]] std::uint64_t total_dropped() const noexcept;

  /// Number of malformed/corrupt records skipped while draining.
  [[nodiscard]] std::uint64_t malformed_count() const noexcept {
    return malformed_count_;
  }

 private:
  struct AttachedRing {
    abex::SpscByteRing ring;
    abex::shm::RegionType type = abex::shm::RegionType::LOG_RING;
  };

  bool attach_at_base(std::byte* base, std::size_t byte_size, std::string* err);
  std::size_t poll_batch_raw(void (*fn)(void*, const LogRecordView&),
                             void* ctx,
                             std::size_t max_records);

  void* owned_mmap_{nullptr};
  std::size_t owned_mmap_size_{0};
  int owned_fd_{-1};

  const abex::shm::ShmHeader* header_{nullptr};
  std::uint64_t epoch_ns_{0};
  std::uint32_t producer_pid_{0};
  std::size_t ring_count_{0};
  std::size_t next_ring_cursor_{0};
  std::uint64_t malformed_count_{0};
  std::array<AttachedRing, abex::shm::kMaxRegions> rings_{};
};

}  // namespace abex::logging
