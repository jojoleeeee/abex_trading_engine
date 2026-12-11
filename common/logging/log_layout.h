#pragma once

#include "common/buffer/spsc_ring.h"
#include "common/shm/shm_layout.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <type_traits>

namespace abex::logging {

/// Severity / stream level encoded in every SHM log record.
enum class LogLevel : std::uint8_t {
  TRACE = 0,
  DEBUG = 1,
  INFO = 2,
  WARN = 3,
  ERROR = 4,
  WAL = 5,
};

/// Returns true iff `raw` corresponds to a defined `LogLevel` enumerator.
[[nodiscard]] constexpr bool is_valid_log_level(std::uint8_t raw) noexcept {
  return raw <= static_cast<std::uint8_t>(LogLevel::WAL);
}

/// Returns the canonical uppercase name of `level`.
[[nodiscard]] constexpr std::string_view to_string(LogLevel level) noexcept {
  switch (level) {
    case LogLevel::TRACE:
      return "TRACE";
    case LogLevel::DEBUG:
      return "DEBUG";
    case LogLevel::INFO:
      return "INFO";
    case LogLevel::WARN:
      return "WARN";
    case LogLevel::ERROR:
      return "ERROR";
    case LogLevel::WAL:
      return "WAL";
  }
  return "UNKNOWN";
}

/// 16-byte logging extension stored inside `abex::shm::ShmHeader::reserved1`.
///
/// Layout invariants:
/// - Standard-layout and trivially copyable; exactly 16 bytes matching
///   `sizeof(abex::shm::ShmHeader::reserved1)`.
/// - `epoch_ns` identifies the producer session creation epoch so `abex_logd`
///   can detect segment re-initialization across producer restarts.
/// - `pid` records the creating producer process ID.
struct LogHeaderExt {
  std::uint64_t epoch_ns = 0;
  std::uint32_t pid = 0;
  std::uint32_t _pad = 0;
};

static_assert(sizeof(LogHeaderExt) == 16);
static_assert(sizeof(LogHeaderExt) == sizeof(abex::shm::ShmHeader::reserved1));
static_assert(std::is_standard_layout_v<LogHeaderExt>);
static_assert(std::is_trivially_copyable_v<LogHeaderExt>);
static_assert(offsetof(LogHeaderExt, epoch_ns) == 0);
static_assert(offsetof(LogHeaderExt, pid) == 8);
static_assert(offsetof(LogHeaderExt, _pad) == 12);

/// Writes `ext` into `hdr.reserved1` using strict-aliasing-safe `memcpy`.
inline void write_log_header_ext(abex::shm::ShmHeader& hdr,
                                 const LogHeaderExt& ext) noexcept {
  std::memcpy(hdr.reserved1, &ext, sizeof(LogHeaderExt));
}

/// Reads `LogHeaderExt` from `hdr.reserved1` using strict-aliasing-safe `memcpy`.
[[nodiscard]] inline LogHeaderExt read_log_header_ext(
    const abex::shm::ShmHeader& hdr) noexcept {
  LogHeaderExt ext{};
  std::memcpy(&ext, hdr.reserved1, sizeof(LogHeaderExt));
  return ext;
}

/// 16-byte fixed metadata header prepended inside each `SpscByteRing` payload.
///
/// Wire payload layout inside `SpscByteRing`:
///   [ LogRecordMeta (16B) ][ module bytes (module_len) ][ body bytes (msg_len) ]
///
/// Invariants:
/// - `sizeof(LogRecordMeta) == 16` with zero implicit padding.
/// - `module_len + msg_len + sizeof(LogRecordMeta)` equals the enclosing
///   `SpscRecHeader::len`.
struct LogRecordMeta {
  std::uint64_t ts_ns = 0;
  std::uint8_t level = static_cast<std::uint8_t>(LogLevel::INFO);
  std::uint8_t _pad0 = 0;
  std::uint16_t module_len = 0;
  std::uint32_t msg_len = 0;
};

static_assert(sizeof(LogRecordMeta) == 16);
static_assert(std::is_standard_layout_v<LogRecordMeta>);
static_assert(std::is_trivially_copyable_v<LogRecordMeta>);
static_assert(offsetof(LogRecordMeta, ts_ns) == 0);
static_assert(offsetof(LogRecordMeta, level) == 8);
static_assert(offsetof(LogRecordMeta, _pad0) == 9);
static_assert(offsetof(LogRecordMeta, module_len) == 10);
static_assert(offsetof(LogRecordMeta, msg_len) == 12);

/// Default per-ring data capacity (64 KiB).
inline constexpr std::size_t kDefaultRingCapacity = 64u * 1024u;

/// Maximum serialized record payload (`sizeof(LogRecordMeta) + module + body`)
/// supported by the stack-allocated producer staging buffer.
inline constexpr std::size_t kMaxRecordPayloadBytes = 16u * 1024u;

/// Returns the 64-byte-aligned byte stride occupied by a single `SpscByteRing`
/// region (`sizeof(SpscRingHeader) + ring_capacity`, aligned up to cache line).
[[nodiscard]] constexpr std::size_t ring_region_bytes(
    std::size_t ring_capacity) noexcept {
  return abex::shm::align_up(sizeof(abex::SpscRingHeader) + ring_capacity,
                             abex::shm::kCacheLineSize);
}

/// Computes the exact total byte size required for a shared memory logging
/// segment hosting `ring_count` SPSC rings of `ring_capacity` data bytes each.
///
/// Returns `0` if `ring_count == 0`, `ring_count > abex::shm::kMaxRegions` (7),
/// `ring_capacity < SpscByteRing::kMinCapacity`, or `ring_capacity` is not a
/// power of two.
[[nodiscard]] constexpr std::size_t total_shm_bytes(
    std::size_t ring_count,
    std::size_t ring_capacity) noexcept {
  if (ring_count == 0 || ring_count > abex::shm::kMaxRegions ||
      ring_capacity < abex::SpscByteRing::kMinCapacity ||
      !abex::shm::is_power_of_two(ring_capacity)) {
    return 0;
  }
  const std::size_t region_stride = ring_region_bytes(ring_capacity);
  if (ring_count >
      (static_cast<std::size_t>(-1) - abex::shm::kShmHeaderSize) /
          region_stride) {
    return 0;
  }
  return abex::shm::kShmHeaderSize + ring_count * region_stride;
}

}  // namespace abex::logging
