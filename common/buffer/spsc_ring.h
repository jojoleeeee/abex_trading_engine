#pragma once

#include "common/shm/shm_layout.h"

#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace abex {

inline constexpr std::uint64_t kSpscMagic = 0x4142455852494E47ULL;
inline constexpr std::uint32_t kSpscVersion = 1;
inline constexpr std::uint32_t REC_FLAG_NONE = 0;
inline constexpr std::uint32_t REC_FLAG_PAD = 1u << 0;
inline constexpr std::size_t kRecordAlignment = 8;

/// 8-byte aligned record header preceding every payload inside `SpscByteRing`.
///
/// When `(flags & REC_FLAG_PAD) != 0`, this record fills the remaining bytes
/// up to the end of the ring buffer so variable-length payloads never split
/// across the wrap-around boundary.
struct alignas(8) SpscRecHeader {
  std::uint32_t len = 0;
  std::uint32_t flags = REC_FLAG_NONE;
};

static_assert(sizeof(SpscRecHeader) == 8);
static_assert(alignof(SpscRecHeader) == 8);
static_assert(std::is_standard_layout_v<SpscRecHeader>);
static_assert(std::is_trivially_copyable_v<SpscRecHeader>);

/// Cache-line-isolated SPSC ring control block shared across threads or POSIX
/// SHM processes.
///
/// Layout invariants:
/// - Cache line 0 (offset 0): immutable ring geometry (`capacity` power of 2,
///   `data_offset` >= `sizeof(SpscRingHeader)`).
/// - Cache line 1 (offset 64): producer-only `head` and `dropped` counters.
/// - Cache line 2 (offset 128): consumer-only `tail` counter.
/// - Producer and consumer atomics never share a 64-byte cache line, preventing
///   false sharing on the hot path.
struct alignas(64) SpscRingHeader {
  std::uint64_t magic = 0;
  std::uint64_t capacity = 0;
  std::uint64_t data_offset = 0;
  std::uint32_t version = 0;
  std::uint32_t flags = 0;
  std::uint8_t reserved_meta[32]{};

  alignas(64) std::atomic<std::uint64_t> head{0};
  std::atomic<std::uint64_t> dropped{0};
  std::uint8_t reserved_prod[48]{};

  alignas(64) std::atomic<std::uint64_t> tail{0};
  std::uint8_t reserved_cons[56]{};
};

static_assert(sizeof(SpscRingHeader) == 192);
static_assert(alignof(SpscRingHeader) == 64);
static_assert(std::is_standard_layout_v<SpscRingHeader>);
static_assert(std::atomic<std::uint64_t>::is_always_lock_free);
static_assert(offsetof(SpscRingHeader, head) == 64);
static_assert(offsetof(SpscRingHeader, dropped) == 72);
static_assert(offsetof(SpscRingHeader, tail) == 128);

/// Lock-free Single-Producer Single-Consumer variable-length byte ring.
///
/// Supports two storage modes with identical lock-free semantics:
/// 1. In-process heap buffer (`SpscByteRing(capacity)`).
/// 2. External / POSIX SHM memory (`init_region(...)` and `attach(...)`).
///
/// Memory ordering contract:
/// - Producer writes `SpscRecHeader` + payload bytes (and any `REC_FLAG_PAD`
///   wrap record) before publishing `head` with `std::memory_order_release`,
///   and reads `tail` with `std::memory_order_acquire`.
/// - Consumer reads `head` with `std::memory_order_acquire` before reading
///   records, and publishes `tail` with `std::memory_order_release` in
///   `consume()` (and when advancing past `REC_FLAG_PAD` wrap records).
///
/// Thread-safety & lifetime:
/// - Exactly one producer thread may call `try_write(...)` and at most one
///   consumer thread may call `try_read(...)` / `consume()` concurrently.
/// - Attached instances do NOT own the backing memory; the caller must keep the
///   underlying heap buffer or `mmap` region alive while attached.
/// - `try_read()` returns a zero-copy `ReadView` pointing into the ring buffer
///   that remains valid only until the next `consume()` call.
class SpscByteRing {
 public:
  struct ReadView {
    std::span<const std::byte> payload;
    std::uint32_t flags = REC_FLAG_NONE;
  };

  static constexpr std::size_t kMinCapacity = 16;

  SpscByteRing() noexcept = default;

  /// Constructs an owning in-process heap-backed SPSC ring.
  /// Throws `std::invalid_argument` if `capacity < kMinCapacity` or not a
  /// power of two.
  explicit SpscByteRing(std::size_t capacity) {
    if (capacity < kMinCapacity || !shm::is_power_of_two(capacity)) {
      throw std::invalid_argument(
          "SpscByteRing capacity must be a power of two >= 16");
    }
    const std::size_t total_bytes = sizeof(SpscRingHeader) + capacity;
    owned_buf_.reset(new (std::align_val_t{64}) std::byte[total_bytes]{});
    hdr_ = init_header_at(owned_buf_.get(), capacity);
    data_ = owned_buf_.get() + sizeof(SpscRingHeader);
    mask_ = capacity - 1;
  }

  SpscByteRing(const SpscByteRing&) = delete;
  SpscByteRing& operator=(const SpscByteRing&) = delete;

  SpscByteRing(SpscByteRing&& other) noexcept
      : owned_buf_(std::move(other.owned_buf_)),
        hdr_(std::exchange(other.hdr_, nullptr)),
        data_(std::exchange(other.data_, nullptr)),
        mask_(std::exchange(other.mask_, 0)) {}

  SpscByteRing& operator=(SpscByteRing&& other) noexcept {
    if (this != &other) {
      owned_buf_ = std::move(other.owned_buf_);
      hdr_ = std::exchange(other.hdr_, nullptr);
      data_ = std::exchange(other.data_, nullptr);
      mask_ = std::exchange(other.mask_, 0);
    }
    return *this;
  }

  ~SpscByteRing() = default;

  /// Initializes an external/SHM byte region as a fresh SPSC ring.
  /// If `data_capacity == 0`, uses the largest power of two fitting after
  /// `SpscRingHeader`. Returns `std::nullopt` on invalid alignment/size.
  static std::optional<SpscByteRing> init_region(
      std::span<std::byte> region,
      std::size_t data_capacity = 0) noexcept {
    if (region.empty() ||
        region.size() < sizeof(SpscRingHeader) + kMinCapacity) {
      return std::nullopt;
    }
    if (reinterpret_cast<std::uintptr_t>(region.data()) %
            alignof(SpscRingHeader) !=
        0) {
      return std::nullopt;
    }
    const std::size_t avail = region.size() - sizeof(SpscRingHeader);
    const std::size_t cap =
        (data_capacity == 0) ? std::bit_floor(avail) : data_capacity;
    if (cap < kMinCapacity || !shm::is_power_of_two(cap) || cap > avail) {
      return std::nullopt;
    }

    SpscByteRing ring;
    ring.hdr_ = init_header_at(region.data(), cap);
    ring.data_ = region.data() + sizeof(SpscRingHeader);
    ring.mask_ = cap - 1;
    return ring;
  }

  static std::optional<SpscByteRing> init_region(
      void* base,
      std::size_t region_bytes,
      std::size_t data_capacity = 0) noexcept {
    if (!base) {
      return std::nullopt;
    }
    return init_region(
        std::span<std::byte>{static_cast<std::byte*>(base), region_bytes},
        data_capacity);
  }

  /// Attaches to an already-initialized external/SHM SPSC ring region.
  /// Returns `std::nullopt` if header magic, version, alignment, or capacity
  /// bounds fail validation.
  static std::optional<SpscByteRing> attach(
      std::span<std::byte> region) noexcept {
    if (region.empty() ||
        region.size() < sizeof(SpscRingHeader) + kMinCapacity) {
      return std::nullopt;
    }
    if (reinterpret_cast<std::uintptr_t>(region.data()) %
            alignof(SpscRingHeader) !=
        0) {
      return std::nullopt;
    }

    auto* hdr = std::launder(reinterpret_cast<SpscRingHeader*>(region.data()));
    if (hdr->magic != kSpscMagic || hdr->version != kSpscVersion) {
      return std::nullopt;
    }
    if (hdr->capacity < kMinCapacity ||
        !shm::is_power_of_two(static_cast<std::size_t>(hdr->capacity))) {
      return std::nullopt;
    }
    if (hdr->data_offset < sizeof(SpscRingHeader) ||
        hdr->data_offset > region.size() ||
        hdr->capacity > region.size() - hdr->data_offset) {
      return std::nullopt;
    }

    SpscByteRing ring;
    ring.hdr_ = hdr;
    ring.data_ = region.data() + hdr->data_offset;
    ring.mask_ = static_cast<std::size_t>(hdr->capacity - 1);
    return ring;
  }

  static std::optional<SpscByteRing> attach(void* base,
                                            std::size_t region_bytes) noexcept {
    if (!base) {
      return std::nullopt;
    }
    return attach(
        std::span<std::byte>{static_cast<std::byte*>(base), region_bytes});
  }

  bool valid() const noexcept { return hdr_ != nullptr; }

  std::size_t capacity() const noexcept {
    return hdr_ ? static_cast<std::size_t>(hdr_->capacity) : 0u;
  }

  std::size_t used_bytes() const noexcept {
    if (!hdr_) {
      return 0;
    }
    const std::uint64_t head = hdr_->head.load(std::memory_order_acquire);
    const std::uint64_t tail = hdr_->tail.load(std::memory_order_acquire);
    return static_cast<std::size_t>(head - tail);
  }

  std::size_t free_bytes() const noexcept {
    return capacity() - used_bytes();
  }

  bool empty() const noexcept {
    if (!hdr_) {
      return true;
    }
    const std::uint64_t head = hdr_->head.load(std::memory_order_acquire);
    const std::uint64_t tail = hdr_->tail.load(std::memory_order_acquire);
    return head == tail;
  }

  std::uint64_t dropped() const noexcept {
    return hdr_ ? hdr_->dropped.load(std::memory_order_relaxed) : 0u;
  }

  const SpscRingHeader* header() const noexcept { return hdr_; }

  /// Producer: writes a variable-length payload as an 8-byte aligned record.
  /// Automatically emits a `REC_FLAG_PAD` wrap record if the payload would
  /// cross the end of the ring buffer. Returns `false` (and increments
  /// `dropped()`) if insufficient space exists or payload exceeds capacity.
  bool try_write(std::span<const std::byte> payload,
                 std::uint32_t flags = REC_FLAG_NONE) noexcept {
    if (!hdr_ || (flags & REC_FLAG_PAD) != 0) {
      return false;
    }
    const auto record_drop = [this]() noexcept {
      hdr_->dropped.store(
          hdr_->dropped.load(std::memory_order_relaxed) + 1,
          std::memory_order_relaxed);
    };

    const std::size_t cap = static_cast<std::size_t>(hdr_->capacity);
    if (payload.size() > std::numeric_limits<std::uint32_t>::max() -
                             sizeof(SpscRecHeader)) {
      record_drop();
      return false;
    }

    const std::size_t aligned_payload =
        shm::align_up(payload.size(), kRecordAlignment);
    const std::size_t total_len = sizeof(SpscRecHeader) + aligned_payload;
    if (total_len > cap) {
      record_drop();
      return false;
    }

    const std::uint64_t head = hdr_->head.load(std::memory_order_relaxed);
    const std::uint64_t tail = hdr_->tail.load(std::memory_order_acquire);
    const std::size_t free_space = cap - static_cast<std::size_t>(head - tail);
    const std::size_t head_idx = static_cast<std::size_t>(head & mask_);
    const std::size_t contig_to_end = cap - head_idx;

    const SpscRecHeader rec{
        .len = static_cast<std::uint32_t>(payload.size()),
        .flags = flags,
    };

    if (total_len <= contig_to_end) {
      if (free_space < total_len) {
        record_drop();
        return false;
      }
      std::memcpy(data_ + head_idx, &rec, sizeof(rec));
      if (!payload.empty()) {
        std::memcpy(data_ + head_idx + sizeof(rec), payload.data(),
                    payload.size());
      }
      hdr_->head.store(head + total_len, std::memory_order_release);
      return true;
    }

    const std::size_t needed = contig_to_end + total_len;
    if (free_space < needed) {
      record_drop();
      return false;
    }

    const SpscRecHeader pad{
        .len = static_cast<std::uint32_t>(contig_to_end - sizeof(SpscRecHeader)),
        .flags = REC_FLAG_PAD,
    };
    std::memcpy(data_ + head_idx, &pad, sizeof(pad));
    std::memcpy(data_, &rec, sizeof(rec));
    if (!payload.empty()) {
      std::memcpy(data_ + sizeof(rec), payload.data(), payload.size());
    }
    hdr_->head.store(head + needed, std::memory_order_release);
    return true;
  }

  /// Consumer (zero-copy): skips any leading `REC_FLAG_PAD` records and returns
  /// a view of the next unread record without consuming it, or `std::nullopt`
  /// if empty. Call `consume()` after processing `ReadView`.
  std::optional<ReadView> try_read() noexcept {
    if (!hdr_) {
      return std::nullopt;
    }
    std::uint64_t tail = hdr_->tail.load(std::memory_order_relaxed);
    const std::uint64_t head = hdr_->head.load(std::memory_order_acquire);
    const std::size_t cap = static_cast<std::size_t>(hdr_->capacity);

    while (tail < head) {
      const std::size_t tail_idx = static_cast<std::size_t>(tail & mask_);
      SpscRecHeader rec{};
      std::memcpy(&rec, data_ + tail_idx, sizeof(rec));
      if ((rec.flags & REC_FLAG_PAD) != 0) {
        tail += (cap - tail_idx);
        hdr_->tail.store(tail, std::memory_order_release);
        continue;
      }
      return ReadView{
          .payload = std::span<const std::byte>{data_ + tail_idx + sizeof(rec),
                                                rec.len},
          .flags = rec.flags,
      };
    }
    return std::nullopt;
  }

  /// Consumer (copy-and-consume): reads the next record into `out_buf` and
  /// consumes it. If `out_buf.size()` is smaller than the record length, sets
  /// `out_len` to the required payload size and returns `false` without
  /// consuming the record. Returns `false` with `out_len = 0` when empty.
  bool try_read(std::span<std::byte> out_buf,
                std::size_t& out_len,
                std::uint32_t* out_flags = nullptr) noexcept {
    auto view = try_read();
    if (!view.has_value()) {
      out_len = 0;
      if (out_flags) {
        *out_flags = REC_FLAG_NONE;
      }
      return false;
    }
    out_len = view->payload.size();
    if (out_flags) {
      *out_flags = view->flags;
    }
    if (out_buf.size() < out_len) {
      return false;
    }
    if (out_len > 0) {
      std::memcpy(out_buf.data(), view->payload.data(), out_len);
    }
    return consume();
  }

  /// Consumer: advances `tail` past the current front record (skipping any
  /// leading `REC_FLAG_PAD` record first). Returns `false` if ring is empty.
  bool consume() noexcept {
    if (!hdr_) {
      return false;
    }
    std::uint64_t tail = hdr_->tail.load(std::memory_order_relaxed);
    const std::uint64_t head = hdr_->head.load(std::memory_order_acquire);
    const std::size_t cap = static_cast<std::size_t>(hdr_->capacity);

    while (tail < head) {
      const std::size_t tail_idx = static_cast<std::size_t>(tail & mask_);
      SpscRecHeader rec{};
      std::memcpy(&rec, data_ + tail_idx, sizeof(rec));
      if ((rec.flags & REC_FLAG_PAD) != 0) {
        tail += (cap - tail_idx);
        hdr_->tail.store(tail, std::memory_order_release);
        continue;
      }
      const std::size_t total_len =
          sizeof(SpscRecHeader) + shm::align_up(rec.len, kRecordAlignment);
      hdr_->tail.store(tail + total_len, std::memory_order_release);
      return true;
    }
    return false;
  }

 private:
  static SpscRingHeader* init_header_at(std::byte* base,
                                        std::size_t capacity) noexcept {
    auto* hdr = std::construct_at(reinterpret_cast<SpscRingHeader*>(base));
    hdr->magic = kSpscMagic;
    hdr->capacity = capacity;
    hdr->data_offset = sizeof(SpscRingHeader);
    hdr->version = kSpscVersion;
    hdr->flags = 0;
    hdr->head.store(0, std::memory_order_relaxed);
    hdr->dropped.store(0, std::memory_order_relaxed);
    hdr->tail.store(0, std::memory_order_relaxed);
    return hdr;
  }

  struct AlignedDeleter {
    void operator()(std::byte* p) const noexcept {
      if (p) {
        ::operator delete[](p, std::align_val_t{64});
      }
    }
  };

  std::unique_ptr<std::byte[], AlignedDeleter> owned_buf_;
  SpscRingHeader* hdr_ = nullptr;
  std::byte* data_ = nullptr;
  std::size_t mask_ = 0;
};

}  // namespace abex
