#pragma once

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace abex {

/// Linear compacting byte buffer designed for zero steady-state reallocations.
///
/// Invariants:
/// - `0 <= read_pos_ <= write_pos_ <= capacity()`.
/// - `readable() == write_pos_ - read_pos_`.
/// - `write_avail() == capacity() - write_pos_`.
/// - When `consume(n)` reduces `readable()` to 0, `read_pos_` and `write_pos_`
///   reset to 0 automatically so the full capacity is immediately contiguous.
///
/// Thread-safety:
/// - Not thread-safe. Callers must externally synchronize or confine instances
///   to a single reactor/core thread.
///
/// Lifetime & pointer invalidation:
/// - `read_ptr()` and `write_ptr()` point into internal storage and are
///   invalidated by `compact()`, `reserve()`, `append()`, or move assignment.
/// - `consume()` does not reallocate, though if it triggers auto-reset,
///   subsequent reads/writes start from offset 0.
///
/// Edge cases:
/// - Initial capacity may be 0; `reserve()` grows on demand.
/// - `commit(n)` with `n > write_avail()` throws `std::out_of_range`.
/// - `consume(n)` with `n > readable()` throws `std::out_of_range`.
class ByteBuffer {
 public:
  static constexpr std::size_t kDefaultInitialCapacity = 65536;

  explicit ByteBuffer(std::size_t initial_capacity = kDefaultInitialCapacity)
      : buf_(initial_capacity) {}

  ByteBuffer(const ByteBuffer&) = default;
  ByteBuffer& operator=(const ByteBuffer&) = default;

  ByteBuffer(ByteBuffer&& other) noexcept
      : buf_(std::move(other.buf_)),
        read_pos_(std::exchange(other.read_pos_, 0)),
        write_pos_(std::exchange(other.write_pos_, 0)) {}

  ByteBuffer& operator=(ByteBuffer&& other) noexcept {
    if (this != &other) {
      buf_ = std::move(other.buf_);
      read_pos_ = std::exchange(other.read_pos_, 0);
      write_pos_ = std::exchange(other.write_pos_, 0);
    }
    return *this;
  }

  ~ByteBuffer() = default;

  /// Returns a writable pointer at the current write cursor.
  std::byte* write_ptr() noexcept { return buf_.data() + write_pos_; }

  /// Returns the number of contiguous bytes currently available for writing
  /// without compaction or reallocation.
  std::size_t write_avail() const noexcept { return buf_.size() - write_pos_; }

  /// Advances the write cursor by `n` bytes after an external write via
  /// `write_ptr()`. Throws `std::out_of_range` if `n > write_avail()`.
  void commit(std::size_t n) {
    if (n > write_avail()) {
      throw std::out_of_range("ByteBuffer::commit exceeds write_avail");
    }
    write_pos_ += n;
  }

  /// Returns a read pointer to the start of unread data.
  const std::byte* read_ptr() const noexcept { return buf_.data() + read_pos_; }

  /// Returns the number of unread bytes currently buffered.
  std::size_t readable() const noexcept { return write_pos_ - read_pos_; }

  /// Advances the read cursor by `n` bytes. Auto-resets cursors to 0 when
  /// `readable()` reaches 0. Throws `std::out_of_range` if `n > readable()`.
  void consume(std::size_t n) {
    if (n > readable()) {
      throw std::out_of_range("ByteBuffer::consume exceeds readable");
    }
    read_pos_ += n;
    if (read_pos_ == write_pos_) {
      read_pos_ = 0;
      write_pos_ = 0;
    }
  }

  /// Shifts unread bytes to offset 0 to reclaim consumed prefix space.
  void compact() noexcept {
    if (read_pos_ == 0) {
      return;
    }
    const std::size_t len = write_pos_ - read_pos_;
    if (len > 0) {
      std::memmove(buf_.data(), buf_.data() + read_pos_, len);
    }
    read_pos_ = 0;
    write_pos_ = len;
  }

  /// Ensures at least `min_write_avail` contiguous writable bytes exist.
  /// Compacts before reallocating to avoid unnecessary heap growth.
  void reserve(std::size_t min_write_avail) {
    if (write_avail() >= min_write_avail) {
      return;
    }
    compact();
    if (write_avail() >= min_write_avail) {
      return;
    }
    const std::size_t current_cap = buf_.size();
    const std::size_t needed = write_pos_ + min_write_avail;
    std::size_t new_cap =
        (current_cap == 0) ? std::size_t{64} : current_cap * 2;
    if (new_cap < needed) {
      new_cap = needed;
    }
    buf_.resize(new_cap);
  }

  /// Returns total allocated buffer capacity in bytes.
  std::size_t capacity() const noexcept { return buf_.size(); }

  /// Resets read and write cursors to 0 without freeing capacity.
  void clear() noexcept {
    read_pos_ = 0;
    write_pos_ = 0;
  }

  /// Returns true iff `readable() == 0`.
  bool empty() const noexcept { return readable() == 0; }

  /// Convenience span over the unread byte range.
  std::span<const std::byte> readable_span() const noexcept {
    return {read_ptr(), readable()};
  }

  /// Convenience span over the contiguous writable byte range.
  std::span<std::byte> writable_span() noexcept {
    return {write_ptr(), write_avail()};
  }

  /// Appends `data`, reserving space as needed.
  void append(std::span<const std::byte> data) {
    if (data.empty()) {
      return;
    }
    reserve(data.size());
    std::memcpy(write_ptr(), data.data(), data.size());
    commit(data.size());
  }

  /// Appends string bytes, reserving space as needed.
  void append(std::string_view data) {
    append(std::as_bytes(std::span{data.data(), data.size()}));
  }

 private:
  std::vector<std::byte> buf_;
  std::size_t read_pos_ = 0;
  std::size_t write_pos_ = 0;
};

}  // namespace abex
