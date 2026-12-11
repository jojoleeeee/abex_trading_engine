#pragma once

#include <concepts>
#include <cstddef>
#include <memory>
#include <new>
#include <optional>
#include <type_traits>
#include <utility>

namespace abex {

/// Overflow policy for `BoundedRing`.
///
/// Order and execution streams must never silently drop the oldest element.
/// Only `Reject` is provided so slow consumers are detected explicitly.
enum class OverflowPolicy {
  Reject,
};

/// Fixed-capacity FIFO ring buffer with strict `OverflowPolicy::Reject`.
///
/// Invariants:
/// - `size() <= capacity()`.
/// - `empty() == (size() == 0)` and `full() == (size() == capacity())`.
/// - When `full()`, `try_push(...)` returns `false` and leaves all existing
///   queued elements untouched in strict FIFO order.
/// - Elements are constructed in-place inside uninitialized aligned storage and
///   explicitly destroyed on `try_pop()`, `clear()`, and `~BoundedRing()`.
/// - Supports non-default-constructible and move-only `T`.
///
/// Thread-safety:
/// - Single-threaded / externally synchronized (e.g. owned by a single event
///   loop thread or WS peer session). For cross-thread byte streams, use
///   `SpscByteRing`.
///
/// Edge cases:
/// - `capacity == 0` is valid: `empty()` and `full()` are both `true`,
///   `try_push` always returns `false`, and `try_pop` always returns empty.
template <typename T>
class BoundedRing {
 public:
  static constexpr OverflowPolicy kOverflowPolicy = OverflowPolicy::Reject;

  explicit BoundedRing(std::size_t capacity)
      : storage_(capacity > 0 ? std::make_unique<StorageSlot[]>(capacity)
                              : nullptr),
        capacity_(capacity) {}

  BoundedRing(const BoundedRing&) = delete;
  BoundedRing& operator=(const BoundedRing&) = delete;

  BoundedRing(BoundedRing&& other) noexcept
      : storage_(std::move(other.storage_)),
        capacity_(std::exchange(other.capacity_, 0)),
        head_(std::exchange(other.head_, 0)),
        tail_(std::exchange(other.tail_, 0)),
        size_(std::exchange(other.size_, 0)) {}

  BoundedRing& operator=(BoundedRing&& other) noexcept {
    if (this != &other) {
      clear();
      storage_ = std::move(other.storage_);
      capacity_ = std::exchange(other.capacity_, 0);
      head_ = std::exchange(other.head_, 0);
      tail_ = std::exchange(other.tail_, 0);
      size_ = std::exchange(other.size_, 0);
    }
    return *this;
  }

  ~BoundedRing() { clear(); }

  /// Attempts to copy-push `value` at the tail. Returns `false` if full.
  bool try_push(const T& value)
    requires std::copy_constructible<T>
  {
    if (full()) {
      return false;
    }
    std::construct_at(reinterpret_cast<T*>(storage_[tail_].data), value);
    tail_ = (tail_ + 1 == capacity_) ? 0 : tail_ + 1;
    ++size_;
    return true;
  }

  /// Attempts to move-push `value` at the tail. Returns `false` if full.
  bool try_push(T&& value)
    requires std::move_constructible<T>
  {
    if (full()) {
      return false;
    }
    std::construct_at(reinterpret_cast<T*>(storage_[tail_].data),
                      std::move(value));
    tail_ = (tail_ + 1 == capacity_) ? 0 : tail_ + 1;
    ++size_;
    return true;
  }

  /// Pops the oldest element if non-empty, or returns `std::nullopt`.
  std::optional<T> try_pop() {
    if (empty()) {
      return std::nullopt;
    }
    T* elem = std::launder(reinterpret_cast<T*>(storage_[head_].data));
    std::optional<T> out(std::move(*elem));
    std::destroy_at(elem);
    head_ = (head_ + 1 == capacity_) ? 0 : head_ + 1;
    --size_;
    return out;
  }

  /// Pops the oldest element into `out` and returns `true`, or `false` if empty.
  bool try_pop(T& out) {
    if (empty()) {
      return false;
    }
    T* elem = std::launder(reinterpret_cast<T*>(storage_[head_].data));
    out = std::move(*elem);
    std::destroy_at(elem);
    head_ = (head_ + 1 == capacity_) ? 0 : head_ + 1;
    --size_;
    return true;
  }

  std::size_t size() const noexcept { return size_; }
  std::size_t capacity() const noexcept { return capacity_; }
  bool empty() const noexcept { return size_ == 0; }
  bool full() const noexcept { return size_ == capacity_; }

  /// Destroys all queued elements and resets size to 0 without freeing storage.
  void clear() noexcept {
    while (size_ > 0) {
      T* elem = std::launder(reinterpret_cast<T*>(storage_[head_].data));
      std::destroy_at(elem);
      head_ = (head_ + 1 == capacity_) ? 0 : head_ + 1;
      --size_;
    }
    head_ = 0;
    tail_ = 0;
  }

 private:
  struct alignas(T) StorageSlot {
    std::byte data[sizeof(T)];
  };

  std::unique_ptr<StorageSlot[]> storage_;
  std::size_t capacity_ = 0;
  std::size_t head_ = 0;
  std::size_t tail_ = 0;
  std::size_t size_ = 0;
};

}  // namespace abex
