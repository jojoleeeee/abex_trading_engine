#pragma once

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

namespace abex {

/// @brief Fixed-size slab allocator with an intrusive LIFO freelist.
///
/// Provides O(1) slot allocation and deallocation (amortized O(1) across slab
/// growth), guaranteed pointer stability for all live `T*` pointers, and
/// immediate L1-friendly slot reuse on `release()`.
///
/// Design invariants and contracts:
/// - **Pointer stability**: Each slab owns an independently heap-allocated
///   contiguous block of `slab_capacity` aligned slots. Growing the pool appends
///   a new slab and never relocates existing slabs, so any `T*` returned by
///   `acquire()` remains valid until passed to `release()` or until the pool
///   is destroyed.
/// - **Alignment & storage**: Each slot holds an aligned raw buffer for `T`
///   mutually exclusive with an intrusive `Slot* next_free` pointer, plus an
///   occupancy flag so pool destruction safely destroys any still-live objects
///   with zero memory leaks or destructor omissions.
/// - **Exception safety**: If `T`'s constructor throws inside `acquire()`, the
///   slot is returned to the freelist before rethrowing (`active_count()` is
///   unchanged).
/// - **Release preconditions**: `ptr` must be `nullptr` (safe no-op) or a
///   pointer previously returned by `acquire()` on this pool that has not yet
///   been released. Double-release on a pool-owned slot is guarded against
///   corrupting the freelist.
/// - **Thread-safety**: NOT thread-safe. Designed for single-writer core loop
///   ownership.
template <typename T>
class ObjectPool {
 public:
  static constexpr std::size_t kDefaultSlabCapacity = 1024;

  /// @brief Constructs an object pool with the given per-slab slot count.
  /// @throws std::invalid_argument if `slab_capacity == 0`.
  explicit ObjectPool(std::size_t slab_capacity = kDefaultSlabCapacity)
      : slab_capacity_(slab_capacity) {
    if (slab_capacity_ == 0) {
      throw std::invalid_argument("ObjectPool slab_capacity must be > 0");
    }
  }

  ObjectPool(const ObjectPool&) = delete;
  ObjectPool& operator=(const ObjectPool&) = delete;

  ObjectPool(ObjectPool&& other) noexcept
      : slab_capacity_(other.slab_capacity_),
        slabs_(std::move(other.slabs_)),
        free_head_(std::exchange(other.free_head_, nullptr)),
        active_count_(std::exchange(other.active_count_, 0)) {}

  ObjectPool& operator=(ObjectPool&& other) noexcept {
    if (this != &other) {
      destroy_all_and_free();
      slab_capacity_ = other.slab_capacity_;
      slabs_ = std::move(other.slabs_);
      free_head_ = std::exchange(other.free_head_, nullptr);
      active_count_ = std::exchange(other.active_count_, 0);
    }
    return *this;
  }

  ~ObjectPool() { destroy_all_and_free(); }

  /// @brief Allocates a slot from the freelist (growing by one slab if empty)
  ///        and placement-constructs `T(args...)`.
  template <typename... Args>
  [[nodiscard]] T* acquire(Args&&... args) {
    if (free_head_ == nullptr) {
      allocate_slab();
    }

    Slot* slot = free_head_;
    free_head_ = slot->storage.next_free;

    T* obj = nullptr;
    try {
      obj = ::new (static_cast<void*>(slot->storage.object_bytes))
          T(std::forward<Args>(args)...);
    } catch (...) {
      slot->storage.next_free = free_head_;
      free_head_ = slot;
      throw;
    }

    slot->occupied = true;
    ++active_count_;
    return obj;
  }

  /// @brief Destroys `*ptr` and pushes its slot back onto the LIFO freelist.
  ///        Passing `nullptr` is a safe no-op.
  void release(T* ptr) {
    if (ptr == nullptr) {
      return;
    }
    assert(owns(ptr) && "ObjectPool::release called with foreign pointer");
    Slot* slot = std::launder(reinterpret_cast<Slot*>(ptr));
    if (!slot->occupied) {
      // Guard against double-release corrupting the freelist or active_count_.
      return;
    }

    std::destroy_at(ptr);
    slot->occupied = false;
    slot->storage.next_free = free_head_;
    free_head_ = slot;
    --active_count_;
  }

  /// @brief Returns true if `ptr` points to the base of a slot inside a slab
  ///        owned by this pool.
  [[nodiscard]] bool owns(const T* ptr) const noexcept {
    if (ptr == nullptr) {
      return false;
    }
    const auto addr = reinterpret_cast<std::uintptr_t>(ptr);
    for (const auto& slab : slabs_) {
      const auto begin_addr =
          reinterpret_cast<std::uintptr_t>(slab.slots.get());
      const auto end_addr = begin_addr + slab.count * sizeof(Slot);
      if (addr >= begin_addr && addr < end_addr) {
        return ((addr - begin_addr) % sizeof(Slot)) == 0;
      }
    }
    return false;
  }

  /// @brief Number of currently acquired (live) objects in the pool.
  [[nodiscard]] std::size_t active_count() const noexcept {
    return active_count_;
  }

  /// @brief Number of allocated slabs.
  [[nodiscard]] std::size_t slab_count() const noexcept {
    return slabs_.size();
  }

  /// @brief Total slot capacity across all allocated slabs.
  [[nodiscard]] std::size_t capacity() const noexcept {
    return slabs_.size() * slab_capacity_;
  }

  /// @brief Configured number of slots per slab.
  [[nodiscard]] std::size_t slab_capacity() const noexcept {
    return slab_capacity_;
  }

 private:
  struct Slot {
    union Storage {
      alignas(T) std::byte object_bytes[sizeof(T)];
      Slot* next_free;

      Storage() noexcept {}
      ~Storage() noexcept {}
    } storage;
    bool occupied{false};
  };

  static_assert(std::is_standard_layout_v<Slot>);
  static_assert(offsetof(Slot, storage) == 0);

  struct Slab {
    std::unique_ptr<Slot[]> slots;
    std::size_t count{0};
  };

  void allocate_slab() {
    Slab slab;
    slab.slots = std::make_unique<Slot[]>(slab_capacity_);
    slab.count = slab_capacity_;

    for (std::size_t i = 0; i + 1 < slab_capacity_; ++i) {
      slab.slots[i].storage.next_free = &slab.slots[i + 1];
    }
    slab.slots[slab_capacity_ - 1].storage.next_free = free_head_;
    Slot* new_head = &slab.slots[0];

    slabs_.push_back(std::move(slab));
    free_head_ = new_head;
  }

  void destroy_all_and_free() noexcept {
    if (active_count_ > 0) {
      for (auto& slab : slabs_) {
        for (std::size_t i = 0; i < slab.count; ++i) {
          Slot& slot = slab.slots[i];
          if (slot.occupied) {
            std::destroy_at(
                std::launder(reinterpret_cast<T*>(slot.storage.object_bytes)));
            slot.occupied = false;
            --active_count_;
          }
        }
      }
    }
    slabs_.clear();
    free_head_ = nullptr;
    active_count_ = 0;
  }

  std::size_t slab_capacity_{kDefaultSlabCapacity};
  std::vector<Slab> slabs_;
  Slot* free_head_{nullptr};
  std::size_t active_count_{0};
};

}  // namespace abex
