#pragma once

#include <concepts>
#include <cstddef>
#include <functional>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace abex {

inline constexpr std::size_t kInplaceTaskInlineSize = 32;

/// Move-only type-erased `void()` callable with 32-byte inline SBO storage.
///
/// Storage policy:
/// - Stores the decayed callable `F` inline (zero heap allocations) whenever:
///   `sizeof(F) <= 32`, `alignof(F) <= alignof(std::max_align_t)`, and
///   `std::is_nothrow_move_constructible_v<F>`.
/// - Transparently falls back to a heap allocation otherwise (`is_inline() == false`).
///
/// Invariants:
/// - Move construction and move assignment are unconditionally `noexcept`.
/// - Moving from an `InplaceTask` leaves the source empty (`bool(src) == false`,
///   `src.is_inline() == false`).
/// - Invoking an empty `InplaceTask` throws `std::bad_function_call`.
///
/// Thread-safety:
/// - Not internally synchronized; safe to transfer across SPSC queues by move.
class InplaceTask {
 public:
  InplaceTask() noexcept = default;
  InplaceTask(std::nullptr_t) noexcept {}

  template <typename Fn>
    requires(!std::same_as<std::decay_t<Fn>, InplaceTask> &&
             !std::same_as<std::decay_t<Fn>, std::nullptr_t> &&
             std::invocable<std::decay_t<Fn>&>)
  InplaceTask(Fn&& fn) {
    using F = std::decay_t<Fn>;
    constexpr bool kFitInline =
        sizeof(F) <= kInplaceTaskInlineSize &&
        alignof(F) <= alignof(std::max_align_t) &&
        std::is_nothrow_move_constructible_v<F>;

    if constexpr (kFitInline) {
      static constexpr VTable kInlineVTable{
          .invoke =
              [](void* s) {
                (*std::launder(
                    reinterpret_cast<F*>(static_cast<Storage*>(s)->inline_buf)))();
              },
          .destroy =
              [](void* s) noexcept {
                std::destroy_at(std::launder(
                    reinterpret_cast<F*>(static_cast<Storage*>(s)->inline_buf)));
              },
          .move_construct =
              [](void* dst, void* src) noexcept {
                F* s_ptr = std::launder(
                    reinterpret_cast<F*>(static_cast<Storage*>(src)->inline_buf));
                std::construct_at(
                    reinterpret_cast<F*>(static_cast<Storage*>(dst)->inline_buf),
                    std::move(*s_ptr));
                std::destroy_at(s_ptr);
              },
          .is_inline = true,
      };
      std::construct_at(reinterpret_cast<F*>(storage_.inline_buf),
                        std::forward<Fn>(fn));
      vtable_ = &kInlineVTable;
    } else {
      static constexpr VTable kHeapVTable{
          .invoke =
              [](void* s) {
                (*static_cast<F*>(static_cast<Storage*>(s)->heap_ptr))();
              },
          .destroy =
              [](void* s) noexcept {
                delete static_cast<F*>(static_cast<Storage*>(s)->heap_ptr);
              },
          .move_construct =
              [](void* dst, void* src) noexcept {
                auto* s_u = static_cast<Storage*>(src);
                static_cast<Storage*>(dst)->heap_ptr = s_u->heap_ptr;
                s_u->heap_ptr = nullptr;
              },
          .is_inline = false,
      };
      storage_.heap_ptr = new F(std::forward<Fn>(fn));
      vtable_ = &kHeapVTable;
    }
  }

  InplaceTask(const InplaceTask&) = delete;
  InplaceTask& operator=(const InplaceTask&) = delete;

  InplaceTask(InplaceTask&& other) noexcept {
    if (other.vtable_) {
      other.vtable_->move_construct(&storage_, &other.storage_);
      vtable_ = std::exchange(other.vtable_, nullptr);
    }
  }

  InplaceTask& operator=(InplaceTask&& other) noexcept {
    if (this != &other) {
      reset();
      if (other.vtable_) {
        other.vtable_->move_construct(&storage_, &other.storage_);
        vtable_ = std::exchange(other.vtable_, nullptr);
      }
    }
    return *this;
  }

  ~InplaceTask() { reset(); }

  /// Invokes the stored callable, or throws `std::bad_function_call` if empty.
  void operator()() {
    if (!vtable_) {
      throw std::bad_function_call();
    }
    vtable_->invoke(&storage_);
  }

  /// Returns true if a callable is currently stored.
  explicit operator bool() const noexcept { return vtable_ != nullptr; }

  /// Returns true if a callable is stored in the 32-byte inline buffer
  /// (false if empty or heap-allocated).
  bool is_inline() const noexcept {
    return vtable_ != nullptr && vtable_->is_inline;
  }

  /// Destroys any stored callable and resets this task to empty.
  void reset() noexcept {
    if (vtable_) {
      vtable_->destroy(&storage_);
      vtable_ = nullptr;
    }
  }

 private:
  struct VTable {
    void (*invoke)(void* storage);
    void (*destroy)(void* storage) noexcept;
    void (*move_construct)(void* dst_storage, void* src_storage) noexcept;
    bool is_inline;
  };

  union Storage {
    alignas(std::max_align_t) std::byte inline_buf[kInplaceTaskInlineSize];
    void* heap_ptr;
  };

  Storage storage_{};
  const VTable* vtable_ = nullptr;
};

}  // namespace abex
