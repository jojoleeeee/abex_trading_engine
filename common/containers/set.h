#pragma once

#include <concepts>
#include <cstddef>
#include <functional>
#include <initializer_list>
#include <type_traits>
#include <unordered_set>
#include <utility>

namespace abex {

namespace detail {

template <typename Hash, typename KeyEqual>
concept TransparentSetLookup = requires {
  typename Hash::is_transparent;
  typename KeyEqual::is_transparent;
};

}  // namespace detail

/// @brief Swappable hash set wrapper over `std::unordered_set`.
///
/// Primarily used by the OMS for `seen_event_keys` (`uint64_t`) and `trade_id`
/// deduplication.
///
/// Design invariants and contracts:
/// - Exposes a clean, minimal container surface (`insert`, `emplace`,
///   `contains`, `find`, `erase`, `size`, `empty`, `clear`) so v1
///   `std::unordered_set` can be replaced later with an inline `SmallFlatSet`
///   without altering OMS call sites.
/// - Supports transparent heterogeneous lookup when `Hash` and `KeyEqual`
///   declare `using is_transparent = void;`.
/// - Thread-safety: NOT thread-safe; intended for single-threaded core loop use.
template <typename T, typename Hash = std::hash<T>,
          typename KeyEqual = std::equal_to<T>>
class Set {
 public:
  using underlying_type = std::unordered_set<T, Hash, KeyEqual>;
  using key_type = typename underlying_type::key_type;
  using value_type = typename underlying_type::value_type;
  using size_type = typename underlying_type::size_type;
  using difference_type = typename underlying_type::difference_type;
  using hasher = typename underlying_type::hasher;
  using key_equal = typename underlying_type::key_equal;
  using reference = typename underlying_type::reference;
  using const_reference = typename underlying_type::const_reference;
  using iterator = typename underlying_type::iterator;
  using const_iterator = typename underlying_type::const_iterator;

  Set() = default;

  explicit Set(size_type initial_buckets) : set_(initial_buckets) {}

  Set(std::initializer_list<value_type> init) : set_(init) {}

  template <typename InputIt>
  Set(InputIt first, InputIt last) : set_(first, last) {}

  [[nodiscard]] bool empty() const noexcept { return set_.empty(); }
  [[nodiscard]] size_type size() const noexcept { return set_.size(); }
  [[nodiscard]] size_type bucket_count() const noexcept {
    return set_.bucket_count();
  }
  [[nodiscard]] float load_factor() const noexcept {
    return set_.load_factor();
  }

  void reserve(size_type count) { set_.reserve(count); }
  void rehash(size_type count) { set_.rehash(count); }
  void clear() noexcept { set_.clear(); }

  [[nodiscard]] iterator begin() noexcept { return set_.begin(); }
  [[nodiscard]] const_iterator begin() const noexcept { return set_.begin(); }
  [[nodiscard]] const_iterator cbegin() const noexcept { return set_.cbegin(); }

  [[nodiscard]] iterator end() noexcept { return set_.end(); }
  [[nodiscard]] const_iterator end() const noexcept { return set_.end(); }
  [[nodiscard]] const_iterator cend() const noexcept { return set_.cend(); }

  std::pair<iterator, bool> insert(const value_type& value) {
    return set_.insert(value);
  }

  std::pair<iterator, bool> insert(value_type&& value) {
    return set_.insert(std::move(value));
  }

  template <typename... Args>
  std::pair<iterator, bool> emplace(Args&&... args) {
    return set_.emplace(std::forward<Args>(args)...);
  }

  iterator erase(const_iterator pos) { return set_.erase(pos); }

  size_type erase(const T& key) { return set_.erase(key); }

  template <typename Key>
    requires detail::TransparentSetLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, T>) &&
             (!std::convertible_to<Key, const_iterator>) &&
             (!std::convertible_to<Key, iterator>)
  size_type erase(const Key& key) {
    auto it = set_.find(key);
    if (it == set_.end()) {
      return 0;
    }
    set_.erase(it);
    return 1;
  }

  [[nodiscard]] bool contains(const T& key) const {
    return set_.contains(key);
  }

  template <typename Key>
    requires detail::TransparentSetLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, T>)
  [[nodiscard]] bool contains(const Key& key) const {
    return set_.contains(key);
  }

  [[nodiscard]] iterator find(const T& key) { return set_.find(key); }
  [[nodiscard]] const_iterator find(const T& key) const {
    return set_.find(key);
  }

  template <typename Key>
    requires detail::TransparentSetLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, T>)
  [[nodiscard]] iterator find(const Key& key) {
    return set_.find(key);
  }

  template <typename Key>
    requires detail::TransparentSetLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, T>)
  [[nodiscard]] const_iterator find(const Key& key) const {
    return set_.find(key);
  }

  [[nodiscard]] size_type count(const T& key) const { return set_.count(key); }

  template <typename Key>
    requires detail::TransparentSetLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, T>)
  [[nodiscard]] size_type count(const Key& key) const {
    return set_.count(key);
  }

  void swap(Set& other) noexcept { set_.swap(other.set_); }

  [[nodiscard]] friend bool operator==(const Set& lhs, const Set& rhs) {
    return lhs.set_ == rhs.set_;
  }

 private:
  underlying_type set_;
};

}  // namespace abex
