#pragma once

#include <concepts>
#include <cstddef>
#include <functional>
#include <initializer_list>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <utility>

namespace abex {

/// @brief Transparent hash functor for string-keyed hash containers.
///
/// Enables zero-allocation heterogeneous lookups using `std::string_view`,
/// `const char*`, or `const std::string&` without constructing a temporary
/// `std::string`.
struct TransparentStringHash {
  using is_transparent = void;

  [[nodiscard]] std::size_t operator()(std::string_view sv) const noexcept {
    return std::hash<std::string_view>{}(sv);
  }
};

/// @brief Transparent equality functor for string-keyed hash containers.
///
/// Compares any string-like keys convertible to `std::string_view`.
struct TransparentStringEqual {
  using is_transparent = void;

  [[nodiscard]] bool operator()(std::string_view lhs,
                                std::string_view rhs) const noexcept {
    return lhs == rhs;
  }
};

namespace detail {

template <typename Hash, typename KeyEqual>
concept TransparentLookup = requires {
  typename Hash::is_transparent;
  typename KeyEqual::is_transparent;
};

}  // namespace detail

/// @brief Swappable hash map wrapper over `std::unordered_map`.
///
/// Design invariants and contracts:
/// - Provides a stable, narrow API surface so the underlying v1
///   `std::unordered_map` can be swapped for an open-addressing flat hash map
///   in later optimization passes without modifying call sites.
/// - Supports zero-allocation heterogeneous lookup (`find`, `contains`,
///   `count`, `erase`, `at`, `try_emplace` on hit) whenever `Hash` and
///   `KeyEqual` declare `using is_transparent = void;`.
/// - Thread-safety: NOT thread-safe. Designed for single-writer core event
///   loop ownership; external synchronization is required for concurrent access.
/// - Iterator/reference stability: Inherits `std::unordered_map` guarantees
///   in v1 (references to values remain valid across rehash; iterators may be
///   invalidated on rehash). Callers should not rely on iterator stability
///   across insertions so future flat hash map implementations remain drop-in
///   compatible.
template <typename K, typename V, typename Hash = std::hash<K>,
          typename KeyEqual = std::equal_to<K>>
class HashMap {
 public:
  using underlying_type = std::unordered_map<K, V, Hash, KeyEqual>;
  using key_type = typename underlying_type::key_type;
  using mapped_type = typename underlying_type::mapped_type;
  using value_type = typename underlying_type::value_type;
  using size_type = typename underlying_type::size_type;
  using difference_type = typename underlying_type::difference_type;
  using hasher = typename underlying_type::hasher;
  using key_equal = typename underlying_type::key_equal;
  using reference = typename underlying_type::reference;
  using const_reference = typename underlying_type::const_reference;
  using iterator = typename underlying_type::iterator;
  using const_iterator = typename underlying_type::const_iterator;

  HashMap() = default;

  explicit HashMap(size_type initial_buckets) : map_(initial_buckets) {}

  HashMap(std::initializer_list<value_type> init) : map_(init) {}

  template <typename InputIt>
  HashMap(InputIt first, InputIt last) : map_(first, last) {}

  [[nodiscard]] bool empty() const noexcept { return map_.empty(); }
  [[nodiscard]] size_type size() const noexcept { return map_.size(); }
  [[nodiscard]] size_type bucket_count() const noexcept {
    return map_.bucket_count();
  }
  [[nodiscard]] float load_factor() const noexcept {
    return map_.load_factor();
  }

  void reserve(size_type count) { map_.reserve(count); }
  void rehash(size_type count) { map_.rehash(count); }
  void clear() noexcept { map_.clear(); }

  [[nodiscard]] iterator begin() noexcept { return map_.begin(); }
  [[nodiscard]] const_iterator begin() const noexcept { return map_.begin(); }
  [[nodiscard]] const_iterator cbegin() const noexcept { return map_.cbegin(); }

  [[nodiscard]] iterator end() noexcept { return map_.end(); }
  [[nodiscard]] const_iterator end() const noexcept { return map_.end(); }
  [[nodiscard]] const_iterator cend() const noexcept { return map_.cend(); }

  std::pair<iterator, bool> insert(const value_type& value) {
    return map_.insert(value);
  }

  std::pair<iterator, bool> insert(value_type&& value) {
    return map_.insert(std::move(value));
  }

  template <typename... Args>
  std::pair<iterator, bool> emplace(Args&&... args) {
    return map_.emplace(std::forward<Args>(args)...);
  }

  template <typename... Args>
  std::pair<iterator, bool> try_emplace(const K& key, Args&&... args) {
    return map_.try_emplace(key, std::forward<Args>(args)...);
  }

  template <typename... Args>
  std::pair<iterator, bool> try_emplace(K&& key, Args&&... args) {
    return map_.try_emplace(std::move(key), std::forward<Args>(args)...);
  }

  template <typename Key, typename... Args>
    requires detail::TransparentLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, K>) &&
             std::constructible_from<K, Key&&>
  std::pair<iterator, bool> try_emplace(Key&& key, Args&&... args) {
    if (auto it = map_.find(key); it != map_.end()) {
      return {it, false};
    }
    return map_.emplace(std::piecewise_construct,
                        std::forward_as_tuple(K(std::forward<Key>(key))),
                        std::forward_as_tuple(std::forward<Args>(args)...));
  }

  template <typename M>
  std::pair<iterator, bool> insert_or_assign(const K& key, M&& obj) {
    return map_.insert_or_assign(key, std::forward<M>(obj));
  }

  template <typename M>
  std::pair<iterator, bool> insert_or_assign(K&& key, M&& obj) {
    return map_.insert_or_assign(std::move(key), std::forward<M>(obj));
  }

  iterator erase(const_iterator pos) { return map_.erase(pos); }

  iterator erase(const_iterator first, const_iterator last) {
    return map_.erase(first, last);
  }

  size_type erase(const K& key) { return map_.erase(key); }

  template <typename Key>
    requires detail::TransparentLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, K>) &&
             (!std::convertible_to<Key, const_iterator>) &&
             (!std::convertible_to<Key, iterator>)
  size_type erase(const Key& key) {
    auto it = map_.find(key);
    if (it == map_.end()) {
      return 0;
    }
    map_.erase(it);
    return 1;
  }

  V& operator[](const K& key) { return map_[key]; }
  V& operator[](K&& key) { return map_[std::move(key)]; }

  [[nodiscard]] V& at(const K& key) { return map_.at(key); }
  [[nodiscard]] const V& at(const K& key) const { return map_.at(key); }

  template <typename Key>
    requires detail::TransparentLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, K>)
  [[nodiscard]] V& at(const Key& key) {
    auto it = map_.find(key);
    if (it == map_.end()) {
      throw std::out_of_range("HashMap::at: key not found");
    }
    return it->second;
  }

  template <typename Key>
    requires detail::TransparentLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, K>)
  [[nodiscard]] const V& at(const Key& key) const {
    auto it = map_.find(key);
    if (it == map_.end()) {
      throw std::out_of_range("HashMap::at: key not found");
    }
    return it->second;
  }

  [[nodiscard]] iterator find(const K& key) { return map_.find(key); }
  [[nodiscard]] const_iterator find(const K& key) const {
    return map_.find(key);
  }

  template <typename Key>
    requires detail::TransparentLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, K>)
  [[nodiscard]] iterator find(const Key& key) {
    return map_.find(key);
  }

  template <typename Key>
    requires detail::TransparentLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, K>)
  [[nodiscard]] const_iterator find(const Key& key) const {
    return map_.find(key);
  }

  [[nodiscard]] bool contains(const K& key) const {
    return map_.contains(key);
  }

  template <typename Key>
    requires detail::TransparentLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, K>)
  [[nodiscard]] bool contains(const Key& key) const {
    return map_.contains(key);
  }

  [[nodiscard]] size_type count(const K& key) const { return map_.count(key); }

  template <typename Key>
    requires detail::TransparentLookup<Hash, KeyEqual> &&
             (!std::same_as<std::remove_cvref_t<Key>, K>)
  [[nodiscard]] size_type count(const Key& key) const {
    return map_.count(key);
  }

  void swap(HashMap& other) noexcept { map_.swap(other.map_); }

  [[nodiscard]] friend bool operator==(const HashMap& lhs,
                                       const HashMap& rhs) {
    return lhs.map_ == rhs.map_;
  }

 private:
  underlying_type map_;
};

/// @brief String-keyed hash map with zero-allocation `std::string_view` lookup.
template <typename V>
using StringHashMap =
    HashMap<std::string, V, TransparentStringHash, TransparentStringEqual>;

}  // namespace abex
