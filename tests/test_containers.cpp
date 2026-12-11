#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <new>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/containers/hash_map.h"
#include "common/containers/object_pool.h"
#include "common/containers/set.h"
#include "common/containers/timer_queue.h"

namespace {

thread_local bool g_track_allocations = false;
thread_local std::size_t g_alloc_count = 0;

struct ScopedAllocCounter {
  ScopedAllocCounter() noexcept {
    g_alloc_count = 0;
    g_track_allocations = true;
  }
  ~ScopedAllocCounter() noexcept { g_track_allocations = false; }

  [[nodiscard]] std::size_t count() const noexcept { return g_alloc_count; }
};

}  // namespace

void* operator new(std::size_t size) {
  if (g_track_allocations) {
    ++g_alloc_count;
  }
  if (size == 0) {
    size = 1;
  }
  void* ptr = std::malloc(size);
  if (ptr == nullptr) {
    throw std::bad_alloc();
  }
  return ptr;
}

void operator delete(void* ptr) noexcept { std::free(ptr); }

void operator delete(void* ptr, std::size_t) noexcept { std::free(ptr); }

namespace abex::test_containers {

struct TrackedObj {
  inline static std::size_t ctor_count = 0;
  inline static std::size_t dtor_count = 0;
  inline static std::size_t live_count = 0;

  static void reset_counters() noexcept {
    ctor_count = 0;
    dtor_count = 0;
    live_count = 0;
  }

  std::uint64_t id{0};
  std::uint64_t payload{0};

  explicit TrackedObj(std::uint64_t id_in, std::uint64_t payload_in = 0)
      : id(id_in), payload(payload_in) {
    ++ctor_count;
    ++live_count;
  }

  TrackedObj(const TrackedObj&) = delete;
  TrackedObj& operator=(const TrackedObj&) = delete;

  ~TrackedObj() {
    ++dtor_count;
    --live_count;
  }
};

struct ThrowingObj {
  inline static std::size_t live_count = 0;
  int value{0};

  explicit ThrowingObj(int v, bool should_throw) : value(v) {
    if (should_throw) {
      throw std::runtime_error("intentional construction failure");
    }
    ++live_count;
  }

  ~ThrowingObj() { --live_count; }
};

struct alignas(64) CacheAlignedObj {
  std::uint64_t a{0};
  std::uint64_t b{0};
};

}  // namespace abex::test_containers

namespace {

using abex::HashMap;
using abex::ObjectPool;
using abex::Set;
using abex::StringHashMap;
using abex::TimerQueue;
using abex::test_containers::CacheAlignedObj;
using abex::test_containers::ThrowingObj;
using abex::test_containers::TrackedObj;

TEST(HashMapTest, BasicOperationsAndMutators) {
  HashMap<std::uint64_t, std::string> map;
  EXPECT_TRUE(map.empty());
  EXPECT_EQ(map.size(), 0u);

  auto [it1, inserted1] = map.insert({101, "alpha"});
  EXPECT_TRUE(inserted1);
  EXPECT_EQ(it1->second, "alpha");
  EXPECT_FALSE(map.empty());
  EXPECT_EQ(map.size(), 1u);

  auto [it2, inserted2] = map.try_emplace(101, "duplicate");
  EXPECT_FALSE(inserted2);
  EXPECT_EQ(it2->second, "alpha");

  auto [it3, inserted3] = map.insert_or_assign(101, "updated");
  EXPECT_FALSE(inserted3);
  EXPECT_EQ(it3->second, "updated");

  map[202] = "beta";
  EXPECT_EQ(map.at(202), "beta");
  EXPECT_THROW((void)map.at(999), std::out_of_range);

  EXPECT_TRUE(map.contains(101));
  EXPECT_EQ(map.count(202), 1u);
  EXPECT_FALSE(map.contains(303));

  EXPECT_EQ(map.erase(101), 1u);
  EXPECT_EQ(map.erase(101), 0u);
  EXPECT_FALSE(map.contains(101));
  EXPECT_EQ(map.size(), 1u);

  map.clear();
  EXPECT_TRUE(map.empty());
  EXPECT_EQ(map.size(), 0u);
}

TEST(HashMapTest, StringHashMapZeroAllocStringViewLookup) {
  StringHashMap<int> map;
  map.reserve(32);

  for (int i = 0; i < 16; ++i) {
    map.emplace("ord_" + std::to_string(i), i * 10);
  }

  // Non-null-terminated slices inside larger buffers.
  const std::string hit_backing = "prefix_ord_12_suffix";
  const std::string_view hit_sv(hit_backing.data() + 7, 6);
  const std::string miss_backing = "prefix_ord_99_suffix";
  const std::string_view true_miss_sv(miss_backing.data() + 7, 6);
  ASSERT_EQ(hit_sv, "ord_12");
  ASSERT_EQ(true_miss_sv, "ord_99");

  bool found_hit = false;
  int found_val = -1;
  bool contains_hit = false;
  bool contains_miss = true;
  std::size_t count_hit = 0;
  std::size_t allocs = 0;

  {
    ScopedAllocCounter counter;
    auto it = map.find(hit_sv);
    found_hit = (it != map.end());
    if (found_hit) {
      found_val = it->second;
    }
    contains_hit = map.contains(hit_sv);
    contains_miss = map.contains(true_miss_sv);
    count_hit = map.count(hit_sv);
    auto [te_it, te_inserted] = map.try_emplace(hit_sv, 999);
    (void)te_it;
    (void)te_inserted;
    allocs = counter.count();
  }

  EXPECT_EQ(allocs, 0u);
  EXPECT_TRUE(found_hit);
  EXPECT_EQ(found_val, 120);
  EXPECT_TRUE(contains_hit);
  EXPECT_FALSE(contains_miss);
  EXPECT_EQ(count_hit, 1u);

  // Heterogeneous erase with string_view also requires zero allocations.
  std::size_t erased = 0;
  {
    ScopedAllocCounter counter;
    erased = map.erase(hit_sv);
    allocs = counter.count();
  }
  EXPECT_EQ(allocs, 0u);
  EXPECT_EQ(erased, 1u);
  EXPECT_FALSE(map.contains("ord_12"));
}

TEST(HashMapTest, InsertEraseAndRehashStress) {
  StringHashMap<std::uint64_t> map;
  constexpr int kCount = 2000;

  for (int i = 0; i < kCount; ++i) {
    auto [it, inserted] = map.emplace("key_" + std::to_string(i), i);
    ASSERT_TRUE(inserted);
    ASSERT_EQ(it->second, static_cast<std::uint64_t>(i));
  }
  EXPECT_EQ(map.size(), static_cast<std::size_t>(kCount));

  map.rehash(4096);
  EXPECT_GE(map.bucket_count(), 4096u);

  for (int i = 0; i < kCount; i += 2) {
    const std::string k = "key_" + std::to_string(i);
    EXPECT_EQ(map.erase(std::string_view{k}), 1u);
  }
  EXPECT_EQ(map.size(), static_cast<std::size_t>(kCount / 2));

  for (int i = 0; i < kCount; ++i) {
    const std::string k = "key_" + std::to_string(i);
    if (i % 2 == 0) {
      EXPECT_FALSE(map.contains(std::string_view{k}));
    } else {
      auto it = map.find(std::string_view{k});
      ASSERT_NE(it, map.end());
      EXPECT_EQ(it->second, static_cast<std::uint64_t>(i));
    }
  }
}

TEST(SetTest, DedupInsertContainsEraseAndClear) {
  Set<std::uint64_t> seen_event_keys;
  EXPECT_TRUE(seen_event_keys.empty());
  EXPECT_EQ(seen_event_keys.size(), 0u);

  EXPECT_TRUE(seen_event_keys.insert(10001ULL).second);
  EXPECT_FALSE(seen_event_keys.insert(10001ULL).second);
  EXPECT_TRUE(seen_event_keys.insert(10002ULL).second);
  EXPECT_EQ(seen_event_keys.size(), 2u);
  EXPECT_FALSE(seen_event_keys.empty());

  EXPECT_TRUE(seen_event_keys.contains(10001ULL));
  EXPECT_TRUE(seen_event_keys.contains(10002ULL));
  EXPECT_FALSE(seen_event_keys.contains(10003ULL));

  EXPECT_EQ(seen_event_keys.erase(10001ULL), 1u);
  EXPECT_EQ(seen_event_keys.erase(10001ULL), 0u);
  EXPECT_FALSE(seen_event_keys.contains(10001ULL));
  EXPECT_EQ(seen_event_keys.size(), 1u);

  // Re-inserting after erase succeeds.
  EXPECT_TRUE(seen_event_keys.insert(10001ULL).second);
  EXPECT_EQ(seen_event_keys.size(), 2u);

  seen_event_keys.clear();
  EXPECT_TRUE(seen_event_keys.empty());
  EXPECT_EQ(seen_event_keys.size(), 0u);
}

TEST(SetTest, TransparentStringTradeIdDedup) {
  Set<std::string, abex::TransparentStringHash, abex::TransparentStringEqual>
      trade_ids;

  EXPECT_TRUE(trade_ids.insert("deribit-trd-9001").second);
  EXPECT_FALSE(trade_ids.emplace("deribit-trd-9001").second);

  const std::string buf = "xxxderibit-trd-9001yyy";
  const std::string_view sv(buf.data() + 3, 16);
  EXPECT_TRUE(trade_ids.contains(sv));
  EXPECT_EQ(trade_ids.erase(sv), 1u);
  EXPECT_FALSE(trade_ids.contains(sv));
}

TEST(ObjectPoolTest, RejectsZeroSlabCapacity) {
  EXPECT_THROW((ObjectPool<int>(0)), std::invalid_argument);
}

TEST(ObjectPoolTest, PointerStabilityAcrossMultipleSlabGrowths) {
  TrackedObj::reset_counters();
  constexpr std::size_t kSlabCap = 8;
  constexpr std::size_t kTotalObjects = 64;  // 8 slabs (> 5 slab growths)

  ObjectPool<TrackedObj> pool(kSlabCap);
  EXPECT_EQ(pool.active_count(), 0u);
  EXPECT_EQ(pool.slab_count(), 0u);
  EXPECT_EQ(pool.capacity(), 0u);
  EXPECT_EQ(pool.slab_capacity(), kSlabCap);

  std::vector<TrackedObj*> ptrs;
  ptrs.reserve(kTotalObjects);

  for (std::size_t i = 0; i < kTotalObjects; ++i) {
    TrackedObj* p = pool.acquire(i, i * 100 + 7);
    ASSERT_NE(p, nullptr);
    EXPECT_TRUE(pool.owns(p));
    ptrs.push_back(p);
  }

  EXPECT_EQ(pool.active_count(), kTotalObjects);
  EXPECT_EQ(pool.slab_count(), 8u);
  EXPECT_EQ(pool.capacity(), kTotalObjects);
  EXPECT_EQ(TrackedObj::live_count, kTotalObjects);

  // Verify every previously acquired pointer still points to its intact object.
  for (std::size_t i = 0; i < kTotalObjects; ++i) {
    EXPECT_EQ(ptrs[i]->id, i);
    EXPECT_EQ(ptrs[i]->payload, i * 100 + 7);
  }

  for (TrackedObj* p : ptrs) {
    pool.release(p);
  }
  EXPECT_EQ(pool.active_count(), 0u);
  EXPECT_EQ(TrackedObj::live_count, 0u);
  EXPECT_EQ(TrackedObj::ctor_count, kTotalObjects);
  EXPECT_EQ(TrackedObj::dtor_count, kTotalObjects);
}

TEST(ObjectPoolTest, FreelistLifoSlotReuse) {
  TrackedObj::reset_counters();
  ObjectPool<TrackedObj> pool(4);

  TrackedObj* p0 = pool.acquire(0);
  TrackedObj* p1 = pool.acquire(1);
  TrackedObj* p2 = pool.acquire(2);
  TrackedObj* p3 = pool.acquire(3);
  EXPECT_EQ(pool.slab_count(), 1u);

  // Release p1, then p3 -> LIFO freelist top is p3, then p1.
  pool.release(p1);
  pool.release(p3);
  EXPECT_EQ(pool.active_count(), 2u);

  TrackedObj* r1 = pool.acquire(103);
  TrackedObj* r2 = pool.acquire(101);
  EXPECT_EQ(r1, p3);
  EXPECT_EQ(r2, p1);
  EXPECT_EQ(pool.slab_count(), 1u);
  EXPECT_EQ(pool.active_count(), 4u);

  pool.release(p0);
  pool.release(p2);
  pool.release(r1);
  pool.release(r2);
  EXPECT_EQ(TrackedObj::live_count, 0u);
}

TEST(ObjectPoolTest, DestructorCleansUpUnreleasedObjects) {
  TrackedObj::reset_counters();
  {
    ObjectPool<TrackedObj> pool(4);
    std::vector<TrackedObj*> acquired;
    for (std::size_t i = 0; i < 11; ++i) {
      acquired.push_back(pool.acquire(i));
    }
    EXPECT_EQ(pool.slab_count(), 3u);
    EXPECT_EQ(pool.active_count(), 11u);

    // Release only a subset; leave 7 objects still live when pool is destroyed.
    pool.release(acquired[0]);
    pool.release(acquired[4]);
    pool.release(acquired[7]);
    pool.release(acquired[10]);
    EXPECT_EQ(pool.active_count(), 7u);
    EXPECT_EQ(TrackedObj::live_count, 7u);
  }
  EXPECT_EQ(TrackedObj::live_count, 0u);
  EXPECT_EQ(TrackedObj::ctor_count, 11u);
  EXPECT_EQ(TrackedObj::dtor_count, 11u);
}

TEST(ObjectPoolTest, SafetyGuardsAndAlignmentAndExceptions) {
  TrackedObj::reset_counters();
  ObjectPool<TrackedObj> pool(4);
  pool.release(nullptr);
  EXPECT_EQ(pool.active_count(), 0u);

  TrackedObj stack_obj(999);
  EXPECT_FALSE(pool.owns(&stack_obj));

  TrackedObj* p = pool.acquire(42);
  EXPECT_TRUE(pool.owns(p));
  const auto* misaligned =
      reinterpret_cast<const TrackedObj*>(reinterpret_cast<const char*>(p) + 1);
  EXPECT_FALSE(pool.owns(misaligned));

  pool.release(p);
  EXPECT_EQ(pool.active_count(), 0u);
  // Double-release on pool-owned slot must not corrupt freelist or count.
  pool.release(p);
  EXPECT_EQ(pool.active_count(), 0u);
  EXPECT_EQ(TrackedObj::live_count, 1u);  // Only stack_obj remains live.

  // Exception safety during acquire.
  ThrowingObj::live_count = 0;
  ObjectPool<ThrowingObj> throw_pool(2);
  ThrowingObj* ok1 = throw_pool.acquire(1, false);
  EXPECT_THROW((void)throw_pool.acquire(2, true), std::runtime_error);
  EXPECT_EQ(throw_pool.active_count(), 1u);
  EXPECT_EQ(ThrowingObj::live_count, 1u);
  ThrowingObj* ok2 = throw_pool.acquire(3, false);
  EXPECT_EQ(throw_pool.slab_count(), 1u);
  EXPECT_EQ(ok2->value, 3);
  throw_pool.release(ok1);
  throw_pool.release(ok2);
  EXPECT_EQ(ThrowingObj::live_count, 0u);

  // Over-aligned type support.
  ObjectPool<CacheAlignedObj> aligned_pool(4);
  for (int i = 0; i < 8; ++i) {
    CacheAlignedObj* aligned_ptr = aligned_pool.acquire();
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(aligned_ptr) % 64u, 0u);
  }

  // Tiny scalar type smaller than pointer size.
  ObjectPool<std::uint8_t> byte_pool(4);
  std::uint8_t* b0 = byte_pool.acquire(std::uint8_t{0xAB});
  std::uint8_t* b1 = byte_pool.acquire(std::uint8_t{0xCD});
  EXPECT_EQ(*b0, 0xABu);
  EXPECT_EQ(*b1, 0xCDu);
  byte_pool.release(b0);
  EXPECT_EQ(*b1, 0xCDu);
  byte_pool.release(b1);
}

TEST(ObjectPoolTest, MoveSemanticsPreserveOwnershipAndCleanup) {
  TrackedObj::reset_counters();
  ObjectPool<TrackedObj> pool_a(4);
  TrackedObj* p1 = pool_a.acquire(1);
  TrackedObj* p2 = pool_a.acquire(2);

  ObjectPool<TrackedObj> pool_b(std::move(pool_a));
  EXPECT_EQ(pool_a.active_count(), 0u);
  EXPECT_EQ(pool_a.capacity(), 0u);
  EXPECT_EQ(pool_b.active_count(), 2u);
  EXPECT_TRUE(pool_b.owns(p1));
  EXPECT_TRUE(pool_b.owns(p2));

  ObjectPool<TrackedObj> pool_c(2);
  (void)pool_c.acquire(99);  // Will be cleanly destroyed by move assignment.
  pool_c = std::move(pool_b);
  EXPECT_EQ(pool_c.active_count(), 2u);
  EXPECT_TRUE(pool_c.owns(p1));
  EXPECT_EQ(TrackedObj::live_count, 2u);
}

TEST(ObjectPoolTest, RandomizedStress10000Ops) {
  TrackedObj::reset_counters();
  ObjectPool<TrackedObj> pool(32);
  std::vector<std::pair<TrackedObj*, std::uint64_t>> live;
  std::mt19937_64 rng(20261211ULL);

  std::uint64_t next_seq = 1;
  constexpr int kOps = 10000;
  for (int op = 0; op < kOps; ++op) {
    const bool do_acquire = live.empty() || (rng() % 100 < 55);
    if (do_acquire) {
      const std::uint64_t id = next_seq++;
      const std::uint64_t payload = id ^ 0xA5A55A5A12345678ULL;
      TrackedObj* ptr = pool.acquire(id, payload);
      ASSERT_NE(ptr, nullptr);
      live.emplace_back(ptr, id);
    } else {
      const std::size_t idx = rng() % live.size();
      auto [ptr, expected_id] = live[idx];
      ASSERT_EQ(ptr->id, expected_id);
      ASSERT_EQ(ptr->payload, expected_id ^ 0xA5A55A5A12345678ULL);
      pool.release(ptr);
      live[idx] = live.back();
      live.pop_back();
    }
    ASSERT_EQ(pool.active_count(), live.size());
    ASSERT_EQ(TrackedObj::live_count, live.size());
  }

  for (auto [ptr, expected_id] : live) {
    EXPECT_EQ(ptr->id, expected_id);
    pool.release(ptr);
  }
  EXPECT_EQ(pool.active_count(), 0u);
  EXPECT_EQ(TrackedObj::live_count, 0u);
  EXPECT_EQ(TrackedObj::ctor_count, TrackedObj::dtor_count);
}

TEST(TimerQueueTest, OrderingAndPartialPoll) {
  TimerQueue tq;
  EXPECT_TRUE(tq.empty());
  EXPECT_EQ(tq.active_count(), 0u);
  EXPECT_FALSE(tq.next_deadline_ns().has_value());
  EXPECT_EQ(tq.poll_expired(1000), 0u);

  std::vector<int> fired;
  const auto id300 = tq.schedule(300, [&] { fired.push_back(300); });
  const auto id100 = tq.schedule(100, [&] { fired.push_back(100); });
  const auto id200 = tq.schedule(200, [&] { fired.push_back(200); });
  EXPECT_NE(id100, 0u);
  EXPECT_NE(id200, 0u);
  EXPECT_NE(id300, 0u);
  EXPECT_EQ(tq.active_count(), 3u);
  EXPECT_EQ(tq.next_deadline_ns(), 100);

  EXPECT_EQ(tq.poll_expired(99), 0u);
  EXPECT_EQ(tq.active_count(), 3u);

  EXPECT_EQ(tq.poll_expired(200), 2u);
  EXPECT_EQ(fired, (std::vector<int>{100, 200}));
  EXPECT_EQ(tq.active_count(), 1u);
  EXPECT_EQ(tq.next_deadline_ns(), 300);

  EXPECT_EQ(tq.poll_expired(300), 1u);
  EXPECT_EQ(fired, (std::vector<int>{100, 200, 300}));
  EXPECT_TRUE(tq.empty());
  EXPECT_FALSE(tq.next_deadline_ns().has_value());
}

TEST(TimerQueueTest, EqualDeadlineFifoByTimerId) {
  TimerQueue tq;
  std::vector<int> order;

  for (int i = 0; i < 10; ++i) {
    tq.schedule(500, [&, i] { order.push_back(i); });
  }
  EXPECT_EQ(tq.poll_expired(500), 10u);
  EXPECT_EQ(order, (std::vector<int>{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}));
}

TEST(TimerQueueTest, CancelHeadMiddleTailAndNextDeadlineSkipping) {
  TimerQueue tq;
  std::vector<int> fired;

  const auto id10 = tq.schedule(10, [&] { fired.push_back(10); });
  const auto id20 = tq.schedule(20, [&] { fired.push_back(20); });
  const auto id30 = tq.schedule(30, [&] { fired.push_back(30); });
  const auto id40 = tq.schedule(40, [&] { fired.push_back(40); });

  EXPECT_EQ(tq.next_deadline_ns(), 10);

  // Cancel head: next_deadline_ns() must skip canceled entry and return 20.
  EXPECT_TRUE(tq.cancel(id10));
  EXPECT_FALSE(tq.cancel(id10));  // Already canceled.
  EXPECT_EQ(tq.active_count(), 3u);
  EXPECT_EQ(tq.next_deadline_ns(), 20);

  // Cancel middle (30) and tail (40).
  EXPECT_TRUE(tq.cancel(id30));
  EXPECT_TRUE(tq.cancel(id40));
  EXPECT_EQ(tq.active_count(), 1u);
  EXPECT_EQ(tq.next_deadline_ns(), 20);

  // Unknown id cannot be canceled.
  EXPECT_FALSE(tq.cancel(999999));

  EXPECT_EQ(tq.poll_expired(100), 1u);
  EXPECT_EQ(fired, (std::vector<int>{20}));
  EXPECT_FALSE(tq.cancel(id20));  // Already fired.
  EXPECT_FALSE(tq.next_deadline_ns().has_value());

  (void)tq.schedule(500, [&] { fired.push_back(500); });
  EXPECT_EQ(tq.active_count(), 1u);
  tq.clear();
  EXPECT_TRUE(tq.empty());
  EXPECT_EQ(tq.active_count(), 0u);
  EXPECT_FALSE(tq.next_deadline_ns().has_value());
  EXPECT_EQ(tq.poll_expired(1000), 0u);
}

TEST(TimerQueueTest, ReentrantScheduleAndCancelInsideCallbacks) {
  TimerQueue tq;
  std::vector<std::string> log;

  TimerQueue::TimerId id_a = 0;
  TimerQueue::TimerId id_b = 0;
  TimerQueue::TimerId id_c = 0;

  id_a = tq.schedule(100, [&] {
    log.push_back("A");
    // Self-cancel inside own callback must return false (already popped).
    EXPECT_FALSE(tq.cancel(id_a));
    // Cancel another timer with the same deadline before it fires.
    EXPECT_TRUE(tq.cancel(id_b));
    // Schedule an immediate timer (deadline <= now_ns) and a future timer.
    (void)tq.schedule(100, [&] { log.push_back("A_immediate"); });
    (void)tq.schedule(250, [&] { log.push_back("A_future"); });
  });

  id_b = tq.schedule(100, [&] { log.push_back("B_should_not_fire"); });
  id_c = tq.schedule(150, [&] {
    log.push_back("C");
    EXPECT_EQ(tq.active_count(), 1u);  // Only A_future remains active.
  });

  const std::size_t fired_100 = tq.poll_expired(100);
  EXPECT_EQ(fired_100, 2u);  // A + A_immediate
  EXPECT_EQ(log, (std::vector<std::string>{"A", "A_immediate"}));
  EXPECT_EQ(tq.active_count(), 2u);
  EXPECT_EQ(tq.next_deadline_ns(), 150);

  const std::size_t fired_300 = tq.poll_expired(300);
  EXPECT_EQ(fired_300, 2u);  // C + A_future
  EXPECT_EQ(log,
            (std::vector<std::string>{"A", "A_immediate", "C", "A_future"}));
  EXPECT_TRUE(tq.empty());
  (void)id_c;
}

TEST(TimerQueueTest, RandomizedScheduleCancelAndPollStress) {
  TimerQueue tq;
  std::mt19937_64 rng(424242ULL);

  struct ScheduledItem {
    TimerQueue::TimerId id;
    std::int64_t deadline;
    bool canceled{false};
  };
  std::vector<ScheduledItem> items;
  std::vector<std::pair<std::int64_t, TimerQueue::TimerId>> fired_log;

  constexpr int kCount = 1000;
  for (int i = 0; i < kCount; ++i) {
    const std::int64_t deadline = static_cast<std::int64_t>(rng() % 500);
    TimerQueue::TimerId id = 0;
    // Capture by value once id is assigned via pointer or index?
    // Schedule returns id, so store index and read items[i].id inside callback.
    id = tq.schedule(deadline, [&, i, deadline] {
      fired_log.emplace_back(deadline, items[static_cast<std::size_t>(i)].id);
    });
    items.push_back({id, deadline, false});
  }

  std::size_t expected_active = kCount;
  for (auto& item : items) {
    if ((rng() % 100) < 40) {
      ASSERT_TRUE(tq.cancel(item.id));
      item.canceled = true;
      --expected_active;
    }
  }
  EXPECT_EQ(tq.active_count(), expected_active);

  std::size_t total_fired = 0;
  for (std::int64_t now = 0; now <= 500; now += 25) {
    total_fired += tq.poll_expired(now);
  }
  EXPECT_EQ(total_fired, expected_active);
  EXPECT_TRUE(tq.empty());
  EXPECT_FALSE(tq.next_deadline_ns().has_value());

  ASSERT_EQ(fired_log.size(), expected_active);
  for (std::size_t i = 1; i < fired_log.size(); ++i) {
    EXPECT_LE(fired_log[i - 1], fired_log[i]);
  }
}

}  // namespace
