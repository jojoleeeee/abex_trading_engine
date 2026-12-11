#include "common/buffer/bounded_ring.h"
#include "common/buffer/byte_buffer.h"
#include "common/buffer/spsc_ring.h"
#include "common/shm/shm_layout.h"
#include "common/util/inplace_task.h"

#include <gtest/gtest.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <numeric>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using abex::BoundedRing;
using abex::ByteBuffer;
using abex::InplaceTask;
using abex::OverflowPolicy;
using abex::REC_FLAG_NONE;
using abex::REC_FLAG_PAD;
using abex::SpscByteRing;
using abex::SpscRecHeader;
using abex::SpscRingHeader;

// ---------------------------------------------------------------------------
// ByteBuffer Tests
// ---------------------------------------------------------------------------

TEST(ByteBufferTest, InitialStateAndDefaultCapacity) {
  ByteBuffer buf;
  EXPECT_EQ(buf.capacity(), ByteBuffer::kDefaultInitialCapacity);
  EXPECT_EQ(buf.readable(), 0u);
  EXPECT_EQ(buf.write_avail(), ByteBuffer::kDefaultInitialCapacity);
  EXPECT_TRUE(buf.empty());
  EXPECT_NE(buf.write_ptr(), nullptr);
  EXPECT_NE(buf.read_ptr(), nullptr);
}

TEST(ByteBufferTest, LinearWriteReadPartialConsumeCompactAndAutoReset) {
  ByteBuffer buf(16);
  EXPECT_EQ(buf.capacity(), 16u);

  const std::string_view part1 = "Hello, ";
  std::memcpy(buf.write_ptr(), part1.data(), part1.size());
  buf.commit(part1.size());
  EXPECT_EQ(buf.readable(), 7u);
  EXPECT_EQ(buf.write_avail(), 9u);

  const std::string_view part2 = "ABEX!";
  std::memcpy(buf.write_ptr(), part2.data(), part2.size());
  buf.commit(part2.size());
  EXPECT_EQ(buf.readable(), 12u);
  EXPECT_EQ(buf.write_avail(), 4u);

  std::string_view read_all(reinterpret_cast<const char*>(buf.read_ptr()),
                            buf.readable());
  EXPECT_EQ(read_all, "Hello, ABEX!");

  // Partial consume does not auto-reset
  buf.consume(7);
  EXPECT_EQ(buf.readable(), 5u);
  EXPECT_EQ(buf.write_avail(), 4u);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(buf.read_ptr()),
                             buf.readable()),
            "ABEX!");

  // Compact reclaims consumed prefix without reallocating
  buf.compact();
  EXPECT_EQ(buf.capacity(), 16u);
  EXPECT_EQ(buf.readable(), 5u);
  EXPECT_EQ(buf.write_avail(), 11u);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(buf.read_ptr()),
                             buf.readable()),
            "ABEX!");

  // Full consume triggers auto-reset when readable() reaches 0
  buf.consume(5);
  EXPECT_EQ(buf.readable(), 0u);
  EXPECT_TRUE(buf.empty());
  EXPECT_EQ(buf.write_avail(), 16u);
  EXPECT_EQ(buf.capacity(), 16u);
}

TEST(ByteBufferTest, SteadyStateZeroReallocationAndReserveGrowth) {
  ByteBuffer buf(32);

  // Repeat write + full consume cycles larger in total than capacity without growing
  for (int i = 0; i < 100; ++i) {
    buf.append("0123456789abcdef01234567");  // 24 bytes
    EXPECT_EQ(buf.readable(), 24u);
    buf.consume(24);
    EXPECT_EQ(buf.write_avail(), 32u);
    EXPECT_EQ(buf.capacity(), 32u);
  }

  // Write 20, consume 16 -> 4 readable, 12 write_avail.
  // Requesting reserve(20) can be satisfied by compacting (28 >= 20) with 0 growth!
  buf.append(std::string(20, 'A'));
  buf.consume(16);
  EXPECT_EQ(buf.readable(), 4u);
  EXPECT_EQ(buf.write_avail(), 12u);
  buf.reserve(20);
  EXPECT_EQ(buf.capacity(), 32u);
  EXPECT_EQ(buf.write_avail(), 28u);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(buf.read_ptr()),
                             buf.readable()),
            "AAAA");

  // Requesting more than total capacity triggers growth while preserving unread bytes
  buf.reserve(64);
  EXPECT_GE(buf.capacity(), 68u);
  EXPECT_GE(buf.write_avail(), 64u);
  EXPECT_EQ(buf.readable(), 4u);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(buf.read_ptr()),
                             buf.readable()),
            "AAAA");

  buf.clear();
  EXPECT_EQ(buf.readable(), 0u);
  EXPECT_EQ(buf.write_avail(), buf.capacity());
}

TEST(ByteBufferTest, OutOfBoundsAndZeroCapacity) {
  ByteBuffer zero_buf(0);
  EXPECT_EQ(zero_buf.capacity(), 0u);
  EXPECT_EQ(zero_buf.write_avail(), 0u);
  zero_buf.append("abex");
  EXPECT_GE(zero_buf.capacity(), 4u);
  EXPECT_EQ(zero_buf.readable(), 4u);

  EXPECT_THROW(zero_buf.commit(zero_buf.write_avail() + 1), std::out_of_range);
  EXPECT_THROW(zero_buf.consume(5), std::out_of_range);
}

// ---------------------------------------------------------------------------
// BoundedRing Tests
// ---------------------------------------------------------------------------

struct LifetimeCounter {
  int value = 0;
  std::atomic<int>* live_count = nullptr;

  LifetimeCounter(int v, std::atomic<int>* counter)
      : value(v), live_count(counter) {
    live_count->fetch_add(1, std::memory_order_relaxed);
  }
  LifetimeCounter(const LifetimeCounter& other)
      : value(other.value), live_count(other.live_count) {
    live_count->fetch_add(1, std::memory_order_relaxed);
  }
  LifetimeCounter(LifetimeCounter&& other) noexcept
      : value(other.value), live_count(other.live_count) {
    live_count->fetch_add(1, std::memory_order_relaxed);
  }
  LifetimeCounter& operator=(const LifetimeCounter&) = default;
  LifetimeCounter& operator=(LifetimeCounter&&) noexcept = default;
  ~LifetimeCounter() {
    if (live_count) {
      live_count->fetch_sub(1, std::memory_order_relaxed);
    }
  }
};

TEST(BoundedRingTest, FifoOrderingWrapAroundAndStrictReject) {
  static_assert(BoundedRing<int>::kOverflowPolicy == OverflowPolicy::Reject);

  BoundedRing<int> ring(4);
  EXPECT_EQ(ring.capacity(), 4u);
  EXPECT_EQ(ring.size(), 0u);
  EXPECT_TRUE(ring.empty());
  EXPECT_FALSE(ring.full());
  EXPECT_EQ(ring.try_pop(), std::nullopt);

  int dummy = 0;
  EXPECT_FALSE(ring.try_pop(dummy));

  EXPECT_TRUE(ring.try_push(10));
  EXPECT_TRUE(ring.try_push(20));
  EXPECT_TRUE(ring.try_push(30));
  EXPECT_TRUE(ring.try_push(40));
  EXPECT_TRUE(ring.full());
  EXPECT_FALSE(ring.empty());
  EXPECT_EQ(ring.size(), 4u);

  // Strict OverflowPolicy::Reject: must return false and preserve existing items
  const int rejected_lval = 50;
  EXPECT_FALSE(ring.try_push(rejected_lval));
  EXPECT_FALSE(ring.try_push(60));
  EXPECT_EQ(ring.size(), 4u);

  EXPECT_EQ(ring.try_pop(), 10);
  EXPECT_EQ(ring.try_pop(), 20);
  EXPECT_FALSE(ring.full());
  EXPECT_EQ(ring.size(), 2u);

  // Wrap around tail and head repeatedly
  EXPECT_TRUE(ring.try_push(50));
  EXPECT_TRUE(ring.try_push(60));
  EXPECT_TRUE(ring.full());
  EXPECT_FALSE(ring.try_push(70));

  for (int expected : {30, 40, 50, 60}) {
    int out = -1;
    ASSERT_TRUE(ring.try_pop(out));
    EXPECT_EQ(out, expected);
  }
  EXPECT_TRUE(ring.empty());
  EXPECT_EQ(ring.size(), 0u);
}

TEST(BoundedRingTest, MoveOnlyTypesAndDestructionTracking) {
  BoundedRing<std::unique_ptr<int>> ptr_ring(3);
  EXPECT_TRUE(ptr_ring.try_push(std::make_unique<int>(1)));
  EXPECT_TRUE(ptr_ring.try_push(std::make_unique<int>(2)));
  EXPECT_TRUE(ptr_ring.try_push(std::make_unique<int>(3)));
  auto extra = std::make_unique<int>(4);
  EXPECT_FALSE(ptr_ring.try_push(std::move(extra)));
  // On rejection, caller's moved-from object was never moved out!
  ASSERT_NE(extra, nullptr);
  EXPECT_EQ(*extra, 4);

  auto p1 = ptr_ring.try_pop();
  ASSERT_TRUE(p1.has_value());
  EXPECT_EQ(**p1, 1);

  std::atomic<int> live{0};
  {
    BoundedRing<LifetimeCounter> life_ring(4);
    EXPECT_TRUE(life_ring.try_push(LifetimeCounter{1, &live}));
    EXPECT_TRUE(life_ring.try_push(LifetimeCounter{2, &live}));
    EXPECT_TRUE(life_ring.try_push(LifetimeCounter{3, &live}));
    EXPECT_EQ(live.load(), 3);

    auto popped = life_ring.try_pop();
    ASSERT_TRUE(popped.has_value());
    EXPECT_EQ(popped->value, 1);
    popped.reset();
    EXPECT_EQ(live.load(), 2);

    life_ring.clear();
    EXPECT_TRUE(life_ring.empty());
    EXPECT_EQ(live.load(), 0);

    EXPECT_TRUE(life_ring.try_push(LifetimeCounter{9, &live}));
    EXPECT_EQ(live.load(), 1);
  }
  EXPECT_EQ(live.load(), 0);
}

TEST(BoundedRingTest, ZeroCapacityEdgeCase) {
  BoundedRing<int> ring(0);
  EXPECT_EQ(ring.capacity(), 0u);
  EXPECT_EQ(ring.size(), 0u);
  EXPECT_TRUE(ring.empty());
  EXPECT_TRUE(ring.full());
  EXPECT_FALSE(ring.try_push(1));
  EXPECT_EQ(ring.try_pop(), std::nullopt);
}

// ---------------------------------------------------------------------------
// ShmHeader & shm_layout Tests
// ---------------------------------------------------------------------------

TEST(ShmLayoutTest, StaticLayoutAndAlignmentHelpers) {
  using namespace abex::shm;

  static_assert(sizeof(ShmHeader) == 512);
  static_assert(alignof(ShmHeader) == 64);
  static_assert(sizeof(ShmRegionDesc) == 64);
  static_assert(static_cast<std::uint32_t>(RegionType::SPSC_QUEUE) == 1u);

  EXPECT_FALSE(is_power_of_two(0));
  EXPECT_TRUE(is_power_of_two(1));
  EXPECT_TRUE(is_power_of_two(2));
  EXPECT_FALSE(is_power_of_two(3));
  EXPECT_TRUE(is_power_of_two(64));
  EXPECT_TRUE(is_power_of_two(4096));
  EXPECT_FALSE(is_power_of_two(4095));

  EXPECT_EQ(align_up(0, 64), 0u);
  EXPECT_EQ(align_up(1, 64), 64u);
  EXPECT_EQ(align_up(64, 64), 64u);
  EXPECT_EQ(align_up(65, 64), 128u);
  EXPECT_EQ(align_up(512, 4096), 4096u);
}

TEST(ShmLayoutTest, InitAddFindAndValidateHeader) {
  using namespace abex::shm;

  constexpr std::size_t kTotalSize = 16384;
  ShmHeader hdr{};
  init_shm_header(hdr, kTotalSize, 123456789ULL, 4242u);

  EXPECT_TRUE(validate_shm_header(hdr, kTotalSize));
  EXPECT_TRUE(add_region(hdr, RegionType::SPSC_QUEUE, "wal_ring", 512, 4096));
  EXPECT_TRUE(add_region(hdr, RegionType::LOG_RING, "log_core", 4608, 4096));
  EXPECT_EQ(hdr.region_count, 2u);
  EXPECT_TRUE(validate_shm_header(hdr, kTotalSize));

  const ShmRegionDesc* found = find_region(hdr, "wal_ring");
  ASSERT_NE(found, nullptr);
  EXPECT_EQ(found->type, RegionType::SPSC_QUEUE);
  EXPECT_EQ(found->offset, 512u);
  EXPECT_EQ(found->size, 4096u);
  EXPECT_EQ(find_region(hdr, "missing"), nullptr);

  // Overlapping region must be rejected
  EXPECT_FALSE(add_region(hdr, RegionType::SPSC_QUEUE, "overlap", 4096, 1024));
  // Misaligned offset must be rejected
  EXPECT_FALSE(add_region(hdr, RegionType::SPSC_QUEUE, "unaligned", 8705, 512));
  // Out-of-bounds region must be rejected
  EXPECT_FALSE(add_region(hdr, RegionType::SPSC_QUEUE, "oob", 16384 - 64, 128));
}

TEST(ShmLayoutTest, ValidationRejectsCorruptHeaders) {
  using namespace abex::shm;

  constexpr std::size_t kTotalSize = 8192;
  ShmHeader hdr{};
  init_shm_header(hdr, kTotalSize);
  ASSERT_TRUE(add_region(hdr, RegionType::SPSC_QUEUE, "q0", 512, 2048));
  ASSERT_TRUE(validate_shm_header(hdr, kTotalSize));

  std::string_view err;
  EXPECT_FALSE(validate_shm_header(hdr, 256, &err));  // mapped_size too small

  {
    ShmHeader bad = hdr;
    bad.magic = 0xDEADBEEFULL;
    EXPECT_FALSE(validate_shm_header(bad, kTotalSize, &err));
  }
  {
    ShmHeader bad = hdr;
    bad.version = 99;
    EXPECT_FALSE(validate_shm_header(bad, kTotalSize, &err));
  }
  {
    ShmHeader bad = hdr;
    bad.header_size = 256;
    EXPECT_FALSE(validate_shm_header(bad, kTotalSize, &err));
  }
  {
    ShmHeader bad = hdr;
    bad.total_size = kTotalSize + 1;
    EXPECT_FALSE(validate_shm_header(bad, kTotalSize, &err));
  }
  {
    ShmHeader bad = hdr;
    bad.region_count = kMaxRegions + 1;
    EXPECT_FALSE(validate_shm_header(bad, kTotalSize, &err));
  }
  {
    ShmHeader bad = hdr;
    bad.regions[0].offset = 64;  // inside ShmHeader
    EXPECT_FALSE(validate_shm_header(bad, kTotalSize, &err));
  }
  {
    ShmHeader bad = hdr;
    bad.regions[0].offset = 516;  // not 64-byte aligned
    EXPECT_FALSE(validate_shm_header(bad, kTotalSize, &err));
  }
  {
    ShmHeader bad = hdr;
    bad.regions[0].size = std::numeric_limits<std::uint64_t>::max();
    EXPECT_FALSE(validate_shm_header(bad, kTotalSize, &err));
  }
}

// ---------------------------------------------------------------------------
// SpscByteRing Tests
// ---------------------------------------------------------------------------

TEST(SpscByteRingTest, HeaderCacheLineLayoutAndInvalidConstruction) {
  static_assert(offsetof(SpscRingHeader, head) >= 64);
  static_assert(offsetof(SpscRingHeader, tail) >= 128);
  static_assert(offsetof(SpscRingHeader, tail) -
                    offsetof(SpscRingHeader, head) >=
                64);

  EXPECT_THROW(SpscByteRing(0), std::invalid_argument);
  EXPECT_THROW(SpscByteRing(8), std::invalid_argument);
  EXPECT_THROW(SpscByteRing(100), std::invalid_argument);

  SpscByteRing ring(64);
  EXPECT_TRUE(ring.valid());
  EXPECT_EQ(ring.capacity(), 64u);
  EXPECT_EQ(ring.used_bytes(), 0u);
  EXPECT_EQ(ring.free_bytes(), 64u);
  EXPECT_TRUE(ring.empty());
  EXPECT_EQ(ring.dropped(), 0u);
}

TEST(SpscByteRingTest, VariableLengthWrapAroundPadAndBoundarySizes) {
  // Ring data capacity = 64 bytes
  SpscByteRing ring(64);

  // Record 1: 17 bytes -> aligned total = 8 + 24 = 32 bytes (occupies [0, 32))
  std::vector<std::byte> msg1(17, std::byte{0x11});
  EXPECT_TRUE(ring.try_write(msg1));
  EXPECT_EQ(ring.used_bytes(), 32u);

  // Record 2: 9 bytes -> aligned total = 8 + 16 = 24 bytes (occupies [32, 56))
  // Now 8 bytes remain at end of ring [56, 64), tail is at 0.
  std::vector<std::byte> msg2(9, std::byte{0x22});
  EXPECT_TRUE(ring.try_write(msg2));
  EXPECT_EQ(ring.used_bytes(), 56u);

  // Consume msg1 -> tail advances to 32, free bytes = 40 ([56, 64) = 8B + [0, 32) = 32B)
  {
    auto view = ring.try_read();
    ASSERT_TRUE(view.has_value());
    EXPECT_EQ(view->payload.size(), 17u);
    EXPECT_EQ(view->payload[0], std::byte{0x11});
    EXPECT_TRUE(ring.consume());
  }
  EXPECT_EQ(ring.used_bytes(), 24u);
  EXPECT_EQ(ring.free_bytes(), 40u);

  // Record 3: 25 bytes -> aligned total = 8 + 32 = 40 bytes.
  // Contiguous space at end is 8 bytes, so needs 8B PAD + 40B = 48B > 40B free!
  // Must reject and increment dropped().
  std::vector<std::byte> msg_too_big_for_wrap(25, std::byte{0x33});
  EXPECT_FALSE(ring.try_write(msg_too_big_for_wrap));
  EXPECT_EQ(ring.dropped(), 1u);

  // Record 3b: 24 bytes -> aligned total = 8 + 24 = 32 bytes.
  // With 8B PAD at [56, 64), total needed = 8 + 32 = 40B <= 40B free!
  // Exact boundary fit!
  std::vector<std::byte> msg3(24, std::byte{0x44});
  EXPECT_TRUE(ring.try_write(msg3));
  EXPECT_EQ(ring.used_bytes(), 64u);
  EXPECT_EQ(ring.free_bytes(), 0u);

  // Verify the PAD header was emitted at offset 56
  const auto* hdr = ring.header();
  const auto* ring_data =
      reinterpret_cast<const std::byte*>(hdr) + hdr->data_offset;
  SpscRecHeader pad_rec{};
  std::memcpy(&pad_rec, ring_data + 56, sizeof(pad_rec));
  EXPECT_NE(pad_rec.flags & REC_FLAG_PAD, 0u);

  // Read msg2, then msg3 (PAD at 56 is skipped transparently)
  {
    auto view = ring.try_read();
    ASSERT_TRUE(view.has_value());
    EXPECT_EQ(view->payload.size(), 9u);
    EXPECT_EQ(view->payload[8], std::byte{0x22});
    EXPECT_TRUE(ring.consume());
  }
  {
    auto view = ring.try_read();
    ASSERT_TRUE(view.has_value());
    EXPECT_EQ(view->payload.size(), 24u);
    for (std::byte b : view->payload) {
      EXPECT_EQ(b, std::byte{0x44});
    }
    EXPECT_TRUE(ring.consume());
  }
  EXPECT_TRUE(ring.empty());
  EXPECT_FALSE(ring.try_read().has_value());
  EXPECT_FALSE(ring.consume());
}

TEST(SpscByteRingTest, ZeroLengthRecordAndCopyReadBufferTooSmall) {
  SpscByteRing ring(64);

  // Callers must not pass internal REC_FLAG_PAD
  EXPECT_FALSE(ring.try_write(std::span<const std::byte>{}, REC_FLAG_PAD));

  // 0-byte payload record is valid (occupies 8-byte header)
  constexpr std::uint32_t kUserFlag = 1u << 2;
  EXPECT_TRUE(ring.try_write(std::span<const std::byte>{}, kUserFlag));
  std::array<std::byte, 16> small_buf{};
  std::size_t out_len = 999;
  std::uint32_t out_flags = 0;
  EXPECT_TRUE(ring.try_read(small_buf, out_len, &out_flags));
  EXPECT_EQ(out_len, 0u);
  EXPECT_EQ(out_flags, kUserFlag);
  EXPECT_TRUE(ring.empty());

  // Buffer too small must NOT consume the record
  std::vector<std::byte> payload(12, std::byte{0x5A});
  EXPECT_TRUE(ring.try_write(payload));
  std::array<std::byte, 4> tiny_buf{};
  EXPECT_FALSE(ring.try_read(tiny_buf, out_len));
  EXPECT_EQ(out_len, 12u);
  EXPECT_FALSE(ring.empty());

  EXPECT_TRUE(ring.try_read(small_buf, out_len));
  EXPECT_EQ(out_len, 12u);
  for (std::size_t i = 0; i < 12; ++i) {
    EXPECT_EQ(small_buf[i], std::byte{0x5A});
  }
  EXPECT_TRUE(ring.empty());
}

TEST(SpscByteRingTest, SharedMmapShmInitAndAttach) {
  const std::string backing_path =
      ::testing::TempDir() + "/abex_test_spsc_" +
      std::to_string(::getpid()) + ".shm";

  constexpr std::size_t kRingCap = 1024;
  constexpr std::size_t kShmSize =
      sizeof(abex::shm::ShmHeader) + sizeof(SpscRingHeader) + kRingCap;

  const int fd =
      ::open(backing_path.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0600);
  ASSERT_GE(fd, 0);
  ::unlink(backing_path.c_str());
  ASSERT_EQ(::ftruncate(fd, static_cast<off_t>(kShmSize)), 0);

  void* producer_map =
      ::mmap(nullptr, kShmSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  ASSERT_NE(producer_map, MAP_FAILED);

  void* consumer_map =
      ::mmap(nullptr, kShmSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  ASSERT_NE(consumer_map, MAP_FAILED);

  // Initialize ShmHeader + SPSC region via producer mapping
  auto* shm_hdr = static_cast<abex::shm::ShmHeader*>(producer_map);
  abex::shm::init_shm_header(*shm_hdr, kShmSize, 1000ULL,
                             static_cast<std::uint32_t>(::getpid()));
  const std::size_t region_offset = sizeof(abex::shm::ShmHeader);
  const std::size_t region_size = sizeof(SpscRingHeader) + kRingCap;
  ASSERT_TRUE(abex::shm::add_region(
      *shm_hdr, abex::shm::RegionType::SPSC_QUEUE, "test_q", region_offset,
      region_size));

  auto prod_ring = SpscByteRing::init_region(
      static_cast<std::byte*>(producer_map) + region_offset, region_size);
  ASSERT_TRUE(prod_ring.has_value());

  // Consumer validates ShmHeader and attaches to the second mmap
  const auto* cons_shm_hdr =
      static_cast<const abex::shm::ShmHeader*>(consumer_map);
  ASSERT_TRUE(abex::shm::validate_shm_header(*cons_shm_hdr, kShmSize));
  const auto* desc = abex::shm::find_region(*cons_shm_hdr, "test_q");
  ASSERT_NE(desc, nullptr);

  auto cons_ring = SpscByteRing::attach(
      static_cast<std::byte*>(consumer_map) + desc->offset, desc->size);
  ASSERT_TRUE(cons_ring.has_value());
  EXPECT_EQ(cons_ring->capacity(), kRingCap);

  const std::string msg = "POSIX_SHM_ROUNDTRIP_PAYLOAD";
  EXPECT_TRUE(
      prod_ring->try_write(std::as_bytes(std::span{msg.data(), msg.size()})));

  auto view = cons_ring->try_read();
  ASSERT_TRUE(view.has_value());
  EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(view->payload.data()),
                             view->payload.size()),
            msg);
  EXPECT_TRUE(cons_ring->consume());
  EXPECT_TRUE(cons_ring->empty());

  // Invalid attach checks
  EXPECT_FALSE(SpscByteRing::attach(nullptr, region_size).has_value());
  EXPECT_FALSE(SpscByteRing::attach(
                   static_cast<std::byte*>(consumer_map) + desc->offset, 64)
                   .has_value());

  ::munmap(consumer_map, kShmSize);
  ::munmap(producer_map, kShmSize);
  ::close(fd);
}

TEST(SpscByteRingTest, MultiThreadedStress150kVariableLengthMessages) {
  constexpr std::uint64_t kTotalMessages = 150000;
  // Small 4KB ring forces thousands of wrap-arounds & REC_FLAG_PAD records
  SpscByteRing ring(4096);

  std::atomic<bool> start{false};

  std::thread producer([&]() {
    while (!start.load(std::memory_order_acquire)) {
      std::this_thread::yield();
    }
    std::array<std::byte, 260> buf{};
    for (std::uint64_t seq = 0; seq < kTotalMessages; ++seq) {
      const std::size_t payload_len =
          sizeof(std::uint64_t) + static_cast<std::size_t>((seq * 37) % 240);
      std::memcpy(buf.data(), &seq, sizeof(seq));
      const std::byte fill = static_cast<std::byte>((seq & 0xFFu) ^ 0xA5u);
      for (std::size_t i = sizeof(seq); i < payload_len; ++i) {
        buf[i] = static_cast<std::byte>(
            static_cast<unsigned>(fill) ^ static_cast<unsigned>(i & 0xFFu));
      }
      while (!ring.try_write(std::span<const std::byte>{buf.data(), payload_len})) {
        std::this_thread::yield();
      }
    }
  });

  std::uint64_t expected_seq = 0;
  std::uint64_t corruption_count = 0;
  std::thread consumer([&]() {
    while (!start.load(std::memory_order_acquire)) {
      std::this_thread::yield();
    }
    while (expected_seq < kTotalMessages) {
      auto view = ring.try_read();
      if (!view.has_value()) {
        std::this_thread::yield();
        continue;
      }
      const std::size_t expected_len =
          sizeof(std::uint64_t) +
          static_cast<std::size_t>((expected_seq * 37) % 240);
      if (view->payload.size() != expected_len) {
        ++corruption_count;
      } else {
        std::uint64_t got_seq = 0;
        std::memcpy(&got_seq, view->payload.data(), sizeof(got_seq));
        if (got_seq != expected_seq) {
          ++corruption_count;
        } else {
          const std::byte fill =
              static_cast<std::byte>((expected_seq & 0xFFu) ^ 0xA5u);
          for (std::size_t i = sizeof(got_seq); i < expected_len; ++i) {
            const std::byte want = static_cast<std::byte>(
                static_cast<unsigned>(fill) ^ static_cast<unsigned>(i & 0xFFu));
            if (view->payload[i] != want) {
              ++corruption_count;
              break;
            }
          }
        }
      }
      EXPECT_TRUE(ring.consume());
      ++expected_seq;
    }
  });

  start.store(true, std::memory_order_release);
  producer.join();
  consumer.join();

  EXPECT_EQ(expected_seq, kTotalMessages);
  EXPECT_EQ(corruption_count, 0u);
  EXPECT_TRUE(ring.empty());
}

// ---------------------------------------------------------------------------
// InplaceTask Tests
// ---------------------------------------------------------------------------

struct DestructionTracker {
  std::atomic<int>* dtor_count = nullptr;
  std::array<std::byte, 48> padding{};

  explicit DestructionTracker(std::atomic<int>* c) : dtor_count(c) {}
  DestructionTracker(const DestructionTracker&) = delete;
  DestructionTracker& operator=(const DestructionTracker&) = delete;
  DestructionTracker(DestructionTracker&& other) noexcept
      : dtor_count(other.dtor_count) {
    other.dtor_count = nullptr;
  }
  DestructionTracker& operator=(DestructionTracker&&) = delete;
  ~DestructionTracker() {
    if (dtor_count) {
      dtor_count->fetch_add(1, std::memory_order_relaxed);
    }
  }
  void operator()() const {}
};

struct ThrowingMoveSmallCallable {
  int* counter = nullptr;
  std::atomic<int>* dtor_count = nullptr;

  ThrowingMoveSmallCallable(int* c, std::atomic<int>* d)
      : counter(c), dtor_count(d) {}
  ThrowingMoveSmallCallable(const ThrowingMoveSmallCallable&) = delete;
  ThrowingMoveSmallCallable(ThrowingMoveSmallCallable&& other) noexcept(false)
      : counter(other.counter), dtor_count(other.dtor_count) {
    other.counter = nullptr;
    other.dtor_count = nullptr;
  }
  ~ThrowingMoveSmallCallable() {
    if (dtor_count) {
      dtor_count->fetch_add(1, std::memory_order_relaxed);
    }
  }
  void operator()() const {
    if (counter) {
      ++(*counter);
    }
  }
};

TEST(InplaceTaskTest, EmptyAndNullptrBehavior) {
  InplaceTask empty;
  EXPECT_FALSE(static_cast<bool>(empty));
  EXPECT_FALSE(empty.is_inline());
  EXPECT_THROW(empty(), std::bad_function_call);

  InplaceTask null_task(nullptr);
  EXPECT_FALSE(static_cast<bool>(null_task));
  EXPECT_FALSE(null_task.is_inline());
}

TEST(InplaceTaskTest, InlineStorageMoveOnlyCaptureAndMoveAssignment) {
  static_assert(std::is_nothrow_move_constructible_v<InplaceTask>);
  static_assert(std::is_nothrow_move_assignable_v<InplaceTask>);
  static_assert(!std::is_copy_constructible_v<InplaceTask>);
  static_assert(!std::is_copy_assignable_v<InplaceTask>);

  int result = 0;
  auto ptr = std::make_unique<int>(42);
  InplaceTask t1([p = std::move(ptr), &result]() { result += *p; });
  EXPECT_TRUE(static_cast<bool>(t1));
  EXPECT_TRUE(t1.is_inline());

  // Exact 32-byte boundary fits inline
  struct Exact32 {
    std::array<std::byte, 32> buf{};
    void operator()() const noexcept {}
  };
  static_assert(sizeof(Exact32) == 32);
  InplaceTask t_exact(Exact32{});
  EXPECT_TRUE(t_exact.is_inline());

  // Move construct
  InplaceTask t2(std::move(t1));
  EXPECT_FALSE(static_cast<bool>(t1));
  EXPECT_FALSE(t1.is_inline());
  EXPECT_TRUE(static_cast<bool>(t2));
  EXPECT_TRUE(t2.is_inline());

  t2();
  EXPECT_EQ(result, 42);

  // Move assign overwrites existing task cleanly
  int second = 0;
  InplaceTask t3([&second]() { second = 99; });
  t3 = std::move(t2);
  EXPECT_FALSE(static_cast<bool>(t2));
  EXPECT_TRUE(t3.is_inline());
  t3();
  EXPECT_EQ(result, 84);
  EXPECT_EQ(second, 0);

  t3.reset();
  EXPECT_FALSE(static_cast<bool>(t3));
  EXPECT_FALSE(t3.is_inline());
}

TEST(InplaceTaskTest, HeapFallbackForLargeAndNonNothrowMoveCallables) {
  std::atomic<int> dtor_count{0};
  {
    InplaceTask large(DestructionTracker{&dtor_count});
    EXPECT_TRUE(static_cast<bool>(large));
    EXPECT_FALSE(large.is_inline());

    InplaceTask moved(std::move(large));
    EXPECT_FALSE(static_cast<bool>(large));
    EXPECT_TRUE(static_cast<bool>(moved));
    EXPECT_FALSE(moved.is_inline());
    moved();
    EXPECT_EQ(dtor_count.load(), 0);
  }
  EXPECT_EQ(dtor_count.load(), 1);

  // Small callable (<= 32B) with throwing move constructor must fall back to heap
  int calls = 0;
  std::atomic<int> throwing_dtors{0};
  static_assert(sizeof(ThrowingMoveSmallCallable) <= 32);
  static_assert(!std::is_nothrow_move_constructible_v<ThrowingMoveSmallCallable>);
  {
    InplaceTask t(ThrowingMoveSmallCallable{&calls, &throwing_dtors});
    EXPECT_TRUE(static_cast<bool>(t));
    EXPECT_FALSE(t.is_inline());
    InplaceTask t2 = std::move(t);
    EXPECT_FALSE(static_cast<bool>(t));
    EXPECT_FALSE(t2.is_inline());
    t2();
    EXPECT_EQ(calls, 1);
  }
  EXPECT_EQ(throwing_dtors.load(), 1);
}

}  // namespace
