#include "common/logging/log.h"
#include "common/logging/log_consumer.h"
#include "common/logging/log_layout.h"

#include <gtest/gtest.h>

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <new>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using abex::logging::LogHeaderExt;
using abex::logging::LogLevel;
using abex::logging::LogRecordMeta;
using abex::logging::LogRecordView;
using abex::logging::ShmLogConsumer;
using abex::logging::ShmLogProducer;
using abex::logging::abex_log;
using abex::logging::abex_wal_emit;
using abex::logging::min_log_level;
using abex::logging::ring_region_bytes;
using abex::logging::set_default_producer;
using abex::logging::set_min_log_level;
using abex::logging::set_thread_ring_index;
using abex::logging::total_shm_bytes;
using abex::shm::RegionType;
using abex::shm::ShmHeader;

struct CapturedRecord {
  std::size_t ring_index = 0;
  RegionType region_type = RegionType::LOG_RING;
  std::uint64_t ts_ns = 0;
  LogLevel level = LogLevel::INFO;
  std::string module;
  std::string body;
};

class TempFileGuard {
 public:
  explicit TempFileGuard(std::filesystem::path p) : path_(std::move(p)) {}
  ~TempFileGuard() {
    std::error_code ec;
    std::filesystem::remove(path_, ec);
  }
  const std::filesystem::path& path() const { return path_; }

 private:
  std::filesystem::path path_;
};

struct AlignedBuffer {
  explicit AlignedBuffer(std::size_t size)
      : bytes(size),
        raw(new (std::align_val_t{64}) std::byte[size]{}) {}
  ~AlignedBuffer() {
    ::operator delete[](raw, std::align_val_t{64});
  }
  std::span<std::byte> span() noexcept { return {raw, bytes}; }

  std::size_t bytes = 0;
  std::byte* raw = nullptr;
};

TEST(ShmLogTest, LayoutInvariantsAndSizeMath) {
  static_assert(sizeof(LogHeaderExt) == 16);
  static_assert(sizeof(LogRecordMeta) == 16);

  EXPECT_EQ(total_shm_bytes(0, 4096), 0u);
  EXPECT_EQ(total_shm_bytes(abex::shm::kMaxRegions + 1, 4096), 0u);
  EXPECT_EQ(total_shm_bytes(1, 8), 0u);     // < kMinCapacity (16)
  EXPECT_EQ(total_shm_bytes(1, 1000), 0u);  // not power of two

  const std::size_t one_ring = total_shm_bytes(1, 4096);
  EXPECT_EQ(one_ring,
            abex::shm::kShmHeaderSize + ring_region_bytes(4096));
  EXPECT_EQ(ring_region_bytes(4096) % abex::shm::kCacheLineSize, 0u);

  const std::size_t two_rings = total_shm_bytes(2, 4096);
  EXPECT_EQ(two_rings,
            abex::shm::kShmHeaderSize + 2u * ring_region_bytes(4096));
}

TEST(ShmLogTest, MultiRingFileMmapRoundTripInfoErrorWal) {
  const TempFileGuard tmp(std::filesystem::path(::testing::TempDir()) /
                          ("abex_shm_log_multi_" + std::to_string(::getpid()) +
                           ".shm"));

  constexpr std::size_t kRings = 3;
  constexpr std::size_t kCap = 8192;
  const RegionType types[kRings] = {
      RegionType::LOG_RING,
      RegionType::LOG_RING,
      RegionType::WAL_RING,
  };

  ShmLogProducer producer;
  std::string err;
  ASSERT_TRUE(producer.init_file_segment(tmp.path(), kRings, kCap, types, &err))
      << err;
  EXPECT_TRUE(producer.is_open());
  EXPECT_EQ(producer.ring_count(), kRings);
  EXPECT_NE(producer.epoch_ns(), 0u);
  EXPECT_EQ(producer.pid(), static_cast<std::uint32_t>(::getpid()));

  ShmLogConsumer consumer;
  ASSERT_TRUE(consumer.attach_file_segment(tmp.path(), &err)) << err;
  EXPECT_TRUE(consumer.is_attached());
  EXPECT_EQ(consumer.ring_count(), kRings);
  EXPECT_EQ(consumer.epoch_ns(), producer.epoch_ns());
  EXPECT_EQ(consumer.producer_pid(), producer.pid());

  ASSERT_TRUE(producer.write_with_ts(0, 1001ULL, LogLevel::INFO, "gateway",
                                     "gateway started"));
  ASSERT_TRUE(producer.write_with_ts(1, 1002ULL, LogLevel::ERROR, "binance_oe",
                                     "connection lost"));
  ASSERT_TRUE(producer.write_with_ts(2, 1003ULL, LogLevel::WAL, "oms_wal",
                                     R"({"seq":1,"cid":"ord-1"})"));
  ASSERT_TRUE(producer.write_with_ts(0, 1004ULL, LogLevel::WARN, "risk",
                                     "approaching notional cap"));

  std::vector<CapturedRecord> got;
  const std::size_t drained = consumer.poll_batch([&](const LogRecordView& rec) {
    got.push_back(CapturedRecord{
        .ring_index = rec.ring_index,
        .region_type = rec.region_type,
        .ts_ns = rec.ts_ns,
        .level = rec.level,
        .module = std::string(rec.module),
        .body = std::string(rec.body),
    });
  });

  ASSERT_EQ(drained, 4u);
  ASSERT_EQ(got.size(), 4u);

  // Round-robin pass 1: ring 0, ring 1, ring 2; pass 2: ring 0
  EXPECT_EQ(got[0].ring_index, 0u);
  EXPECT_EQ(got[0].region_type, RegionType::LOG_RING);
  EXPECT_EQ(got[0].ts_ns, 1001ULL);
  EXPECT_EQ(got[0].level, LogLevel::INFO);
  EXPECT_EQ(got[0].module, "gateway");
  EXPECT_EQ(got[0].body, "gateway started");

  EXPECT_EQ(got[1].ring_index, 1u);
  EXPECT_EQ(got[1].region_type, RegionType::LOG_RING);
  EXPECT_EQ(got[1].ts_ns, 1002ULL);
  EXPECT_EQ(got[1].level, LogLevel::ERROR);
  EXPECT_EQ(got[1].module, "binance_oe");
  EXPECT_EQ(got[1].body, "connection lost");

  EXPECT_EQ(got[2].ring_index, 2u);
  EXPECT_EQ(got[2].region_type, RegionType::WAL_RING);
  EXPECT_EQ(got[2].ts_ns, 1003ULL);
  EXPECT_EQ(got[2].level, LogLevel::WAL);
  EXPECT_EQ(got[2].module, "oms_wal");
  EXPECT_EQ(got[2].body, R"({"seq":1,"cid":"ord-1"})");

  EXPECT_EQ(got[3].ring_index, 0u);
  EXPECT_EQ(got[3].ts_ns, 1004ULL);
  EXPECT_EQ(got[3].level, LogLevel::WARN);
  EXPECT_EQ(got[3].module, "risk");
  EXPECT_EQ(got[3].body, "approaching notional cap");

  EXPECT_EQ(consumer.total_dropped(), 0u);
  EXPECT_EQ(consumer.malformed_count(), 0u);
  EXPECT_EQ(consumer.poll_batch([](const LogRecordView&) {}), 0u);
}

TEST(ShmLogTest, DefaultProducerFunctionsAndMacros) {
  constexpr std::size_t kCap = 2048;
  AlignedBuffer buf(total_shm_bytes(2, kCap));

  ShmLogProducer producer;
  std::string err;
  ASSERT_TRUE(producer.init_memory(buf.span(), 2, kCap, {}, &err)) << err;

  ShmLogConsumer consumer;
  ASSERT_TRUE(consumer.attach_memory(buf.span(), &err)) << err;

  set_default_producer(&producer);
  set_thread_ring_index(1);
  set_min_log_level(LogLevel::WARN);

  // Filtered out because DEBUG < WARN
  int eval_counter = 0;
  ABEX_LOG(LogLevel::DEBUG, "net",
           ([&]() {
             ++eval_counter;
             return std::string("should not evaluate");
           })());
  EXPECT_EQ(eval_counter, 0);
  EXPECT_FALSE(abex_log(LogLevel::INFO, "net", "filtered info"));

  // Passes filter
  ABEX_LOG(LogLevel::ERROR, "net", "socket eof");
  ABEX_WAL_EMIT("wal", R"({"seq":42})");
  EXPECT_TRUE(abex_wal_emit("wal", R"({"seq":43})"));

  std::vector<CapturedRecord> got;
  ASSERT_EQ(consumer.poll_batch([&](const LogRecordView& rec) {
    got.push_back(CapturedRecord{
        .ring_index = rec.ring_index,
        .region_type = rec.region_type,
        .ts_ns = rec.ts_ns,
        .level = rec.level,
        .module = std::string(rec.module),
        .body = std::string(rec.body),
    });
  }), 3u);

  EXPECT_EQ(got[0].ring_index, 1u);
  EXPECT_EQ(got[0].level, LogLevel::ERROR);
  EXPECT_EQ(got[0].body, "socket eof");
  EXPECT_EQ(got[1].level, LogLevel::WAL);
  EXPECT_EQ(got[1].body, R"({"seq":42})");
  EXPECT_EQ(got[2].level, LogLevel::WAL);
  EXPECT_EQ(got[2].body, R"({"seq":43})");

  // Reset global state cleanly
  set_min_log_level(LogLevel::TRACE);
  set_thread_ring_index(0);
  set_default_producer(nullptr);
  EXPECT_EQ(min_log_level(), LogLevel::TRACE);
  EXPECT_FALSE(abex_log(LogLevel::INFO, "net", "no producer"));
}

TEST(ShmLogTest, ConsumerStartsLateWrapAroundAndDropAccounting) {
  constexpr std::size_t kCap = 256;  // small ring forcing wrap-around & drops
  AlignedBuffer buf(total_shm_bytes(1, kCap));

  ShmLogProducer producer;
  std::string err;
  ASSERT_TRUE(producer.init_memory(buf.span(), 1, kCap, {}, &err)) << err;

  // Producer writes before consumer attaches; fill ring, then overflow one
  int accepted = 0;
  for (int i = 0; i < 32; ++i) {
    const std::string body = "msg-" + std::to_string(i);
    if (producer.write_with_ts(0, static_cast<std::uint64_t>(i + 1),
                               LogLevel::INFO, "mod", body)) {
      ++accepted;
    } else {
      break;
    }
  }
  EXPECT_GT(accepted, 0);
  EXPECT_EQ(producer.dropped(0), 1u);

  // Consumer starts late and drains initial batch
  ShmLogConsumer consumer;
  ASSERT_TRUE(consumer.attach_memory(buf.span(), &err)) << err;
  EXPECT_EQ(consumer.total_dropped(), 1u);

  std::vector<std::string> bodies;
  const std::size_t first_batch = consumer.poll_batch([&](const LogRecordView& rec) {
    bodies.emplace_back(rec.body);
  });
  EXPECT_EQ(static_cast<int>(first_batch), accepted);
  for (int i = 0; i < accepted; ++i) {
    EXPECT_EQ(bodies[static_cast<std::size_t>(i)], "msg-" + std::to_string(i));
  }

  // Write additional records forcing multiple ring wrap-arounds
  for (int i = 0; i < 50; ++i) {
    const std::string body = "wrap-" + std::to_string(i);
    ASSERT_TRUE(producer.write(0, LogLevel::INFO, "wrap", body));
    std::string got_body;
    ASSERT_EQ(consumer.poll_batch([&](const LogRecordView& rec) {
      got_body = std::string(rec.body);
    }), 1u);
    EXPECT_EQ(got_body, body);
  }
}

TEST(ShmLogTest, ProducerDestroyedWithoutUnlinkConsumerDrainsAll) {
  const TempFileGuard tmp(std::filesystem::path(::testing::TempDir()) /
                          ("abex_shm_log_survive_" + std::to_string(::getpid()) +
                           ".shm"));

  constexpr int kCount = 40;
  std::uint64_t saved_epoch = 0;
  std::uint32_t saved_pid = 0;

  // Producer creates segment, writes records, then closes & is destroyed
  {
    ShmLogProducer producer;
    std::string err;
    ASSERT_TRUE(producer.init_file_segment(tmp.path(), 2, 4096, {}, &err))
        << err;
    saved_epoch = producer.epoch_ns();
    saved_pid = producer.pid();

    for (int i = 0; i < kCount; ++i) {
      ASSERT_TRUE(producer.write(0, LogLevel::INFO, "gw",
                                 "log-" + std::to_string(i)));
      ASSERT_TRUE(producer.emit_wal(1, "wal", "wal-" + std::to_string(i)));
    }
    producer.close();
  }

  // Consumer attaches AFTER producer closed/destroyed and drains everything
  ShmLogConsumer consumer;
  std::string err;
  ASSERT_TRUE(consumer.attach_file_segment(tmp.path(), &err)) << err;
  EXPECT_EQ(consumer.epoch_ns(), saved_epoch);
  EXPECT_EQ(consumer.producer_pid(), saved_pid);

  int log_count = 0;
  int wal_count = 0;
  const std::size_t total = consumer.poll_batch([&](const LogRecordView& rec) {
    if (rec.ring_index == 0) {
      EXPECT_EQ(rec.level, LogLevel::INFO);
      EXPECT_EQ(rec.body, "log-" + std::to_string(log_count));
      ++log_count;
    } else {
      EXPECT_EQ(rec.ring_index, 1u);
      EXPECT_EQ(rec.level, LogLevel::WAL);
      EXPECT_EQ(rec.body, "wal-" + std::to_string(wal_count));
      ++wal_count;
    }
  });

  EXPECT_EQ(total, static_cast<std::size_t>(kCount * 2));
  EXPECT_EQ(log_count, kCount);
  EXPECT_EQ(wal_count, kCount);
}

TEST(ShmLogTest, ChildProcessSigkillSurvivesAndConsumerDrainsAll) {
  const TempFileGuard tmp(std::filesystem::path(::testing::TempDir()) /
                          ("abex_shm_log_kill9_" + std::to_string(::getpid()) +
                           ".shm"));

  constexpr int kRecords = 200;
  int pipe_fds[2]{-1, -1};
  ASSERT_EQ(::pipe(pipe_fds), 0);

  const pid_t child = ::fork();
  ASSERT_GE(child, 0);

  if (child == 0) {
    ::close(pipe_fds[0]);
    ShmLogProducer prod;
    if (!prod.init_file_segment(tmp.path(), 1, 16384)) {
      ::_exit(2);
    }
    for (int i = 0; i < kRecords; ++i) {
      const std::string payload = "wal-seq-" + std::to_string(i);
      if (!prod.emit_wal(0, "oms", payload)) {
        ::_exit(3);
      }
    }
    const char ready = '1';
    if (::write(pipe_fds[1], &ready, 1) != 1) {
      ::_exit(4);
    }
    ::close(pipe_fds[1]);
    // Wait to be killed with SIGKILL without calling close()
    for (;;) {
      ::pause();
    }
  }

  ::close(pipe_fds[1]);
  char ready = 0;
  ASSERT_EQ(::read(pipe_fds[0], &ready, 1), 1);
  ::close(pipe_fds[0]);
  ASSERT_EQ(ready, '1');

  // Forcefully terminate producer with SIGKILL (kill -9)
  ASSERT_EQ(::kill(child, SIGKILL), 0);
  int status = 0;
  ASSERT_EQ(::waitpid(child, &status, 0), child);
  ASSERT_TRUE(WIFSIGNALED(status));
  EXPECT_EQ(WTERMSIG(status), SIGKILL);

  // Consumer attaches post-SIGKILL and drains 100% of WAL records
  ShmLogConsumer consumer;
  std::string err;
  ASSERT_TRUE(consumer.attach_file_segment(tmp.path(), &err)) << err;
  EXPECT_EQ(consumer.producer_pid(), static_cast<std::uint32_t>(child));

  int idx = 0;
  const std::size_t count = consumer.poll_batch([&](const LogRecordView& rec) {
    EXPECT_EQ(rec.level, LogLevel::WAL);
    EXPECT_EQ(rec.module, "oms");
    EXPECT_EQ(rec.body, "wal-seq-" + std::to_string(idx));
    ++idx;
  });
  EXPECT_EQ(count, static_cast<std::size_t>(kRecords));
  EXPECT_EQ(idx, kRecords);
}

TEST(ShmLogTest, PosixShmOpenApiCheckAndRoundTripIfPermitted) {
  std::string err;
  ShmLogProducer bad_prod;
  EXPECT_FALSE(bad_prod.init_shm_segment("", 1, 4096, {}, &err));
  EXPECT_FALSE(err.empty());

  // Short name <= 30 chars for macOS PSHMNAMLEN
  const std::string shm_name =
      "/abx_" + std::to_string(::getpid()) + "_t";

  ShmLogProducer prod;
  if (prod.init_shm_segment(shm_name, 1, 4096, {}, &err)) {
    ASSERT_TRUE(prod.write(0, LogLevel::INFO, "shm", "posix_shm_ok"));
    ShmLogConsumer cons;
    ASSERT_TRUE(cons.attach_shm_segment(shm_name, &err)) << err;
    std::string body;
    ASSERT_EQ(cons.poll_batch([&](const LogRecordView& r) {
      body = std::string(r.body);
    }), 1u);
    EXPECT_EQ(body, "posix_shm_ok");
    cons.detach();
    prod.close();
    ShmLogProducer::unlink_shm_segment(shm_name);
  } else {
    // Sandboxed environments (e.g. macOS Seatbelt) may deny shm_open with EPERM/EACCES
    EXPECT_FALSE(err.empty());
    EXPECT_FALSE(prod.is_open());
  }
}

TEST(ShmLogTest, ConsumerRejectsCorruptHeaderAndZeroEpoch) {
  constexpr std::size_t kCap = 1024;
  AlignedBuffer buf(total_shm_bytes(1, kCap));

  ShmLogProducer prod;
  ASSERT_TRUE(prod.init_memory(buf.span(), 1, kCap));
  auto* hdr = reinterpret_cast<ShmHeader*>(buf.span().data());

  // 1. Zero epoch_ns in LogHeaderExt
  {
    LogHeaderExt zero_ext{};
    write_log_header_ext(*hdr, zero_ext);
    ShmLogConsumer cons;
    std::string err;
    EXPECT_FALSE(cons.attach_memory(buf.span(), &err));
    EXPECT_FALSE(err.empty());
  }

  // Restore valid ext, corrupt magic
  {
    LogHeaderExt ok_ext{.epoch_ns = hdr->created_epoch_ns, .pid = hdr->creator_pid};
    write_log_header_ext(*hdr, ok_ext);
    const auto saved_magic = hdr->magic;
    hdr->magic = 0xDEADBEEFULL;
    ShmLogConsumer cons;
    std::string err;
    EXPECT_FALSE(cons.attach_memory(buf.span(), &err));
    EXPECT_FALSE(err.empty());
    hdr->magic = saved_magic;
  }

  // 3. Corrupt version
  {
    const auto saved_ver = hdr->version;
    hdr->version = 999;
    ShmLogConsumer cons;
    std::string err;
    EXPECT_FALSE(cons.attach_memory(buf.span(), &err));
    EXPECT_FALSE(err.empty());
    hdr->version = saved_ver;
  }
}

TEST(ShmLogTest, MultiRingConcurrentProducerConsumerStress) {
  constexpr std::size_t kRings = 4;
  constexpr std::size_t kCap = 32768;
  constexpr int kMsgsPerRing = 2000;

  AlignedBuffer buf(total_shm_bytes(kRings, kCap));
  ShmLogProducer prod;
  std::string err;
  ASSERT_TRUE(prod.init_memory(buf.span(), kRings, kCap, {}, &err)) << err;

  ShmLogConsumer cons;
  ASSERT_TRUE(cons.attach_memory(buf.span(), &err)) << err;

  std::atomic<int> active_producers{static_cast<int>(kRings)};
  std::vector<std::thread> producers;
  for (std::size_t r = 0; r < kRings; ++r) {
    producers.emplace_back([&, r]() {
      for (int seq = 0; seq < kMsgsPerRing; ++seq) {
        const std::string body = std::to_string(r) + ":" + std::to_string(seq);
        while (!prod.write_with_ts(r, static_cast<std::uint64_t>(seq + 1),
                                   (seq % 2 == 0) ? LogLevel::INFO
                                                  : LogLevel::WAL,
                                   "stress", body)) {
          std::this_thread::yield();
        }
      }
      active_producers.fetch_sub(1, std::memory_order_release);
    });
  }

  std::array<int, kRings> expected_seq{};
  std::size_t total_received = 0;
  constexpr std::size_t kTotalExpected = kRings * kMsgsPerRing;

  while (total_received < kTotalExpected) {
    const std::size_t n = cons.poll_batch([&](const LogRecordView& rec) {
      ASSERT_LT(rec.ring_index, kRings);
      const int seq = expected_seq[rec.ring_index]++;
      const std::string want =
          std::to_string(rec.ring_index) + ":" + std::to_string(seq);
      EXPECT_EQ(rec.body, want);
      EXPECT_EQ(rec.ts_ns, static_cast<std::uint64_t>(seq + 1));
      ++total_received;
    });
    if (n == 0) {
      std::this_thread::yield();
    }
  }

  for (auto& t : producers) {
    t.join();
  }

  EXPECT_EQ(total_received, kTotalExpected);
  EXPECT_EQ(cons.malformed_count(), 0u);
  for (std::size_t r = 0; r < kRings; ++r) {
    EXPECT_EQ(expected_seq[r], kMsgsPerRing);
  }
}

}  // namespace
