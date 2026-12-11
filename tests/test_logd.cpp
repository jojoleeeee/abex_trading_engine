#include "common/logging/log.h"
#include "common/logging/log_layout.h"
#include "common/protocol/soupbintcp.h"
#include "core/app_role.h"
#include "logd/local_file_sink.h"
#include "logd/logd_app.h"
#include "logd/remote_wal_sink.h"

#include <glaze/glaze.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using abex::logging::LogLevel;
using abex::logging::LogRecordView;
using abex::logging::ShmLogProducer;
using abex::logd::ISinkTransport;
using abex::logd::LocalFileSink;
using abex::logd::LocalFileSinkOptions;
using abex::logd::LogdOptions;
using abex::logd::LogdRunner;
using abex::logd::RemoteWalSink;
using abex::logd::RemoteWalSinkOptions;
using abex::logd::WalEntry;
using abex::logd::compute_wal_crc32;
using abex::logd::crc32_ieee;
using abex::logd::crc32_ieee_update;
using abex::logd::parse_logd_args;
using abex::logd::verify_wal_crc32;
using abex::protocol::DecodeStatus;
using abex::protocol::DecodedFrame;
using abex::protocol::FrameDecoder;
using abex::protocol::LoginAccept;
using abex::protocol::LoginReject;
using abex::protocol::LoginRequest;
using abex::protocol::PacketType;
using abex::shm::RegionType;

class TempDirGuard {
 public:
  explicit TempDirGuard(std::string_view prefix) {
    static std::atomic<std::uint64_t> counter{0};
    const auto id = counter.fetch_add(1, std::memory_order_relaxed);
    dir_ = std::filesystem::path(::testing::TempDir()) /
           (std::string(prefix) + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(id));
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
    std::filesystem::create_directories(dir_, ec);
  }

  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
  }

  const std::filesystem::path& path() const noexcept { return dir_; }

 private:
  std::filesystem::path dir_;
};

std::string read_file_text(const std::filesystem::path& p) {
  std::ifstream ifs(p, std::ios::binary);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

std::vector<std::string> read_lines(const std::filesystem::path& p) {
  std::ifstream ifs(p, std::ios::binary);
  std::vector<std::string> lines;
  std::string line;
  while (std::getline(ifs, line)) {
    lines.push_back(line);
  }
  return lines;
}

class MockSinkTransport final : public ISinkTransport {
 public:
  bool is_connected() const noexcept override { return connected; }

  bool try_send(std::span<const std::uint8_t> frame_bytes) override {
    if (!connected || stalled) {
      return false;
    }
    if (accept_budget >= 0) {
      if (accept_budget == 0) {
        return false;
      }
      --accept_budget;
    }
    decoder.feed(frame_bytes);
    raw_bytes.insert(raw_bytes.end(), frame_bytes.begin(), frame_bytes.end());
    return true;
  }

  std::vector<DecodedFrame> drain_frames() {
    std::vector<DecodedFrame> out;
    DecodedFrame frame;
    while (decoder.next_frame(frame) == DecodeStatus::Ok) {
      out.push_back(std::move(frame));
      frame = DecodedFrame{};
    }
    EXPECT_FALSE(decoder.has_error()) << decoder.error_message();
    return out;
  }

  bool connected = false;
  bool stalled = false;
  std::int64_t accept_budget = -1;
  FrameDecoder decoder;
  std::vector<std::uint8_t> raw_bytes;
};

TEST(LogdCrc32Test, StandardIeeeVectorAndWalEntryVerification) {
  EXPECT_EQ(crc32_ieee(std::string_view("")), 0x00000000u);
  EXPECT_EQ(crc32_ieee(std::string_view("123456789")), 0xCBF43926u);

  // Incremental update matches single-pass IEEE 802.3 CRC32.
  const std::string_view part1 = "1234";
  const std::string_view part2 = "56789";
  std::uint32_t running = crc32_ieee_update(
      0u, std::as_bytes(std::span<const char>(part1.data(), part1.size())));
  running = crc32_ieee_update(
      running, std::as_bytes(std::span<const char>(part2.data(), part2.size())));
  EXPECT_EQ(running, 0xCBF43926u);

  WalEntry entry{
      .wal_seq = 42,
      .crc32 = 0,
      .ts_ns = 1733900000123456789ULL,
      .module = "oms_wal",
      .record = R"({"cid":"ord-42","status":"LIVE"})",
  };
  entry.crc32 = compute_wal_crc32(entry.wal_seq, entry.ts_ns, entry.module,
                                  entry.record);
  EXPECT_TRUE(verify_wal_crc32(entry));

  // Any single-field tampering invalidates verification.
  {
    WalEntry bad = entry;
    bad.wal_seq += 1;
    EXPECT_FALSE(verify_wal_crc32(bad));
  }
  {
    WalEntry bad = entry;
    bad.ts_ns += 1;
    EXPECT_FALSE(verify_wal_crc32(bad));
  }
  {
    WalEntry bad = entry;
    bad.module = "oms_wa1";
    EXPECT_FALSE(verify_wal_crc32(bad));
  }
  {
    WalEntry bad = entry;
    bad.record[2] = 'C';
    EXPECT_FALSE(verify_wal_crc32(bad));
  }
  {
    WalEntry bad = entry;
    bad.crc32 ^= 1u;
    EXPECT_FALSE(verify_wal_crc32(bad));
  }
  {
    WalEntry bad = entry;
    bad.wal_seq = 0;
    bad.crc32 = compute_wal_crc32(0, bad.ts_ns, bad.module, bad.record);
    EXPECT_FALSE(verify_wal_crc32(bad));
  }
}

TEST(LogdLocalSinkTest, DrainsMixedOperationalLogsAndMonotonicWalEntries) {
  const TempDirGuard tmp("abex_logd_mixed");
  const auto shm_file = tmp.path() / "seg.shm";
  const auto log_file = tmp.path() / "logs" / "abex_logd.log";
  const auto wal_file = tmp.path() / "data" / "gateway_wal.jsonl";

  const RegionType types[2] = {RegionType::LOG_RING, RegionType::WAL_RING};
  ShmLogProducer producer;
  std::string err;
  ASSERT_TRUE(producer.init_file_segment(shm_file, 2, 16384, types, &err))
      << err;

  LogdOptions opts;
  opts.file_segment_path = shm_file;
  opts.log_file = log_file;
  opts.wal_file = wal_file;
  opts.max_records_per_batch = 64;

  LogdRunner runner(opts);
  ASSERT_TRUE(runner.init(&err)) << err;

  ASSERT_TRUE(
      producer.write_with_ts(0, 1001ULL, LogLevel::INFO, "gateway", "started"));
  ASSERT_TRUE(producer.write_with_ts(0, 1002ULL, LogLevel::ERROR, "risk",
                                     "limit exceeded"));
  ASSERT_TRUE(producer.write_with_ts(1, 1003ULL, LogLevel::WAL, "oms_wal",
                                     R"({"cid":"o1","state":"NEW"})"));
  ASSERT_TRUE(producer.write_with_ts(
      1, 1004ULL, LogLevel::WAL, "oms_wal",
      "multiline\npayload with \"quotes\" and \\backslash"));
  ASSERT_TRUE(producer.write_with_ts(1, 1005ULL, LogLevel::WAL, "oms_wal",
                                     R"({"cid":"o2","state":"FILLED"})"));
  ASSERT_TRUE(producer.write_with_ts(0, 1006ULL, LogLevel::WARN, "router",
                                     "standby failover"));

  const std::size_t drained = runner.drain_all();
  EXPECT_EQ(drained, 6u);
  EXPECT_EQ(runner.log_records_processed(), 3u);
  EXPECT_EQ(runner.wal_records_processed(), 3u);
  EXPECT_EQ(runner.local_sink().last_wal_seq(), 3u);
  runner.shutdown();

  // Verify operational log file has INFO/ERROR/WARN and not WAL bodies.
  const std::string log_text = read_file_text(log_file);
  EXPECT_NE(log_text.find("started"), std::string::npos);
  EXPECT_NE(log_text.find("limit exceeded"), std::string::npos);
  EXPECT_NE(log_text.find("standby failover"), std::string::npos);
  EXPECT_EQ(log_text.find(R"({"cid":"o1","state":"NEW"})"), std::string::npos);

  // Verify WAL JSONL file lines parse cleanly and have monotonic wal_seq + valid CRC32.
  const auto lines = read_lines(wal_file);
  ASSERT_EQ(lines.size(), 3u);

  for (std::size_t i = 0; i < lines.size(); ++i) {
    WalEntry parsed{};
    const auto ec = glz::read_json(parsed, lines[i]);
    ASSERT_FALSE(ec) << "line " << i << " failed parse: " << lines[i];
    EXPECT_EQ(parsed.wal_seq, i + 1);
    EXPECT_TRUE(verify_wal_crc32(parsed));
    EXPECT_EQ(parsed.module, "oms_wal");
  }

  // Verify read_from_seq slices cleanly and preserves embedded newlines/quotes.
  LocalFileSink reader;
  ASSERT_TRUE(reader.open(LocalFileSinkOptions{.log_file = {}, .wal_file = wal_file},
                          &err))
      << err;
  EXPECT_EQ(reader.last_wal_seq(), 3u);

  std::vector<WalEntry> slice;
  ASSERT_TRUE(reader.read_from_seq(2, slice, 100, &err)) << err;
  ASSERT_EQ(slice.size(), 2u);
  EXPECT_EQ(slice[0].wal_seq, 2u);
  EXPECT_EQ(slice[0].record,
            "multiline\npayload with \"quotes\" and \\backslash");
  EXPECT_EQ(slice[1].wal_seq, 3u);
  EXPECT_EQ(slice[1].record, R"({"cid":"o2","state":"FILLED"})");
}

TEST(LogdLocalSinkTest, ReopenResumesWalSeqTruncatesTornTailAndDetectsMidCorruption) {
  const TempDirGuard tmp("abex_logd_recovery");
  const auto wal_file = tmp.path() / "gateway_wal.jsonl";
  const auto log_file = tmp.path() / "abex_logd.log";

  LocalFileSinkOptions opts;
  opts.log_file = log_file;
  opts.wal_file = wal_file;

  std::string err;
  {
    LocalFileSink sink;
    ASSERT_TRUE(sink.open(opts, &err)) << err;
    ASSERT_TRUE(sink.consume(
        LogRecordView{0, RegionType::WAL_RING, 100, LogLevel::WAL, "oms", "r1"},
        nullptr, &err))
        << err;
    ASSERT_TRUE(sink.consume(
        LogRecordView{0, RegionType::WAL_RING, 200, LogLevel::WAL, "oms", "r2"},
        nullptr, &err))
        << err;
    sink.flush();
    sink.close();
  }

  // Append an incomplete torn line without trailing newline (simulating hard crash).
  {
    std::ofstream ofs(wal_file, std::ios::binary | std::ios::app);
    ofs << R"({"wal_seq":3,"crc32":123,"ts_ns":300,"module":"om)";
  }

  // Reopen: torn tail is truncated safely and sequence resumes at 3.
  {
    LocalFileSink sink;
    ASSERT_TRUE(sink.open(opts, &err)) << err;
    EXPECT_EQ(sink.last_wal_seq(), 2u);

    WalEntry written{};
    ASSERT_TRUE(sink.consume(
        LogRecordView{0, RegionType::WAL_RING, 300, LogLevel::WAL, "oms", "r3"},
        &written, &err))
        << err;
    EXPECT_EQ(written.wal_seq, 3u);
    EXPECT_TRUE(verify_wal_crc32(written));

    std::vector<WalEntry> entries;
    ASSERT_TRUE(sink.read_from_seq(1, entries, 100, &err)) << err;
    ASSERT_EQ(entries.size(), 3u);
    EXPECT_EQ(entries[0].record, "r1");
    EXPECT_EQ(entries[1].record, "r2");
    EXPECT_EQ(entries[2].record, "r3");
    sink.close();
  }

  // Corrupt a complete mid-file line -> open() must fail fast.
  {
    auto lines = read_lines(wal_file);
    ASSERT_EQ(lines.size(), 3u);
    lines[1] = R"({"wal_seq":2,"crc32":999999,"ts_ns":200,"module":"oms","record":"tampered"})";
    std::ofstream ofs(wal_file, std::ios::binary | std::ios::trunc);
    for (const auto& l : lines) {
      ofs << l << '\n';
    }
  }
  {
    LocalFileSink sink;
    EXPECT_FALSE(sink.open(opts, &err));
    EXPECT_FALSE(err.empty());
  }
}

TEST(LogdRunnerTest, ProducerCloseWithoutUnlinkDrainsAllCommittedRecords) {
  const TempDirGuard tmp("abex_logd_close_no_unlink");
  const auto shm_file = tmp.path() / "crash_seg.shm";
  const auto wal_file = tmp.path() / "wal.jsonl";
  const auto log_file = tmp.path() / "logd.log";

  std::string err;
  {
    const RegionType types[2] = {RegionType::LOG_RING, RegionType::WAL_RING};
    ShmLogProducer producer;
    ASSERT_TRUE(producer.init_file_segment(shm_file, 2, 16384, types, &err))
        << err;
    for (int i = 1; i <= 50; ++i) {
      ASSERT_TRUE(producer.write_with_ts(0, static_cast<std::uint64_t>(i),
                                         LogLevel::INFO, "gw",
                                         "op-" + std::to_string(i)));
      ASSERT_TRUE(producer.write_with_ts(1, static_cast<std::uint64_t>(i),
                                         LogLevel::WAL, "oms",
                                         "wal-" + std::to_string(i)));
    }
    // Close without unlinking (simulates process exit/crash leaving SHM intact).
    producer.close();
  }

  LogdOptions opts;
  opts.file_segment_path = shm_file;
  opts.wal_file = wal_file;
  opts.log_file = log_file;
  opts.poll_ms = 1;

  LogdRunner runner(opts);
  ASSERT_TRUE(runner.init(&err)) << err;
  const std::size_t drained = runner.drain_all();
  EXPECT_EQ(drained, 100u);
  EXPECT_EQ(runner.log_records_processed(), 50u);
  EXPECT_EQ(runner.wal_records_processed(), 50u);

  std::vector<WalEntry> entries;
  ASSERT_TRUE(runner.local_sink().read_from_seq(1, entries, 1000, &err)) << err;
  ASSERT_EQ(entries.size(), 50u);
  for (std::size_t i = 0; i < entries.size(); ++i) {
    EXPECT_EQ(entries[i].wal_seq, i + 1);
    EXPECT_EQ(entries[i].record, "wal-" + std::to_string(i + 1));
    EXPECT_TRUE(verify_wal_crc32(entries[i]));
  }
}

TEST(LogdRunnerTest, ChildProcessSigkillSurvivesAndDrainsAllWalRecords) {
  const TempDirGuard tmp("abex_logd_sigkill");
  const auto shm_file = tmp.path() / "sigkill_seg.shm";
  const auto wal_file = tmp.path() / "wal.jsonl";
  const auto log_file = tmp.path() / "logd.log";

  int pipe_fds[2]{-1, -1};
  ASSERT_EQ(::pipe(pipe_fds), 0);

  const pid_t child = ::fork();
  ASSERT_GE(child, 0);

  if (child == 0) {
    ::close(pipe_fds[0]);
    const RegionType types[2] = {RegionType::LOG_RING, RegionType::WAL_RING};
    ShmLogProducer producer;
    if (!producer.init_file_segment(shm_file, 2, 32768, types, nullptr)) {
      _exit(2);
    }
    for (int i = 1; i <= 40; ++i) {
      if (!producer.write_with_ts(1, static_cast<std::uint64_t>(i * 100),
                                  LogLevel::WAL, "oms_wal",
                                  "killed-wal-" + std::to_string(i))) {
        _exit(3);
      }
    }
    const char ready = 'R';
    if (::write(pipe_fds[1], &ready, 1) != 1) {
      _exit(4);
    }
    ::close(pipe_fds[1]);
    for (;;) {
      ::pause();
    }
  }

  ::close(pipe_fds[1]);
  char ready = 0;
  ASSERT_EQ(::read(pipe_fds[0], &ready, 1), 1);
  ::close(pipe_fds[0]);
  ASSERT_EQ(ready, 'R');

  ASSERT_EQ(::kill(child, SIGKILL), 0);
  int status = 0;
  ASSERT_EQ(::waitpid(child, &status, 0), child);
  EXPECT_TRUE(WIFSIGNALED(status));
  EXPECT_EQ(WTERMSIG(status), SIGKILL);

  LogdOptions opts;
  opts.file_segment_path = shm_file;
  opts.wal_file = wal_file;
  opts.log_file = log_file;
  LogdRunner runner(opts);

  std::string err;
  ASSERT_TRUE(runner.init(&err)) << err;
  EXPECT_EQ(runner.drain_all(), 40u);

  std::vector<WalEntry> entries;
  ASSERT_TRUE(runner.local_sink().read_from_seq(1, entries, 100, &err)) << err;
  ASSERT_EQ(entries.size(), 40u);
  for (std::size_t i = 0; i < 40; ++i) {
    EXPECT_EQ(entries[i].wal_seq, i + 1);
    EXPECT_EQ(entries[i].record, "killed-wal-" + std::to_string(i + 1));
    EXPECT_TRUE(verify_wal_crc32(entries[i]));
  }
}

TEST(LogdRemoteWalSinkTest, CatchUpFromDiskThenLiveStreamingSoupBinTcpFrames) {
  const TempDirGuard tmp("abex_logd_remote_catchup");
  const auto shm_file = tmp.path() / "seg.shm";
  const auto wal_file = tmp.path() / "wal.jsonl";
  const auto log_file = tmp.path() / "logd.log";

  const RegionType types[1] = {RegionType::WAL_RING};
  ShmLogProducer producer;
  std::string err;
  ASSERT_TRUE(producer.init_file_segment(shm_file, 1, 16384, types, &err))
      << err;

  MockSinkTransport transport;
  LogdOptions opts;
  opts.file_segment_path = shm_file;
  opts.wal_file = wal_file;
  opts.log_file = log_file;
  opts.remote_transport = &transport;

  LogdRunner runner(opts);
  ASSERT_TRUE(runner.init(&err)) << err;

  // Emit wal_seq 1..5 while remote is disconnected.
  for (std::uint64_t seq = 1; seq <= 5; ++seq) {
    ASSERT_TRUE(producer.write_with_ts(0, seq * 1000ULL, LogLevel::WAL, "oms",
                                       "rec-" + std::to_string(seq)));
  }
  EXPECT_EQ(runner.drain_all(), 5u);
  EXPECT_EQ(runner.local_sink().last_wal_seq(), 5u);
  EXPECT_EQ(runner.remote_sink().mode(), RemoteWalSink::Mode::Disconnected);
  EXPECT_TRUE(transport.raw_bytes.empty());

  // Remote connects requesting next_expected_seq = 3.
  transport.connected = true;
  runner.remote_sink().on_client_login(3);

  auto frames = transport.drain_frames();
  ASSERT_EQ(frames.size(), 3u);
  for (std::size_t i = 0; i < 3; ++i) {
    EXPECT_EQ(frames[i].type, PacketType::SequencedData);
    WalEntry decoded{};
    ASSERT_FALSE(glz::read_json(decoded, frames[i].payload));
    EXPECT_EQ(decoded.wal_seq, i + 3);
    EXPECT_EQ(decoded.record, "rec-" + std::to_string(i + 3));
    EXPECT_TRUE(verify_wal_crc32(decoded));
  }
  EXPECT_EQ(runner.remote_sink().mode(), RemoteWalSink::Mode::Streaming);
  EXPECT_EQ(runner.remote_sink().next_send_seq(), 6u);

  // Now emit live wal_seq 6, 7 and drain via LogdRunner.
  ASSERT_TRUE(producer.write_with_ts(0, 6000ULL, LogLevel::WAL, "oms", "rec-6"));
  ASSERT_TRUE(producer.write_with_ts(0, 7000ULL, LogLevel::WAL, "oms", "rec-7"));
  EXPECT_EQ(runner.drain_all(), 2u);

  frames = transport.drain_frames();
  ASSERT_EQ(frames.size(), 2u);
  for (std::size_t i = 0; i < 2; ++i) {
    EXPECT_EQ(frames[i].type, PacketType::SequencedData);
    WalEntry decoded{};
    ASSERT_FALSE(glz::read_json(decoded, frames[i].payload));
    EXPECT_EQ(decoded.wal_seq, i + 6);
    EXPECT_EQ(decoded.record, "rec-" + std::to_string(i + 6));
    EXPECT_TRUE(verify_wal_crc32(decoded));
  }
  EXPECT_EQ(runner.remote_sink().next_send_seq(), 8u);
  EXPECT_EQ(runner.remote_sink().stats().catchup_frames_sent, 3u);
  EXPECT_EQ(runner.remote_sink().stats().live_frames_sent, 2u);
}

TEST(LogdRemoteWalSinkTest, StalledRemoteNeverBlocksLocalFileSinkAndRecoversLosslessly) {
  const TempDirGuard tmp("abex_logd_remote_stall");
  const auto shm_file = tmp.path() / "seg.shm";
  const auto wal_file = tmp.path() / "wal.jsonl";
  const auto log_file = tmp.path() / "logd.log";

  const RegionType types[1] = {RegionType::WAL_RING};
  ShmLogProducer producer;
  std::string err;
  ASSERT_TRUE(producer.init_file_segment(shm_file, 1, 65536, types, &err))
      << err;

  MockSinkTransport transport;
  transport.connected = true;

  LogdOptions opts;
  opts.file_segment_path = shm_file;
  opts.wal_file = wal_file;
  opts.log_file = log_file;
  opts.remote_transport = &transport;
  opts.remote_options.live_queue_capacity = 8;
  opts.remote_options.max_catchup_per_poll = 100;

  LogdRunner runner(opts);
  ASSERT_TRUE(runner.init(&err)) << err;
  runner.remote_sink().on_client_login(1);
  EXPECT_EQ(runner.remote_sink().mode(), RemoteWalSink::Mode::Streaming);

  // Send seq 1 while healthy.
  ASSERT_TRUE(producer.write_with_ts(0, 100ULL, LogLevel::WAL, "oms", "seq-1"));
  EXPECT_EQ(runner.drain_all(), 1u);
  ASSERT_EQ(transport.drain_frames().size(), 1u);

  // Stall the remote transport completely.
  transport.stalled = true;

  // Emit 250 more WAL records (well beyond live_queue_capacity = 8).
  constexpr std::size_t kMore = 250;
  for (std::size_t i = 2; i <= kMore + 1; ++i) {
    ASSERT_TRUE(producer.write_with_ts(0, static_cast<std::uint64_t>(i * 100),
                                       LogLevel::WAL, "oms",
                                       "seq-" + std::to_string(i)));
  }

  // LocalFileSink drains 100% of records immediately without blocking!
  EXPECT_EQ(runner.drain_all(), kMore);
  EXPECT_EQ(runner.local_sink().last_wal_seq(), kMore + 1);
  EXPECT_EQ(runner.remote_sink().mode(), RemoteWalSink::Mode::CatchingUp);
  EXPECT_EQ(runner.remote_sink().next_send_seq(), 2u);
  EXPECT_GE(runner.remote_sink().stats().catchup_fallbacks, 1u);

  // Un-stall the remote transport and pump poll_send() until caught up.
  transport.stalled = false;
  std::vector<WalEntry> received;
  for (int iter = 0; iter < 10; ++iter) {
    (void)runner.remote_sink().poll_send();
    for (const auto& frame : transport.drain_frames()) {
      ASSERT_EQ(frame.type, PacketType::SequencedData);
      WalEntry decoded{};
      ASSERT_FALSE(glz::read_json(decoded, frame.payload));
      EXPECT_TRUE(verify_wal_crc32(decoded));
      received.push_back(std::move(decoded));
    }
    if (runner.remote_sink().mode() == RemoteWalSink::Mode::Streaming) {
      break;
    }
  }

  EXPECT_EQ(runner.remote_sink().mode(), RemoteWalSink::Mode::Streaming);
  ASSERT_EQ(received.size(), kMore);
  for (std::size_t i = 0; i < received.size(); ++i) {
    const std::uint64_t expected_seq = i + 2;
    EXPECT_EQ(received[i].wal_seq, expected_seq);
    EXPECT_EQ(received[i].record, "seq-" + std::to_string(expected_seq));
  }
}

TEST(LogdRemoteWalSinkTest, TransientBackpressureAndPartialCatchUpStall) {
  const TempDirGuard tmp("abex_logd_transient_bp");
  const auto wal_file = tmp.path() / "wal.jsonl";
  const auto log_file = tmp.path() / "logd.log";

  LocalFileSink local;
  std::string err;
  ASSERT_TRUE(local.open(LocalFileSinkOptions{.log_file = log_file,
                                              .wal_file = wal_file},
                         &err))
      << err;

  for (int i = 1; i <= 5; ++i) {
    ASSERT_TRUE(local.consume(
        LogRecordView{0, RegionType::WAL_RING, static_cast<std::uint64_t>(i),
                      LogLevel::WAL, "oms", "w-" + std::to_string(i)},
        nullptr, &err))
        << err;
  }

  MockSinkTransport transport;
  transport.connected = true;
  // Allow only 2 frames during catch-up (seqs 2 and 3), stalling at seq 4.
  transport.accept_budget = 2;

  RemoteWalSink remote(&local, &transport,
                       RemoteWalSinkOptions{.live_queue_capacity = 8});
  remote.on_client_login(2);
  EXPECT_EQ(remote.mode(), RemoteWalSink::Mode::CatchingUp);
  EXPECT_EQ(remote.next_send_seq(), 4u);

  // Unlimit budget -> poll_send finishes catch-up (seqs 4, 5) and enters Streaming.
  transport.accept_budget = -1;
  EXPECT_EQ(remote.poll_send(), 2u);
  EXPECT_EQ(remote.mode(), RemoteWalSink::Mode::Streaming);
  EXPECT_EQ(remote.next_send_seq(), 6u);

  // Simulate brief stall within live_queue_capacity (seqs 6, 7, 8).
  transport.stalled = true;
  for (int i = 6; i <= 8; ++i) {
    WalEntry entry{};
    ASSERT_TRUE(local.consume(
        LogRecordView{0, RegionType::WAL_RING, static_cast<std::uint64_t>(i),
                      LogLevel::WAL, "oms", "w-" + std::to_string(i)},
        &entry, &err))
        << err;
    remote.on_wal_entry(entry);
  }
  EXPECT_EQ(remote.mode(), RemoteWalSink::Mode::Streaming);
  EXPECT_EQ(remote.queued_count(), 3u);
  EXPECT_EQ(remote.stats().catchup_fallbacks, 0u);

  // Un-stall and drain live queue in exact FIFO order without disk fallback.
  transport.stalled = false;
  EXPECT_EQ(remote.poll_send(), 3u);
  EXPECT_EQ(remote.queued_count(), 0u);
  EXPECT_EQ(remote.next_send_seq(), 9u);

  const auto frames = transport.drain_frames();
  ASSERT_EQ(frames.size(), 7u);  // seqs 2..8
  for (std::size_t i = 0; i < frames.size(); ++i) {
    EXPECT_EQ(frames[i].type, PacketType::SequencedData);
    WalEntry decoded{};
    ASSERT_FALSE(glz::read_json(decoded, frames[i].payload));
    EXPECT_EQ(decoded.wal_seq, i + 2);
    EXPECT_TRUE(verify_wal_crc32(decoded));
  }
}

TEST(LogdRemoteWalSinkTest, LoginRequestHandshakeAcceptAndReject) {
  const TempDirGuard tmp("abex_logd_login_handshake");
  const auto wal_file = tmp.path() / "wal.jsonl";
  const auto log_file = tmp.path() / "logd.log";

  LocalFileSink local;
  std::string err;
  ASSERT_TRUE(local.open(LocalFileSinkOptions{.log_file = log_file,
                                              .wal_file = wal_file},
                         &err))
      << err;
  ASSERT_TRUE(local.consume(
      LogRecordView{0, RegionType::WAL_RING, 10, LogLevel::WAL, "oms", "w1"},
      nullptr, &err))
      << err;
  ASSERT_TRUE(local.consume(
      LogRecordView{0, RegionType::WAL_RING, 20, LogLevel::WAL, "oms", "w2"},
      nullptr, &err))
      << err;

  MockSinkTransport transport;
  transport.connected = true;
  RemoteWalSink remote(&local, &transport,
                       RemoteWalSinkOptions{.venue = "DERIBIT_MIRROR",
                                            .instance_id = "logd-1"});

  // Unsupported proto_ver -> LoginReject ('J').
  LoginRequest bad_req{
      .proto_ver = 99,
      .venue = "DERIBIT_MIRROR",
      .instance_id = "standby-1",
      .next_expected_seq = 1,
  };
  EXPECT_FALSE(remote.on_login_request(bad_req, &err));
  EXPECT_EQ(remote.mode(), RemoteWalSink::Mode::Disconnected);
  auto reject_frames = transport.drain_frames();
  ASSERT_EQ(reject_frames.size(), 1u);
  EXPECT_EQ(reject_frames[0].type, PacketType::LoginReject);
  LoginReject rej{};
  ASSERT_FALSE(glz::read_json(rej, reject_frames[0].payload));
  EXPECT_EQ(rej.proto_ver, 1u);

  // Valid proto_ver = 1 -> LoginAccept ('A') followed by SequencedData ('S') seq 2.
  LoginRequest ok_req{
      .proto_ver = 1,
      .venue = "DERIBIT_MIRROR",
      .instance_id = "standby-1",
      .next_expected_seq = 2,
  };
  ASSERT_TRUE(remote.on_login_request(ok_req, &err)) << err;
  auto frames = transport.drain_frames();
  ASSERT_EQ(frames.size(), 2u);
  EXPECT_EQ(frames[0].type, PacketType::LoginAccept);
  LoginAccept acc{};
  ASSERT_FALSE(glz::read_json(acc, frames[0].payload));
  EXPECT_EQ(acc.next_expected_seq, 2u);
  EXPECT_EQ(frames[1].type, PacketType::SequencedData);
  WalEntry entry{};
  ASSERT_FALSE(glz::read_json(entry, frames[1].payload));
  EXPECT_EQ(entry.wal_seq, 2u);
  EXPECT_EQ(entry.record, "w2");
}

TEST(LogdAppCliTest, ParseLogdArgsAndRunRoleLogd) {
  {
    const char* argv[] = {
        "abex_logd",  "--file-seg", "/tmp/test.shm", "--wal-file",
        "/tmp/w.jsonl", "--log-file", "/tmp/l.log",   "--poll-ms",
        "12",         "--stdout",   "--fsync-wal",   "--no-wait",
    };
    LogdOptions opts;
    bool help = false;
    std::string err;
    ASSERT_TRUE(parse_logd_args(
        static_cast<int>(sizeof(argv) / sizeof(argv[0])),
        const_cast<char**>(argv), opts, help, &err))
        << err;
    EXPECT_FALSE(help);
    EXPECT_EQ(opts.file_segment_path, "/tmp/test.shm");
    EXPECT_TRUE(opts.shm_name.empty());
    EXPECT_EQ(opts.wal_file, "/tmp/w.jsonl");
    EXPECT_EQ(opts.log_file, "/tmp/l.log");
    EXPECT_EQ(opts.poll_ms, 12u);
    EXPECT_TRUE(opts.log_to_stdout);
    EXPECT_TRUE(opts.fsync_wal_on_flush);
    EXPECT_FALSE(opts.wait_for_segment);
  }

  // Mutually exclusive --shm-name and --file-seg.
  {
    const char* argv[] = {"abex_logd", "--shm-name", "/s", "--file-seg", "/f"};
    LogdOptions opts;
    bool help = false;
    std::string err;
    EXPECT_FALSE(parse_logd_args(5, const_cast<char**>(argv), opts, help, &err));
    EXPECT_FALSE(err.empty());
  }

  // Unknown flag rejected.
  {
    const char* argv[] = {"abex_logd", "--bogus"};
    LogdOptions opts;
    bool help = false;
    std::string err;
    EXPECT_FALSE(parse_logd_args(2, const_cast<char**>(argv), opts, help, &err));
  }

  // --help sets help_requested and run_role_logd returns 0.
  {
    const char* argv[] = {"abex_logd", "--help"};
    std::atomic<bool> stop{false};
    abex::RoleConfig cfg{
        .argc = 2,
        .argv = const_cast<char**>(argv),
        .stop_flag = &stop,
    };
    EXPECT_EQ(abex::run_role_logd(cfg), 0);
  }

  // --no-wait fails immediately on missing file segment.
  {
    const TempDirGuard missing_tmp("abex_logd_missing");
    const std::string missing_seg = (missing_tmp.path() / "does_not_exist.shm").string();
    const std::string wal_s = (missing_tmp.path() / "wal.jsonl").string();
    const std::string log_s = (missing_tmp.path() / "logd.log").string();
    const char* argv[] = {
        "abex_logd", "--file-seg", missing_seg.c_str(), "--wal-file",
        wal_s.c_str(), "--log-file", log_s.c_str(), "--no-wait",
    };
    std::atomic<bool> stop{false};
    abex::RoleConfig cfg{
        .argc = 8,
        .argv = const_cast<char**>(argv),
        .stop_flag = &stop,
    };
    EXPECT_NE(abex::run_role_logd(cfg), 0);
  }

  // End-to-end run_role_logd with background thread & stop_flag.
  const TempDirGuard tmp("abex_logd_role");
  const auto shm_file = tmp.path() / "role.shm";
  const auto wal_file = tmp.path() / "wal.jsonl";
  const auto log_file = tmp.path() / "logd.log";

  const RegionType types[2] = {RegionType::LOG_RING, RegionType::WAL_RING};
  ShmLogProducer producer;
  std::string err;
  ASSERT_TRUE(producer.init_file_segment(shm_file, 2, 16384, types, &err))
      << err;
  ASSERT_TRUE(
      producer.write_with_ts(0, 111ULL, LogLevel::INFO, "role", "booted"));
  ASSERT_TRUE(producer.write_with_ts(1, 222ULL, LogLevel::WAL, "oms",
                                     "role-wal-1"));

  std::atomic<bool> stop{false};
  const std::string shm_s = shm_file.string();
  const std::string wal_s = wal_file.string();
  const std::string log_s = log_file.string();
  const char* argv[] = {
      "abex_logd", "--file-seg", shm_s.c_str(), "--wal-file", wal_s.c_str(),
      "--log-file", log_s.c_str(), "--poll-ms", "1",
  };
  abex::RoleConfig cfg{
      .argc = 9,
      .argv = const_cast<char**>(argv),
      .stop_flag = &stop,
  };

  int rc = -1;
  std::thread runner_thread([&]() { rc = abex::run_role_logd(cfg); });

  // Wait briefly for WAL file to receive record, then emit another and stop.
  for (int i = 0; i < 200; ++i) {
    if (std::filesystem::exists(wal_file) &&
        !read_lines(wal_file).empty()) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  ASSERT_TRUE(producer.write_with_ts(1, 333ULL, LogLevel::WAL, "oms",
                                     "role-wal-2"));
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  stop.store(true, std::memory_order_release);
  runner_thread.join();

  EXPECT_EQ(rc, 0);
  const auto wal_lines = read_lines(wal_file);
  ASSERT_EQ(wal_lines.size(), 2u);
  EXPECT_NE(read_file_text(log_file).find("booted"), std::string::npos);
}

TEST(LogdLocalSinkTest, ConcurrentAppendAndReadFromSeqThreadSafety) {
  const TempDirGuard tmp("abex_logd_concurrent");
  const auto wal_file = tmp.path() / "wal.jsonl";
  const auto log_file = tmp.path() / "logd.log";

  LocalFileSink sink;
  std::string err;
  ASSERT_TRUE(sink.open(LocalFileSinkOptions{.log_file = log_file,
                                             .wal_file = wal_file},
                        &err))
      << err;

  constexpr int kTotal = 300;
  std::atomic<bool> writer_done{false};

  std::thread writer([&]() {
    for (int i = 1; i <= kTotal; ++i) {
      const std::string rec = "conc-" + std::to_string(i);
      EXPECT_TRUE(sink.consume(LogRecordView{0, RegionType::WAL_RING,
                                             static_cast<std::uint64_t>(i),
                                             LogLevel::WAL, "oms", rec}));
    }
    writer_done.store(true, std::memory_order_release);
  });

  std::uint64_t next_seq = 1;
  std::vector<WalEntry> collected;
  while (!writer_done.load(std::memory_order_acquire) ||
         next_seq <= static_cast<std::uint64_t>(kTotal)) {
    std::vector<WalEntry> batch;
    ASSERT_TRUE(sink.read_from_seq(next_seq, batch, 1000, &err)) << err;
    for (auto& e : batch) {
      EXPECT_TRUE(verify_wal_crc32(e));
      EXPECT_EQ(e.wal_seq, next_seq);
      ++next_seq;
      collected.push_back(std::move(e));
    }
    std::this_thread::yield();
  }
  writer.join();

  ASSERT_EQ(collected.size(), static_cast<std::size_t>(kTotal));
}

}  // namespace
