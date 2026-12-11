#include "gateway/persistence/wal.h"

#include "common/logging/log.h"
#include "common/logging/log_consumer.h"
#include "common/logging/log_layout.h"

#include <glaze/glaze.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <new>
#include <sstream>
#include <string>
#include <vector>
#include <unistd.h>

namespace abex_test {

struct LogdWrappedLine {
  std::uint64_t ts_ns{0};
  std::string level;
  std::string module;
  std::uint32_t crc32{0};
  std::string body;
};

}  // namespace abex_test

namespace {

using abex::Decimal;
using abex::ErrorCode;
using abex::EventSource;
using abex::ModifyOutcome;
using abex::NormalizedEvent;
using abex::OrderStatus;
using abex::OrderType;
using abex::SendOrderCmd;
using abex::Side;
using abex::TimeInForce;
using abex::Venue;
using abex::logging::LogLevel;
using abex::logging::LogRecordView;
using abex::logging::ShmLogConsumer;
using abex::logging::ShmLogProducer;
using abex::logging::total_shm_bytes;
using abex::persistence::WalConfig;
using abex::persistence::WalEntry;
using abex::persistence::WalMode;
using abex::persistence::WalOrderCreatedPayload;
using abex::persistence::WalOrderEventPayload;
using abex::persistence::WalReconcileMarkPayload;
using abex::persistence::WalRecordType;
using abex::persistence::WalReplayOptions;
using abex::persistence::WalReplayStats;
using abex::persistence::WalWriter;
using abex::persistence::decode_order_created_payload;
using abex::persistence::decode_order_event_payload;
using abex::persistence::decode_reconcile_mark_payload;
using abex::persistence::replay_wal;
using abex::shm::RegionType;

class TempDirGuard {
 public:
  explicit TempDirGuard(std::string prefix) {
    dir_ = std::filesystem::temp_directory_path() /
           (prefix + "_" + std::to_string(::getpid()));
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

struct AlignedBuffer {
  explicit AlignedBuffer(std::size_t size)
      : bytes(size),
        raw(new (std::align_val_t{64}) std::byte[size]{}) {}
  ~AlignedBuffer() { ::operator delete[](raw, std::align_val_t{64}); }
  std::span<std::byte> span() noexcept { return {raw, bytes}; }

  std::size_t bytes{0};
  std::byte* raw{nullptr};
};

SendOrderCmd make_sample_send_cmd(std::string cid, Venue venue, bool is_limit) {
  SendOrderCmd cmd;
  cmd.client_order_id = std::move(cid);
  cmd.venue = venue;
  cmd.symbol = (venue == Venue::BINANCE) ? "BTCUSDT" : "BTC-PERPETUAL";
  cmd.side = Side::BUY;
  cmd.type = is_limit ? OrderType::LIMIT : OrderType::MARKET;
  if (is_limit) {
    cmd.price = Decimal::parse("60000.25").value();
  }
  cmd.quantity = Decimal::parse("0.01500000").value();
  cmd.tif = is_limit ? TimeInForce::GTC : TimeInForce::IOC;
  cmd.active_venue_cid = cmd.client_order_id + "_v1";
  cmd.created_at_ms = 1765432100123LL;
  return cmd;
}

NormalizedEvent make_sample_event(std::string cid,
                                  OrderStatus status,
                                  std::uint64_t exec_key) {
  NormalizedEvent ev;
  ev.exec_key = exec_key;
  ev.exec_key_str = "key-" + std::to_string(exec_key);
  ev.source = EventSource::EXCHANGE_WS;
  ev.venue = Venue::BINANCE;
  ev.symbol = "BTCUSDT";
  ev.client_order_id = std::move(cid);
  ev.venue_cid = ev.client_order_id + "_v1";
  ev.exchange_order_id = "exch-987654";
  ev.status = status;
  ev.modify_outcome = ModifyOutcome::NONE;
  ev.price = Decimal::parse("60000.25").value();
  ev.quantity = Decimal::parse("0.015").value();
  ev.leg_cum_filled_qty = Decimal::parse("0.005").value();
  ev.leg_cum_filled_quote = Decimal::parse("300.00125").value();
  ev.last_fill_qty = Decimal::parse("0.005").value();
  ev.last_fill_price = Decimal::parse("60000.25").value();
  ev.trade_id = "trd-42";
  ev.exchange_ts_ms = 1765432100500LL;
  ev.recv_ts_ms = 1765432100510LL;
  return ev;
}

std::string read_file_bytes(const std::filesystem::path& p) {
  std::ifstream ifs(p, std::ios::binary);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

void write_file_bytes(const std::filesystem::path& p, std::string_view data) {
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
  ofs.flush();
}

TEST(WalTest, MissingFileReturnsTrueWithZeroEntries) {
  TempDirGuard tmp("abex_wal_missing");
  const auto wal_path = tmp.path() / "does_not_exist.jsonl";

  std::vector<WalEntry> entries;
  WalReplayStats stats;
  std::string err = "should_remain_empty";
  err.clear();

  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& entry) { entries.push_back(entry); },
      &stats,
      &err))
      << err;
  EXPECT_TRUE(err.empty());
  EXPECT_TRUE(entries.empty());
  EXPECT_EQ(stats.entries_replayed, 0u);
  EXPECT_FALSE(stats.truncated_trailing_torn_line);
  EXPECT_EQ(stats.max_wal_seq, 0u);
  EXPECT_TRUE(stats.warning.empty());
}

TEST(WalTest, EmptyAndWhitespaceOnlyFileReturnsZeroEntries) {
  TempDirGuard tmp("abex_wal_empty");
  const auto wal_path = tmp.path() / "empty.jsonl";
  write_file_bytes(wal_path, "\n\r\n   \n");

  std::vector<WalEntry> entries;
  WalReplayStats stats;
  std::string err;
  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& entry) { entries.push_back(entry); },
      &stats,
      &err))
      << err;
  EXPECT_TRUE(entries.empty());
  EXPECT_EQ(stats.entries_replayed, 0u);
  EXPECT_FALSE(stats.truncated_trailing_torn_line);
  EXPECT_EQ(stats.max_wal_seq, 0u);
}

TEST(WalTest, SyncFsyncRoundTripAndMonotonicContinuationAcrossReopen) {
  TempDirGuard tmp("abex_wal_sync_rt");
  const auto wal_path = tmp.path() / "nested" / "gateway_wal.jsonl";

  const SendOrderCmd cmd1 = make_sample_send_cmd("ord-1", Venue::BINANCE, true);
  const std::string fp1 = abex::compute_send_fingerprint(cmd1);
  const NormalizedEvent ev1 =
      make_sample_event("ord-1", OrderStatus::PARTIALLY_FILLED, 1001ULL);

  // Session 1: write ORDER_CREATED, ORDER_EVENT, RECONCILE_MARK
  {
    WalWriter writer;
    std::string err;
    ASSERT_TRUE(writer.open_sync(wal_path, &err)) << err;
    EXPECT_TRUE(writer.is_open());
    EXPECT_EQ(writer.mode(), WalMode::SYNC_FSYNC);
    EXPECT_EQ(writer.last_seq(), 0u);

    ASSERT_TRUE(writer.append_order_created(cmd1, fp1, cmd1.created_at_ms, &err))
        << err;
    EXPECT_EQ(writer.last_seq(), 1u);

    ASSERT_TRUE(writer.append_order_event(ev1, &err)) << err;
    EXPECT_EQ(writer.last_seq(), 2u);

    ASSERT_TRUE(writer.append_reconcile_mark(Venue::BINANCE, 1765432100999LL, 1,
                                             "startup reconcile complete", &err))
        << err;
    EXPECT_EQ(writer.last_seq(), 3u);
    ASSERT_TRUE(writer.flush(&err)) << err;
    writer.close();
    EXPECT_FALSE(writer.is_open());
  }

  // Session 2: reopen existing WAL and verify monotonic wal_seq continuation
  const SendOrderCmd cmd2 =
      make_sample_send_cmd("ord-2", Venue::DERIBIT, false);
  const std::string fp2 = abex::compute_send_fingerprint(cmd2);
  NormalizedEvent ev2 =
      make_sample_event("ord-2", OrderStatus::REJECTED, 2002ULL);
  ev2.venue = Venue::DERIBIT;
  ev2.symbol = "BTC-PERPETUAL";
  ev2.error_code = ErrorCode::EXCHANGE_REJECTED;
  ev2.venue_error_code = "10009";
  ev2.error_message = "not_enough_funds";

  {
    WalWriter writer;
    std::string err;
    ASSERT_TRUE(writer.open_sync(wal_path, &err)) << err;
    EXPECT_EQ(writer.last_seq(), 3u);

    ASSERT_TRUE(writer.append_order_created(cmd2, fp2, cmd2.created_at_ms, &err))
        << err;
    EXPECT_EQ(writer.last_seq(), 4u);

    ASSERT_TRUE(writer.append_order_event(ev2, 1765432101500LL, &err)) << err;
    EXPECT_EQ(writer.last_seq(), 5u);
    writer.close();
  }

  // Replay and verify exact field equivalence
  std::vector<WalEntry> replayed;
  WalReplayStats stats;
  std::string err;
  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& entry) { replayed.push_back(entry); },
      &stats,
      &err))
      << err;

  ASSERT_EQ(replayed.size(), 5u);
  EXPECT_EQ(stats.entries_replayed, 5u);
  EXPECT_EQ(stats.max_wal_seq, 5u);
  EXPECT_FALSE(stats.truncated_trailing_torn_line);

  for (std::size_t i = 0; i < replayed.size(); ++i) {
    EXPECT_EQ(replayed[i].wal_seq, i + 1);
  }

  // Entry 1: ORDER_CREATED (LIMIT)
  EXPECT_EQ(replayed[0].record_type, "ORDER_CREATED");
  EXPECT_EQ(replayed[0].ts_ms, cmd1.created_at_ms);
  WalOrderCreatedPayload p0;
  ASSERT_TRUE(decode_order_created_payload(replayed[0], p0, &err)) << err;
  EXPECT_EQ(p0.cmd.client_order_id, cmd1.client_order_id);
  EXPECT_EQ(p0.cmd.venue, Venue::BINANCE);
  EXPECT_EQ(p0.cmd.symbol, "BTCUSDT");
  EXPECT_EQ(p0.cmd.side, Side::BUY);
  EXPECT_EQ(p0.cmd.type, OrderType::LIMIT);
  ASSERT_TRUE(p0.cmd.price.has_value());
  EXPECT_EQ(*p0.cmd.price, cmd1.price.value());
  EXPECT_EQ(p0.cmd.quantity, cmd1.quantity);
  EXPECT_EQ(p0.cmd.tif, TimeInForce::GTC);
  EXPECT_EQ(p0.fingerprint, fp1);
  EXPECT_EQ(p0.created_at_ms, cmd1.created_at_ms);

  // Entry 2: ORDER_EVENT
  EXPECT_EQ(replayed[1].record_type, "ORDER_EVENT");
  EXPECT_EQ(replayed[1].ts_ms, ev1.recv_ts_ms);
  WalOrderEventPayload p1;
  ASSERT_TRUE(decode_order_event_payload(replayed[1], p1, &err)) << err;
  EXPECT_EQ(p1.event.exec_key, ev1.exec_key);
  EXPECT_EQ(p1.event.exec_key_str, ev1.exec_key_str);
  EXPECT_EQ(p1.event.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(p1.event.leg_cum_filled_qty, ev1.leg_cum_filled_qty);
  EXPECT_EQ(p1.event.leg_cum_filled_quote, ev1.leg_cum_filled_quote);
  EXPECT_EQ(p1.event.trade_id, ev1.trade_id);

  // Entry 3: RECONCILE_MARK
  EXPECT_EQ(replayed[2].record_type, "RECONCILE_MARK");
  WalReconcileMarkPayload p2;
  ASSERT_TRUE(decode_reconcile_mark_payload(replayed[2], p2, &err)) << err;
  EXPECT_EQ(p2.venue, Venue::BINANCE);
  EXPECT_EQ(p2.ts_ms, 1765432100999LL);
  EXPECT_EQ(p2.open_order_count, 1u);
  EXPECT_EQ(p2.note, "startup reconcile complete");

  // Entry 4: ORDER_CREATED (MARKET, nullopt price)
  WalOrderCreatedPayload p3;
  ASSERT_TRUE(decode_order_created_payload(replayed[3], p3, &err)) << err;
  EXPECT_EQ(p3.cmd.venue, Venue::DERIBIT);
  EXPECT_EQ(p3.cmd.type, OrderType::MARKET);
  EXPECT_FALSE(p3.cmd.price.has_value());
  EXPECT_EQ(p3.fingerprint, fp2);

  // Entry 5: ORDER_EVENT (with explicit ts_ms & ErrorCode)
  EXPECT_EQ(replayed[4].ts_ms, 1765432101500LL);
  WalOrderEventPayload p4;
  ASSERT_TRUE(decode_order_event_payload(replayed[4], p4, &err)) << err;
  EXPECT_EQ(p4.event.error_code, ErrorCode::EXCHANGE_REJECTED);
  EXPECT_EQ(p4.event.venue_error_code, std::optional<std::string>("10009"));
  EXPECT_EQ(p4.event.error_message, std::optional<std::string>("not_enough_funds"));
}

TEST(WalTest, ShmAsyncToConsumerToJsonlAndWrappedLogdUnwrappingEquivalence) {
  TempDirGuard tmp("abex_wal_shm");
  const auto sync_path = tmp.path() / "sync.jsonl";
  const auto shm_raw_path = tmp.path() / "shm_raw.jsonl";
  const auto logd_wrapped_path = tmp.path() / "logd_wrapped.jsonl";

  constexpr std::size_t kCap = 32768;
  AlignedBuffer shm_buf(total_shm_bytes(2, kCap));
  const RegionType types[2] = {RegionType::LOG_RING, RegionType::WAL_RING};

  ShmLogProducer producer;
  std::string err;
  ASSERT_TRUE(producer.init_memory(shm_buf.span(), 2, kCap, types, &err)) << err;

  ShmLogConsumer consumer;
  ASSERT_TRUE(consumer.attach_memory(shm_buf.span(), &err)) << err;

  const SendOrderCmd cmd = make_sample_send_cmd("ord-shm-1", Venue::BINANCE, true);
  const std::string fp = abex::compute_send_fingerprint(cmd);
  const NormalizedEvent ev =
      make_sample_event("ord-shm-1", OrderStatus::FILLED, 5555ULL);

  // Write identical sequence via SYNC_FSYNC and SHM_ASYNC (on ring 1)
  {
    WalWriter sync_writer;
    ASSERT_TRUE(sync_writer.open_sync(sync_path, &err)) << err;

    WalWriter shm_writer;
    ASSERT_TRUE(shm_writer.open_shm(&producer, 1, "gw_wal", 0, &err)) << err;
    EXPECT_EQ(shm_writer.mode(), WalMode::SHM_ASYNC);

    ASSERT_TRUE(sync_writer.append_order_created(cmd, fp, cmd.created_at_ms, &err));
    ASSERT_TRUE(shm_writer.append_order_created(cmd, fp, cmd.created_at_ms, &err));

    ASSERT_TRUE(sync_writer.append_order_event(ev, &err));
    ASSERT_TRUE(shm_writer.append_order_event(ev, &err));

    ASSERT_TRUE(sync_writer.append_reconcile_mark(Venue::DERIBIT, 1765432102000LL, 0,
                                                  "clean", &err));
    ASSERT_TRUE(shm_writer.append_reconcile_mark(Venue::DERIBIT, 1765432102000LL, 0,
                                                 "clean", &err));

    EXPECT_EQ(shm_writer.last_seq(), 3u);
    ASSERT_TRUE(shm_writer.flush(&err)) << err;
  }

  // Drain ShmLogConsumer -> write both raw JSONL and logd-wrapped JSONL
  std::ofstream raw_ofs(shm_raw_path, std::ios::binary | std::ios::trunc);
  std::ofstream wrapped_ofs(logd_wrapped_path, std::ios::binary | std::ios::trunc);

  std::size_t drained = consumer.poll_batch([&](const LogRecordView& rec) {
    EXPECT_EQ(rec.ring_index, 1u);
    EXPECT_EQ(rec.region_type, RegionType::WAL_RING);
    EXPECT_EQ(rec.level, LogLevel::WAL);
    EXPECT_EQ(rec.module, "gw_wal");

    raw_ofs.write(rec.body.data(), static_cast<std::streamsize>(rec.body.size()));
    raw_ofs.put('\n');

    abex_test::LogdWrappedLine env{
        .ts_ns = rec.ts_ns,
        .level = "WAL",
        .module = std::string(rec.module),
        .crc32 = 0x1234ABCDu,
        .body = std::string(rec.body),
    };
    std::string env_json;
    ASSERT_FALSE(glz::write_json(env, env_json));
    wrapped_ofs.write(env_json.data(), static_cast<std::streamsize>(env_json.size()));
    wrapped_ofs.put('\n');
  });
  raw_ofs.close();
  wrapped_ofs.close();
  ASSERT_EQ(drained, 3u);

  std::vector<WalEntry> sync_entries;
  std::vector<WalEntry> shm_entries;
  std::vector<WalEntry> wrapped_entries;

  ASSERT_TRUE(replay_wal(sync_path, [&](const WalEntry& e) { sync_entries.push_back(e); },
                         nullptr, &err))
      << err;
  ASSERT_TRUE(replay_wal(shm_raw_path, [&](const WalEntry& e) { shm_entries.push_back(e); },
                         nullptr, &err))
      << err;
  ASSERT_TRUE(replay_wal(logd_wrapped_path,
                         [&](const WalEntry& e) { wrapped_entries.push_back(e); },
                         nullptr, &err))
      << err;

  ASSERT_EQ(sync_entries.size(), 3u);
  ASSERT_EQ(shm_entries.size(), 3u);
  ASSERT_EQ(wrapped_entries.size(), 3u);

  for (std::size_t i = 0; i < 3; ++i) {
    EXPECT_EQ(shm_entries[i].wal_seq, sync_entries[i].wal_seq);
    EXPECT_EQ(shm_entries[i].ts_ms, sync_entries[i].ts_ms);
    EXPECT_EQ(shm_entries[i].record_type, sync_entries[i].record_type);
    EXPECT_EQ(shm_entries[i].payload_json, sync_entries[i].payload_json);

    EXPECT_EQ(wrapped_entries[i].wal_seq, sync_entries[i].wal_seq);
    EXPECT_EQ(wrapped_entries[i].ts_ms, sync_entries[i].ts_ms);
    EXPECT_EQ(wrapped_entries[i].record_type, sync_entries[i].record_type);
    EXPECT_EQ(wrapped_entries[i].payload_json, sync_entries[i].payload_json);
  }
}

TEST(WalTest, TornTrailingLineIgnoredAndRepairedAndWriterContinues) {
  TempDirGuard tmp("abex_wal_torn");
  const auto wal_path = tmp.path() / "torn.jsonl";

  const SendOrderCmd cmd1 = make_sample_send_cmd("ord-t1", Venue::BINANCE, true);
  const SendOrderCmd cmd2 = make_sample_send_cmd("ord-t2", Venue::DERIBIT, true);
  {
    WalWriter writer;
    std::string err;
    ASSERT_TRUE(writer.open_sync(wal_path, &err)) << err;
    ASSERT_TRUE(writer.append_order_created(
        cmd1, abex::compute_send_fingerprint(cmd1), 1000, &err));
    ASSERT_TRUE(writer.append_order_created(
        cmd2, abex::compute_send_fingerprint(cmd2), 2000, &err));
    writer.close();
  }

  const std::string valid_bytes = read_file_bytes(wal_path);
  ASSERT_FALSE(valid_bytes.empty());
  ASSERT_EQ(valid_bytes.back(), '\n');

  // Simulate hard-crash partial write at EOF without newline
  const std::string torn_bytes =
      valid_bytes + R"({"wal_seq":3,"ts_ms":3000,"record_type":"ORDER_CREA)";
  write_file_bytes(wal_path, torn_bytes);

  // First test with truncate_torn_tail = false (non-destructive inspection)
  {
    std::vector<WalEntry> replayed;
    WalReplayStats stats;
    std::string err;
    ASSERT_TRUE(replay_wal(
        wal_path,
        [&](const WalEntry& e) { replayed.push_back(e); },
        &stats,
        &err,
        WalReplayOptions{.truncate_torn_tail = false}))
        << err;
    EXPECT_EQ(replayed.size(), 2u);
    EXPECT_EQ(stats.entries_replayed, 2u);
    EXPECT_EQ(stats.max_wal_seq, 2u);
    EXPECT_TRUE(stats.truncated_trailing_torn_line);
    EXPECT_FALSE(stats.warning.empty());
    EXPECT_EQ(read_file_bytes(wal_path).size(), torn_bytes.size());
  }

  // Now replay with default truncate_torn_tail = true -> repairs file on disk
  {
    std::vector<WalEntry> replayed;
    WalReplayStats stats;
    std::string err;
    ASSERT_TRUE(replay_wal(
        wal_path,
        [&](const WalEntry& e) { replayed.push_back(e); },
        &stats,
        &err))
        << err;
    EXPECT_EQ(replayed.size(), 2u);
    EXPECT_EQ(stats.entries_replayed, 2u);
    EXPECT_EQ(stats.max_wal_seq, 2u);
    EXPECT_TRUE(stats.truncated_trailing_torn_line);
    EXPECT_FALSE(stats.warning.empty());
    EXPECT_EQ(read_file_bytes(wal_path), valid_bytes);
  }

  // Reopen WalWriter and append seq 3 -> must succeed cleanly
  {
    WalWriter writer;
    std::string err;
    ASSERT_TRUE(writer.open_sync(wal_path, &err)) << err;
    EXPECT_EQ(writer.last_seq(), 2u);
    ASSERT_TRUE(writer.append_reconcile_mark(Venue::BINANCE, 3000, 2, "recovered", &err))
        << err;
    EXPECT_EQ(writer.last_seq(), 3u);
    writer.close();
  }

  std::vector<WalEntry> final_entries;
  WalReplayStats final_stats;
  std::string err;
  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& e) { final_entries.push_back(e); },
      &final_stats,
      &err))
      << err;
  ASSERT_EQ(final_entries.size(), 3u);
  EXPECT_FALSE(final_stats.truncated_trailing_torn_line);
  EXPECT_EQ(final_entries[2].wal_seq, 3u);
}

TEST(WalTest, SingleTornLineOnlyTruncatesToZeroBytes) {
  TempDirGuard tmp("abex_wal_single_torn");
  const auto wal_path = tmp.path() / "only_torn.jsonl";
  write_file_bytes(wal_path, R"({"wal_seq":1,"ts_ms":)");

  std::vector<WalEntry> entries;
  WalReplayStats stats;
  std::string err;
  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& e) { entries.push_back(e); },
      &stats,
      &err))
      << err;
  EXPECT_TRUE(entries.empty());
  EXPECT_EQ(stats.entries_replayed, 0u);
  EXPECT_EQ(stats.max_wal_seq, 0u);
  EXPECT_TRUE(stats.truncated_trailing_torn_line);
  EXPECT_EQ(std::filesystem::file_size(wal_path), 0u);
}

TEST(WalTest, TornLineWithTrailingNewlineAndBlankLinesStillRecovers) {
  TempDirGuard tmp("abex_wal_torn_nl");
  const auto wal_path = tmp.path() / "torn_nl.jsonl";

  const SendOrderCmd cmd = make_sample_send_cmd("ord-nl", Venue::BINANCE, true);
  {
    WalWriter writer;
    std::string err;
    ASSERT_TRUE(writer.open_sync(wal_path, &err)) << err;
    ASSERT_TRUE(writer.append_order_created(
        cmd, abex::compute_send_fingerprint(cmd), 1000, &err));
    writer.close();
  }

  const std::string valid_bytes = read_file_bytes(wal_path);
  write_file_bytes(wal_path, valid_bytes + "{\"wal_seq\":2,\"broken\n\n   \n");

  std::vector<WalEntry> entries;
  WalReplayStats stats;
  std::string err;
  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& e) { entries.push_back(e); },
      &stats,
      &err))
      << err;
  EXPECT_EQ(entries.size(), 1u);
  EXPECT_TRUE(stats.truncated_trailing_torn_line);
  EXPECT_EQ(read_file_bytes(wal_path), valid_bytes);
}

TEST(WalTest, MidFileCorruptionFailsFastWithoutModifyingFile) {
  TempDirGuard tmp("abex_wal_mid_corrupt");
  const auto wal_path = tmp.path() / "mid_corrupt.jsonl";

  const auto tmp_good = tmp.path() / "good.jsonl";
  {
    WalWriter writer;
    std::string err;
    ASSERT_TRUE(writer.open_sync(tmp_good, &err)) << err;
    ASSERT_TRUE(writer.append_reconcile_mark(Venue::BINANCE, 100, 0, "first", &err));
    ASSERT_TRUE(writer.append_reconcile_mark(Venue::BINANCE, 200, 1, "third", &err));
    writer.close();
  }

  std::ifstream ifs(tmp_good);
  std::string line1, line3;
  std::getline(ifs, line1);
  std::getline(ifs, line3);

  const std::string corrupt_content =
      line1 + "\n" + R"({"wal_seq":2,"ts_ms":150,"corrupt)" + "\n" + line3 + "\n";
  write_file_bytes(wal_path, corrupt_content);

  WalReplayStats stats;
  std::string err;
  EXPECT_FALSE(replay_wal(wal_path, [](const WalEntry&) {}, &stats, &err));
  EXPECT_FALSE(err.empty());
  EXPECT_NE(err.find("line 2"), std::string::npos);
  // File must remain untouched on mid-file corruption
  EXPECT_EQ(read_file_bytes(wal_path), corrupt_content);

  // Opening WalWriter on mid-corrupt file must also fail fast
  WalWriter writer;
  std::string open_err;
  EXPECT_FALSE(writer.open_sync(wal_path, &open_err));
  EXPECT_FALSE(writer.is_open());
  EXPECT_FALSE(open_err.empty());
}

TEST(WalTest, MidFileTrailingGarbageOrInvalidSchemaFailsFast) {
  TempDirGuard tmp("abex_wal_schema_err");
  const auto wal_path = tmp.path() / "bad_schema.jsonl";

  const std::string valid_line =
      R"({"wal_seq":1,"ts_ms":100,"record_type":"RECONCILE_MARK","payload_json":"{\"venue\":\"BINANCE\",\"ts_ms\":100,\"open_order_count\":0,\"note\":\"ok\"}"})";
  const std::string trailing_garbage = valid_line + "TRAILING_JUNK";
  write_file_bytes(wal_path, trailing_garbage + "\n" + valid_line + "\n");

  std::string err;
  EXPECT_FALSE(replay_wal(wal_path, [](const WalEntry&) {}, nullptr, &err));
  EXPECT_FALSE(err.empty());

  // Unknown record_type mid-file
  const std::string unknown_type =
      R"({"wal_seq":1,"ts_ms":100,"record_type":"BOGUS_TYPE","payload_json":"{}"})";
  write_file_bytes(wal_path, unknown_type + "\n" + valid_line + "\n");
  err.clear();
  EXPECT_FALSE(replay_wal(wal_path, [](const WalEntry&) {}, nullptr, &err));
  EXPECT_FALSE(err.empty());
}

TEST(WalTest, CrlfLineEndingsHandledCleanly) {
  TempDirGuard tmp("abex_wal_crlf");
  const auto wal_path = tmp.path() / "crlf.jsonl";

  const std::string line1 =
      R"({"wal_seq":1,"ts_ms":100,"record_type":"RECONCILE_MARK","payload_json":"{\"venue\":\"BINANCE\",\"ts_ms\":100,\"open_order_count\":0,\"note\":\"crlf1\"}"})";
  const std::string line2 =
      R"({"wal_seq":2,"ts_ms":200,"record_type":"RECONCILE_MARK","payload_json":"{\"venue\":\"DERIBIT\",\"ts_ms\":200,\"open_order_count\":2,\"note\":\"crlf2\"}"})";
  write_file_bytes(wal_path, line1 + "\r\n" + line2 + "\r\n");

  std::vector<WalEntry> entries;
  WalReplayStats stats;
  std::string err;
  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& e) { entries.push_back(e); },
      &stats,
      &err))
      << err;
  ASSERT_EQ(entries.size(), 2u);
  EXPECT_EQ(stats.max_wal_seq, 2u);
  EXPECT_FALSE(stats.truncated_trailing_torn_line);
}

TEST(WalTest, FailureModesUnopenedWriterAndFullShmRingPreserveLastSeq) {
  WalWriter writer;
  std::string err;
  EXPECT_FALSE(writer.is_open());
  EXPECT_FALSE(writer.append_reconcile_mark(Venue::BINANCE, 1, 0, "unopened", &err));
  EXPECT_FALSE(err.empty());
  EXPECT_EQ(writer.last_seq(), 0u);

  // Invalid configs
  TempDirGuard tmp("abex_wal_fail");
  EXPECT_FALSE(writer.open(WalConfig{.mode = WalMode::SYNC_FSYNC}, &err));
  EXPECT_FALSE(writer.open_shm(nullptr, 0, "wal", 0, &err));

  // Small SHM ring that fills up -> append fails without advancing last_seq
  constexpr std::size_t kSmallCap = 512;
  AlignedBuffer shm_buf(total_shm_bytes(1, kSmallCap));
  ShmLogProducer producer;
  ASSERT_TRUE(producer.init_memory(shm_buf.span(), 1, kSmallCap, {}, &err)) << err;

  ASSERT_TRUE(writer.open_shm(&producer, 0, "wal", 10, &err)) << err;
  EXPECT_EQ(writer.last_seq(), 10u);

  std::uint64_t expected_seq = 10;
  bool hit_full = false;
  for (int i = 0; i < 32; ++i) {
    if (writer.append_reconcile_mark(Venue::BINANCE, 1000 + i,
                                     static_cast<std::uint64_t>(i), "fill-test", &err)) {
      ++expected_seq;
      EXPECT_EQ(writer.last_seq(), expected_seq);
    } else {
      hit_full = true;
      EXPECT_EQ(writer.last_seq(), expected_seq);
      EXPECT_FALSE(err.empty());
      break;
    }
  }
  EXPECT_TRUE(hit_full);
}

TEST(WalTest, StressWriteAndReplayManyRecords) {
  TempDirGuard tmp("abex_wal_stress");
  const auto wal_path = tmp.path() / "stress.jsonl";

  // 250 SYNC_FSYNC writes + reopen + 50 more writes
  constexpr std::size_t kBatch1 = 250;
  constexpr std::size_t kBatch2 = 50;

  SendOrderCmd cmd = make_sample_send_cmd("ord-stress", Venue::BINANCE, true);
  const std::string fp = abex::compute_send_fingerprint(cmd);

  {
    WalWriter writer;
    std::string err;
    ASSERT_TRUE(writer.open_sync(wal_path, &err)) << err;
    for (std::size_t i = 0; i < kBatch1; ++i) {
      cmd.client_order_id = "ord-" + std::to_string(i);
      ASSERT_TRUE(writer.append_order_created(
          cmd, fp, static_cast<std::int64_t>(1700000000000LL + i), &err))
          << err;
    }
    EXPECT_EQ(writer.last_seq(), kBatch1);
    writer.close();
  }

  {
    WalWriter writer;
    std::string err;
    ASSERT_TRUE(writer.open_sync(wal_path, &err)) << err;
    EXPECT_EQ(writer.last_seq(), kBatch1);
    for (std::size_t i = 0; i < kBatch2; ++i) {
      ASSERT_TRUE(writer.append_reconcile_mark(
          Venue::DERIBIT, static_cast<std::int64_t>(1700001000000LL + i), i,
          "batch2", &err))
          << err;
    }
    EXPECT_EQ(writer.last_seq(), kBatch1 + kBatch2);
    writer.close();
  }

  std::size_t count = 0;
  std::uint64_t prev_seq = 0;
  WalReplayStats stats;
  std::string err;
  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& e) {
        EXPECT_EQ(e.wal_seq, prev_seq + 1);
        prev_seq = e.wal_seq;
        ++count;
      },
      &stats,
      &err))
      << err;
  EXPECT_EQ(count, kBatch1 + kBatch2);
  EXPECT_EQ(stats.entries_replayed, kBatch1 + kBatch2);
  EXPECT_EQ(stats.max_wal_seq, kBatch1 + kBatch2);
  EXPECT_FALSE(stats.truncated_trailing_torn_line);
}

TEST(WalTest, NestedLogdEnvelopeAndPayloadDecodeMismatchAndMoveSemantics) {
  TempDirGuard tmp("abex_wal_extras");
  const auto wal_path = tmp.path() / "extras.jsonl";

  // 1. Test nested object wrapper (`wal_entry`), merged metadata wrapper, and
  //    last valid line without trailing newline + WalWriter move semantics.
  const std::string inner1 =
      R"({"wal_seq":4,"ts_ms":400,"record_type":"RECONCILE_MARK","payload_json":"{\"venue\":\"BINANCE\",\"ts_ms\":400,\"open_order_count\":1,\"note\":\"nested\"}"})";
  const std::string line_nested =
      R"({"ts_ns":9999,"level":"WAL","wal_entry":)" + inner1 + "}";
  const std::string line_merged_no_nl =
      R"({"wal_seq":5,"ts_ms":500,"record_type":"RECONCILE_MARK","payload_json":"{\"venue\":\"DERIBIT\",\"ts_ms\":500,\"open_order_count\":2,\"note\":\"merged\"}","crc32":305419896})";

  write_file_bytes(wal_path, line_nested + "\n" + line_merged_no_nl);

  std::vector<WalEntry> replayed;
  WalReplayStats stats;
  std::string err;
  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& e) { replayed.push_back(e); },
      &stats,
      &err))
      << err;
  ASSERT_EQ(replayed.size(), 2u);
  EXPECT_EQ(stats.max_wal_seq, 5u);

  // Verify payload decoder mismatch rejection
  WalOrderCreatedPayload wrong_payload;
  EXPECT_FALSE(decode_order_created_payload(replayed[0], wrong_payload, &err));
  EXPECT_FALSE(err.empty());

  // Reopen on file whose last valid line lacked '\n', move-construct/assign writer
  WalWriter w1;
  ASSERT_TRUE(w1.open_sync(wal_path, &err)) << err;
  EXPECT_EQ(w1.last_seq(), 5u);

  WalWriter w2(std::move(w1));
  EXPECT_FALSE(w1.is_open());
  EXPECT_TRUE(w2.is_open());
  EXPECT_EQ(w2.last_seq(), 5u);

  ASSERT_TRUE(w2.append_reconcile_mark(Venue::BINANCE, 600, 0, "after_move", &err))
      << err;
  EXPECT_EQ(w2.last_seq(), 6u);
  w2.close();

  replayed.clear();
  ASSERT_TRUE(replay_wal(
      wal_path,
      [&](const WalEntry& e) { replayed.push_back(e); },
      &stats,
      &err))
      << err;
  ASSERT_EQ(replayed.size(), 3u);
  EXPECT_EQ(replayed[2].wal_seq, 6u);
}

}  // namespace
