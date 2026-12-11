#include "common/config/config_loader.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using abex::config::CredentialsConfig;
using abex::config::GatewayConfig;
using abex::config::HotReloadableConfig;
using abex::config::InstrumentRiskLimit;
using abex::config::OeEndpointConfig;
using abex::config::ReloadStatus;
using abex::config::RiskLimitsConfig;
using abex::config::load_credentials_file;
using abex::config::load_gateway_config_file;
using abex::config::load_risk_limits_file;
using abex::config::validate_credentials_config;
using abex::config::validate_gateway_config;
using abex::config::validate_risk_limits;

std::filesystem::path repo_config_path(const std::string& filename) {
  return std::filesystem::path(ABEX_SOURCE_DIR) / "config" / filename;
}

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

void write_text_file(const std::filesystem::path& p, const std::string& content) {
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  ASSERT_TRUE(ofs.is_open()) << "Failed to open " << p;
  ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
  ASSERT_TRUE(ofs.good());
}

TEST(ConfigLoaderTest, LoadDefaultRiskLimitsJson) {
  RiskLimitsConfig cfg{};
  std::string err;
  ASSERT_TRUE(load_risk_limits_file(repo_config_path("risk_limits.json"), cfg, &err))
      << err;

  EXPECT_FALSE(cfg.seed_positions_from_exchange);
  ASSERT_EQ(cfg.limits.size(), 2u);

  EXPECT_EQ(cfg.limits[0].venue, "BINANCE");
  EXPECT_EQ(cfg.limits[0].symbol, "BTCUSDT");
  EXPECT_EQ(cfg.limits[0].max_order_size, "0.05");
  EXPECT_EQ(cfg.limits[0].min_order_size, "0");
  EXPECT_EQ(cfg.limits[0].max_notional, "5000");
  EXPECT_EQ(cfg.limits[0].min_notional, "0");
  EXPECT_EQ(cfg.limits[0].max_position, "0.1");

  EXPECT_EQ(cfg.limits[1].venue, "DERIBIT");
  EXPECT_EQ(cfg.limits[1].symbol, "BTC-PERPETUAL");
  EXPECT_EQ(cfg.limits[1].max_order_size, "1000");
  EXPECT_EQ(cfg.limits[1].min_order_size, "0");
  EXPECT_EQ(cfg.limits[1].max_notional, "1000");
  EXPECT_EQ(cfg.limits[1].min_notional, "0");
  EXPECT_EQ(cfg.limits[1].max_position, "5000");
}

TEST(ConfigLoaderTest, LoadDefaultGatewayJson) {
  GatewayConfig cfg{};
  std::string err;
  ASSERT_TRUE(load_gateway_config_file(repo_config_path("gateway.json"), cfg, &err))
      << err;

  EXPECT_EQ(cfg.http_bind_addr, "127.0.0.1");
  EXPECT_EQ(cfg.http_port, 8080);
  EXPECT_EQ(cfg.ws_port, 8081);
  EXPECT_EQ(cfg.wal_mode, "SHM_ASYNC");
  EXPECT_EQ(cfg.wal_path, "data/gateway_wal.jsonl");
  EXPECT_EQ(cfg.ack_timeout_ms, 5000u);
  EXPECT_EQ(cfg.risk_config_path, "config/risk_limits.json");

  ASSERT_EQ(cfg.binance_oes.size(), 1u);
  EXPECT_EQ(cfg.binance_oes[0].host, "127.0.0.1");
  EXPECT_EQ(cfg.binance_oes[0].port, 9101);
  EXPECT_EQ(cfg.binance_oes[0].role, "PRIMARY");

  ASSERT_EQ(cfg.deribit_oes.size(), 1u);
  EXPECT_EQ(cfg.deribit_oes[0].host, "127.0.0.1");
  EXPECT_EQ(cfg.deribit_oes[0].port, 9102);
  EXPECT_EQ(cfg.deribit_oes[0].role, "PRIMARY");
}

TEST(ConfigLoaderTest, LoadCredentialsExampleParsesClientIdAndApiKey) {
  CredentialsConfig creds{};
  std::string err;
  ASSERT_TRUE(load_credentials_file(repo_config_path("credentials.example.json"),
                                    creds, &err))
      << err;

  ASSERT_TRUE(creds.deribit.has_value());
  EXPECT_EQ(creds.deribit->venue, "DERIBIT");
  EXPECT_EQ(creds.deribit->environment, "testnet");
  EXPECT_EQ(creds.deribit->keyType, "ED25519");
  ASSERT_TRUE(creds.deribit->clientId.has_value());
  EXPECT_FALSE(creds.deribit->clientId->empty());
  EXPECT_FALSE(creds.deribit->apiKey.has_value());
  EXPECT_FALSE(creds.deribit->privateKey.empty());

  ASSERT_TRUE(creds.binance.has_value());
  EXPECT_EQ(creds.binance->venue, "BINANCE");
  EXPECT_EQ(creds.binance->environment, "demo");
  EXPECT_EQ(creds.binance->keyType, "ED25519");
  ASSERT_TRUE(creds.binance->apiKey.has_value());
  EXPECT_FALSE(creds.binance->apiKey->empty());
  EXPECT_FALSE(creds.binance->clientId.has_value());
  EXPECT_FALSE(creds.binance->privateKey.empty());

  // Missing required venue-specific identifiers must fail validation
  CredentialsConfig bad = creds;
  bad.deribit->clientId.reset();
  EXPECT_FALSE(validate_credentials_config(bad, &err));
  EXPECT_FALSE(err.empty());

  bad = creds;
  bad.binance->apiKey.reset();
  EXPECT_FALSE(validate_credentials_config(bad, &err));
  EXPECT_FALSE(err.empty());

  CredentialsConfig empty_creds{};
  EXPECT_FALSE(validate_credentials_config(empty_creds, &err));
}

TEST(ConfigLoaderTest, RiskLimitsOmittedDefaultsAndValidationRejections) {
  // Omitting optional min_* and seed_positions_from_exchange uses defaults ("0", false)
  const TempFileGuard tmp(std::filesystem::path(::testing::TempDir()) /
                          "abex_risk_defaults.json");
  write_text_file(tmp.path(), R"({
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "ETHUSDT",
        "max_order_size": "1.5",
        "max_notional": "3000",
        "max_position": "5"
      }
    ]
  })");

  RiskLimitsConfig cfg{};
  std::string err;
  ASSERT_TRUE(load_risk_limits_file(tmp.path(), cfg, &err)) << err;
  EXPECT_FALSE(cfg.seed_positions_from_exchange);
  ASSERT_EQ(cfg.limits.size(), 1u);
  EXPECT_EQ(cfg.limits[0].min_order_size, "0");
  EXPECT_EQ(cfg.limits[0].min_notional, "0");

  const InstrumentRiskLimit valid_item{
      .venue = "BINANCE",
      .symbol = "BTCUSDT",
      .max_order_size = "0.05",
      .min_order_size = "0.001",
      .max_notional = "5000",
      .min_notional = "10",
      .max_position = "0.1",
  };

  auto check_reject = [&](InstrumentRiskLimit item, const char* label) {
    RiskLimitsConfig c;
    c.limits.push_back(std::move(item));
    std::string e;
    EXPECT_FALSE(validate_risk_limits(c, &e)) << label;
    EXPECT_FALSE(e.empty()) << label;
  };

  // Invalid Decimal syntax (scientific notation, alpha, >8 frac digits, empty)
  {
    auto item = valid_item;
    item.max_order_size = "1e-2";
    check_reject(item, "scientific notation");
  }
  {
    auto item = valid_item;
    item.max_notional = "not_a_number";
    check_reject(item, "non-numeric decimal");
  }
  {
    auto item = valid_item;
    item.max_order_size = "0.000000001";
    check_reject(item, ">8 fractional digits");
  }
  {
    auto item = valid_item;
    item.max_position = "";
    check_reject(item, "empty decimal");
  }

  // max_order_size <= 0 / max_notional <= 0 / max_position <= 0
  {
    auto item = valid_item;
    item.max_order_size = "0";
    item.min_order_size = "0";
    check_reject(item, "max_order_size == 0");
  }
  {
    auto item = valid_item;
    item.max_order_size = "-0.05";
    check_reject(item, "max_order_size < 0");
  }
  {
    auto item = valid_item;
    item.max_notional = "0";
    item.min_notional = "0";
    check_reject(item, "max_notional == 0");
  }
  {
    auto item = valid_item;
    item.max_position = "-1";
    check_reject(item, "max_position < 0");
  }

  // Negative mins or min > max
  {
    auto item = valid_item;
    item.min_order_size = "-0.001";
    check_reject(item, "min_order_size < 0");
  }
  {
    auto item = valid_item;
    item.min_order_size = "0.06";
    check_reject(item, "min_order_size > max_order_size");
  }
  {
    auto item = valid_item;
    item.min_notional = "-1";
    check_reject(item, "min_notional < 0");
  }
  {
    auto item = valid_item;
    item.min_notional = "5001";
    check_reject(item, "min_notional > max_notional");
  }

  // Bad venue, empty symbol, duplicate instrument, empty limits
  {
    auto item = valid_item;
    item.venue = "KRAKEN";
    check_reject(item, "unknown venue");
  }
  {
    auto item = valid_item;
    item.symbol = "";
    check_reject(item, "empty symbol");
  }
  {
    RiskLimitsConfig dup;
    dup.limits.push_back(valid_item);
    dup.limits.push_back(valid_item);
    EXPECT_FALSE(validate_risk_limits(dup, &err));
  }
  {
    RiskLimitsConfig empty_limits;
    EXPECT_FALSE(validate_risk_limits(empty_limits, &err));
  }
}

TEST(ConfigLoaderTest, GatewayConfigValidationRejections) {
  GatewayConfig valid{};
  valid.binance_oes.push_back(OeEndpointConfig{
      .instance_id = "bn-1",
      .host = "127.0.0.1",
      .port = 9101,
      .role = "PRIMARY",
  });
  valid.binance_oes.push_back(OeEndpointConfig{
      .instance_id = "bn-2",
      .host = "127.0.0.1",
      .port = 9103,
      .role = "STANDBY",
  });

  std::string err;
  EXPECT_TRUE(validate_gateway_config(valid, &err)) << err;

  valid.wal_mode = "SYNC_FSYNC";
  EXPECT_TRUE(validate_gateway_config(valid, &err)) << err;

  {
    auto bad = valid;
    bad.wal_mode = "INVALID_WAL";
    EXPECT_FALSE(validate_gateway_config(bad, &err));
  }
  {
    auto bad = valid;
    bad.ws_port = bad.http_port;
    EXPECT_FALSE(validate_gateway_config(bad, &err));
  }
  {
    auto bad = valid;
    bad.http_port = 0;
    EXPECT_FALSE(validate_gateway_config(bad, &err));
  }
  {
    auto bad = valid;
    bad.ack_timeout_ms = 0;
    EXPECT_FALSE(validate_gateway_config(bad, &err));
  }
  {
    auto bad = valid;
    bad.binance_oes[0].role = "ACTIVE";
    EXPECT_FALSE(validate_gateway_config(bad, &err));
  }
  {
    auto bad = valid;
    bad.binance_oes[1].role = "PRIMARY";  // two primaries for BINANCE
    EXPECT_FALSE(validate_gateway_config(bad, &err));
  }
  {
    auto bad = valid;
    bad.binance_oes[1].instance_id = "bn-1";  // duplicate instance_id
    EXPECT_FALSE(validate_gateway_config(bad, &err));
  }
  {
    auto bad = valid;
    bad.binance_oes[0].port = 0;
    EXPECT_FALSE(validate_gateway_config(bad, &err));
  }
}

TEST(ConfigLoaderTest, HotReloadValidUpdateAndAtomicRollbackOnInvalid) {
  const TempFileGuard tmp(std::filesystem::path(::testing::TempDir()) /
                          "abex_hot_reload_risk.json");

  const std::string v1_json = R"({
    "seed_positions_from_exchange": false,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "0.05",
        "min_order_size": "0",
        "max_notional": "5000",
        "min_notional": "0",
        "max_position": "0.1"
      }
    ]
  })";
  write_text_file(tmp.path(), v1_json);

  HotReloadableConfig<RiskLimitsConfig> holder;
  std::string err;
  ASSERT_TRUE(holder.load_initial(tmp.path(), validate_risk_limits, &err)) << err;
  EXPECT_EQ(holder.version(), 1u);

  const auto snap_v1 = holder.snapshot();
  ASSERT_NE(snap_v1, nullptr);
  ASSERT_EQ(snap_v1->limits.size(), 1u);
  EXPECT_EQ(snap_v1->limits[0].max_order_size, "0.05");

  // No change -> ReloadStatus::Unchanged
  const auto res_unchanged = holder.reload_if_changed(validate_risk_limits);
  EXPECT_EQ(res_unchanged.status, ReloadStatus::Unchanged);
  EXPECT_EQ(holder.version(), 1u);

  // Rewrite identical content -> still Unchanged
  write_text_file(tmp.path(), v1_json);
  const auto res_same_content = holder.reload_if_changed(validate_risk_limits);
  EXPECT_EQ(res_same_content.status, ReloadStatus::Unchanged);
  EXPECT_EQ(holder.version(), 1u);

  // Malformed JSON -> Failed + rollback keeping v1 intact
  write_text_file(tmp.path(), "{ malformed json ::: ");
  const auto res_bad_json = holder.reload_if_changed(validate_risk_limits);
  EXPECT_EQ(res_bad_json.status, ReloadStatus::Failed);
  EXPECT_FALSE(res_bad_json.error.empty());
  EXPECT_EQ(holder.version(), 1u);
  EXPECT_EQ(holder.snapshot().get(), snap_v1.get());
  EXPECT_EQ(holder.snapshot()->limits[0].max_order_size, "0.05");

  // Valid JSON failing semantic risk validation (min > max) -> Failed + rollback
  write_text_file(tmp.path(), R"({
    "seed_positions_from_exchange": false,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "0.05",
        "min_order_size": "0.5",
        "max_notional": "5000",
        "min_notional": "0",
        "max_position": "0.1"
      }
    ]
  })");
  const auto res_bad_sem = holder.reload_if_changed(validate_risk_limits);
  EXPECT_EQ(res_bad_sem.status, ReloadStatus::Failed);
  EXPECT_FALSE(res_bad_sem.error.empty());
  EXPECT_EQ(holder.version(), 1u);
  EXPECT_EQ(holder.snapshot()->limits[0].max_order_size, "0.05");

  // Valid update -> Reloaded + new snapshot, while old shared_ptr remains valid
  write_text_file(tmp.path(), R"({
    "seed_positions_from_exchange": true,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "0.25",
        "min_order_size": "0.001",
        "max_notional": "25000",
        "min_notional": "10",
        "max_position": "0.5"
      }
    ]
  })");
  const auto res_ok = holder.reload_if_changed(validate_risk_limits);
  EXPECT_EQ(res_ok.status, ReloadStatus::Reloaded);
  EXPECT_TRUE(res_ok.error.empty());
  EXPECT_EQ(holder.version(), 2u);

  const auto snap_v2 = holder.snapshot();
  ASSERT_NE(snap_v2, nullptr);
  EXPECT_NE(snap_v2.get(), snap_v1.get());
  EXPECT_TRUE(snap_v2->seed_positions_from_exchange);
  EXPECT_EQ(snap_v2->limits[0].max_order_size, "0.25");
  EXPECT_EQ(snap_v1->limits[0].max_order_size, "0.05");

  // Deleted file -> Failed + keeps snap_v2 intact
  std::error_code ec;
  ASSERT_TRUE(std::filesystem::remove(tmp.path(), ec));
  const auto res_missing = holder.reload_if_changed(validate_risk_limits);
  EXPECT_EQ(res_missing.status, ReloadStatus::Failed);
  EXPECT_EQ(holder.version(), 2u);
  EXPECT_EQ(holder.snapshot().get(), snap_v2.get());
}

TEST(ConfigLoaderTest, HotReloadConcurrentReadersStress) {
  const TempFileGuard tmp(std::filesystem::path(::testing::TempDir()) /
                          "abex_hot_reload_stress.json");

  auto make_json = [](int idx) {
    return std::string(R"({"seed_positions_from_exchange":false,"limits":[{"venue":"BINANCE","symbol":"BTCUSDT","max_order_size":")") +
           std::to_string(idx) +
           R"(","max_notional":"50000","max_position":"1000"}]})";
  };

  write_text_file(tmp.path(), make_json(1));
  HotReloadableConfig<RiskLimitsConfig> holder;
  std::string err;
  ASSERT_TRUE(holder.load_initial(tmp.path(), validate_risk_limits, &err)) << err;

  std::atomic<bool> stop{false};
  std::atomic<std::uint64_t> reads{0};
  std::atomic<std::uint64_t> bad_snapshots{0};

  std::vector<std::thread> readers;
  for (int t = 0; t < 4; ++t) {
    readers.emplace_back([&]() {
      while (!stop.load(std::memory_order_acquire)) {
        auto snap = holder.snapshot();
        if (!snap || snap->limits.size() != 1 ||
            snap->limits[0].symbol != "BTCUSDT") {
          bad_snapshots.fetch_add(1, std::memory_order_relaxed);
        }
        reads.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }

  for (int iter = 2; iter <= 101; ++iter) {
    if (iter % 5 == 0) {
      write_text_file(tmp.path(), "{invalid");
      auto res = holder.reload_if_changed(validate_risk_limits);
      EXPECT_EQ(res.status, ReloadStatus::Failed);
    } else {
      write_text_file(tmp.path(), make_json(iter));
      auto res = holder.reload_if_changed(validate_risk_limits);
      EXPECT_EQ(res.status, ReloadStatus::Reloaded);
    }
  }

  stop.store(true, std::memory_order_release);
  for (auto& th : readers) {
    th.join();
  }

  EXPECT_GT(reads.load(), 0u);
  EXPECT_EQ(bad_snapshots.load(), 0u);
  EXPECT_EQ(holder.snapshot()->limits[0].max_order_size, "101");
}

}  // namespace
