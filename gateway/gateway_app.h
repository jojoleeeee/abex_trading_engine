#pragma once

#include "common/config/config_loader.h"
#include "common/logging/log.h"
#include "core/app_role.h"
#include "gateway/api/rest_api.h"
#include "gateway/api/ws_api.h"
#include "gateway/oms/order_manager.h"
#include "gateway/persistence/wal.h"
#include "gateway/reconciler/reconciler.h"
#include "gateway/risk/risk_engine.h"
#include "gateway/router/oe_router.h"
#include "net/net_runtime.h"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace abex::gateway {

/// Parsed CLI options for `abex_gw` (`ABEX_ROLE_GATEWAY`).
struct GatewayCliOptions {
  std::filesystem::path config_path = "config/gateway.json";
  std::optional<std::filesystem::path> risk_config_path;
  std::optional<std::uint16_t> http_port;
  std::optional<std::uint16_t> ws_port;
  std::optional<std::filesystem::path> wal_path;
  std::optional<std::string> wal_mode;
  std::optional<std::string> shm_log;
  bool no_reconcile = false;
  abex::reconciler::OrphanPolicy orphan_policy =
      abex::reconciler::OrphanPolicy::ADOPT;
  std::int64_t reconcile_connect_wait_ms = 3000;
  std::int64_t risk_reload_interval_ms = 2000;
  std::string adopt_prefix;
};

/// Parses `abex_gw` CLI arguments into `GatewayCliOptions`.
///
/// Supported flags:
/// - `--config <path>`
/// - `--risk-config <path>`
/// - `--http-port <port>`
/// - `--ws-port <port>`
/// - `--wal-path <path>`
/// - `--wal-mode <SHM_ASYNC|SYNC_FSYNC>`
/// - `--shm-log <shm_name_or_path>`
/// - `--no-reconcile`
/// - `--orphan-policy <ADOPT|LOG_AND_IGNORE>`
/// - `--help`, `-h`
[[nodiscard]] bool parse_gateway_args(int argc,
                                      char** argv,
                                      GatewayCliOptions& opts,
                                      bool& help_requested,
                                      std::string* err = nullptr);

/// Top-level Gateway application wiring Core and Control `NetRuntime`s:
/// - Core single-writer thread (`core_runtime_`): `RiskEngine`, `WalWriter`,
///   `OeRouter`, `OrderManager`, `Reconciler`.
/// - Control ingress thread (`control_runtime_`): `RestApi` (`llhttp`),
///   `WsApi` (`wslay`), and periodic `risk_limits.json` hot-reload timer.
///
/// Startup Sequence (`DESIGN_API.md` Section 9.3):
/// 1. Load & validate `GatewayConfig` + `RiskLimitsConfig`.
/// 2. Open `WalWriter` (`SHM_ASYNC` via `ShmLogProducer` or `SYNC_FSYNC`).
/// 3. Start `core_runtime_` and `OeRouter` SoupBinTCP sessions.
/// 4. Replay startup WAL and (unless `--no-reconcile`) wait briefly for
///    configured OEs to connect and run `Reconciler::run_startup_recovery`.
/// 5. Start `RestApi` and `WsApi` on `control_runtime_` + periodic risk reload.
///
/// Teardown runs cleanly in reverse order (`RestApi` + `WsApi` ->
/// `control_runtime_` -> `OeRouter` -> `core_runtime_` -> `WalWriter` ->
/// `ShmLogProducer`).
class GatewayApp {
 public:
  GatewayApp() = default;
  ~GatewayApp();

  GatewayApp(const GatewayApp&) = delete;
  GatewayApp& operator=(const GatewayApp&) = delete;
  GatewayApp(GatewayApp&&) = delete;
  GatewayApp& operator=(GatewayApp&&) = delete;

  /// Initializes and starts the gateway using parsed CLI options.
  [[nodiscard]] bool start(const GatewayCliOptions& opts,
                           std::string* err = nullptr);

  /// Initializes and starts the gateway using an explicit `GatewayConfig`
  /// (useful for in-process integration tests with ephemeral ports).
  [[nodiscard]] bool start_with_config(abex::config::GatewayConfig gw_cfg,
                                       const GatewayCliOptions& opts,
                                       std::string* err = nullptr);

  /// Stops all services and joins Core and Control runtime threads. Idempotent.
  void stop();

  /// Blocks until `*stop_flag` becomes `true` (or immediately if null/already true).
  void wait_until_stopped(std::atomic<bool>* stop_flag) const;

  [[nodiscard]] bool is_running() const noexcept { return running_; }
  [[nodiscard]] const std::string& bind_addr() const noexcept {
    return gw_config_.http_bind_addr;
  }
  [[nodiscard]] std::uint16_t http_port() const noexcept {
    return rest_api_ ? rest_api_->port() : 0;
  }
  [[nodiscard]] std::uint16_t ws_port() const noexcept {
    return ws_api_ ? ws_api_->port() : 0;
  }
  [[nodiscard]] const abex::reconciler::ReconcileStats& reconcile_stats()
      const noexcept {
    return reconcile_stats_;
  }

  // Test/diagnostic accessors (valid while running).
  [[nodiscard]] abex::oms::OrderManager* order_manager() noexcept {
    return oms_.get();
  }
  [[nodiscard]] abex::router::OeRouter* oe_router() noexcept {
    return router_.get();
  }
  [[nodiscard]] abex::risk::RiskEngine* risk_engine() noexcept {
    return risk_.get();
  }

 private:
  void schedule_risk_reload_timer(std::int64_t interval_ms);
  void audit_log(abex::logging::LogLevel level,
                 std::string_view msg) noexcept;

  bool running_{false};
  abex::config::GatewayConfig gw_config_;
  GatewayCliOptions cli_opts_;

  abex::logging::ShmLogProducer shm_log_;
  abex::persistence::WalWriter wal_;
  std::unique_ptr<abex::risk::RiskEngine> risk_;

  abex::net::NetRuntime core_runtime_;
  abex::net::NetRuntime control_runtime_;

  std::unique_ptr<abex::router::OeRouter> router_;
  std::unique_ptr<abex::oms::OrderManager> oms_;
  std::unique_ptr<abex::reconciler::Reconciler> reconciler_;
  abex::reconciler::ReconcileStats reconcile_stats_{};

  std::unique_ptr<abex::api::WsApi> ws_api_;
  std::unique_ptr<abex::api::RestApi> rest_api_;

  abex::net::Reactor::TimerId risk_reload_timer_id_{0};
  bool deferred_reconcile_posted_[2]{false, false};
  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::gateway
