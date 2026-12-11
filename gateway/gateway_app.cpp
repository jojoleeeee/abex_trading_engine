#include "gateway/gateway_app.h"

#include "common/time/clock.h"

#include <charconv>
#include <chrono>
#include <cstdio>
#include <future>
#include <thread>
#include <utility>
#include <vector>

namespace abex::gateway {
namespace {

bool set_error(std::string* err, std::string_view msg) {
  if (err != nullptr) {
    *err = std::string(msg);
  }
  return false;
}

bool parse_u16(std::string_view s, std::uint16_t& out) noexcept {
  if (s.empty()) {
    return false;
  }
  std::uint16_t v = 0;
  const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
  if (ec != std::errc{} || ptr != s.data() + s.size()) {
    return false;
  }
  out = v;
  return true;
}

void print_usage() {
  std::printf(
      "Usage: abex_gw [options]\n"
      "  --config <path>               Gateway JSON config (default: config/gateway.json)\n"
      "  --risk-config <path>          Override risk_limits.json path\n"
      "  --http-port <port>            Override HTTP REST listen port\n"
      "  --ws-port <port>              Override WebSocket /ws listen port\n"
      "  --wal-path <path>             Override WAL JSONL file path\n"
      "  --wal-mode <SHM_ASYNC|SYNC_FSYNC>  Override WAL durability mode\n"
      "  --shm-log <name_or_path>      POSIX SHM name (/name) or file-backed segment path\n"
      "  --no-reconcile                Skip startup OE reconciliation\n"
      "  --orphan-policy <ADOPT|LOG_AND_IGNORE>  Startup orphan order policy (default: ADOPT)\n"
      "  --help, -h                    Show this help message\n");
}

void merge_reconcile_stats(abex::reconciler::ReconcileStats& dst,
                           const abex::reconciler::ReconcileStats& src) {
  dst.snapshot_open_orders += src.snapshot_open_orders;
  dst.matched_local_orders += src.matched_local_orders;
  dst.missing_queried_orders += src.missing_queried_orders;
  dst.lost_before_submission_orders += src.lost_before_submission_orders;
  dst.unresolved_orders += src.unresolved_orders;
  dst.adopted_orders += src.adopted_orders;
  dst.ignored_orphans += src.ignored_orphans;
  dst.drained_ws_events += src.drained_ws_events;
  dst.warnings.insert(dst.warnings.end(), src.warnings.begin(),
                      src.warnings.end());
}

}  // namespace

bool parse_gateway_args(int argc,
                        char** argv,
                        GatewayCliOptions& opts,
                        bool& help_requested,
                        std::string* err) {
  help_requested = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    auto require_value = [&](std::string_view flag, std::string_view& val) {
      if (i + 1 >= argc) {
        return set_error(err, "Missing value for flag " + std::string(flag));
      }
      val = std::string_view(argv[++i]);
      return true;
    };

    if (arg == "--help" || arg == "-h") {
      help_requested = true;
      return true;
    } else if (arg == "--config") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      opts.config_path = std::filesystem::path(v);
    } else if (arg == "--risk-config") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      opts.risk_config_path = std::filesystem::path(v);
    } else if (arg == "--http-port") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      std::uint16_t p = 0;
      if (!parse_u16(v, p)) {
        return set_error(err, "Invalid --http-port value: '" + std::string(v) + "'");
      }
      opts.http_port = p;
    } else if (arg == "--ws-port") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      std::uint16_t p = 0;
      if (!parse_u16(v, p)) {
        return set_error(err, "Invalid --ws-port value: '" + std::string(v) + "'");
      }
      opts.ws_port = p;
    } else if (arg == "--wal-path") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      opts.wal_path = std::filesystem::path(v);
    } else if (arg == "--wal-mode") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      if (v != "SHM_ASYNC" && v != "SYNC_FSYNC") {
        return set_error(err, "Invalid --wal-mode (expected SHM_ASYNC or SYNC_FSYNC)");
      }
      opts.wal_mode = std::string(v);
    } else if (arg == "--shm-log") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      opts.shm_log = std::string(v);
    } else if (arg == "--no-reconcile") {
      opts.no_reconcile = true;
    } else if (arg == "--orphan-policy") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      if (v == "ADOPT") {
        opts.orphan_policy = abex::reconciler::OrphanPolicy::ADOPT;
      } else if (v == "LOG_AND_IGNORE") {
        opts.orphan_policy = abex::reconciler::OrphanPolicy::LOG_AND_IGNORE;
      } else {
        return set_error(err, "Invalid --orphan-policy (expected ADOPT or LOG_AND_IGNORE)");
      }
    } else {
      return set_error(err, "Unknown CLI flag: " + std::string(arg));
    }
  }
  return true;
}

GatewayApp::~GatewayApp() {
  stop();
  if (alive_token_) {
    *alive_token_ = false;
  }
}

void GatewayApp::audit_log(abex::logging::LogLevel level,
                           std::string_view msg) noexcept {
  if (shm_log_.is_open() && shm_log_.ring_count() > 1) {
    (void)shm_log_.write(1, level, "gateway", msg);
  }
}

bool GatewayApp::start(const GatewayCliOptions& opts, std::string* err) {
  abex::config::GatewayConfig cfg;
  if (!abex::config::load_gateway_config_file(opts.config_path, cfg, err)) {
    return false;
  }
  return start_with_config(std::move(cfg), opts, err);
}

bool GatewayApp::start_with_config(abex::config::GatewayConfig gw_cfg,
                                     const GatewayCliOptions& opts,
                                     std::string* err) {
  if (running_) {
    return true;
  }

  cli_opts_ = opts;
  if (opts.risk_config_path.has_value()) {
    gw_cfg.risk_config_path = opts.risk_config_path->string();
  }
  if (opts.http_port.has_value()) {
    gw_cfg.http_port = *opts.http_port;
  }
  if (opts.ws_port.has_value()) {
    gw_cfg.ws_port = *opts.ws_port;
  }
  if (opts.wal_path.has_value()) {
    gw_cfg.wal_path = opts.wal_path->string();
  }
  if (opts.wal_mode.has_value()) {
    gw_cfg.wal_mode = *opts.wal_mode;
  }

  if (gw_cfg.http_bind_addr.empty() || gw_cfg.wal_path.empty() ||
      gw_cfg.risk_config_path.empty()) {
    return set_error(err, "GatewayConfig missing required path or bind address");
  }
  if (gw_cfg.wal_mode != "SHM_ASYNC" && gw_cfg.wal_mode != "SYNC_FSYNC") {
    return set_error(err, "Invalid wal_mode: " + gw_cfg.wal_mode);
  }
  if (gw_cfg.ack_timeout_ms == 0) {
    return set_error(err, "ack_timeout_ms must be > 0");
  }

  gw_config_ = std::move(gw_cfg);
  reconcile_stats_ = {};

  // 1. Load RiskEngine configuration
  risk_ = std::make_unique<abex::risk::RiskEngine>();
  if (!risk_->load_from_file(gw_config_.risk_config_path, err)) {
    stop();
    return false;
  }

  // 2. Construct Core collaborators (OeRouter, OrderManager, Reconciler)
  abex::router::OeRouterConfig router_cfg;
  router_cfg.gateway_id = "abex-gw-1";
  router_cfg.binance_oes = gw_config_.binance_oes;
  router_cfg.deribit_oes = gw_config_.deribit_oes;
  router_cfg.ack_timeout_ms = gw_config_.ack_timeout_ms;
  router_ = std::make_unique<abex::router::OeRouter>(core_runtime_.reactor(),
                                                     std::move(router_cfg));

  oms_ = std::make_unique<abex::oms::OrderManager>(*risk_, router_.get());

  abex::reconciler::ReconcilerConfig rec_cfg;
  rec_cfg.orphan_policy = opts.orphan_policy;
  rec_cfg.adopt_prefix = opts.adopt_prefix;
  reconciler_ = std::make_unique<abex::reconciler::Reconciler>(
      *oms_, *router_, nullptr, std::move(rec_cfg));

  // 3. Replay startup WAL BEFORE opening the active WAL writer
  abex::persistence::WalReplayStats replay_stats;
  if (!reconciler_->replay_startup_wal(gw_config_.wal_path, &replay_stats,
                                       err)) {
    stop();
    return false;
  }
  reconcile_stats_.wal_entries_replayed = replay_stats.entries_replayed;
  reconcile_stats_.wal_truncated_trailing_torn_line =
      replay_stats.truncated_trailing_torn_line;
  reconcile_stats_.max_wal_seq = replay_stats.max_wal_seq;
  if (!replay_stats.warning.empty()) {
    reconcile_stats_.warnings.push_back(replay_stats.warning);
  }

  // 4. Open SHM / WAL writer
  const bool want_shm =
      (gw_config_.wal_mode == "SHM_ASYNC") || opts.shm_log.has_value();
  if (want_shm) {
    const std::string target = opts.shm_log.value_or("/abex_log");
    const abex::shm::RegionType regions[2] = {
        abex::shm::RegionType::WAL_RING,
        abex::shm::RegionType::LOG_RING,
    };
    bool shm_ok = false;
    std::string shm_err;
    if (!target.empty() && target.front() == '/') {
      shm_ok = shm_log_.init_shm_segment(
          target, 2, abex::logging::kDefaultRingCapacity, regions, &shm_err);
    } else {
      const std::filesystem::path seg_path(target);
      std::error_code ec;
      if (seg_path.has_parent_path()) {
        std::filesystem::create_directories(seg_path.parent_path(), ec);
      }
      shm_ok = shm_log_.init_file_segment(
          seg_path, 2, abex::logging::kDefaultRingCapacity, regions, &shm_err);
    }
    if (!shm_ok && gw_config_.wal_mode == "SHM_ASYNC") {
      if (err != nullptr) {
        *err = shm_err;
      }
      stop();
      return false;
    }
  }

  if (gw_config_.wal_mode == "SHM_ASYNC") {
    if (!wal_.open_shm(&shm_log_, 0, "wal", replay_stats.max_wal_seq, err)) {
      stop();
      return false;
    }
  } else {
    const std::filesystem::path wp(gw_config_.wal_path);
    if (wp.has_parent_path()) {
      std::error_code ec;
      std::filesystem::create_directories(wp.parent_path(), ec);
    }
    if (!wal_.open_sync(wp, err)) {
      stop();
      return false;
    }
  }
  oms_->set_wal(&wal_);
  reconciler_->set_wal(&wal_);

  // Wire router -> reconciler/OMS callbacks
  router_->set_on_event([this](const abex::NormalizedEvent& ev) {
    if (reconciler_) {
      reconciler_->on_ws_event(ev);
    }
  });
  router_->set_on_trade([this](const abex::TradeEvent& t) {
    if (oms_) {
      (void)oms_->on_trade_event(t);
    }
  });
  deferred_reconcile_posted_[0] = false;
  deferred_reconcile_posted_[1] = false;

  // 5. Start Core runtime & OE connections
  core_runtime_.start();
  {
    std::promise<void> p;
    auto f = p.get_future();
    core_runtime_.reactor().post([this, &p]() {
      router_->start();
      p.set_value();
    });
    f.wait();
  }

  std::vector<abex::Venue> configured_venues;
  if (!gw_config_.binance_oes.empty()) {
    configured_venues.push_back(abex::Venue::BINANCE);
  }
  if (!gw_config_.deribit_oes.empty()) {
    configured_venues.push_back(abex::Venue::DERIBIT);
  }

  // 6. Startup reconciliation against connected OEs
  if (!opts.no_reconcile && !configured_venues.empty()) {
    const auto deadline =
        std::chrono::steady_clock::now() +
        std::chrono::milliseconds(
            std::max<std::int64_t>(0, opts.reconcile_connect_wait_ms));
    while (std::chrono::steady_clock::now() < deadline) {
      bool all_ready = true;
      for (const abex::Venue v : configured_venues) {
        if (!router_->is_venue_ready(v)) {
          all_ready = false;
          break;
        }
      }
      if (all_ready) {
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    for (const abex::Venue v : configured_venues) {
      if (!router_->is_venue_ready(v)) {
        reconcile_stats_.warnings.push_back(
            "Venue " + std::string(abex::to_string(v)) +
            " OE not ready during startup reconcile window; deferred until "
            "ready");
        continue;
      }
      std::promise<std::pair<bool, std::string>> rec_p;
      auto rec_f = rec_p.get_future();
      core_runtime_.reactor().post([this, v, &rec_p]() {
        if (reconciler_->is_venue_reconciled(v) ||
            reconciler_->is_reconciling(v)) {
          rec_p.set_value({true, {}});
          return;
        }
        abex::reconciler::ReconcileStats vstats;
        std::string rec_err;
        reconciler_->begin_reconcile(v);
        const bool ok = reconciler_->reconcile_venue(v, &vstats, &rec_err);
        merge_reconcile_stats(reconcile_stats_, vstats);
        rec_p.set_value({ok, std::move(rec_err)});
      });
      const auto [ok, rec_err] = rec_f.get();
      if (!ok) {
        audit_log(abex::logging::LogLevel::WARN,
                  "Reconcile warning for " +
                      std::string(abex::to_string(v)) + ": " + rec_err);
        reconcile_stats_.warnings.push_back(
            "Reconcile warning for " + std::string(abex::to_string(v)) + ": " +
            rec_err);
      }
    }

    // Install deferred health-triggered reconciliation after Step 6 so startup
    // reconciliation cannot double-count or race with `reconcile_stats_`.
    std::promise<void> hook_p;
    auto hook_f = hook_p.get_future();
    std::shared_ptr<bool> alive = alive_token_;
    core_runtime_.reactor().post([this, alive, &configured_venues, &hook_p]() {
      auto schedule_deferred = [this, alive](abex::Venue venue) {
        const std::size_t idx = (venue == abex::Venue::BINANCE) ? 0u : 1u;
        if (!*alive || !reconciler_ || !router_ ||
            !router_->is_venue_ready(venue) ||
            reconciler_->is_venue_reconciled(venue) ||
            reconciler_->is_reconciling(venue) ||
            deferred_reconcile_posted_[idx]) {
          return;
        }
        deferred_reconcile_posted_[idx] = true;
        core_runtime_.reactor().post([this, alive, venue, idx]() {
          deferred_reconcile_posted_[idx] = false;
          if (!*alive || !reconciler_ || !router_ ||
              !router_->is_venue_ready(venue) ||
              reconciler_->is_venue_reconciled(venue) ||
              reconciler_->is_reconciling(venue)) {
            return;
          }
          abex::reconciler::ReconcileStats vstats;
          std::string rec_err;
          reconciler_->begin_reconcile(venue);
          if (reconciler_->reconcile_venue(venue, &vstats, &rec_err)) {
            audit_log(abex::logging::LogLevel::INFO,
                      "Reconciled venue " +
                          std::string(abex::to_string(venue)) + " on ready");
          } else {
            audit_log(abex::logging::LogLevel::WARN,
                      "Deferred reconcile warning for " +
                          std::string(abex::to_string(venue)) + ": " +
                          rec_err);
          }
        });
      };

      router_->set_on_health(
          [schedule_deferred](const abex::VenueHealthSnapshot& snap) {
            if (snap.ready) {
              schedule_deferred(snap.venue);
            }
          });
      for (const abex::Venue v : configured_venues) {
        if (router_->is_venue_ready(v) &&
            !reconciler_->is_venue_reconciled(v)) {
          schedule_deferred(v);
        }
      }
      hook_p.set_value();
    });
    hook_f.wait();
  }

  // 7. Create & start WsApi and RestApi on Control runtime
  auto dispatch_to_core = [this](std::function<void()> fn) {
    core_runtime_.reactor().post(std::move(fn));
  };

  abex::api::WsApiConfig ws_cfg;
  ws_cfg.bind_host = gw_config_.http_bind_addr;
  ws_cfg.port = gw_config_.ws_port;
  ws_cfg.path = "/ws";

  abex::api::WsApiDeps ws_deps;
  ws_deps.dispatch_to_core = dispatch_to_core;
  ws_deps.oms = oms_.get();
  ws_api_ = std::make_unique<abex::api::WsApi>(
      control_runtime_.reactor(), std::move(ws_cfg), std::move(ws_deps));

  // Wire OMS order updates -> WsApi broadcast (posted safely on Core thread)
  {
    std::promise<void> p;
    auto f = p.get_future();
    core_runtime_.reactor().post([this, &p]() {
      oms_->set_order_update_callback([this](const abex::OrderView& view) {
        if (ws_api_) {
          ws_api_->broadcast_order_update(view);
        }
      });
      p.set_value();
    });
    f.wait();
  }

  abex::api::RestApiConfig rest_cfg;
  rest_cfg.bind_host = gw_config_.http_bind_addr;
  rest_cfg.port = gw_config_.http_port;

  abex::api::RestApiDeps rest_deps;
  rest_deps.dispatch_to_core = dispatch_to_core;
  rest_deps.oms = oms_.get();
  rest_deps.venue_health = [this](abex::Venue v) {
    return router_ ? router_->venue_health(v) : abex::VenueHealthSnapshot{.venue = v};
  };
  rest_deps.configured_venues = configured_venues;
  rest_deps.reload_risk = [this]() {
    return risk_ ? risk_->reload_from_file()
                 : abex::config::ReloadResult{abex::config::ReloadStatus::Failed,
                                              "RiskEngine not initialized"};
  };
  rest_deps.risk_config_version = [this]() -> std::uint64_t {
    return risk_ ? risk_->config_version() : 0;
  };
  rest_api_ = std::make_unique<abex::api::RestApi>(
      control_runtime_.reactor(), std::move(rest_cfg), std::move(rest_deps));

  control_runtime_.start();
  {
    std::promise<std::pair<bool, std::string>> start_p;
    auto start_f = start_p.get_future();
    control_runtime_.reactor().post([this, &start_p, &opts]() {
      std::string start_err;
      if (!ws_api_->start(&start_err)) {
        start_p.set_value({false, "WsApi start failed: " + start_err});
        return;
      }
      if (!rest_api_->start(&start_err)) {
        ws_api_->stop();
        start_p.set_value({false, "RestApi start failed: " + start_err});
        return;
      }
      if (opts.risk_reload_interval_ms > 0) {
        schedule_risk_reload_timer(opts.risk_reload_interval_ms);
      }
      start_p.set_value({true, {}});
    });
    const auto [ok, start_err] = start_f.get();
    if (!ok) {
      if (err != nullptr) {
        *err = start_err;
      }
      stop();
      return false;
    }
  }

  running_ = true;
  audit_log(abex::logging::LogLevel::INFO, "GatewayApp started");
  return true;
}

void GatewayApp::schedule_risk_reload_timer(std::int64_t interval_ms) {
  if (interval_ms <= 0) {
    return;
  }
  std::shared_ptr<bool> alive = alive_token_;
  risk_reload_timer_id_ = control_runtime_.reactor().add_timer(
      interval_ms, [this, alive, interval_ms]() {
        if (!*alive) {
          return;
        }
        risk_reload_timer_id_ = 0;
        if (risk_) {
          const auto res = risk_->reload_from_file();
          if (res.status == abex::config::ReloadStatus::Reloaded) {
            audit_log(abex::logging::LogLevel::INFO,
                      "Hot-reloaded risk_limits.json version=" +
                          std::to_string(risk_->config_version()));
          } else if (res.status == abex::config::ReloadStatus::Failed) {
            audit_log(abex::logging::LogLevel::WARN,
                      "Risk hot-reload rejected (rolled back): " + res.error);
          }
        }
        schedule_risk_reload_timer(interval_ms);
      });
}

void GatewayApp::wait_until_stopped(std::atomic<bool>* stop_flag) const {
  if (stop_flag == nullptr) {
    return;
  }
  while (!stop_flag->load(std::memory_order_acquire)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
}

void GatewayApp::stop() {
  running_ = false;

  if (control_runtime_.is_running()) {
    std::promise<void> p;
    auto f = p.get_future();
    control_runtime_.reactor().post([this, &p]() {
      if (risk_reload_timer_id_ != 0) {
        control_runtime_.reactor().cancel_timer(risk_reload_timer_id_);
        risk_reload_timer_id_ = 0;
      }
      if (rest_api_) {
        rest_api_->stop();
      }
      if (ws_api_) {
        ws_api_->stop();
      }
      p.set_value();
    });
    f.wait();
    control_runtime_.stop();
  }

  if (core_runtime_.is_running()) {
    std::promise<void> p;
    auto f = p.get_future();
    core_runtime_.reactor().post([this, &p]() {
      if (oms_) {
        oms_->set_order_update_callback({});
      }
      if (router_) {
        router_->stop();
      }
      p.set_value();
    });
    f.wait();
    core_runtime_.stop();
  } else if (router_) {
    router_->stop();
  }

  rest_api_.reset();
  ws_api_.reset();
  reconciler_.reset();
  oms_.reset();
  router_.reset();
  wal_.close();
  shm_log_.close();
  risk_.reset();
}

}  // namespace abex::gateway

namespace abex {

int run_role_gateway(const RoleConfig& cfg) {
  abex::gateway::GatewayCliOptions opts;
  bool help = false;
  std::string err;
  if (!abex::gateway::parse_gateway_args(cfg.argc, cfg.argv, opts, help, &err)) {
    std::fprintf(stderr, "abex_gw: %s\n", err.c_str());
    abex::gateway::print_usage();
    return 1;
  }
  if (help) {
    abex::gateway::print_usage();
    return 0;
  }

  abex::gateway::GatewayApp app;
  if (!app.start(opts, &err)) {
    std::fprintf(stderr, "abex_gw failed to start: %s\n", err.c_str());
    return 1;
  }

  std::printf("abex_gw listening http=%s:%u ws=%s:%u\n",
              app.bind_addr().c_str(),
              static_cast<unsigned>(app.http_port()),
              app.bind_addr().c_str(),
              static_cast<unsigned>(app.ws_port()));
  std::fflush(stdout);

  app.wait_until_stopped(cfg.stop_flag);
  app.stop();
  return 0;
}

}  // namespace abex
