#include "order_entry/binance/binance_app.h"

#include "common/config/config_loader.h"
#include "common/logging/log.h"
#include "net/net_runtime.h"
#include "order_entry/binance/binance_oe.h"
#include "order_entry/common/oe_server.h"

#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <memory>
#include <string>
#include <string_view>
#include <thread>

namespace abex::oe::binance {
namespace {

bool set_error(std::string* err, std::string_view msg) {
  if (err != nullptr) {
    *err = std::string(msg);
  }
  return false;
}

bool parse_port(std::string_view s, std::uint16_t& out) noexcept {
  if (s.empty()) {
    return false;
  }
  std::uint32_t v = 0;
  const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
  if (ec != std::errc{} || ptr != s.data() + s.size() || v == 0 || v > 65535) {
    return false;
  }
  out = static_cast<std::uint16_t>(v);
  return true;
}

std::uint64_t parse_instance_num(std::string_view id) noexcept {
  std::uint64_t hash = 14695981039346656037ULL;
  for (unsigned char c : id) {
    hash ^= static_cast<std::uint64_t>(c);
    hash *= 1099511628211ULL;
  }
  return hash == 0 ? 1 : hash;
}

void print_usage() {
  std::printf(
      "Usage: abex_oe_binance [options]\n"
      "  --config <path>       Optional gateway.json to resolve listen port/id\n"
      "  --credentials <path>  Credentials JSON file (default: config/credentials.local.json)\n"
      "  --listen-host <addr>  SoupBinTCP bind host (default: 127.0.0.1)\n"
      "  --listen-port <port>  SoupBinTCP listen port (default: 9101)\n"
      "  --instance-id <id>    OE instance ID (default: oe-binance-primary)\n"
      "  --shm-log <name|path> Optional POSIX SHM name (/...) or file-backed SHM log path\n"
      "  --help, -h            Show this help message\n");
}

}  // namespace

bool parse_binance_args(int argc,
                        char** argv,
                        BinanceAppOptions& opts,
                        bool& help_requested,
                        std::string* err) {
  help_requested = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    auto require_value = [&](std::string_view flag, std::string_view& val) {
      if (i + 1 >= argc) {
        return set_error(err, "missing value for flag " + std::string(flag));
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
    } else if (arg == "--credentials") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      opts.credentials_path = std::filesystem::path(v);
    } else if (arg == "--listen-host") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      if (v.empty()) {
        return set_error(err, "--listen-host must not be empty");
      }
      opts.listen_host = std::string(v);
      opts.listen_host_explicit = true;
    } else if (arg == "--listen-port") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      if (!parse_port(v, opts.listen_port)) {
        return set_error(err,
                         "invalid --listen-port value: '" + std::string(v) + "'");
      }
      opts.listen_port_explicit = true;
    } else if (arg == "--instance-id") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      if (v.empty()) {
        return set_error(err, "--instance-id must not be empty");
      }
      opts.instance_id = std::string(v);
      opts.instance_id_explicit = true;
    } else if (arg == "--shm-log") {
      std::string_view v;
      if (!require_value(arg, v)) return false;
      opts.shm_log_target = std::string(v);
    } else {
      return set_error(err, "unknown CLI flag: '" + std::string(arg) + "'");
    }
  }
  return true;
}

}  // namespace abex::oe::binance

namespace abex {

int run_role_oe_binance(const RoleConfig& cfg) {
  using abex::oe::binance::BinanceAppOptions;
  using abex::oe::binance::BinanceOe;
  using abex::oe::binance::BinanceOeConfig;
  using abex::oe::binance::parse_binance_args;
  using abex::oe::binance::parse_instance_num;
  using abex::oe::binance::print_usage;

  BinanceAppOptions opts;
  bool help_requested = false;
  std::string err;
  if (!parse_binance_args(cfg.argc, cfg.argv, opts, help_requested, &err)) {
    std::fprintf(stderr, "abex_oe_binance error: %s\n", err.c_str());
    return 1;
  }
  if (help_requested) {
    print_usage();
    return 0;
  }

  if (!opts.config_path.empty()) {
    abex::config::GatewayConfig gw_cfg;
    if (!abex::config::load_gateway_config_file(opts.config_path, gw_cfg,
                                                &err)) {
      std::fprintf(stderr, "abex_oe_binance config error: %s\n", err.c_str());
      return 1;
    }
    const abex::config::OeEndpointConfig* selected = nullptr;
    for (const auto& ep : gw_cfg.binance_oes) {
      if (opts.instance_id_explicit && ep.instance_id == opts.instance_id) {
        selected = &ep;
        break;
      }
      if (!opts.instance_id_explicit && ep.role == "PRIMARY") {
        selected = &ep;
        break;
      }
    }
    if (selected == nullptr && !gw_cfg.binance_oes.empty()) {
      selected = &gw_cfg.binance_oes.front();
    }
    if (selected != nullptr) {
      if (!opts.listen_host_explicit) {
        opts.listen_host = selected->host;
      }
      if (!opts.listen_port_explicit) {
        opts.listen_port = selected->port;
      }
      if (!opts.instance_id_explicit) {
        opts.instance_id = selected->instance_id;
      }
    }
  }

  abex::config::CredentialsConfig creds;
  if (!abex::config::load_credentials_file(opts.credentials_path, creds,
                                           &err)) {
    std::fprintf(stderr, "abex_oe_binance credentials error: %s\n",
                 err.c_str());
    return 1;
  }
  if (!creds.binance.has_value() || !creds.binance->apiKey.has_value() ||
      creds.binance->apiKey->empty()) {
    std::fprintf(stderr,
                 "abex_oe_binance error: missing binance credential in %s\n",
                 opts.credentials_path.string().c_str());
    return 1;
  }

  abex::logging::ShmLogProducer shm_log;
  abex::logging::ShmLogProducer* shm_ptr = nullptr;
  if (!opts.shm_log_target.empty()) {
    const bool is_posix_shm = opts.shm_log_target.front() == '/';
    const bool ok = is_posix_shm
                        ? shm_log.init_shm_segment(
                              opts.shm_log_target, 1,
                              abex::logging::kDefaultRingCapacity, {}, &err)
                        : shm_log.init_file_segment(
                              opts.shm_log_target, 1,
                              abex::logging::kDefaultRingCapacity, {}, &err);
    if (!ok) {
      std::fprintf(stderr, "abex_oe_binance shm-log warning: %s\n",
                   err.c_str());
    } else {
      shm_ptr = &shm_log;
      abex::logging::set_default_producer(shm_ptr);
    }
  }

  abex::net::NetRuntime runtime;
  runtime.start();

  abex::oe::OeServerConfig server_cfg;
  server_cfg.bind_host = opts.listen_host;
  server_cfg.port = opts.listen_port;
  server_cfg.expected_venue = abex::Venue::BINANCE;
  server_cfg.server_instance_id = opts.instance_id;
  server_cfg.shm_log = shm_ptr;

  BinanceOeConfig oe_cfg;
  if (!creds.binance->rest.empty()) {
    oe_cfg.rest_url = creds.binance->rest;
  }
  if (!creds.binance->ws.empty()) {
    oe_cfg.ws_url = creds.binance->ws;
  }
  oe_cfg.api_key = *creds.binance->apiKey;
  oe_cfg.private_key = creds.binance->privateKey;
  oe_cfg.instance_id = parse_instance_num(opts.instance_id);
  oe_cfg.shm_log = shm_ptr;

  std::unique_ptr<abex::oe::OeServer> oe_server;
  std::unique_ptr<BinanceOe> binance_oe;
  std::atomic<bool> init_done{false};
  std::atomic<bool> init_ok{false};
  std::string init_err;

  runtime.reactor().post([&]() {
    oe_server =
        std::make_unique<abex::oe::OeServer>(runtime.reactor(), server_cfg);
    if (!oe_server->start(&init_err)) {
      init_ok.store(false, std::memory_order_release);
      init_done.store(true, std::memory_order_release);
      return;
    }

    binance_oe = std::make_unique<BinanceOe>(
        runtime.reactor(), std::move(oe_cfg), oe_server.get());
    if (!binance_oe->start(&init_err)) {
      oe_server->stop();
      binance_oe.reset();
      oe_server.reset();
      init_ok.store(false, std::memory_order_release);
      init_done.store(true, std::memory_order_release);
      return;
    }

    init_ok.store(true, std::memory_order_release);
    init_done.store(true, std::memory_order_release);
  });

  while (!init_done.load(std::memory_order_acquire)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  if (!init_ok.load(std::memory_order_acquire)) {
    std::fprintf(stderr, "abex_oe_binance startup failed: %s\n",
                 init_err.c_str());
    runtime.stop();
    if (shm_ptr != nullptr) {
      abex::logging::set_default_producer(nullptr);
      shm_log.close();
    }
    return 1;
  }

  while (cfg.stop_flag == nullptr ||
         !cfg.stop_flag->load(std::memory_order_acquire)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }

  std::atomic<bool> stopped{false};
  runtime.reactor().post([&]() {
    if (binance_oe) {
      binance_oe->stop();
      binance_oe.reset();
    }
    if (oe_server) {
      oe_server->stop();
      oe_server.reset();
    }
    stopped.store(true, std::memory_order_release);
  });

  while (!stopped.load(std::memory_order_acquire)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  runtime.stop();
  if (shm_ptr != nullptr) {
    abex::logging::set_default_producer(nullptr);
    shm_log.close();
  }
  return 0;
}

}  // namespace abex
