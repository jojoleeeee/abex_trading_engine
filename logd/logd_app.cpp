#include "logd/logd_app.h"

#include <charconv>
#include <chrono>
#include <cstdio>
#include <string_view>
#include <thread>
#include <utility>

namespace abex::logd {
namespace {

bool set_error(std::string* err, std::string_view msg) {
  if (err != nullptr) {
    *err = std::string(msg);
  }
  return false;
}

bool parse_u32(std::string_view s, std::uint32_t& out) noexcept {
  if (s.empty()) {
    return false;
  }
  std::uint32_t v = 0;
  const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
  if (ec != std::errc{} || ptr != s.data() + s.size()) {
    return false;
  }
  out = v;
  return true;
}

void print_usage() {
  std::printf(
      "Usage: abex_logd [options]\n"
      "  --shm-name <name>     POSIX SHM segment name (default: /abex_log)\n"
      "  --file-seg <path>     File-backed SHM segment path\n"
      "  --wal-file <path>     WAL JSONL output path (default: data/gateway_wal.jsonl)\n"
      "  --log-file <path>     Operational log file path (default: logs/abex_logd.log)\n"
      "  --poll-ms <uint>      Idle poll sleep in milliseconds (default: 5)\n"
      "  --stdout              Mirror operational logs to stdout\n"
      "  --fsync-wal           fsync WAL file on flush\n"
      "  --no-wait             Exit immediately if SHM segment does not exist\n"
      "  --help, -h            Show this help message\n");
}

}  // namespace

bool parse_logd_args(int argc,
                     char** argv,
                     LogdOptions& opts,
                     bool& help_requested,
                     std::string* err) {
  help_requested = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    auto require_value = [&](std::string_view flag, std::string_view& val) {
      if (i + 1 >= argc) {
        return set_error(err, std::string("missing value for flag ") +
                                  std::string(flag));
      }
      val = std::string_view(argv[++i]);
      return true;
    };

    if (arg == "--help" || arg == "-h") {
      help_requested = true;
      return true;
    } else if (arg == "--shm-name") {
      std::string_view v;
      if (!require_value(arg, v)) {
        return false;
      }
      opts.shm_name = std::string(v);
    } else if (arg == "--file-seg") {
      std::string_view v;
      if (!require_value(arg, v)) {
        return false;
      }
      opts.file_segment_path = std::filesystem::path(v);
    } else if (arg == "--wal-file") {
      std::string_view v;
      if (!require_value(arg, v)) {
        return false;
      }
      opts.wal_file = std::filesystem::path(v);
    } else if (arg == "--log-file") {
      std::string_view v;
      if (!require_value(arg, v)) {
        return false;
      }
      opts.log_file = std::filesystem::path(v);
    } else if (arg == "--poll-ms") {
      std::string_view v;
      if (!require_value(arg, v)) {
        return false;
      }
      if (!parse_u32(v, opts.poll_ms)) {
        return set_error(err, "invalid --poll-ms value: '" + std::string(v) + "'");
      }
    } else if (arg == "--stdout") {
      opts.log_to_stdout = true;
    } else if (arg == "--fsync-wal") {
      opts.fsync_wal_on_flush = true;
    } else if (arg == "--no-wait") {
      opts.wait_for_segment = false;
    } else {
      return set_error(err, "unknown CLI flag: '" + std::string(arg) + "'");
    }
  }

  if (!opts.shm_name.empty() && !opts.file_segment_path.empty()) {
    return set_error(err, "--shm-name and --file-seg are mutually exclusive");
  }
  if (opts.shm_name.empty() && opts.file_segment_path.empty()) {
    opts.shm_name = "/abex_log";
  }
  return true;
}

LogdRunner::LogdRunner(LogdOptions opts)
    : opts_(std::move(opts)),
      remote_sink_(&local_sink_, opts_.remote_transport, opts_.remote_options) {}

LogdRunner::~LogdRunner() {
  shutdown();
}

bool LogdRunner::init_sinks(std::string* err) {
  if (opts_.shm_name.empty() && opts_.file_segment_path.empty()) {
    return set_error(err, "LogdOptions must specify shm_name or file_segment_path");
  }
  if (!opts_.shm_name.empty() && !opts_.file_segment_path.empty()) {
    return set_error(err, "LogdOptions shm_name and file_segment_path are mutually exclusive");
  }

  LocalFileSinkOptions sink_opts{
      .log_file = opts_.log_file,
      .wal_file = opts_.wal_file,
      .log_to_stdout = opts_.log_to_stdout,
      .log_max_file_bytes = opts_.log_max_file_bytes,
      .log_max_files = opts_.log_max_files,
      .min_log_level = opts_.min_log_level,
      .fsync_wal_on_flush = opts_.fsync_wal_on_flush,
  };
  if (!local_sink_.open(sink_opts, err)) {
    return false;
  }
  remote_sink_.set_local_sink(&local_sink_);
  remote_sink_.set_transport(opts_.remote_transport);
  return true;
}

bool LogdRunner::attach_consumer(std::string* err) {
  if (!opts_.shm_name.empty()) {
    return consumer_.attach_shm_segment(opts_.shm_name, err);
  }
  if (!opts_.file_segment_path.empty()) {
    return consumer_.attach_file_segment(opts_.file_segment_path, err);
  }
  return set_error(err, "no SHM or file segment configured");
}

bool LogdRunner::init(std::string* err) {
  if (!init_sinks(err)) {
    return false;
  }
  if (!attach_consumer(err)) {
    local_sink_.close();
    return false;
  }
  return true;
}

std::size_t LogdRunner::poll_once() {
  if (!local_sink_.is_open() || !consumer_.is_attached()) {
    return 0;
  }

  const std::size_t drained = consumer_.poll_batch(
      [&](const abex::logging::LogRecordView& rec) {
        if (rec.level == abex::logging::LogLevel::WAL) {
          WalEntry entry;
          if (local_sink_.consume(rec, &entry)) {
            ++wal_records_processed_;
            remote_sink_.on_wal_entry(entry);
          }
        } else {
          if (local_sink_.consume(rec)) {
            ++log_records_processed_;
          }
        }
      },
      opts_.max_records_per_batch);

  if (drained > 0) {
    local_sink_.flush();
  }
  (void)remote_sink_.poll_send();
  return drained;
}

std::size_t LogdRunner::drain_all() {
  if (!local_sink_.is_open() || !consumer_.is_attached()) {
    return 0;
  }
  std::size_t total = 0;
  for (;;) {
    const std::size_t n = poll_once();
    total += n;
    if (n == 0) {
      break;
    }
  }
  local_sink_.flush();
  (void)remote_sink_.poll_send();
  return total;
}

bool LogdRunner::run(std::atomic<bool>* stop_flag, std::string* err) {
  if (!local_sink_.is_open() && !init_sinks(err)) {
    return false;
  }

  auto should_stop = [stop_flag]() {
    return stop_flag != nullptr && stop_flag->load(std::memory_order_acquire);
  };

  while (!consumer_.is_attached()) {
    if (attach_consumer(err)) {
      break;
    }
    if (!opts_.wait_for_segment || should_stop()) {
      return false;
    }
    const std::uint32_t sleep_ms = opts_.poll_ms > 0 ? opts_.poll_ms : 1u;
    std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
  }

  while (!should_stop()) {
    const std::size_t drained = poll_once();
    if (drained == 0 && opts_.poll_ms > 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(opts_.poll_ms));
    }
  }

  (void)drain_all();
  local_sink_.flush();
  return true;
}

void LogdRunner::shutdown() noexcept {
  if (local_sink_.is_open() && consumer_.is_attached()) {
    (void)drain_all();
  }
  remote_sink_.on_client_disconnect();
  consumer_.detach();
  local_sink_.close();
}

}  // namespace abex::logd

namespace abex {

int run_role_logd(const RoleConfig& cfg) {
  abex::logd::LogdOptions opts;
  bool help_requested = false;
  std::string err;
  if (!abex::logd::parse_logd_args(cfg.argc, cfg.argv, opts, help_requested,
                                   &err)) {
    std::fprintf(stderr, "abex_logd error: %s\n", err.c_str());
    abex::logd::print_usage();
    return 2;
  }
  if (help_requested) {
    abex::logd::print_usage();
    return 0;
  }

  abex::logd::LogdRunner runner(std::move(opts));
  if (!runner.run(cfg.stop_flag, &err)) {
    std::fprintf(stderr, "abex_logd error: %s\n",
                 err.empty() ? "runner terminated with error" : err.c_str());
    return 1;
  }
  return 0;
}

}  // namespace abex
