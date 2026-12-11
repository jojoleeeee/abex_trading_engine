#include "gateway/persistence/wal.h"

#include "common/time/clock.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace abex::persistence {
namespace {

bool set_error(std::string* err, std::string_view msg) {
  if (err != nullptr) {
    *err = std::string(msg);
  }
  return false;
}

bool set_errno_error(std::string* err, std::string_view prefix, int errnum) {
  if (err != nullptr) {
    *err = std::string(prefix) + ": " + std::strerror(errnum);
  }
  return false;
}

constexpr bool is_ascii_ws(char ch) noexcept {
  return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\v' ||
         ch == '\f';
}

std::string_view trim_ascii_ws(std::string_view sv) noexcept {
  while (!sv.empty() && is_ascii_ws(sv.front())) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && is_ascii_ws(sv.back())) {
    sv.remove_suffix(1);
  }
  return sv;
}

bool write_all_fd(int fd, std::string_view data, std::string* err) {
  std::size_t offset = 0;
  while (offset < data.size()) {
    const ssize_t written =
        ::write(fd, data.data() + offset, data.size() - offset);
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      return set_errno_error(err, "WAL write() failed", errno);
    }
    if (written == 0) {
      return set_error(err, "WAL write() returned 0 bytes unexpectedly");
    }
    offset += static_cast<std::size_t>(written);
  }
  return true;
}

bool fsync_fd(int fd, std::string* err) {
  while (::fsync(fd) < 0) {
    if (errno == EINTR) {
      continue;
    }
    return set_errno_error(err, "WAL fsync() failed", errno);
  }
  return true;
}

bool validate_wal_entry_semantics(const WalEntry& entry, std::string* err) {
  if (!parse_wal_record_type(entry.record_type).has_value()) {
    return set_error(err, "unknown WAL record_type: '" + entry.record_type + "'");
  }
  if (entry.payload_json.empty()) {
    return set_error(err, "WAL payload_json must not be empty");
  }
  const auto payload_ec = glz::validate_json(entry.payload_json);
  if (payload_ec) {
    return set_error(err, "invalid WAL payload_json: " +
                              glz::format_error(payload_ec, entry.payload_json));
  }
  return true;
}

template <bool AllowUnknownKeys>
bool parse_wal_entry_json(const std::string& json_str,
                          WalEntry& out,
                          std::string* err) {
  constexpr glz::opts kOpts{
      .error_on_unknown_keys = !AllowUnknownKeys,
      .error_on_missing_keys = true,
      .validate_trailing_whitespace = true,
  };
  out = WalEntry{};
  const auto ec = glz::read<kOpts>(out, json_str);
  if (ec) {
    if (err != nullptr) {
      *err = glz::format_error(ec, json_str);
    }
    return false;
  }
  return validate_wal_entry_semantics(out, err);
}

bool parse_wal_line(std::string_view raw_line, WalEntry& out, std::string* err) {
  const std::string trimmed(trim_ascii_ws(raw_line));
  if (trimmed.empty()) {
    return set_error(err, "empty WAL line");
  }

  std::string direct_err;
  if (parse_wal_entry_json<false>(trimmed, out, &direct_err)) {
    return true;
  }

  // Fallback: unwrap `logd`-wrapped JSON envelopes if present.
  constexpr glz::opts kJsonOpts{
      .validate_trailing_whitespace = true,
  };
  glz::json_t root;
  const auto root_ec = glz::read<kJsonOpts>(root, trimmed);
  if (root_ec || !root.is_object()) {
    return set_error(err, direct_err);
  }

  const auto& obj = root.get_object();
  static constexpr std::array<std::string_view, 6> kWrapperKeys = {
      "body", "payload", "wal_entry", "entry", "record", "wal",
  };

  for (const std::string_view key : kWrapperKeys) {
    const auto it = obj.find(std::string(key));
    if (it == obj.end()) {
      continue;
    }
    if (it->second.is_string()) {
      const std::string& inner = it->second.get_string();
      if (parse_wal_entry_json<false>(inner, out, err)) {
        return true;
      }
      return false;
    }
    if (it->second.is_object()) {
      std::string dumped;
      const auto wec = glz::write_json(it->second, dumped);
      if (wec) {
        return set_error(err, "failed to re-encode wrapped WAL entry object");
      }
      return parse_wal_entry_json<false>(dumped, out, err);
    }
  }

  // Fallback 2: `logd` merged envelope metadata (e.g. crc32/ts_ns) alongside
  // top-level `WalEntry` fields.
  if (obj.contains("wal_seq") && obj.contains("ts_ms") &&
      obj.contains("record_type") && obj.contains("payload_json")) {
    return parse_wal_entry_json<true>(trimmed, out, err);
  }

  return set_error(err, direct_err);
}

template <typename PayloadT>
bool decode_payload_impl(const WalEntry& entry,
                         WalRecordType expected_type,
                         PayloadT& out,
                         std::string* err) {
  const auto actual = parse_wal_record_type(entry.record_type);
  if (!actual.has_value() || *actual != expected_type) {
    return set_error(err, "WAL record_type mismatch: expected '" +
                              std::string(to_string(expected_type)) +
                              "', got '" + entry.record_type + "'");
  }
  out = PayloadT{};
  constexpr glz::opts kOpts{
      .error_on_unknown_keys = true,
      .validate_trailing_whitespace = true,
  };
  const auto ec = glz::read<kOpts>(out, entry.payload_json);
  if (ec) {
    if (err != nullptr) {
      *err = "failed to decode " + std::string(to_string(expected_type)) +
             " payload: " + glz::format_error(ec, entry.payload_json);
    }
    return false;
  }
  return true;
}

/// Reads the next raw line (up to `'\n'` or EOF) from `ifs` without consuming
/// past `'\n'`, returning `false` only at immediate EOF. `end_offset` receives
/// the stream byte position immediately after the consumed line (including `'\n'`).
bool read_raw_line(std::ifstream& ifs,
                   std::string& line,
                   std::uint64_t& end_offset) {
  line.clear();
  if (!std::getline(ifs, line, '\n')) {
    return false;
  }
  if (ifs.eof()) {
    // Reached EOF without a trailing '\n'; compute file size as end_offset.
    ifs.clear();
    ifs.seekg(0, std::ios::end);
    const auto pos = ifs.tellg();
    end_offset = pos >= 0 ? static_cast<std::uint64_t>(pos) : end_offset;
    ifs.setstate(std::ios::eofbit);
  } else {
    const auto pos = ifs.tellg();
    if (pos >= 0) {
      end_offset = static_cast<std::uint64_t>(pos);
    }
  }
  return true;
}

bool has_more_non_empty_lines(std::ifstream& ifs) {
  std::string next_line;
  while (std::getline(ifs, next_line, '\n')) {
    if (!trim_ascii_ws(next_line).empty()) {
      return true;
    }
  }
  return false;
}

}  // namespace

bool decode_order_created_payload(const WalEntry& entry,
                                  WalOrderCreatedPayload& out,
                                  std::string* err) {
  return decode_payload_impl(entry, WalRecordType::ORDER_CREATED, out, err);
}

bool decode_order_event_payload(const WalEntry& entry,
                                WalOrderEventPayload& out,
                                std::string* err) {
  return decode_payload_impl(entry, WalRecordType::ORDER_EVENT, out, err);
}

bool decode_reconcile_mark_payload(const WalEntry& entry,
                                   WalReconcileMarkPayload& out,
                                   std::string* err) {
  return decode_payload_impl(entry, WalRecordType::RECONCILE_MARK, out, err);
}

WalWriter::WalWriter(WalWriter&& other) noexcept
    : open_(std::exchange(other.open_, false)),
      mode_(other.mode_),
      wal_path_(std::move(other.wal_path_)),
      fd_(std::exchange(other.fd_, -1)),
      shm_producer_(std::exchange(other.shm_producer_, nullptr)),
      ring_index_(other.ring_index_),
      shm_module_(std::move(other.shm_module_)),
      last_seq_(std::exchange(other.last_seq_, 0)),
      payload_buf_(std::move(other.payload_buf_)),
      line_buf_(std::move(other.line_buf_)) {}

WalWriter& WalWriter::operator=(WalWriter&& other) noexcept {
  if (this != &other) {
    close();
    open_ = std::exchange(other.open_, false);
    mode_ = other.mode_;
    wal_path_ = std::move(other.wal_path_);
    fd_ = std::exchange(other.fd_, -1);
    shm_producer_ = std::exchange(other.shm_producer_, nullptr);
    ring_index_ = other.ring_index_;
    shm_module_ = std::move(other.shm_module_);
    last_seq_ = std::exchange(other.last_seq_, 0);
    payload_buf_ = std::move(other.payload_buf_);
    line_buf_ = std::move(other.line_buf_);
  }
  return *this;
}

WalWriter::~WalWriter() { close(); }

bool WalWriter::open(const WalConfig& cfg, std::string* err) {
  close();

  if (cfg.mode == WalMode::SHM_ASYNC) {
    if (cfg.shm_producer == nullptr) {
      return set_error(err, "shm_producer must not be null in SHM_ASYNC mode");
    }
    if (!cfg.shm_producer->is_open()) {
      return set_error(err, "shm_producer must be open in SHM_ASYNC mode");
    }
    if (cfg.ring_index >= cfg.shm_producer->ring_count()) {
      return set_error(err, "ring_index out of range for shm_producer");
    }
    if (cfg.shm_module.empty()) {
      return set_error(err, "shm_module must not be empty in SHM_ASYNC mode");
    }

    mode_ = WalMode::SHM_ASYNC;
    wal_path_ = cfg.wal_path;
    shm_producer_ = cfg.shm_producer;
    ring_index_ = cfg.ring_index;
    shm_module_ = cfg.shm_module;
    last_seq_ = cfg.initial_seq;
    open_ = true;
    return true;
  }

  // WalMode::SYNC_FSYNC
  if (cfg.wal_path.empty()) {
    return set_error(err, "wal_path must not be empty in SYNC_FSYNC mode");
  }

  std::error_code ec;
  const auto parent = cfg.wal_path.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return set_error(err, "failed to create WAL directory '" +
                                parent.string() + "': " + ec.message());
    }
  }

  std::uint64_t resume_seq = cfg.initial_seq;
  bool need_leading_newline = false;
  if (std::filesystem::exists(cfg.wal_path, ec)) {
    if (ec) {
      return set_error(err, "failed to stat WAL file '" +
                                cfg.wal_path.string() + "': " + ec.message());
    }
    WalReplayStats stats;
    if (!replay_wal(cfg.wal_path, {}, &stats, err,
                    WalReplayOptions{.truncate_torn_tail = true})) {
      return false;
    }
    resume_seq = std::max(resume_seq, stats.max_wal_seq);

    const auto fsize = std::filesystem::file_size(cfg.wal_path, ec);
    if (ec) {
      return set_error(err, "failed to query WAL file size: " + ec.message());
    }
    if (fsize > 0) {
      std::ifstream tail_check(cfg.wal_path, std::ios::binary);
      if (!tail_check.is_open()) {
        return set_error(err, "failed to inspect WAL file tail");
      }
      tail_check.seekg(-1, std::ios::end);
      char last_ch = '\n';
      if (tail_check.get(last_ch) && last_ch != '\n') {
        need_leading_newline = true;
      }
    }
  }

  const int fd =
      ::open(cfg.wal_path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (fd < 0) {
    return set_errno_error(err,
                           "failed to open WAL file '" + cfg.wal_path.string() + "'",
                           errno);
  }

  if (need_leading_newline) {
    if (!write_all_fd(fd, "\n", err) || !fsync_fd(fd, err)) {
      ::close(fd);
      return false;
    }
  }

  mode_ = WalMode::SYNC_FSYNC;
  wal_path_ = cfg.wal_path;
  fd_ = fd;
  shm_producer_ = nullptr;
  ring_index_ = 0;
  shm_module_ = cfg.shm_module;
  last_seq_ = resume_seq;
  open_ = true;
  return true;
}

bool WalWriter::open_sync(const std::filesystem::path& wal_path,
                          std::string* err) {
  return open(WalConfig{
                  .mode = WalMode::SYNC_FSYNC,
                  .wal_path = wal_path,
              },
              err);
}

bool WalWriter::open_shm(abex::logging::ShmLogProducer* shm_producer,
                         std::size_t ring_index,
                         std::string_view shm_module,
                         std::uint64_t initial_seq,
                         std::string* err) {
  return open(WalConfig{
                  .mode = WalMode::SHM_ASYNC,
                  .shm_producer = shm_producer,
                  .ring_index = ring_index,
                  .shm_module = std::string(shm_module),
                  .initial_seq = initial_seq,
              },
              err);
}

bool WalWriter::append_order_created(const SendOrderCmd& cmd,
                                     std::string_view fingerprint,
                                     std::int64_t created_at_ms,
                                     std::string* err) {
  WalOrderCreatedPayload payload;
  payload.cmd = cmd;
  payload.fingerprint = std::string(fingerprint);
  payload.created_at_ms = created_at_ms;
  return append_record(WalRecordType::ORDER_CREATED, created_at_ms, payload, err);
}

bool WalWriter::append_order_created(const WalOrderCreatedPayload& payload,
                                     std::string* err) {
  return append_record(WalRecordType::ORDER_CREATED, payload.created_at_ms,
                       payload, err);
}

bool WalWriter::append_order_event(const NormalizedEvent& event,
                                   std::string* err) {
  const std::int64_t ts_ms =
      event.recv_ts_ms != 0 ? event.recv_ts_ms : abex::realtime_ms();
  return append_order_event(event, ts_ms, err);
}

bool WalWriter::append_order_event(const NormalizedEvent& event,
                                   std::int64_t ts_ms,
                                   std::string* err) {
  WalOrderEventPayload payload;
  payload.event = event;
  return append_record(WalRecordType::ORDER_EVENT, ts_ms, payload, err);
}

bool WalWriter::append_order_event(const WalOrderEventPayload& payload,
                                   std::int64_t ts_ms,
                                   std::string* err) {
  const std::int64_t effective_ts =
      ts_ms != 0
          ? ts_ms
          : (payload.event.recv_ts_ms != 0 ? payload.event.recv_ts_ms
                                           : abex::realtime_ms());
  return append_record(WalRecordType::ORDER_EVENT, effective_ts, payload, err);
}

bool WalWriter::append_reconcile_mark(Venue venue,
                                      std::int64_t ts_ms,
                                      std::uint64_t open_order_count,
                                      std::string_view note,
                                      std::string* err) {
  WalReconcileMarkPayload payload;
  payload.venue = venue;
  payload.ts_ms = ts_ms;
  payload.open_order_count = open_order_count;
  payload.note = std::string(note);
  return append_record(WalRecordType::RECONCILE_MARK, ts_ms, payload, err);
}

bool WalWriter::append_reconcile_mark(const WalReconcileMarkPayload& payload,
                                      std::string* err) {
  return append_record(WalRecordType::RECONCILE_MARK, payload.ts_ms, payload,
                       err);
}

template <typename PayloadT>
bool WalWriter::append_record(WalRecordType type,
                              std::int64_t ts_ms,
                              const PayloadT& payload,
                              std::string* err) {
  if (!open_) {
    return set_error(err, "WalWriter is not open");
  }

  payload_buf_.clear();
  const auto pec = glz::write_json(payload, payload_buf_);
  if (pec) {
    return set_error(err, "failed to serialize WAL payload: " +
                              glz::format_error(pec, payload_buf_));
  }

  const std::uint64_t next_seq = last_seq_ + 1;
  WalEntry entry;
  entry.wal_seq = next_seq;
  entry.ts_ms = ts_ms;
  entry.record_type = std::string(to_string(type));
  entry.payload_json = std::move(payload_buf_);

  line_buf_.clear();
  const auto eec = glz::write_json(entry, line_buf_);
  // Reclaim capacity of payload_buf_ to avoid repeated allocations.
  payload_buf_ = std::move(entry.payload_json);
  if (eec) {
    return set_error(err, "failed to serialize WalEntry: " +
                              glz::format_error(eec, line_buf_));
  }

  if (mode_ == WalMode::SHM_ASYNC) {
    if (shm_producer_ == nullptr || !shm_producer_->is_open()) {
      return set_error(err, "ShmLogProducer is closed or unavailable");
    }
    if (!shm_producer_->emit_wal(ring_index_, shm_module_, line_buf_)) {
      return set_error(
          err,
          "ShmLogProducer::emit_wal failed (ring full, closed, or payload too large)");
    }
    last_seq_ = next_seq;
    return true;
  }

  line_buf_.push_back('\n');
  if (!write_line_sync(line_buf_, err)) {
    return false;
  }
  last_seq_ = next_seq;
  return true;
}

bool WalWriter::write_line_sync(std::string_view line_with_nl,
                                std::string* err) {
  if (fd_ < 0) {
    return set_error(err, "WAL file descriptor is invalid");
  }
  if (!write_all_fd(fd_, line_with_nl, err)) {
    return false;
  }
  return fsync_fd(fd_, err);
}

bool WalWriter::flush(std::string* err) {
  if (!open_) {
    return set_error(err, "WalWriter is not open");
  }
  if (mode_ == WalMode::SHM_ASYNC) {
    return true;
  }
  if (fd_ < 0) {
    return set_error(err, "WAL file descriptor is invalid");
  }
  return fsync_fd(fd_, err);
}

void WalWriter::close() noexcept {
  if (fd_ >= 0) {
    ::fsync(fd_);
    ::close(fd_);
    fd_ = -1;
  }
  shm_producer_ = nullptr;
  ring_index_ = 0;
  open_ = false;
}

bool replay_wal(const std::filesystem::path& wal_path,
                const WalReplayCallback& cb,
                WalReplayStats* stats,
                std::string* err,
                WalReplayOptions options) {
  WalReplayStats local_stats;
  if (stats != nullptr) {
    *stats = WalReplayStats{};
  }

  if (wal_path.empty()) {
    return set_error(err, "wal_path must not be empty");
  }

  std::error_code ec;
  const bool exists = std::filesystem::exists(wal_path, ec);
  if (ec) {
    return set_error(err, "failed to check WAL path '" + wal_path.string() +
                              "': " + ec.message());
  }
  if (!exists) {
    if (stats != nullptr) {
      *stats = local_stats;
    }
    return true;
  }

  std::ifstream ifs(wal_path, std::ios::binary);
  if (!ifs.is_open()) {
    return set_error(err, "failed to open WAL file '" + wal_path.string() +
                              "' for replay");
  }

  std::string line;
  std::size_t line_number = 0;
  std::uint64_t current_end_offset = 0;
  std::uint64_t last_valid_end_offset = 0;

  while (read_raw_line(ifs, line, current_end_offset)) {
    ++line_number;
    if (trim_ascii_ws(line).empty()) {
      continue;
    }

    WalEntry entry;
    std::string parse_err;
    if (parse_wal_line(line, entry, &parse_err)) {
      ++local_stats.entries_replayed;
      local_stats.max_wal_seq = std::max(local_stats.max_wal_seq, entry.wal_seq);
      last_valid_end_offset = current_end_offset;
      if (cb) {
        cb(entry);
      }
      continue;
    }

    // Parse failed: distinguish trailing torn line vs mid-file corruption.
    if (has_more_non_empty_lines(ifs)) {
      return set_error(err, "corrupt WAL entry at line " +
                                std::to_string(line_number) + ": " + parse_err);
    }

    // Very last non-empty line is torn/incomplete -> safe hard-crash recovery.
    ifs.close();
    bool truncated_on_disk = false;
    if (options.truncate_torn_tail) {
      std::filesystem::resize_file(wal_path, last_valid_end_offset, ec);
      if (ec) {
        return set_error(err, "failed to truncate trailing torn WAL line at '" +
                                  wal_path.string() + "': " + ec.message());
      }
      truncated_on_disk = true;
    }

    local_stats.truncated_trailing_torn_line = true;
    local_stats.warning =
        std::string(truncated_on_disk ? "truncated" : "ignored") +
        " trailing torn WAL line at line " + std::to_string(line_number) +
        " (offset " + std::to_string(last_valid_end_offset) +
        "): " + parse_err;
    if (stats != nullptr) {
      *stats = std::move(local_stats);
    }
    return true;
  }

  if (stats != nullptr) {
    *stats = std::move(local_stats);
  }
  return true;
}

}  // namespace abex::persistence
