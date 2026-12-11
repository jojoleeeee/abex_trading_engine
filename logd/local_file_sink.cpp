#include "logd/local_file_sink.h"

#include "common/time/clock.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <glaze/glaze.hpp>
#include <spdlog/logger.h>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_sinks.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <system_error>
#include <utility>

namespace abex::logd {
namespace {

constexpr std::array<std::uint32_t, 256> make_crc32_table() noexcept {
  std::array<std::uint32_t, 256> table{};
  for (std::uint32_t i = 0; i < 256; ++i) {
    std::uint32_t c = i;
    for (int bit = 0; bit < 8; ++bit) {
      c = (c & 1u) != 0u ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    }
    table[i] = c;
  }
  return table;
}

inline constexpr auto kCrc32Table = make_crc32_table();

bool set_error(std::string* err, std::string_view msg) {
  if (err != nullptr) {
    *err = std::string(msg);
  }
  return false;
}

bool set_errno_error(std::string* err, std::string_view prefix) {
  return set_error(err, std::string(prefix) + ": " + std::strerror(errno));
}

void encode_le32(std::uint32_t v, std::byte (&out)[4]) noexcept {
  out[0] = static_cast<std::byte>(v & 0xFFu);
  out[1] = static_cast<std::byte>((v >> 8) & 0xFFu);
  out[2] = static_cast<std::byte>((v >> 16) & 0xFFu);
  out[3] = static_cast<std::byte>((v >> 24) & 0xFFu);
}

void encode_le64(std::uint64_t v, std::byte (&out)[8]) noexcept {
  for (std::size_t i = 0; i < 8; ++i) {
    out[i] = static_cast<std::byte>((v >> (i * 8)) & 0xFFu);
  }
}

spdlog::level::level_enum to_spdlog_level(abex::logging::LogLevel level) noexcept {
  switch (level) {
    case abex::logging::LogLevel::TRACE:
      return spdlog::level::trace;
    case abex::logging::LogLevel::DEBUG:
      return spdlog::level::debug;
    case abex::logging::LogLevel::INFO:
      return spdlog::level::info;
    case abex::logging::LogLevel::WARN:
      return spdlog::level::warn;
    case abex::logging::LogLevel::ERROR:
      return spdlog::level::err;
    case abex::logging::LogLevel::WAL:
      return spdlog::level::info;
  }
  return spdlog::level::info;
}

bool ensure_parent_dir(const std::filesystem::path& file_path,
                       std::string* err) {
  if (!file_path.has_parent_path()) {
    return true;
  }
  const auto parent = file_path.parent_path();
  if (parent.empty()) {
    return true;
  }
  std::error_code ec;
  std::filesystem::create_directories(parent, ec);
  if (ec) {
    return set_error(err, "failed to create directory '" + parent.string() +
                              "': " + ec.message());
  }
  return true;
}

bool write_all_fd(int fd, std::string_view bytes, std::string* err) {
  std::size_t written = 0;
  while (written < bytes.size()) {
    const ssize_t rc =
        ::write(fd, bytes.data() + written, bytes.size() - written);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      return set_errno_error(err, "WAL write failed");
    }
    written += static_cast<std::size_t>(rc);
  }
  return true;
}

bool pread_all_fd(int fd, std::string& out, std::string* err) {
  struct stat st{};
  if (::fstat(fd, &st) != 0) {
    return set_errno_error(err, "WAL fstat failed");
  }
  const std::size_t total =
      st.st_size > 0 ? static_cast<std::size_t>(st.st_size) : 0u;
  out.resize(total);
  std::size_t offset = 0;
  while (offset < total) {
    const ssize_t rc =
        ::pread(fd, out.data() + offset, total - offset, static_cast<off_t>(offset));
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      return set_errno_error(err, "WAL pread failed");
    }
    if (rc == 0) {
      out.resize(offset);
      break;
    }
    offset += static_cast<std::size_t>(rc);
  }
  return true;
}

}  // namespace

std::uint32_t crc32_ieee_update(std::uint32_t crc,
                                std::span<const std::byte> data) noexcept {
  std::uint32_t c = crc ^ 0xFFFFFFFFu;
  for (const std::byte b : data) {
    const std::uint8_t idx =
        static_cast<std::uint8_t>((c ^ static_cast<std::uint8_t>(b)) & 0xFFu);
    c = kCrc32Table[idx] ^ (c >> 8);
  }
  return c ^ 0xFFFFFFFFu;
}

std::uint32_t crc32_ieee(std::span<const std::byte> data) noexcept {
  return crc32_ieee_update(0u, data);
}

std::uint32_t crc32_ieee(std::string_view data) noexcept {
  if (data.empty()) {
    return 0u;
  }
  return crc32_ieee_update(
      0u, std::as_bytes(std::span<const char>(data.data(), data.size())));
}

std::uint32_t compute_wal_crc32(std::uint64_t wal_seq,
                                std::uint64_t ts_ns,
                                std::string_view module,
                                std::string_view record) noexcept {
  std::byte seq_buf[8];
  std::byte ts_buf[8];
  std::byte mod_len_buf[4];
  std::byte rec_len_buf[4];
  encode_le64(wal_seq, seq_buf);
  encode_le64(ts_ns, ts_buf);
  encode_le32(static_cast<std::uint32_t>(module.size()), mod_len_buf);
  encode_le32(static_cast<std::uint32_t>(record.size()), rec_len_buf);

  std::uint32_t crc = crc32_ieee_update(0u, seq_buf);
  crc = crc32_ieee_update(crc, ts_buf);
  crc = crc32_ieee_update(crc, mod_len_buf);
  if (!module.empty()) {
    crc = crc32_ieee_update(
        crc, std::as_bytes(std::span<const char>(module.data(), module.size())));
  }
  crc = crc32_ieee_update(crc, rec_len_buf);
  if (!record.empty()) {
    crc = crc32_ieee_update(
        crc, std::as_bytes(std::span<const char>(record.data(), record.size())));
  }
  return crc;
}

bool verify_wal_crc32(const WalEntry& entry) noexcept {
  if (entry.wal_seq == 0) {
    return false;
  }
  return entry.crc32 == compute_wal_crc32(entry.wal_seq, entry.ts_ns,
                                          entry.module, entry.record);
}

LocalFileSink::~LocalFileSink() {
  close();
}

bool LocalFileSink::open(const LocalFileSinkOptions& opts, std::string* err) {
  close();

  if (opts.wal_file.empty()) {
    return set_error(err, "LocalFileSink wal_file path must not be empty");
  }
  if (!ensure_parent_dir(opts.wal_file, err)) {
    return false;
  }
  if (!opts.log_file.empty() && !ensure_parent_dir(opts.log_file, err)) {
    return false;
  }

  std::vector<spdlog::sink_ptr> sinks;
  try {
    if (!opts.log_file.empty()) {
      const std::size_t max_bytes = std::max<std::size_t>(opts.log_max_file_bytes, 4096u);
      const std::size_t max_files = std::max<std::size_t>(opts.log_max_files, 1u);
      sinks.push_back(std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
          opts.log_file.string(), max_bytes, max_files));
    }
    if (opts.log_to_stdout) {
      sinks.push_back(std::make_shared<spdlog::sinks::stdout_sink_mt>());
    }
    if (sinks.empty()) {
      sinks.push_back(std::make_shared<spdlog::sinks::null_sink_mt>());
    }
  } catch (const std::exception& ex) {
    return set_error(err, std::string("failed to initialize spdlog sinks: ") +
                              ex.what());
  }

  auto logger =
      std::make_shared<spdlog::logger>("abex_logd", sinks.begin(), sinks.end());
  logger->set_level(to_spdlog_level(opts.min_log_level));
  logger->set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%l] %v");

  const int fd = ::open(opts.wal_file.c_str(), O_CREAT | O_RDWR, 0644);
  if (fd < 0) {
    return set_errno_error(err, "failed to open WAL file '" +
                                    opts.wal_file.string() + "'");
  }

  {
    std::lock_guard<std::mutex> lock(wal_mutex_);
    opts_ = opts;
    logger_ = std::move(logger);
    wal_fd_ = fd;
    last_wal_seq_ = 0;
    wal_records_written_ = 0;
    log_records_written_ = 0;
  }

  if (!scan_and_recover_existing_wal(err)) {
    close();
    return false;
  }
  return true;
}

void LocalFileSink::close() noexcept {
  std::shared_ptr<spdlog::logger> logger_to_flush;
  {
    std::lock_guard<std::mutex> lock(wal_mutex_);
    if (wal_fd_ >= 0) {
      if (opts_.fsync_wal_on_flush) {
        (void)::fsync(wal_fd_);
      }
      ::close(wal_fd_);
      wal_fd_ = -1;
    }
    logger_to_flush = std::move(logger_);
    last_wal_seq_ = 0;
  }
  if (logger_to_flush) {
    logger_to_flush->flush();
  }
}

bool LocalFileSink::is_open() const noexcept {
  std::lock_guard<std::mutex> lock(wal_mutex_);
  return wal_fd_ >= 0;
}

bool LocalFileSink::scan_and_recover_existing_wal(std::string* err) {
  std::lock_guard<std::mutex> lock(wal_mutex_);
  if (wal_fd_ < 0) {
    return set_error(err, "WAL file descriptor is not open");
  }

  std::string content;
  if (!pread_all_fd(wal_fd_, content, err)) {
    return false;
  }

  std::size_t pos = 0;
  std::size_t valid_end_offset = 0;
  std::uint64_t prev_seq = 0;

  while (pos < content.size()) {
    const std::size_t nl = content.find('\n', pos);
    if (nl == std::string::npos) {
      // Single incomplete trailing line without newline: truncate safely.
      if (::ftruncate(wal_fd_, static_cast<off_t>(valid_end_offset)) != 0) {
        return set_errno_error(err, "failed to truncate torn WAL tail");
      }
      break;
    }

    const std::string_view line(content.data() + pos, nl - pos);
    if (!line.empty()) {
      WalEntry entry{};
      const auto ec = glz::read_json(entry, line);
      if (ec) {
        return set_error(err, "corrupt WAL entry at byte offset " +
                                  std::to_string(pos) + ": " +
                                  glz::format_error(ec, line));
      }
      if (!verify_wal_crc32(entry)) {
        return set_error(err, "WAL CRC32 verification failed for wal_seq " +
                                  std::to_string(entry.wal_seq));
      }
      if (entry.wal_seq <= prev_seq) {
        return set_error(err, "non-monotonic WAL sequence at wal_seq " +
                                  std::to_string(entry.wal_seq));
      }
      prev_seq = entry.wal_seq;
    }

    valid_end_offset = nl + 1;
    pos = nl + 1;
  }

  if (::lseek(wal_fd_, static_cast<off_t>(valid_end_offset), SEEK_SET) < 0) {
    return set_errno_error(err, "WAL lseek failed");
  }
  last_wal_seq_ = prev_seq;
  return true;
}

bool LocalFileSink::consume(const abex::logging::LogRecordView& rec,
                            WalEntry* out_wal_entry,
                            std::string* err) {
  if (rec.level == abex::logging::LogLevel::WAL) {
    return append_wal_record(rec, out_wal_entry, err);
  }
  emit_operational_log(rec);
  return true;
}

bool LocalFileSink::append_wal_record(const abex::logging::LogRecordView& rec,
                                      WalEntry* out_wal_entry,
                                      std::string* err) {
  std::lock_guard<std::mutex> lock(wal_mutex_);
  if (wal_fd_ < 0) {
    return set_error(err, "LocalFileSink is not open");
  }

  const std::uint64_t next_seq = last_wal_seq_ + 1;
  WalEntry entry{
      .wal_seq = next_seq,
      .crc32 = compute_wal_crc32(next_seq, rec.ts_ns, rec.module, rec.body),
      .ts_ns = rec.ts_ns,
      .module = std::string(rec.module),
      .record = std::string(rec.body),
  };

  std::string line;
  const auto ec = glz::write_json(entry, line);
  if (ec) {
    return set_error(err, "failed to serialize WAL entry: " +
                              glz::format_error(ec, line));
  }
  line.push_back('\n');

  if (!write_all_fd(wal_fd_, line, err)) {
    return false;
  }

  last_wal_seq_ = next_seq;
  ++wal_records_written_;
  if (out_wal_entry != nullptr) {
    *out_wal_entry = std::move(entry);
  }
  return true;
}

void LocalFileSink::emit_operational_log(const abex::logging::LogRecordView& rec) {
  std::shared_ptr<spdlog::logger> logger;
  {
    std::lock_guard<std::mutex> lock(wal_mutex_);
    logger = logger_;
    if (logger) {
      ++log_records_written_;
    }
  }
  if (!logger) {
    return;
  }
  const std::string ts_iso =
      abex::format_iso8601_utc(static_cast<std::int64_t>(rec.ts_ns / 1'000'000ULL));
  logger->log(to_spdlog_level(rec.level), "[{}] [{}] {}", ts_iso, rec.module,
              rec.body);
}

void LocalFileSink::flush() {
  std::shared_ptr<spdlog::logger> logger;
  {
    std::lock_guard<std::mutex> lock(wal_mutex_);
    if (wal_fd_ >= 0 && opts_.fsync_wal_on_flush) {
      (void)::fsync(wal_fd_);
    }
    logger = logger_;
  }
  if (logger) {
    logger->flush();
  }
}

bool LocalFileSink::read_from_seq(
    std::uint64_t next_seq,
    const std::function<bool(const WalEntry&)>& cb,
    std::string* err) const {
  const std::uint64_t min_seq = (next_seq == 0) ? 1 : next_seq;

  std::vector<WalEntry> entries;
  {
    std::lock_guard<std::mutex> lock(wal_mutex_);
    if (wal_fd_ < 0) {
      return set_error(err, "LocalFileSink is not open");
    }
    std::string content;
    if (!pread_all_fd(wal_fd_, content, err)) {
      return false;
    }

    std::size_t pos = 0;
    while (pos < content.size()) {
      const std::size_t nl = content.find('\n', pos);
      if (nl == std::string::npos) {
        // Incomplete trailing line is tolerated safely.
        break;
      }
      const std::string_view line(content.data() + pos, nl - pos);
      pos = nl + 1;
      if (line.empty()) {
        continue;
      }

      WalEntry entry{};
      const auto ec = glz::read_json(entry, line);
      if (ec) {
        return set_error(err, "corrupt WAL entry during read_from_seq: " +
                                  glz::format_error(ec, line));
      }
      if (!verify_wal_crc32(entry)) {
        return set_error(err, "WAL CRC32 mismatch during read_from_seq at seq " +
                                  std::to_string(entry.wal_seq));
      }
      if (entry.wal_seq >= min_seq) {
        entries.push_back(std::move(entry));
      }
    }
  }

  for (const auto& entry : entries) {
    if (!cb(entry)) {
      break;
    }
  }
  return true;
}

bool LocalFileSink::read_from_seq(std::uint64_t next_seq,
                                  std::vector<WalEntry>& out,
                                  std::size_t max_entries,
                                  std::string* err) const {
  out.clear();
  if (max_entries == 0) {
    return true;
  }
  return read_from_seq(
      next_seq,
      [&](const WalEntry& entry) {
        out.push_back(entry);
        return out.size() < max_entries;
      },
      err);
}

std::uint64_t LocalFileSink::last_wal_seq() const noexcept {
  std::lock_guard<std::mutex> lock(wal_mutex_);
  return last_wal_seq_;
}

std::uint64_t LocalFileSink::wal_records_written() const noexcept {
  std::lock_guard<std::mutex> lock(wal_mutex_);
  return wal_records_written_;
}

std::uint64_t LocalFileSink::log_records_written() const noexcept {
  std::lock_guard<std::mutex> lock(wal_mutex_);
  return log_records_written_;
}

}  // namespace abex::logd
