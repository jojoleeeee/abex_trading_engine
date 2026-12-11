#include "common/logging/log_consumer.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <utility>

namespace abex::logging {
namespace {

bool set_error(std::string* err, std::string_view msg) {
  if (err != nullptr) {
    *err = std::string(msg);
  }
  return false;
}

bool set_errno_error(std::string* err, std::string_view prefix) {
  return set_error(err, std::string(prefix) + ": " + std::strerror(errno));
}

bool normalize_shm_name(std::string_view raw,
                        std::string& out,
                        std::string* err) {
  if (raw.empty()) {
    return set_error(err, "SHM segment name must not be empty");
  }
  const std::string_view trimmed =
      (raw.front() == '/') ? raw.substr(1) : raw;
  if (trimmed.empty() || trimmed.find('/') != std::string_view::npos) {
    return set_error(err, "invalid POSIX SHM segment name: '" +
                              std::string(raw) + "'");
  }
  out.clear();
  out.push_back('/');
  out.append(trimmed);
  return true;
}

bool map_existing_fd(int fd,
                     void*& mmap_out,
                     std::size_t& size_out,
                     std::string* err) {
  struct stat st{};
  if (::fstat(fd, &st) != 0) {
    return set_errno_error(err, "fstat failed");
  }
  if (st.st_size < static_cast<off_t>(abex::shm::kShmHeaderSize)) {
    return set_error(err, "SHM backing size smaller than ShmHeader");
  }
  const std::size_t byte_size = static_cast<std::size_t>(st.st_size);
  void* mapped = ::mmap(nullptr, byte_size, PROT_READ | PROT_WRITE,
                        MAP_SHARED, fd, 0);
  if (mapped == MAP_FAILED) {
    return set_errno_error(err, "mmap failed");
  }
  mmap_out = mapped;
  size_out = byte_size;
  return true;
}

}  // namespace

ShmLogConsumer::ShmLogConsumer(ShmLogConsumer&& other) noexcept
    : owned_mmap_(std::exchange(other.owned_mmap_, nullptr)),
      owned_mmap_size_(std::exchange(other.owned_mmap_size_, 0)),
      owned_fd_(std::exchange(other.owned_fd_, -1)),
      header_(std::exchange(other.header_, nullptr)),
      epoch_ns_(std::exchange(other.epoch_ns_, 0)),
      producer_pid_(std::exchange(other.producer_pid_, 0)),
      ring_count_(std::exchange(other.ring_count_, 0)),
      next_ring_cursor_(std::exchange(other.next_ring_cursor_, 0)),
      malformed_count_(std::exchange(other.malformed_count_, 0)),
      rings_(std::move(other.rings_)) {}

ShmLogConsumer& ShmLogConsumer::operator=(ShmLogConsumer&& other) noexcept {
  if (this != &other) {
    detach();
    owned_mmap_ = std::exchange(other.owned_mmap_, nullptr);
    owned_mmap_size_ = std::exchange(other.owned_mmap_size_, 0);
    owned_fd_ = std::exchange(other.owned_fd_, -1);
    header_ = std::exchange(other.header_, nullptr);
    epoch_ns_ = std::exchange(other.epoch_ns_, 0);
    producer_pid_ = std::exchange(other.producer_pid_, 0);
    ring_count_ = std::exchange(other.ring_count_, 0);
    next_ring_cursor_ = std::exchange(other.next_ring_cursor_, 0);
    malformed_count_ = std::exchange(other.malformed_count_, 0);
    rings_ = std::move(other.rings_);
  }
  return *this;
}

ShmLogConsumer::~ShmLogConsumer() {
  detach();
}

bool ShmLogConsumer::attach_shm_segment(std::string_view shm_name,
                                        std::string* err) {
  detach();

  std::string norm_name;
  if (!normalize_shm_name(shm_name, norm_name, err)) {
    return false;
  }

  const int fd = ::shm_open(norm_name.c_str(), O_RDWR, 0);
  if (fd < 0) {
    return set_errno_error(err, "shm_open failed for '" + norm_name + "'");
  }

  void* mapped = nullptr;
  std::size_t mapped_size = 0;
  if (!map_existing_fd(fd, mapped, mapped_size, err)) {
    ::close(fd);
    return false;
  }

  owned_fd_ = fd;
  owned_mmap_ = mapped;
  owned_mmap_size_ = mapped_size;

  if (!attach_at_base(static_cast<std::byte*>(mapped), mapped_size, err)) {
    detach();
    return false;
  }
  return true;
}

bool ShmLogConsumer::attach_file_segment(const std::filesystem::path& path,
                                         std::string* err) {
  detach();

  const int fd = ::open(path.c_str(), O_RDWR, 0);
  if (fd < 0) {
    return set_errno_error(err, "open failed for '" + path.string() + "'");
  }

  void* mapped = nullptr;
  std::size_t mapped_size = 0;
  if (!map_existing_fd(fd, mapped, mapped_size, err)) {
    ::close(fd);
    return false;
  }

  owned_fd_ = fd;
  owned_mmap_ = mapped;
  owned_mmap_size_ = mapped_size;

  if (!attach_at_base(static_cast<std::byte*>(mapped), mapped_size, err)) {
    detach();
    return false;
  }
  return true;
}

bool ShmLogConsumer::attach_memory(std::span<std::byte> buffer,
                                   std::string* err) {
  detach();

  if (buffer.data() == nullptr || buffer.size() < abex::shm::kShmHeaderSize) {
    return set_error(err, "buffer is null or smaller than ShmHeader");
  }
  if (reinterpret_cast<std::uintptr_t>(buffer.data()) %
          alignof(abex::shm::ShmHeader) !=
      0) {
    return set_error(err, "buffer must be 64-byte aligned");
  }
  return attach_at_base(buffer.data(), buffer.size(), err);
}

bool ShmLogConsumer::attach_at_base(std::byte* base,
                                    std::size_t byte_size,
                                    std::string* err) {
  const auto* hdr = reinterpret_cast<const abex::shm::ShmHeader*>(base);
  std::string_view hdr_err;
  if (!abex::shm::validate_shm_header(*hdr, byte_size, &hdr_err)) {
    return set_error(err, hdr_err);
  }

  const LogHeaderExt ext = read_log_header_ext(*hdr);
  if (ext.epoch_ns == 0) {
    return set_error(err, "invalid SHM LogHeaderExt: epoch_ns is zero");
  }
  if (hdr->created_epoch_ns != 0 && ext.epoch_ns != hdr->created_epoch_ns) {
    return set_error(err, "LogHeaderExt::epoch_ns mismatches ShmHeader");
  }

  std::size_t attached = 0;
  for (std::uint32_t i = 0; i < hdr->region_count; ++i) {
    const auto& desc = hdr->regions[i];
    if (desc.type != abex::shm::RegionType::LOG_RING &&
        desc.type != abex::shm::RegionType::WAL_RING) {
      continue;
    }
    auto ring_opt =
        abex::SpscByteRing::attach(base + desc.offset, desc.size);
    if (!ring_opt.has_value()) {
      return set_error(err, "failed to attach SpscByteRing region index " +
                                std::to_string(i));
    }
    rings_[attached] = AttachedRing{
        .ring = std::move(*ring_opt),
        .type = desc.type,
    };
    ++attached;
  }

  if (attached == 0) {
    return set_error(err, "no LOG_RING or WAL_RING regions found in SHM segment");
  }

  header_ = hdr;
  epoch_ns_ = ext.epoch_ns;
  producer_pid_ = ext.pid != 0 ? ext.pid : hdr->creator_pid;
  ring_count_ = attached;
  next_ring_cursor_ = 0;
  malformed_count_ = 0;
  return true;
}

void ShmLogConsumer::detach() noexcept {
  for (auto& entry : rings_) {
    entry.ring = abex::SpscByteRing{};
    entry.type = abex::shm::RegionType::LOG_RING;
  }
  header_ = nullptr;
  epoch_ns_ = 0;
  producer_pid_ = 0;
  ring_count_ = 0;
  next_ring_cursor_ = 0;
  malformed_count_ = 0;

  if (owned_mmap_ != nullptr) {
    ::munmap(owned_mmap_, owned_mmap_size_);
    owned_mmap_ = nullptr;
    owned_mmap_size_ = 0;
  }
  if (owned_fd_ >= 0) {
    ::close(owned_fd_);
    owned_fd_ = -1;
  }
}

std::size_t ShmLogConsumer::poll_batch_raw(
    void (*fn)(void*, const LogRecordView&),
    void* ctx,
    std::size_t max_records) {
  if (header_ == nullptr || ring_count_ == 0 || max_records == 0) {
    return 0;
  }

  std::size_t delivered = 0;
  std::size_t empty_streak = 0;

  while (delivered < max_records && empty_streak < ring_count_) {
    const std::size_t ridx = next_ring_cursor_;
    next_ring_cursor_ = (next_ring_cursor_ + 1) % ring_count_;

    auto& entry = rings_[ridx];
    auto view = entry.ring.try_read();
    if (!view.has_value()) {
      ++empty_streak;
      continue;
    }

    empty_streak = 0;
    const auto payload = view->payload;
    if (payload.size() < sizeof(LogRecordMeta)) {
      ++malformed_count_;
      (void)entry.ring.consume();
      continue;
    }

    LogRecordMeta meta{};
    std::memcpy(&meta, payload.data(), sizeof(LogRecordMeta));
    const std::size_t expected_len =
        sizeof(LogRecordMeta) + static_cast<std::size_t>(meta.module_len) +
        static_cast<std::size_t>(meta.msg_len);
    if (!is_valid_log_level(meta.level) || expected_len != payload.size()) {
      ++malformed_count_;
      (void)entry.ring.consume();
      continue;
    }

    const char* mod_ptr =
        reinterpret_cast<const char*>(payload.data() + sizeof(LogRecordMeta));
    const char* body_ptr = mod_ptr + meta.module_len;

    const LogRecordView rec{
        .ring_index = ridx,
        .region_type = entry.type,
        .ts_ns = meta.ts_ns,
        .level = static_cast<LogLevel>(meta.level),
        .module = std::string_view(mod_ptr, meta.module_len),
        .body = std::string_view(body_ptr, meta.msg_len),
    };
    fn(ctx, rec);
    (void)entry.ring.consume();
    ++delivered;
  }

  return delivered;
}

std::uint64_t ShmLogConsumer::total_dropped() const noexcept {
  std::uint64_t total = 0;
  for (std::size_t i = 0; i < ring_count_; ++i) {
    total += rings_[i].ring.dropped();
  }
  return total;
}

}  // namespace abex::logging
