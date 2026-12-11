#include "common/logging/log.h"

#include "common/time/clock.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <limits>
#include <utility>

namespace abex::logging {
namespace {

std::atomic<ShmLogProducer*> g_default_producer{nullptr};
std::atomic<std::uint8_t> g_min_log_level{
    static_cast<std::uint8_t>(LogLevel::TRACE)};
thread_local std::size_t t_ring_index{0};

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

bool map_fd_and_init(int fd,
                     std::size_t total_bytes,
                     void*& mmap_out,
                     std::string* err) {
  if (::ftruncate(fd, static_cast<off_t>(total_bytes)) != 0) {
    return set_errno_error(err, "ftruncate failed");
  }
  void* mapped = ::mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE,
                        MAP_SHARED, fd, 0);
  if (mapped == MAP_FAILED) {
    return set_errno_error(err, "mmap failed");
  }
  mmap_out = mapped;
  return true;
}

}  // namespace

ShmLogProducer::ShmLogProducer(ShmLogProducer&& other) noexcept
    : owned_mmap_(std::exchange(other.owned_mmap_, nullptr)),
      owned_mmap_size_(std::exchange(other.owned_mmap_size_, 0)),
      owned_fd_(std::exchange(other.owned_fd_, -1)),
      header_(std::exchange(other.header_, nullptr)),
      total_size_(std::exchange(other.total_size_, 0)),
      ring_count_(std::exchange(other.ring_count_, 0)),
      epoch_ns_(std::exchange(other.epoch_ns_, 0)),
      pid_(std::exchange(other.pid_, 0)),
      rings_(std::move(other.rings_)) {}

ShmLogProducer& ShmLogProducer::operator=(ShmLogProducer&& other) noexcept {
  if (this != &other) {
    close();
    owned_mmap_ = std::exchange(other.owned_mmap_, nullptr);
    owned_mmap_size_ = std::exchange(other.owned_mmap_size_, 0);
    owned_fd_ = std::exchange(other.owned_fd_, -1);
    header_ = std::exchange(other.header_, nullptr);
    total_size_ = std::exchange(other.total_size_, 0);
    ring_count_ = std::exchange(other.ring_count_, 0);
    epoch_ns_ = std::exchange(other.epoch_ns_, 0);
    pid_ = std::exchange(other.pid_, 0);
    rings_ = std::move(other.rings_);
  }
  return *this;
}

ShmLogProducer::~ShmLogProducer() {
  close();
}

bool ShmLogProducer::init_shm_segment(
    std::string_view shm_name,
    std::size_t ring_count,
    std::size_t ring_capacity,
    std::span<const abex::shm::RegionType> region_types,
    std::string* err) {
  close();

  const std::size_t total_bytes = total_shm_bytes(ring_count, ring_capacity);
  if (total_bytes == 0) {
    return set_error(err, "invalid ring_count or ring_capacity");
  }

  std::string norm_name;
  if (!normalize_shm_name(shm_name, norm_name, err)) {
    return false;
  }

  const int fd =
      ::shm_open(norm_name.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0600);
  if (fd < 0) {
    return set_errno_error(err, "shm_open failed for '" + norm_name + "'");
  }

  void* mapped = nullptr;
  if (!map_fd_and_init(fd, total_bytes, mapped, err)) {
    ::close(fd);
    return false;
  }

  owned_fd_ = fd;
  owned_mmap_ = mapped;
  owned_mmap_size_ = total_bytes;

  if (!init_at_base(static_cast<std::byte*>(mapped), total_bytes, ring_count,
                    ring_capacity, region_types, err)) {
    close();
    return false;
  }
  return true;
}

bool ShmLogProducer::init_file_segment(
    const std::filesystem::path& path,
    std::size_t ring_count,
    std::size_t ring_capacity,
    std::span<const abex::shm::RegionType> region_types,
    std::string* err) {
  close();

  const std::size_t total_bytes = total_shm_bytes(ring_count, ring_capacity);
  if (total_bytes == 0) {
    return set_error(err, "invalid ring_count or ring_capacity");
  }

  const int fd =
      ::open(path.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0600);
  if (fd < 0) {
    return set_errno_error(err, "open failed for '" + path.string() + "'");
  }

  void* mapped = nullptr;
  if (!map_fd_and_init(fd, total_bytes, mapped, err)) {
    ::close(fd);
    return false;
  }

  owned_fd_ = fd;
  owned_mmap_ = mapped;
  owned_mmap_size_ = total_bytes;

  if (!init_at_base(static_cast<std::byte*>(mapped), total_bytes, ring_count,
                    ring_capacity, region_types, err)) {
    close();
    return false;
  }
  return true;
}

bool ShmLogProducer::init_memory(
    std::span<std::byte> buffer,
    std::size_t ring_count,
    std::size_t ring_capacity,
    std::span<const abex::shm::RegionType> region_types,
    std::string* err) {
  close();

  const std::size_t total_bytes = total_shm_bytes(ring_count, ring_capacity);
  if (total_bytes == 0) {
    return set_error(err, "invalid ring_count or ring_capacity");
  }
  if (buffer.data() == nullptr || buffer.size() < total_bytes) {
    return set_error(err, "provided buffer is smaller than total_shm_bytes");
  }
  if (reinterpret_cast<std::uintptr_t>(buffer.data()) %
          alignof(abex::shm::ShmHeader) !=
      0) {
    return set_error(err, "provided buffer must be 64-byte aligned");
  }

  return init_at_base(buffer.data(), total_bytes, ring_count, ring_capacity,
                      region_types, err);
}

bool ShmLogProducer::init_at_base(
    std::byte* base,
    std::size_t byte_size,
    std::size_t ring_count,
    std::size_t ring_capacity,
    std::span<const abex::shm::RegionType> region_types,
    std::string* err) {
  if (!region_types.empty() && region_types.size() != ring_count) {
    return set_error(err, "region_types size must match ring_count");
  }
  for (const auto rt : region_types) {
    if (rt != abex::shm::RegionType::LOG_RING &&
        rt != abex::shm::RegionType::WAL_RING) {
      return set_error(err, "region_types entries must be LOG_RING or WAL_RING");
    }
  }

  const std::int64_t raw_now = abex::realtime_ns();
  const std::uint64_t now_ns =
      raw_now > 0 ? static_cast<std::uint64_t>(raw_now) : 1ULL;
  const std::uint32_t self_pid = static_cast<std::uint32_t>(::getpid());

  auto* hdr = reinterpret_cast<abex::shm::ShmHeader*>(base);
  abex::shm::init_shm_header(*hdr, byte_size, now_ns, self_pid);
  write_log_header_ext(*hdr, LogHeaderExt{
                                 .epoch_ns = now_ns,
                                 .pid = self_pid,
                                 ._pad = 0,
                             });

  const std::size_t stride = ring_region_bytes(ring_capacity);
  for (std::size_t i = 0; i < ring_count; ++i) {
    const abex::shm::RegionType rtype =
        region_types.empty() ? abex::shm::RegionType::LOG_RING
                             : region_types[i];
    const std::string name = "ring_" + std::to_string(i);
    const std::uint64_t offset =
        abex::shm::kShmHeaderSize + static_cast<std::uint64_t>(i * stride);

    if (!abex::shm::add_region(*hdr, rtype, name, offset, stride)) {
      return set_error(err, "failed to add SHM region '" + name + "'");
    }
    auto ring_opt =
        abex::SpscByteRing::init_region(base + offset, stride, ring_capacity);
    if (!ring_opt.has_value()) {
      return set_error(err, "failed to initialize SpscByteRing for '" + name +
                                "'");
    }
    rings_[i] = std::move(*ring_opt);
  }

  header_ = hdr;
  total_size_ = byte_size;
  ring_count_ = ring_count;
  epoch_ns_ = now_ns;
  pid_ = self_pid;
  return true;
}

void ShmLogProducer::close() noexcept {
  for (auto& ring : rings_) {
    ring = abex::SpscByteRing{};
  }
  header_ = nullptr;
  total_size_ = 0;
  ring_count_ = 0;
  epoch_ns_ = 0;
  pid_ = 0;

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

void ShmLogProducer::unlink_shm_segment(std::string_view shm_name) noexcept {
  std::string norm;
  if (normalize_shm_name(shm_name, norm, nullptr)) {
    ::shm_unlink(norm.c_str());
  }
}

bool ShmLogProducer::write(std::size_t ring_index,
                           LogLevel level,
                           std::string_view module,
                           std::string_view body) noexcept {
  const std::int64_t raw_now = abex::realtime_ns();
  const std::uint64_t ts_ns =
      raw_now > 0 ? static_cast<std::uint64_t>(raw_now) : 0ULL;
  return write_with_ts(ring_index, ts_ns, level, module, body);
}

bool ShmLogProducer::write_with_ts(std::size_t ring_index,
                                   std::uint64_t ts_ns,
                                   LogLevel level,
                                   std::string_view module,
                                   std::string_view body) noexcept {
  if (header_ == nullptr || ring_index >= ring_count_) {
    return false;
  }
  const auto raw_level = static_cast<std::uint8_t>(level);
  if (!is_valid_log_level(raw_level)) {
    return false;
  }
  if (module.size() > std::numeric_limits<std::uint16_t>::max() ||
      body.size() > std::numeric_limits<std::uint32_t>::max()) {
    return false;
  }
  const std::size_t total_payload =
      sizeof(LogRecordMeta) + module.size() + body.size();
  if (total_payload > kMaxRecordPayloadBytes) {
    return false;
  }

  std::array<std::byte, kMaxRecordPayloadBytes> stack_buf;
  const LogRecordMeta meta{
      .ts_ns = ts_ns,
      .level = raw_level,
      ._pad0 = 0,
      .module_len = static_cast<std::uint16_t>(module.size()),
      .msg_len = static_cast<std::uint32_t>(body.size()),
  };

  std::memcpy(stack_buf.data(), &meta, sizeof(LogRecordMeta));
  std::size_t pos = sizeof(LogRecordMeta);
  if (!module.empty()) {
    std::memcpy(stack_buf.data() + pos, module.data(), module.size());
    pos += module.size();
  }
  if (!body.empty()) {
    std::memcpy(stack_buf.data() + pos, body.data(), body.size());
  }

  return rings_[ring_index].try_write(
      std::span<const std::byte>{stack_buf.data(), total_payload});
}

std::uint64_t ShmLogProducer::dropped(std::size_t ring_index) const noexcept {
  if (ring_index >= ring_count_) {
    return 0;
  }
  return rings_[ring_index].dropped();
}

void set_default_producer(ShmLogProducer* producer) noexcept {
  g_default_producer.store(producer, std::memory_order_release);
}

ShmLogProducer* default_producer() noexcept {
  return g_default_producer.load(std::memory_order_acquire);
}

void set_thread_ring_index(std::size_t ring_index) noexcept {
  t_ring_index = ring_index;
}

std::size_t thread_ring_index() noexcept {
  return t_ring_index;
}

void set_min_log_level(LogLevel min_level) noexcept {
  g_min_log_level.store(static_cast<std::uint8_t>(min_level),
                        std::memory_order_release);
}

LogLevel min_log_level() noexcept {
  return static_cast<LogLevel>(
      g_min_log_level.load(std::memory_order_acquire));
}

bool abex_log(LogLevel level,
              std::string_view module,
              std::string_view body) noexcept {
  ShmLogProducer* prod = default_producer();
  if (prod == nullptr) {
    return false;
  }
  if (static_cast<std::uint8_t>(level) <
      g_min_log_level.load(std::memory_order_acquire)) {
    return false;
  }
  return prod->write(t_ring_index, level, module, body);
}

bool abex_wal_emit(std::string_view module,
                   std::string_view wal_record) noexcept {
  ShmLogProducer* prod = default_producer();
  if (prod == nullptr) {
    return false;
  }
  return prod->emit_wal(t_ring_index, module, wal_record);
}

}  // namespace abex::logging
