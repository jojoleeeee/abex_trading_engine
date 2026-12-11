#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <type_traits>

namespace abex::shm {

/// Magic number identifying an ABEX POSIX shared memory region ("ABEXSHM1").
inline constexpr std::uint64_t kShmMagic = 0x4142455853484D31ULL;
inline constexpr std::uint32_t kShmVersion = 1;
inline constexpr std::size_t kCacheLineSize = 64;
inline constexpr std::size_t kPageSize = 4096;
inline constexpr std::size_t kShmHeaderSize = 512;
inline constexpr std::size_t kMaxRegions = 7;
inline constexpr std::size_t kRegionNameMaxLen = 32;

/// Logical sub-region types hosted inside a shared memory mapping.
enum class RegionType : std::uint32_t {
  NONE = 0,
  SPSC_QUEUE = 1,
  LOG_RING = 2,
  WAL_RING = 3,
};

/// Returns true iff `val` is a non-zero power of two.
constexpr bool is_power_of_two(std::size_t val) noexcept {
  return val != 0 && (val & (val - 1)) == 0;
}

/// Rounds `val` up to the nearest multiple of `align`.
/// Precondition: `is_power_of_two(align)` is true.
constexpr std::size_t align_up(std::size_t val, std::size_t align) noexcept {
  if (!is_power_of_two(align)) {
    return val;
  }
  return (val + (align - 1)) & ~(align - 1);
}

/// Cache-line-sized descriptor for one region inside a shared memory segment.
///
/// Layout invariants:
/// - Standard-layout and trivially copyable for cross-process mmap safety.
/// - Exactly 64 bytes (`kCacheLineSize`) and 64-byte aligned.
struct alignas(64) ShmRegionDesc {
  std::uint64_t offset = 0;
  std::uint64_t size = 0;
  RegionType type = RegionType::NONE;
  std::uint32_t flags = 0;
  char name[kRegionNameMaxLen]{};
  std::uint64_t reserved = 0;
};

static_assert(sizeof(ShmRegionDesc) == 64);
static_assert(alignof(ShmRegionDesc) == 64);
static_assert(std::is_standard_layout_v<ShmRegionDesc>);
static_assert(std::is_trivially_copyable_v<ShmRegionDesc>);
static_assert(offsetof(ShmRegionDesc, offset) == 0);
static_assert(offsetof(ShmRegionDesc, size) == 8);
static_assert(offsetof(ShmRegionDesc, type) == 16);
static_assert(offsetof(ShmRegionDesc, flags) == 20);
static_assert(offsetof(ShmRegionDesc, name) == 24);
static_assert(offsetof(ShmRegionDesc, reserved) == 56);

/// Top-level 512-byte header placed at byte offset 0 of an ABEX SHM segment.
///
/// Layout invariants:
/// - Exactly 512 bytes, 64-byte cache-line aligned, dividing 4096-byte pages
///   cleanly.
/// - First 64 bytes contain global segment metadata; remaining 448 bytes hold
///   up to `kMaxRegions` (7) 64-byte `ShmRegionDesc` entries.
/// - Standard-layout and trivially copyable for direct mmap access across
///   independent processes (`abex_gw`, `abex_oe_*`, `abex_logd`).
struct alignas(64) ShmHeader {
  std::uint64_t magic = 0;
  std::uint32_t version = 0;
  std::uint32_t header_size = 0;
  std::uint64_t total_size = 0;
  std::uint64_t created_epoch_ns = 0;
  std::uint32_t creator_pid = 0;
  std::uint32_t region_count = 0;
  std::uint32_t flags = 0;
  std::uint32_t reserved0 = 0;
  std::uint8_t reserved1[16]{};
  ShmRegionDesc regions[kMaxRegions]{};
};

static_assert(sizeof(ShmHeader) == kShmHeaderSize);
static_assert(alignof(ShmHeader) == kCacheLineSize);
static_assert(std::is_standard_layout_v<ShmHeader>);
static_assert(std::is_trivially_copyable_v<ShmHeader>);
static_assert(offsetof(ShmHeader, magic) == 0);
static_assert(offsetof(ShmHeader, version) == 8);
static_assert(offsetof(ShmHeader, header_size) == 12);
static_assert(offsetof(ShmHeader, total_size) == 16);
static_assert(offsetof(ShmHeader, created_epoch_ns) == 24);
static_assert(offsetof(ShmHeader, creator_pid) == 32);
static_assert(offsetof(ShmHeader, region_count) == 36);
static_assert(offsetof(ShmHeader, regions) == 64);

/// Initializes a `ShmHeader` with valid magic, version, size, and zero regions.
inline void init_shm_header(ShmHeader& hdr,
                            std::uint64_t total_size,
                            std::uint64_t created_epoch_ns = 0,
                            std::uint32_t creator_pid = 0) noexcept {
  hdr = ShmHeader{};
  hdr.magic = kShmMagic;
  hdr.version = kShmVersion;
  hdr.header_size = static_cast<std::uint32_t>(kShmHeaderSize);
  hdr.total_size = total_size;
  hdr.created_epoch_ns = created_epoch_ns;
  hdr.creator_pid = creator_pid;
  hdr.region_count = 0;
}

/// Appends a region descriptor to `hdr` if capacity and bounds permit.
/// Returns `false` if `region_count >= kMaxRegions`, name is empty/too long,
/// `type == RegionType::NONE`, offset is misaligned or overlaps existing regions,
/// or `[offset, offset + size)` exceeds `hdr.total_size`.
inline bool add_region(ShmHeader& hdr,
                       RegionType type,
                       std::string_view name,
                       std::uint64_t offset,
                       std::uint64_t size,
                       std::uint32_t flags = 0) noexcept {
  if (hdr.region_count >= kMaxRegions || type == RegionType::NONE) {
    return false;
  }
  if (name.empty() || name.size() >= kRegionNameMaxLen) {
    return false;
  }
  if (offset < kShmHeaderSize || (offset % kCacheLineSize) != 0 || size == 0) {
    return false;
  }
  if (offset > hdr.total_size || size > hdr.total_size - offset) {
    return false;
  }

  const std::uint64_t end = offset + size;
  for (std::uint32_t i = 0; i < hdr.region_count; ++i) {
    const auto& existing = hdr.regions[i];
    const std::size_t existing_len =
        ::strnlen(existing.name, kRegionNameMaxLen);
    if (std::string_view(existing.name, existing_len) == name) {
      return false;
    }
    const std::uint64_t ex_start = existing.offset;
    const std::uint64_t ex_end = existing.offset + existing.size;
    if (ex_start < end && offset < ex_end) {
      return false;
    }
  }

  auto& desc = hdr.regions[hdr.region_count];
  desc = ShmRegionDesc{};
  desc.offset = offset;
  desc.size = size;
  desc.type = type;
  desc.flags = flags;
  std::memcpy(desc.name, name.data(), name.size());
  desc.name[name.size()] = '\0';
  ++hdr.region_count;
  return true;
}

/// Looks up a region by exact name within `hdr.regions[0..region_count)`.
inline const ShmRegionDesc* find_region(const ShmHeader& hdr,
                                        std::string_view name) noexcept {
  const std::size_t count =
      std::min<std::size_t>(hdr.region_count, kMaxRegions);
  for (std::size_t i = 0; i < count; ++i) {
    const auto& desc = hdr.regions[i];
    const std::size_t len = ::strnlen(desc.name, kRegionNameMaxLen);
    if (len < kRegionNameMaxLen && std::string_view(desc.name, len) == name) {
      return &desc;
    }
  }
  return nullptr;
}

/// Validates a mapped `ShmHeader` against `mapped_size`.
///
/// Checks:
/// - `mapped_size >= sizeof(ShmHeader)`
/// - `magic == kShmMagic`, `version == kShmVersion`, `header_size == 512`
/// - `total_size >= sizeof(ShmHeader)` and `total_size <= mapped_size`
/// - `region_count <= kMaxRegions`
/// - Every active region has `type != NONE`, `size > 0`, `offset >= 512`,
///   64-byte aligned `offset`, overflow-safe bounds within `total_size`, and
///   pairwise non-overlapping byte intervals.
inline bool validate_shm_header(const ShmHeader& hdr,
                                std::size_t mapped_size,
                                std::string_view* error_out = nullptr) noexcept {
  const auto fail = [&](std::string_view msg) noexcept -> bool {
    if (error_out) {
      *error_out = msg;
    }
    return false;
  };

  if (mapped_size < sizeof(ShmHeader)) {
    return fail("mapped_size smaller than ShmHeader");
  }
  if (hdr.magic != kShmMagic) {
    return fail("invalid SHM magic");
  }
  if (hdr.version != kShmVersion) {
    return fail("unsupported SHM version");
  }
  if (hdr.header_size != kShmHeaderSize) {
    return fail("invalid SHM header_size");
  }
  if (hdr.total_size < kShmHeaderSize || hdr.total_size > mapped_size) {
    return fail("invalid SHM total_size");
  }
  if (hdr.region_count > kMaxRegions) {
    return fail("region_count exceeds kMaxRegions");
  }

  for (std::uint32_t i = 0; i < hdr.region_count; ++i) {
    const auto& desc = hdr.regions[i];
    if (desc.type == RegionType::NONE) {
      return fail("region has NONE type");
    }
    const std::size_t name_len = ::strnlen(desc.name, kRegionNameMaxLen);
    if (name_len == 0 || name_len >= kRegionNameMaxLen) {
      return fail("region has invalid name");
    }
    if (desc.offset < kShmHeaderSize || (desc.offset % kCacheLineSize) != 0) {
      return fail("region offset unaligned or overlaps ShmHeader");
    }
    if (desc.size == 0) {
      return fail("region size is zero");
    }
    if (desc.offset > hdr.total_size ||
        desc.size > hdr.total_size - desc.offset) {
      return fail("region exceeds SHM total_size");
    }
    const std::uint64_t end_i = desc.offset + desc.size;
    for (std::uint32_t j = 0; j < i; ++j) {
      const auto& prev = hdr.regions[j];
      const std::uint64_t end_j = prev.offset + prev.size;
      if (prev.offset < end_i && desc.offset < end_j) {
        return fail("overlapping SHM regions");
      }
    }
  }

  return true;
}

}  // namespace abex::shm
