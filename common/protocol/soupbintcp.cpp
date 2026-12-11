#include "common/protocol/soupbintcp.h"

#include <limits>
#include <stdexcept>

namespace abex::protocol {

void encode_frame(PacketType type,
                  std::string_view payload,
                  std::vector<std::uint8_t>& out) {
  constexpr std::size_t kMaxPayloadForUint32 =
      static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max()) - 1u;
  if (payload.size() > kMaxPayloadForUint32) {
    throw std::length_error("SoupBinTCP payload exceeds uint32 packet_length limit");
  }

  const std::uint32_t packet_len =
      1u + static_cast<std::uint32_t>(payload.size());
  out.reserve(out.size() + kHeaderBytes + payload.size());

  out.push_back(static_cast<std::uint8_t>((packet_len >> 24) & 0xFFu));
  out.push_back(static_cast<std::uint8_t>((packet_len >> 16) & 0xFFu));
  out.push_back(static_cast<std::uint8_t>((packet_len >> 8) & 0xFFu));
  out.push_back(static_cast<std::uint8_t>(packet_len & 0xFFu));
  out.push_back(static_cast<std::uint8_t>(type));

  const auto* bytes = reinterpret_cast<const std::uint8_t*>(payload.data());
  out.insert(out.end(), bytes, bytes + payload.size());
}

FrameDecoder::FrameDecoder(std::size_t max_payload_bytes) noexcept
    : max_payload_bytes_(max_payload_bytes) {}

void FrameDecoder::feed(std::span<const std::uint8_t> chunk) {
  if (!chunk.empty()) {
    buffer_.insert(buffer_.end(), chunk.begin(), chunk.end());
  }
}

DecodeStatus FrameDecoder::next_frame(DecodedFrame& out) {
  if (faulted_) {
    return DecodeStatus::ProtocolError;
  }

  const std::size_t avail = buffered_bytes();
  if (avail < kHeaderBytes) {
    return DecodeStatus::NeedMoreData;
  }

  const std::uint32_t packet_len =
      (static_cast<std::uint32_t>(buffer_[read_pos_]) << 24) |
      (static_cast<std::uint32_t>(buffer_[read_pos_ + 1]) << 16) |
      (static_cast<std::uint32_t>(buffer_[read_pos_ + 2]) << 8) |
      static_cast<std::uint32_t>(buffer_[read_pos_ + 3]);
  const std::uint8_t raw_type = buffer_[read_pos_ + 4];

  if (packet_len == 0u) {
    return fail("invalid SoupBinTCP frame: packet_length must be >= 1");
  }
  if (!is_valid_packet_type(raw_type)) {
    return fail("invalid SoupBinTCP frame: unknown packet_type");
  }

  const std::size_t payload_len = static_cast<std::size_t>(packet_len - 1u);
  if (payload_len > max_payload_bytes_) {
    return fail("invalid SoupBinTCP frame: payload exceeds max_payload_bytes");
  }

  const std::size_t total_frame_bytes = kHeaderBytes + payload_len;
  if (avail < total_frame_bytes) {
    return DecodeStatus::NeedMoreData;
  }

  out.type = static_cast<PacketType>(raw_type);
  if (payload_len == 0u) {
    out.payload.clear();
  } else {
    const char* payload_ptr =
        reinterpret_cast<const char*>(buffer_.data() + read_pos_ + kHeaderBytes);
    out.payload.assign(payload_ptr, payload_len);
  }

  read_pos_ += total_frame_bytes;
  compact_if_needed();
  return DecodeStatus::Ok;
}

void FrameDecoder::reset() noexcept {
  buffer_.clear();
  read_pos_ = 0;
  faulted_ = false;
  error_.clear();
}

void FrameDecoder::compact_if_needed() noexcept {
  if (read_pos_ == buffer_.size()) {
    buffer_.clear();
    read_pos_ = 0;
    return;
  }
  if (read_pos_ >= 4096u && read_pos_ * 2u >= buffer_.size()) {
    buffer_.erase(buffer_.begin(),
                  buffer_.begin() + static_cast<std::ptrdiff_t>(read_pos_));
    read_pos_ = 0;
  }
}

DecodeStatus FrameDecoder::fail(std::string_view reason) {
  faulted_ = true;
  error_.assign(reason);
  return DecodeStatus::ProtocolError;
}

}  // namespace abex::protocol
