#pragma once

// Minimalist 5-byte SoupBinTCP wire framing and handshake payload definitions
// used between abex_gw, abex_oe_*, and abex_logd RemoteWalSink.
//
// Wire layout:
//   Byte 0..3 : packet_length (uint32 big-endian, equals 1 + payload_bytes)
//   Byte 4    : packet_type   (1-byte ASCII SoupBinTCP code)
//   Byte 5..  : payload       (packet_length - 1 bytes)

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace abex::protocol {

/// Fixed size of the SoupBinTCP wire header in bytes: 4B BE length + 1B type.
inline constexpr std::size_t kHeaderBytes = 5;

/// Default upper bound for a single decoded frame payload (16 MiB).
inline constexpr std::size_t kDefaultMaxPayloadBytes = 16u * 1024u * 1024u;

/// SoupBinTCP packet types supported by ABEX.
enum class PacketType : std::uint8_t {
  LoginReq = 'L',
  LoginAccept = 'A',
  LoginReject = 'J',
  SequencedData = 'S',
  UnsequencedData = 'U',
  ClientHeartbeat = 'R',
  ServerHeartbeat = 'H',
  LogoutReq = 'O',
  EndOfSession = 'Z',
};

/// Returns true if `raw` matches one of the defined `PacketType` values.
[[nodiscard]] constexpr bool is_valid_packet_type(std::uint8_t raw) noexcept {
  switch (static_cast<PacketType>(raw)) {
    case PacketType::LoginReq:
    case PacketType::LoginAccept:
    case PacketType::LoginReject:
    case PacketType::SequencedData:
    case PacketType::UnsequencedData:
    case PacketType::ClientHeartbeat:
    case PacketType::ServerHeartbeat:
    case PacketType::LogoutReq:
    case PacketType::EndOfSession:
      return true;
  }
  return false;
}

/// Returns a short diagnostic name for `type`.
[[nodiscard]] constexpr std::string_view packet_type_name(PacketType type) noexcept {
  switch (type) {
    case PacketType::LoginReq:
      return "LoginReq";
    case PacketType::LoginAccept:
      return "LoginAccept";
    case PacketType::LoginReject:
      return "LoginReject";
    case PacketType::SequencedData:
      return "SequencedData";
    case PacketType::UnsequencedData:
      return "UnsequencedData";
    case PacketType::ClientHeartbeat:
      return "ClientHeartbeat";
    case PacketType::ServerHeartbeat:
      return "ServerHeartbeat";
    case PacketType::LogoutReq:
      return "LogoutReq";
    case PacketType::EndOfSession:
      return "EndOfSession";
  }
  return "Unknown";
}

/// Appends a 5-byte SoupBinTCP header followed by `payload` onto `out`.
///
/// Precondition: `payload.size() <= UINT32_MAX - 1`.
/// Throws `std::length_error` if `payload` exceeds `UINT32_MAX - 1` bytes.
void encode_frame(PacketType type,
                  std::string_view payload,
                  std::vector<std::uint8_t>& out);

/// A single decoded SoupBinTCP frame.
struct DecodedFrame {
  PacketType type = PacketType::UnsequencedData;
  std::string payload;
};

/// Result status returned by `FrameDecoder::next_frame`.
enum class DecodeStatus : std::uint8_t {
  Ok,
  NeedMoreData,
  ProtocolError,
};

/// Streaming incremental decoder for 5-byte SoupBinTCP frames.
///
/// Invariants & Edge Cases:
/// - Accepts arbitrary byte chunk boundaries via `feed()` (including 1-byte trickles
///   or multi-frame coalesced buffers).
/// - Validates header fields as soon as 5 header bytes are buffered:
///   - Rejects `packet_length == 0` with `ProtocolError`.
///   - Rejects unknown `PacketType` bytes with `ProtocolError`.
///   - Rejects `(packet_length - 1) > max_payload_bytes` immediately before waiting
///     for the full payload to arrive.
/// - Once `ProtocolError` occurs, the decoder enters a sticky faulted state until
///   `reset()` is called, preventing corrupted stream re-synchronization.
///
/// Thread safety: Not thread-safe; single-owner per TCP connection/session.
class FrameDecoder {
 public:
  explicit FrameDecoder(
      std::size_t max_payload_bytes = kDefaultMaxPayloadBytes) noexcept;

  /// Appends incoming wire bytes to the internal stream buffer.
  void feed(std::span<const std::uint8_t> chunk);

  /// Attempts to decode the next complete frame into `out`.
  /// When returning `DecodeStatus::Ok`, consumes that frame's bytes and preserves
  /// any trailing bytes belonging to subsequent frames.
  /// When returning `DecodeStatus::NeedMoreData`, `out` is left unmodified.
  /// When returning `DecodeStatus::ProtocolError`, `error_message()` describes the fault.
  [[nodiscard]] DecodeStatus next_frame(DecodedFrame& out);

  /// Clears buffered bytes and any sticky protocol error state.
  void reset() noexcept;

  /// Number of unread bytes currently buffered.
  [[nodiscard]] std::size_t buffered_bytes() const noexcept {
    return buffer_.size() - read_pos_;
  }

  /// Configured maximum payload size in bytes.
  [[nodiscard]] std::size_t max_payload_bytes() const noexcept {
    return max_payload_bytes_;
  }

  /// True if the decoder has entered a protocol error state.
  [[nodiscard]] bool has_error() const noexcept { return faulted_; }

  /// Diagnostic description of the first protocol error encountered, or empty.
  [[nodiscard]] const std::string& error_message() const noexcept { return error_; }

 private:
  void compact_if_needed() noexcept;
  DecodeStatus fail(std::string_view reason);

  std::size_t max_payload_bytes_ = kDefaultMaxPayloadBytes;
  std::vector<std::uint8_t> buffer_;
  std::size_t read_pos_ = 0;
  bool faulted_ = false;
  std::string error_;
};

// Glaze-serializable handshake payloads (external linkage in `abex::protocol`).

struct LoginRequest {
  std::uint16_t proto_ver = 1;
  std::string venue;
  std::string instance_id;
  std::uint64_t next_expected_seq = 1;
  std::string reason;
};

struct LoginAccept {
  std::uint16_t proto_ver = 1;
  std::string venue;
  std::string instance_id;
  std::uint64_t next_expected_seq = 1;
  std::string reason;
};

struct LoginReject {
  std::uint16_t proto_ver = 1;
  std::string venue;
  std::string instance_id;
  std::uint64_t next_expected_seq = 1;
  std::string reason;
};

}  // namespace abex::protocol
