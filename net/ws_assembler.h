#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace abex::net {

/// Zero-steady-state-allocation WebSocket fragmented message assembler designed
/// for `wslay` `no_buffering` mode.
///
/// Contracts & Invariants:
/// - Pre-reserves an internal contiguous `std::string` buffer and reuses its
///   capacity across messages (`finish_message()` clears length without freeing
///   storage), yielding zero heap allocations in steady state for messages up to
///   the buffer high-water mark.
/// - Distinguishes interleaved RFC 6455 control frames (`CLOSE = 0x8`,
///   `PING = 0x9`, `PONG = 0xA`, i.e., `(opcode & 0x08) != 0`) from data frames
///   (`TEXT = 0x1`, `BINARY = 0x2`, `CONTINUATION = 0x0`): control frame chunks
///   never overwrite, clear, or append into the active fragmented data buffer,
///   and do not count against `max_message_bytes`.
/// - Enforces cumulative `max_message_bytes` across all fragments of a data
///   message using overflow-safe integer arithmetic. When `on_frame_start()` or
///   `on_frame_chunk()` returns `false`, `overflowed()` becomes `true` and the
///   caller should close the WebSocket with status code `1009` (Message Too Big).
/// - Thread-safety: Single-threaded (owned by a single `WsPeer` / `Reactor`).
class WsAssembler {
 public:
  static constexpr std::uint8_t kOpcodeContinuation = 0x0;
  static constexpr std::uint8_t kOpcodeText = 0x1;
  static constexpr std::uint8_t kOpcodeBinary = 0x2;
  static constexpr std::uint8_t kOpcodeClose = 0x8;
  static constexpr std::uint8_t kOpcodePing = 0x9;
  static constexpr std::uint8_t kOpcodePong = 0xA;

  static constexpr std::size_t kDefaultMaxMessageBytes = 4 * 1024 * 1024;  // 4 MiB
  static constexpr std::size_t kDefaultInitialReserve = 64 * 1024;         // 64 KiB

  explicit WsAssembler(std::size_t max_message_bytes = kDefaultMaxMessageBytes,
                       std::size_t initial_reserve = kDefaultInitialReserve)
      : max_message_bytes_(max_message_bytes) {
    if (initial_reserve > 0) {
      data_buf_.reserve(initial_reserve);
    }
  }

  /// Returns `true` if `opcode` represents an RFC 6455 control frame.
  [[nodiscard]] static constexpr bool is_control_opcode(
      std::uint8_t opcode) noexcept {
    return (opcode & 0x08u) != 0u;
  }

  /// Notifies the assembler that a WebSocket frame has started.
  /// Returns `false` if cumulative data message length would exceed
  /// `max_message_bytes()`.
  [[nodiscard]] bool on_frame_start(std::uint8_t opcode,
                                    std::uint64_t payload_length) {
    if (is_control_opcode(opcode)) {
      current_frame_is_ctrl_ = true;
      return true;
    }

    current_frame_is_ctrl_ = false;
    if (overflowed_) {
      return false;
    }

    if (opcode == kOpcodeText || opcode == kOpcodeBinary) {
      data_buf_.clear();
      in_message_ = true;
      message_opcode_ = opcode;
    } else if (!in_message_) {
      // Unexpected continuation frame without an active message; keep clean.
      in_message_ = true;
      message_opcode_ = kOpcodeContinuation;
    }

    const std::size_t cur_size = data_buf_.size();
    if (payload_length > max_message_bytes_ ||
        payload_length > static_cast<std::uint64_t>(max_message_bytes_ - cur_size)) {
      overflowed_ = true;
      data_buf_.clear();
      return false;
    }

    if (payload_length > 0) {
      const std::size_t target_cap =
          cur_size + static_cast<std::size_t>(payload_length);
      if (target_cap > data_buf_.capacity()) {
        data_buf_.reserve(target_cap);
      }
    }
    return true;
  }

  /// Appends a payload chunk for the currently active frame.
  /// Control frame chunks are ignored without touching the data buffer.
  /// Returns `false` if cumulative data size exceeds `max_message_bytes()`.
  [[nodiscard]] bool on_frame_chunk(const std::uint8_t* data, std::size_t len) {
    if (current_frame_is_ctrl_) {
      return true;
    }
    if (overflowed_) {
      return false;
    }
    if (len == 0 || data == nullptr) {
      return true;
    }
    if (len > max_message_bytes_ ||
        data_buf_.size() > max_message_bytes_ - len) {
      overflowed_ = true;
      data_buf_.clear();
      return false;
    }
    data_buf_.append(reinterpret_cast<const char*>(data), len);
    return true;
  }

  [[nodiscard]] bool on_frame_chunk(std::span<const std::byte> data) {
    return on_frame_chunk(reinterpret_cast<const std::uint8_t*>(data.data()),
                          data.size());
  }

  /// Marks the end of the current frame (data or control).
  void on_frame_end() noexcept { current_frame_is_ctrl_ = false; }

  /// View of the assembled data message payload (valid until `finish_message()`,
  /// `reset()`, or the next `on_frame_start()` of a new data message).
  [[nodiscard]] std::string_view payload() const noexcept { return data_buf_; }

  [[nodiscard]] std::uint8_t message_opcode() const noexcept {
    return message_opcode_;
  }
  [[nodiscard]] bool in_message() const noexcept { return in_message_; }
  [[nodiscard]] bool current_frame_is_control() const noexcept {
    return current_frame_is_ctrl_;
  }
  [[nodiscard]] bool overflowed() const noexcept { return overflowed_; }
  [[nodiscard]] std::size_t max_message_bytes() const noexcept {
    return max_message_bytes_;
  }
  [[nodiscard]] std::size_t buffer_capacity() const noexcept {
    return data_buf_.capacity();
  }

  /// Marks the current data message as consumed and clears length without
  /// releasing buffer capacity.
  void finish_message() noexcept {
    data_buf_.clear();
    in_message_ = false;
  }

  /// Moves out the assembled payload into a new `std::string` and resets the
  /// message state (re-reserving `re_reserve` bytes if capacity was moved).
  [[nodiscard]] std::string take_message(
      std::size_t re_reserve = kDefaultInitialReserve) {
    std::string out = std::move(data_buf_);
    data_buf_.clear();
    if (re_reserve > 0 && data_buf_.capacity() < re_reserve) {
      data_buf_.reserve(re_reserve);
    }
    in_message_ = false;
    return out;
  }

  /// Resets all assembler state while preserving allocated buffer capacity.
  void reset() noexcept {
    data_buf_.clear();
    message_opcode_ = kOpcodeText;
    in_message_ = false;
    current_frame_is_ctrl_ = false;
    overflowed_ = false;
  }

 private:
  std::size_t max_message_bytes_ = kDefaultMaxMessageBytes;
  std::string data_buf_;
  std::uint8_t message_opcode_ = kOpcodeText;
  bool in_message_ = false;
  bool current_frame_is_ctrl_ = false;
  bool overflowed_ = false;
};

}  // namespace abex::net
