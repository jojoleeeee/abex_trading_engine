#pragma once

#include "common/buffer/bounded_ring.h"
#include "common/protocol/soupbintcp.h"
#include "logd/local_file_sink.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace abex::logd {

/// Abstract non-blocking byte-stream transport for `RemoteWalSink`.
///
/// Contract:
/// - `try_send()` MUST NEVER block. Returning `false` signals either a
///   disconnected peer or transient outbound backpressure, allowing
///   `RemoteWalSink` to preserve SHM draining and defer delivery to disk
///   catch-up without stalling `LocalFileSink`.
class ISinkTransport {
 public:
  virtual ~ISinkTransport() = default;

  /// Returns `true` when the remote WAL receiver / Standby GW is connected.
  [[nodiscard]] virtual bool is_connected() const noexcept = 0;

  /// Attempts to send/enqueue one complete SoupBinTCP wire frame without blocking.
  /// Returns `true` if the entire frame was accepted, `false` if disconnected
  /// or backpressured.
  [[nodiscard]] virtual bool try_send(
      std::span<const std::uint8_t> frame_bytes) = 0;
};

/// Configuration for `RemoteWalSink`.
struct RemoteWalSinkOptions {
  /// Maximum number of live `WalEntry` items buffered in memory while connected
  /// before falling back to disk-backed `CatchingUp` mode.
  std::size_t live_queue_capacity = 1024;

  /// Maximum number of catch-up frames shipped per `poll_send()` invocation so
  /// large historical backlogs cannot starve the SHM consumer loop.
  std::size_t max_catchup_per_poll = 4096;

  /// Venue/instance metadata populated in `LoginAccept` / `LoginReject`.
  std::string venue = "WAL_MIRROR";
  std::string instance_id = "abex_logd";
};

/// Cumulative delivery and backpressure telemetry for `RemoteWalSink`.
struct RemoteWalSinkStats {
  std::uint64_t frames_sent = 0;
  std::uint64_t catchup_frames_sent = 0;
  std::uint64_t live_frames_sent = 0;
  std::uint64_t backpressure_events = 0;
  std::uint64_t catchup_fallbacks = 0;
};

/// Streaming SoupBinTCP WAL mirror sink (Sink 2, reserved/optional).
///
/// Architecture & Decoupling Invariants:
/// - Completely decoupled from `LocalFileSink` and `ShmLogConsumer`:
///   - When disconnected or stalled, `on_wal_entry()` never blocks and never
///     drops persisted WAL records (they remain safely on disk in `LocalFileSink`).
///   - When a remote peer logs in with `next_expected_seq`, `RemoteWalSink`
///     enters `Mode::CatchingUp`, streams `WalEntry` records sequentially from
///     `LocalFileSink::read_from_seq(next_expected_seq, ...)` encoded inside
///     5-byte SoupBinTCP `PacketType::SequencedData` (`'S'`) frames, and once
///     caught up transitions seamlessly to `Mode::Streaming` for live records.
///   - If the remote peer stalls while streaming and the bounded in-memory
///     `live_queue_` fills up, `RemoteWalSink` discards only its redundant
///     in-memory copy and transitions back to `Mode::CatchingUp` at
///     `next_send_seq_`, recovering cleanly from disk once the peer drains.
///
/// Thread-safety:
/// - Single-writer / externally synchronized (driven from the `LogdRunner` loop).
class RemoteWalSink {
 public:
  enum class Mode : std::uint8_t {
    Disconnected = 0,
    CatchingUp = 1,
    Streaming = 2,
  };

  RemoteWalSink(const LocalFileSink* local_sink,
                ISinkTransport* transport,
                RemoteWalSinkOptions opts = {});

  void set_local_sink(const LocalFileSink* local_sink) noexcept {
    local_sink_ = local_sink;
  }

  void set_transport(ISinkTransport* transport) noexcept {
    transport_ = transport;
  }

  /// Processes a SoupBinTCP `LoginRequest` (`'L'`): validates `proto_ver == 1`,
  /// emits `LoginAccept` (`'A'`) or `LoginReject` (`'J'`), and on acceptance
  /// initiates catch-up from `req.next_expected_seq`.
  [[nodiscard]] bool on_login_request(const abex::protocol::LoginRequest& req,
                                      std::string* err = nullptr);

  /// Activates streaming/catch-up for a logged-in client requesting WAL records
  /// starting at `next_expected_seq` (`0` is normalized to `1`).
  /// Immediately attempts an initial non-blocking catch-up batch via `poll_send()`.
  void on_client_login(std::uint64_t next_expected_seq);

  /// Resets session state on peer disconnect without affecting `LocalFileSink`.
  void on_client_disconnect() noexcept;

  /// Notifies the mirror sink of a newly persisted `WalEntry` from `LocalFileSink`.
  /// Non-blocking: returns immediately regardless of transport state.
  void on_wal_entry(const WalEntry& entry);

  /// Drives non-blocking catch-up from `LocalFileSink` or drains the bounded
  /// in-memory live queue. Returns the number of `'S'` frames sent in this call.
  std::size_t poll_send();

  [[nodiscard]] Mode mode() const noexcept { return mode_; }
  [[nodiscard]] std::uint64_t next_send_seq() const noexcept {
    return next_send_seq_;
  }
  [[nodiscard]] std::uint64_t latest_wal_seq() const noexcept {
    return latest_wal_seq_;
  }
  [[nodiscard]] std::size_t queued_count() const noexcept {
    return live_queue_.size() + (stalled_head_.has_value() ? 1u : 0u);
  }
  [[nodiscard]] const RemoteWalSinkStats& stats() const noexcept {
    return stats_;
  }

 private:
  [[nodiscard]] bool try_send_wal_frame(const WalEntry& entry,
                                        bool is_catchup);
  [[nodiscard]] std::size_t drain_live_queue();
  [[nodiscard]] std::size_t drain_catchup();
  void fallback_to_catchup() noexcept;

  const LocalFileSink* local_sink_{nullptr};
  ISinkTransport* transport_{nullptr};
  RemoteWalSinkOptions opts_{};

  Mode mode_{Mode::Disconnected};
  std::uint64_t next_send_seq_{1};
  std::uint64_t latest_wal_seq_{0};

  std::optional<WalEntry> stalled_head_;
  abex::BoundedRing<WalEntry> live_queue_;

  std::string json_scratch_;
  std::vector<std::uint8_t> frame_scratch_;
  RemoteWalSinkStats stats_{};
};

}  // namespace abex::logd
