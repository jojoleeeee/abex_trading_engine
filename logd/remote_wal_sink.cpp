#include "logd/remote_wal_sink.h"

#include <glaze/glaze.hpp>

#include <algorithm>
#include <utility>

namespace abex::logd {

RemoteWalSink::RemoteWalSink(const LocalFileSink* local_sink,
                             ISinkTransport* transport,
                             RemoteWalSinkOptions opts)
    : local_sink_(local_sink),
      transport_(transport),
      opts_(std::move(opts)),
      live_queue_(opts_.live_queue_capacity) {}

bool RemoteWalSink::on_login_request(const abex::protocol::LoginRequest& req,
                                     std::string* err) {
  if (transport_ == nullptr || !transport_->is_connected()) {
    if (err != nullptr) {
      *err = "remote WAL transport is not connected";
    }
    return false;
  }

  const std::uint64_t start_seq = std::max<std::uint64_t>(1, req.next_expected_seq);

  if (req.proto_ver != 1) {
    abex::protocol::LoginReject rej{
        .proto_ver = 1,
        .venue = opts_.venue,
        .instance_id = opts_.instance_id,
        .next_expected_seq = start_seq,
        .reason = "unsupported protocol version",
    };
    json_scratch_.clear();
    frame_scratch_.clear();
    const auto ec = glz::write_json(rej, json_scratch_);
    if (!ec) {
      abex::protocol::encode_frame(abex::protocol::PacketType::LoginReject,
                                   json_scratch_, frame_scratch_);
      (void)transport_->try_send(frame_scratch_);
    }
    if (err != nullptr) {
      *err = "unsupported LoginRequest proto_ver: " +
             std::to_string(req.proto_ver);
    }
    on_client_disconnect();
    return false;
  }

  abex::protocol::LoginAccept acc{
      .proto_ver = 1,
      .venue = opts_.venue,
      .instance_id = opts_.instance_id,
      .next_expected_seq = start_seq,
  };
  json_scratch_.clear();
  frame_scratch_.clear();
  const auto ec = glz::write_json(acc, json_scratch_);
  if (ec) {
    if (err != nullptr) {
      *err = "failed to serialize LoginAccept: " +
             glz::format_error(ec, json_scratch_);
    }
    return false;
  }
  abex::protocol::encode_frame(abex::protocol::PacketType::LoginAccept,
                               json_scratch_, frame_scratch_);
  if (!transport_->try_send(frame_scratch_)) {
    ++stats_.backpressure_events;
    if (err != nullptr) {
      *err = "transport rejected LoginAccept frame";
    }
    return false;
  }

  on_client_login(start_seq);
  return true;
}

void RemoteWalSink::on_client_login(std::uint64_t next_expected_seq) {
  next_send_seq_ = std::max<std::uint64_t>(1, next_expected_seq);
  stalled_head_.reset();
  live_queue_.clear();
  mode_ = Mode::CatchingUp;
  (void)poll_send();
}

void RemoteWalSink::on_client_disconnect() noexcept {
  mode_ = Mode::Disconnected;
  stalled_head_.reset();
  live_queue_.clear();
}

void RemoteWalSink::on_wal_entry(const WalEntry& entry) {
  latest_wal_seq_ = std::max(latest_wal_seq_, entry.wal_seq);

  if (mode_ == Mode::Disconnected) {
    return;
  }
  if (transport_ == nullptr || !transport_->is_connected()) {
    on_client_disconnect();
    return;
  }
  if (mode_ == Mode::CatchingUp) {
    // Persisted already by LocalFileSink; catch-up reader will ship in order.
    return;
  }

  // Mode::Streaming
  if (entry.wal_seq < next_send_seq_) {
    return;
  }
  if (entry.wal_seq > next_send_seq_ && !stalled_head_.has_value() &&
      live_queue_.empty()) {
    fallback_to_catchup();
    return;
  }

  if (!stalled_head_.has_value() && live_queue_.empty()) {
    if (try_send_wal_frame(entry, /*is_catchup=*/false)) {
      next_send_seq_ = entry.wal_seq + 1;
      return;
    }
    ++stats_.backpressure_events;
    if (live_queue_.capacity() == 0) {
      fallback_to_catchup();
      return;
    }
    stalled_head_ = entry;
    return;
  }

  if (!live_queue_.try_push(entry)) {
    // Bounded in-memory queue saturated: discard redundant in-memory copies
    // and fall back to LocalFileSink disk catch-up from next_send_seq_.
    fallback_to_catchup();
    return;
  }

  (void)drain_live_queue();
}

std::size_t RemoteWalSink::poll_send() {
  if (mode_ == Mode::Disconnected) {
    return 0;
  }
  if (transport_ == nullptr || !transport_->is_connected()) {
    on_client_disconnect();
    return 0;
  }

  if (mode_ == Mode::CatchingUp) {
    return drain_catchup();
  }
  return drain_live_queue();
}

bool RemoteWalSink::try_send_wal_frame(const WalEntry& entry, bool is_catchup) {
  if (transport_ == nullptr || !transport_->is_connected()) {
    return false;
  }
  json_scratch_.clear();
  frame_scratch_.clear();
  const auto ec = glz::write_json(entry, json_scratch_);
  if (ec) {
    return false;
  }
  abex::protocol::encode_frame(abex::protocol::PacketType::SequencedData,
                               json_scratch_, frame_scratch_);
  if (!transport_->try_send(frame_scratch_)) {
    return false;
  }
  ++stats_.frames_sent;
  if (is_catchup) {
    ++stats_.catchup_frames_sent;
  } else {
    ++stats_.live_frames_sent;
  }
  return true;
}

std::size_t RemoteWalSink::drain_live_queue() {
  std::size_t sent = 0;
  for (;;) {
    if (!stalled_head_.has_value()) {
      WalEntry next;
      if (!live_queue_.try_pop(next)) {
        break;
      }
      stalled_head_ = std::move(next);
    }

    if (stalled_head_->wal_seq < next_send_seq_) {
      stalled_head_.reset();
      continue;
    }
    if (stalled_head_->wal_seq > next_send_seq_) {
      fallback_to_catchup();
      break;
    }

    if (!try_send_wal_frame(*stalled_head_, /*is_catchup=*/false)) {
      ++stats_.backpressure_events;
      break;
    }

    next_send_seq_ = stalled_head_->wal_seq + 1;
    stalled_head_.reset();
    ++sent;
  }
  return sent;
}

std::size_t RemoteWalSink::drain_catchup() {
  if (local_sink_ == nullptr || !local_sink_->is_open()) {
    if (next_send_seq_ > latest_wal_seq_) {
      mode_ = Mode::Streaming;
    }
    return 0;
  }

  const std::size_t limit = std::max<std::size_t>(opts_.max_catchup_per_poll, 1u);
  std::vector<WalEntry> batch;
  std::string err;
  if (!local_sink_->read_from_seq(next_send_seq_, batch, limit, &err)) {
    return 0;
  }

  const bool reached_eof = (batch.size() < limit);
  std::size_t sent = 0;
  bool stalled = false;

  for (const auto& entry : batch) {
    if (entry.wal_seq < next_send_seq_) {
      continue;
    }
    if (!try_send_wal_frame(entry, /*is_catchup=*/true)) {
      ++stats_.backpressure_events;
      stalled = true;
      break;
    }
    next_send_seq_ = entry.wal_seq + 1;
    ++sent;
  }

  if (!stalled && reached_eof && next_send_seq_ > local_sink_->last_wal_seq()) {
    mode_ = Mode::Streaming;
  }
  return sent;
}

void RemoteWalSink::fallback_to_catchup() noexcept {
  stalled_head_.reset();
  live_queue_.clear();
  mode_ = Mode::CatchingUp;
  ++stats_.catchup_fallbacks;
}

}  // namespace abex::logd
