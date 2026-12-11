#include "net/ws_peer.h"

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <utility>

#include "common/time/clock.h"

namespace abex::net {

namespace {

constexpr std::string_view kWsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};

struct EvpEncodeCtxDeleter {
  void operator()(EVP_ENCODE_CTX* p) const noexcept { EVP_ENCODE_CTX_free(p); }
};

std::string base64_encode(const unsigned char* data, std::size_t len) {
  std::string out(4 * ((len + 2) / 3) + 1, '\0');
  const int written =
      EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), data,
                      static_cast<int>(len));
  if (written < 0) {
    return {};
  }
  out.resize(static_cast<std::size_t>(written));
  return out;
}

}  // namespace

std::string generate_websocket_key() {
  std::array<unsigned char, 16> raw{};
  RAND_bytes(raw.data(), static_cast<int>(raw.size()));
  return base64_encode(raw.data(), raw.size());
}

std::string compute_websocket_accept(std::string_view key) {
  std::string concat;
  concat.reserve(key.size() + kWsGuid.size());
  concat.append(key);
  concat.append(kWsGuid);

  std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> ctx(EVP_MD_CTX_new());
  if (!ctx) {
    return {};
  }
  std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;
  if (EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) != 1 ||
      EVP_DigestUpdate(ctx.get(), concat.data(), concat.size()) != 1 ||
      EVP_DigestFinal_ex(ctx.get(), digest.data(), &digest_len) != 1) {
    return {};
  }
  return base64_encode(digest.data(), digest_len);
}

bool is_valid_websocket_key(std::string_view key) {
  if (key.empty() || key.size() > 64) {
    return false;
  }
  std::unique_ptr<EVP_ENCODE_CTX, EvpEncodeCtxDeleter> ctx(
      EVP_ENCODE_CTX_new());
  if (!ctx) {
    return false;
  }
  EVP_DecodeInit(ctx.get());
  std::array<unsigned char, 64> out{};
  int outl = 0;
  const int rc1 = EVP_DecodeUpdate(
      ctx.get(), out.data(), &outl,
      reinterpret_cast<const unsigned char*>(key.data()),
      static_cast<int>(key.size()));
  if (rc1 < 0) {
    return false;
  }
  int final_len = 0;
  if (EVP_DecodeFinal(ctx.get(), out.data() + outl, &final_len) < 0) {
    return false;
  }
  return (outl + final_len) == 16;
}

std::shared_ptr<WsPeer> WsPeer::create(Reactor& reactor,
                                       std::shared_ptr<TcpConnection> conn,
                                       WsPeerConfig config) {
  return std::shared_ptr<WsPeer>(
      new WsPeer(reactor, std::move(conn), std::move(config)));
}

WsPeer::WsPeer(Reactor& reactor, std::shared_ptr<TcpConnection> conn,
               WsPeerConfig config)
    : reactor_(reactor),
      conn_(std::move(conn)),
      config_(std::move(config)),
      assembler_(config_.max_message_bytes) {
  wslay_event_callbacks callbacks{};
  callbacks.recv_callback = &WsPeer::cb_recv;
  callbacks.send_callback = &WsPeer::cb_send;
  callbacks.genmask_callback =
      (config_.role == WsRole::kClient) ? &WsPeer::cb_genmask : nullptr;
  callbacks.on_frame_recv_start_callback = &WsPeer::cb_on_frame_recv_start;
  callbacks.on_frame_recv_chunk_callback = &WsPeer::cb_on_frame_recv_chunk;
  callbacks.on_frame_recv_end_callback = &WsPeer::cb_on_frame_recv_end;
  callbacks.on_msg_recv_callback = &WsPeer::cb_on_msg_recv;

  if (config_.role == WsRole::kClient) {
    wslay_event_context_client_init(&ctx_, &callbacks, this);
  } else {
    wslay_event_context_server_init(&ctx_, &callbacks, this);
  }
  if (ctx_ != nullptr) {
    wslay_event_config_set_no_buffering(ctx_, 1);
    wslay_event_config_set_max_recv_msg_length(
        ctx_, static_cast<uint64_t>(config_.max_message_bytes));
  }
  last_rx_ns_ = abex::monotonic_ns();
}

WsPeer::~WsPeer() {
  cancel_timers();
  if (ctx_ != nullptr) {
    wslay_event_context_free(ctx_);
    ctx_ = nullptr;
  }
}

void WsPeer::start() {
  if (started_ || !conn_) {
    return;
  }
  started_ = true;
  last_rx_ns_ = abex::monotonic_ns();

  std::weak_ptr<WsPeer> weak = weak_from_this();
  conn_->set_on_data([weak](const std::shared_ptr<TcpConnection>&,
                            abex::ByteBuffer& buf) {
    if (auto self = weak.lock()) {
      self->on_tcp_data(buf);
    }
  });
  conn_->set_on_close([weak](const std::shared_ptr<TcpConnection>&, int err_no,
                             std::string_view reason) {
    if (auto self = weak.lock()) {
      self->on_tcp_close(err_no, reason);
    }
  });
  conn_->set_on_write_complete([weak](const std::shared_ptr<TcpConnection>&) {
    if (auto self = weak.lock()) {
      if (self->on_tcp_write_complete_) {
        self->on_tcp_write_complete_();
      }
    }
  });

  schedule_ping_timer();
  schedule_idle_timer();

  if (conn_->read_buffer().readable() > 0) {
    on_tcp_data(conn_->read_buffer());
  }
}

bool WsPeer::send_text(std::string_view payload) {
  if (!is_open() || close_initiated_ || ctx_ == nullptr) {
    return false;
  }
  wslay_event_msg msg{};
  msg.opcode = WSLAY_TEXT_FRAME;
  msg.msg = reinterpret_cast<const uint8_t*>(payload.data());
  msg.msg_length = payload.size();
  if (wslay_event_queue_msg(ctx_, &msg) != 0) {
    return false;
  }
  flush_outbound();
  return true;
}

bool WsPeer::send_binary(std::span<const std::byte> payload) {
  if (!is_open() || close_initiated_ || ctx_ == nullptr) {
    return false;
  }
  wslay_event_msg msg{};
  msg.opcode = WSLAY_BINARY_FRAME;
  msg.msg = reinterpret_cast<const uint8_t*>(payload.data());
  msg.msg_length = payload.size();
  if (wslay_event_queue_msg(ctx_, &msg) != 0) {
    return false;
  }
  flush_outbound();
  return true;
}

bool WsPeer::send_ping(std::string_view payload) {
  if (!is_open() || close_initiated_ || ctx_ == nullptr) {
    return false;
  }
  const std::size_t len = std::min<std::size_t>(payload.size(), 125u);
  wslay_event_msg msg{};
  msg.opcode = WSLAY_PING;
  msg.msg = reinterpret_cast<const uint8_t*>(payload.data());
  msg.msg_length = len;
  if (wslay_event_queue_msg(ctx_, &msg) != 0) {
    return false;
  }
  flush_outbound();
  return true;
}

void WsPeer::close(std::uint16_t code, std::string_view reason) {
  if (!open_ || close_initiated_) {
    return;
  }
  close_initiated_ = true;
  local_close_code_ = code;
  const std::size_t clamped_len = std::min<std::size_t>(reason.size(), 123u);
  local_close_reason_.assign(reason.substr(0, clamped_len));

  if (ctx_ != nullptr) {
    wslay_event_shutdown_read(ctx_);
    wslay_event_queue_close(
        ctx_, code,
        reinterpret_cast<const uint8_t*>(local_close_reason_.data()),
        local_close_reason_.size());
    flush_outbound();
  }

  if (!conn_ || !conn_->is_open()) {
    finish_close(local_close_code_, local_close_reason_);
    return;
  }

  if (conn_->write_buffer_size() == 0) {
    conn_->close();
    return;
  }

  std::weak_ptr<WsPeer> weak = weak_from_this();
  conn_->set_on_write_complete([weak](const std::shared_ptr<TcpConnection>& c) {
    if (auto self = weak.lock()) {
      self->cancel_timers();
    }
    c->close();
  });
  if (close_drain_timer_id_ == 0) {
    close_drain_timer_id_ = reactor_.add_timer(1000, [weak]() {
      if (auto self = weak.lock()) {
        self->close_drain_timer_id_ = 0;
        if (self->conn_) {
          self->conn_->close();
        }
      }
    });
  }
}

void WsPeer::abort() {
  open_ = false;
  cancel_timers();
  if (conn_) {
    conn_->close();
  }
}

void WsPeer::on_tcp_data(abex::ByteBuffer& buf) {
  if (!open_ || ctx_ == nullptr) {
    return;
  }
  auto self = shared_from_this();
  last_rx_ns_ = abex::monotonic_ns();

  active_rx_buf_ = &buf;
  const int rc = wslay_event_recv(ctx_);
  active_rx_buf_ = nullptr;

  flush_outbound();

  if (rc != 0 || overflow_triggered_ || has_rx_close_ ||
      wslay_event_get_close_received(ctx_) != 0) {
    if (!close_initiated_) {
      close_initiated_ = true;
      if (overflow_triggered_) {
        local_close_code_ = WSLAY_CODE_MESSAGE_TOO_BIG;
        local_close_reason_ = "Message Too Big";
      } else if (has_rx_close_) {
        local_close_code_ = rx_close_code_;
        local_close_reason_ = rx_close_reason_;
      } else {
        local_close_code_ = 1002;
        local_close_reason_ = "WebSocket protocol error";
      }
    }

    if (conn_ && conn_->is_open()) {
      if (conn_->write_buffer_size() == 0 && wslay_event_want_write(ctx_) == 0) {
        conn_->close();
      } else {
        std::weak_ptr<WsPeer> weak = weak_from_this();
        conn_->set_on_write_complete(
            [weak](const std::shared_ptr<TcpConnection>& c) {
              if (auto s = weak.lock()) {
                s->cancel_timers();
              }
              c->close();
            });
        if (close_drain_timer_id_ == 0) {
          close_drain_timer_id_ = reactor_.add_timer(1000, [weak]() {
            if (auto s = weak.lock()) {
              s->close_drain_timer_id_ = 0;
              if (s->conn_) {
                s->conn_->close();
              }
            }
          });
        }
      }
    }
  }
}

void WsPeer::on_tcp_close(int, std::string_view reason) {
  if (has_rx_close_) {
    finish_close(rx_close_code_, rx_close_reason_);
  } else if (close_initiated_) {
    finish_close(local_close_code_, local_close_reason_);
  } else {
    finish_close(1006, reason.empty() ? "Abnormal Closure" : reason);
  }
}

void WsPeer::flush_outbound() {
  if (ctx_ == nullptr || !conn_ || !conn_->is_open()) {
    return;
  }
  if (wslay_event_want_write(ctx_) == 0) {
    return;
  }
  staging_tx_buf_.clear();
  const int rc = wslay_event_send(ctx_);
  if (staging_tx_buf_.readable() > 0) {
    conn_->send(staging_tx_buf_.readable_span());
    staging_tx_buf_.clear();
  }
  if (rc != 0 && conn_->is_open()) {
    conn_->close();
  }
}

void WsPeer::schedule_ping_timer() {
  if (config_.ping_interval_ms <= 0 || !open_ || close_initiated_) {
    return;
  }
  std::weak_ptr<WsPeer> weak = weak_from_this();
  ping_timer_id_ = reactor_.add_timer(config_.ping_interval_ms, [weak]() {
    auto self = weak.lock();
    if (!self || !self->open_ || self->close_initiated_) {
      return;
    }
    self->ping_timer_id_ = 0;
    self->send_ping("abex-ping");
    self->schedule_ping_timer();
  });
}

void WsPeer::schedule_idle_timer() {
  if (config_.idle_timeout_ms <= 0 || !open_ || close_initiated_) {
    return;
  }
  const std::int64_t now_ns = abex::monotonic_ns();
  const std::int64_t timeout_ns = config_.idle_timeout_ms * 1'000'000LL;
  const std::int64_t elapsed_ns = now_ns - last_rx_ns_;
  if (elapsed_ns >= timeout_ns) {
    close(1001, "idle timeout");
    return;
  }
  const std::int64_t rem_ms =
      std::max<std::int64_t>(1, (timeout_ns - elapsed_ns + 999'999LL) / 1'000'000LL);
  std::weak_ptr<WsPeer> weak = weak_from_this();
  idle_timer_id_ = reactor_.add_timer(rem_ms, [weak]() {
    auto self = weak.lock();
    if (!self || !self->open_ || self->close_initiated_) {
      return;
    }
    self->idle_timer_id_ = 0;
    self->schedule_idle_timer();
  });
}

void WsPeer::cancel_timers() {
  if (ping_timer_id_ != 0) {
    reactor_.cancel_timer(ping_timer_id_);
    ping_timer_id_ = 0;
  }
  if (idle_timer_id_ != 0) {
    reactor_.cancel_timer(idle_timer_id_);
    idle_timer_id_ = 0;
  }
  if (close_drain_timer_id_ != 0) {
    reactor_.cancel_timer(close_drain_timer_id_);
    close_drain_timer_id_ = 0;
  }
}

void WsPeer::finish_close(std::uint16_t code, std::string_view reason) {
  open_ = false;
  cancel_timers();
  if (close_notified_) {
    return;
  }
  close_notified_ = true;
  if (on_close_) {
    auto cb = std::move(on_close_);
    cb(code, reason);
  }
}

ssize_t WsPeer::cb_recv(wslay_event_context_ptr ctx, uint8_t* buf, size_t len,
                        int, void* user_data) {
  auto* self = static_cast<WsPeer*>(user_data);
  if (self->active_rx_buf_ == nullptr || self->active_rx_buf_->readable() == 0) {
    wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
    return -1;
  }
  const std::size_t avail = self->active_rx_buf_->readable();
  const std::size_t to_copy = std::min(len, avail);
  std::memcpy(buf, self->active_rx_buf_->read_ptr(), to_copy);
  self->active_rx_buf_->consume(to_copy);
  return static_cast<ssize_t>(to_copy);
}

ssize_t WsPeer::cb_send(wslay_event_context_ptr, const uint8_t* data,
                        size_t len, int, void* user_data) {
  auto* self = static_cast<WsPeer*>(user_data);
  self->staging_tx_buf_.append(
      std::span<const std::byte>(reinterpret_cast<const std::byte*>(data), len));
  return static_cast<ssize_t>(len);
}

int WsPeer::cb_genmask(wslay_event_context_ptr, uint8_t* buf, size_t len,
                       void*) {
  return RAND_bytes(buf, static_cast<int>(len)) == 1 ? 0 : -1;
}

void WsPeer::cb_on_frame_recv_start(
    wslay_event_context_ptr ctx,
    const struct wslay_event_on_frame_recv_start_arg* arg, void* user_data) {
  auto* self = static_cast<WsPeer*>(user_data);
  if (arg->opcode == WSLAY_CONNECTION_CLOSE) {
    self->in_rx_close_frame_ = true;
    self->rx_close_buf_.clear();
    return;
  }
  if (!self->assembler_.on_frame_start(arg->opcode, arg->payload_length)) {
    self->overflow_triggered_ = true;
    wslay_event_queue_close(ctx, WSLAY_CODE_MESSAGE_TOO_BIG, nullptr, 0);
    wslay_event_shutdown_read(ctx);
  }
}

void WsPeer::cb_on_frame_recv_chunk(
    wslay_event_context_ptr ctx,
    const struct wslay_event_on_frame_recv_chunk_arg* arg, void* user_data) {
  auto* self = static_cast<WsPeer*>(user_data);
  if (self->in_rx_close_frame_) {
    const std::size_t rem =
        self->rx_close_buf_.size() < 125u ? 125u - self->rx_close_buf_.size() : 0u;
    const std::size_t take = std::min(arg->data_length, rem);
    if (take > 0) {
      self->rx_close_buf_.append(reinterpret_cast<const char*>(arg->data),
                                 take);
    }
    return;
  }
  if (!self->overflow_triggered_ &&
      !self->assembler_.on_frame_chunk(arg->data, arg->data_length)) {
    self->overflow_triggered_ = true;
    wslay_event_queue_close(ctx, WSLAY_CODE_MESSAGE_TOO_BIG, nullptr, 0);
    wslay_event_shutdown_read(ctx);
  }
}

void WsPeer::cb_on_frame_recv_end(wslay_event_context_ptr, void* user_data) {
  auto* self = static_cast<WsPeer*>(user_data);
  if (self->in_rx_close_frame_) {
    self->in_rx_close_frame_ = false;
    self->has_rx_close_ = true;
    if (self->rx_close_buf_.size() >= 2) {
      std::uint16_t raw_code = 0;
      std::memcpy(&raw_code, self->rx_close_buf_.data(), 2);
      self->rx_close_code_ = ntohs(raw_code);
      self->rx_close_reason_ = self->rx_close_buf_.substr(2);
    } else {
      self->rx_close_code_ = 1005;
      self->rx_close_reason_.clear();
    }
    return;
  }
  self->assembler_.on_frame_end();
}

void WsPeer::cb_on_msg_recv(wslay_event_context_ptr,
                            const struct wslay_event_on_msg_recv_arg* arg,
                            void* user_data) {
  auto* self = static_cast<WsPeer*>(user_data);
  if (arg->opcode == WSLAY_TEXT_FRAME || arg->opcode == WSLAY_BINARY_FRAME) {
    if (!self->overflow_triggered_ && self->on_message_) {
      self->on_message_(self->assembler_.message_opcode(),
                        self->assembler_.payload());
    }
    self->assembler_.finish_message();
  } else if (arg->opcode == WSLAY_PONG) {
    if (self->on_pong_) {
      const std::string_view sv(
          reinterpret_cast<const char*>(arg->msg), arg->msg_length);
      self->on_pong_(sv);
    }
  } else if (arg->opcode == WSLAY_CONNECTION_CLOSE) {
    if (!self->close_initiated_) {
      self->close_initiated_ = true;
      if (self->has_rx_close_) {
        self->local_close_code_ = self->rx_close_code_;
        self->local_close_reason_ = self->rx_close_reason_;
      } else {
        self->local_close_code_ =
            arg->status_code == 0 ? 1005 : arg->status_code;
        if (arg->msg_length > 2) {
          self->local_close_reason_.assign(
              reinterpret_cast<const char*>(arg->msg + 2),
              arg->msg_length - 2);
        }
      }
    }
  }
}

}  // namespace abex::net
