#include <gtest/gtest.h>

#include "common/logging/log.h"
#include "common/logging/log_consumer.h"
#include "common/logging/log_layout.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/protocol/codec_registry.h"
#include "common/protocol/soupbintcp.h"
#include "net/net_runtime.h"
#include "net/tcp_client.h"
#include "order_entry/common/oe_server.h"

#include <glaze/glaze.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <latch>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace abex::oe::test {

// Custom protocol codec v2 declared in named namespace for testing multi-version
// CodecRegistry negotiation.
class PrefixCodecV2 final : public abex::protocol::IProtocolCodec {
 public:
  std::uint16_t proto_version() const noexcept override { return 2; }

  bool encode_envelope(const abex::protocol::WireEnvelope& env,
                       std::string& out,
                       std::string* err = nullptr) const override {
    (void)err;
    out = env.msg_kind + "|" + env.req_id + "|" + env.payload_json;
    return true;
  }

  bool decode_envelope(std::string_view bytes,
                       abex::protocol::WireEnvelope& out,
                       std::string* err = nullptr) const override {
    const auto p1 = bytes.find('|');
    if (p1 == std::string_view::npos) {
      if (err != nullptr) *err = "missing first delimiter";
      return false;
    }
    const auto p2 = bytes.find('|', p1 + 1);
    if (p2 == std::string_view::npos) {
      if (err != nullptr) *err = "missing second delimiter";
      return false;
    }
    out.msg_kind = std::string(bytes.substr(0, p1));
    out.req_id = std::string(bytes.substr(p1 + 1, p2 - p1 - 1));
    out.payload_json = std::string(bytes.substr(p2 + 1));
    return true;
  }
};

}  // namespace abex::oe::test

namespace {

using namespace std::chrono_literals;
using abex::Decimal;
using abex::ErrorCode;
using abex::NormalizedEvent;
using abex::OrderStatus;
using abex::SendOrderCmd;
using abex::Side;
using abex::TradeEvent;
using abex::Venue;
using abex::VenueHealthSnapshot;
using abex::oe::OeErrorAck;
using abex::oe::OeServer;
using abex::oe::OeServerConfig;
using abex::oe::OeSession;
using abex::protocol::CodecRegistry;
using abex::protocol::DecodedFrame;
using abex::protocol::DecodeStatus;
using abex::protocol::encode_frame;
using abex::protocol::FrameDecoder;
using abex::protocol::LoginAccept;
using abex::protocol::LoginReject;
using abex::protocol::LoginRequest;
using abex::protocol::PacketType;
using abex::protocol::WireEnvelope;

struct SessionTestHarness {
  CodecRegistry codecs;
  std::vector<std::uint8_t> tx_bytes;
  FrameDecoder tx_decoder;
  bool closed{false};
  std::string close_reason;
  std::vector<LoginRequest> auth_events;
  std::vector<WireEnvelope> commands;

  std::unique_ptr<OeSession> session;

  explicit SessionTestHarness(std::optional<Venue> expected_venue = Venue::BINANCE,
                              bool reply_hb = true,
                              abex::logging::ShmLogProducer* shm_log = nullptr) {
    codecs.register_default_codecs();
    OeSession::Hooks hooks;
    hooks.send_bytes = [this](std::span<const std::byte> bytes) {
      const auto* u8 = reinterpret_cast<const std::uint8_t*>(bytes.data());
      tx_bytes.insert(tx_bytes.end(), u8, u8 + bytes.size());
      tx_decoder.feed(std::span<const std::uint8_t>(u8, bytes.size()));
    };
    hooks.close = [this](std::string_view reason) {
      closed = true;
      close_reason = std::string(reason);
    };
    hooks.on_authenticated = [this](std::uint64_t, const LoginRequest& req) {
      auth_events.push_back(req);
    };
    hooks.on_command = [this](std::uint64_t, const WireEnvelope& env) {
      commands.push_back(env);
    };
    hooks.shm_log = shm_log;

    session = std::make_unique<OeSession>(
        1, codecs, expected_venue, "oe-test-1",
        abex::protocol::kDefaultMaxPayloadBytes, reply_hb, 1000,
        std::move(hooks));
  }

  std::vector<DecodedFrame> drain_tx() {
    std::vector<DecodedFrame> out;
    DecodedFrame f;
    while (tx_decoder.next_frame(f) == DecodeStatus::Ok) {
      out.push_back(f);
    }
    return out;
  }
};

std::string to_json(const auto& obj) {
  std::string s;
  const auto ec = glz::write_json(obj, s);
  EXPECT_FALSE(bool(ec));
  return s;
}

template <typename Pred>
bool wait_until(Pred&& pred, std::chrono::milliseconds timeout = 3000ms) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) {
      return true;
    }
    std::this_thread::sleep_for(5ms);
  }
  return pred();
}

// =============================================================================
// Socket-Free OeSession Protocol & Framing Tests
// =============================================================================

TEST(OeSessionTest, LoginAcceptNegotiatesCodecAndSequence) {
  SessionTestHarness h;
  LoginRequest req{
      .proto_ver = 1,
      .venue = "BINANCE",
      .instance_id = "gw-primary",
      .next_expected_seq = 7,
  };
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::LoginReq, to_json(req), wire);

  h.session->on_bytes(wire, 1050);

  EXPECT_FALSE(h.closed);
  EXPECT_TRUE(h.session->is_authenticated());
  EXPECT_EQ(h.session->proto_ver(), 1u);
  EXPECT_NE(h.session->codec(), nullptr);
  EXPECT_EQ(h.session->next_outbound_seq(), 7u);
  EXPECT_EQ(h.session->remote_venue(), "BINANCE");
  EXPECT_EQ(h.session->remote_instance_id(), "gw-primary");
  ASSERT_EQ(h.auth_events.size(), 1u);
  EXPECT_EQ(h.auth_events[0].instance_id, "gw-primary");

  const auto frames = h.drain_tx();
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].type, PacketType::LoginAccept);

  LoginAccept acc;
  ASSERT_FALSE(bool(glz::read_json(acc, frames[0].payload)));
  EXPECT_EQ(acc.proto_ver, 1u);
  EXPECT_EQ(acc.venue, "BINANCE");
  EXPECT_EQ(acc.instance_id, "oe-test-1");
  EXPECT_EQ(acc.next_expected_seq, 7u);
}

TEST(OeSessionTest, RejectsUnsupportedProtoVerAndVenueMismatchAndBadJson) {
  // 1. Unsupported proto_ver
  {
    SessionTestHarness h;
    LoginRequest req{.proto_ver = 99, .venue = "BINANCE", .instance_id = "gw"};
    std::vector<std::uint8_t> wire;
    encode_frame(PacketType::LoginReq, to_json(req), wire);
    h.session->on_bytes(wire, 1100);

    EXPECT_TRUE(h.closed);
    EXPECT_FALSE(h.session->is_authenticated());
    const auto frames = h.drain_tx();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, PacketType::LoginReject);
    LoginReject rej;
    ASSERT_FALSE(bool(glz::read_json(rej, frames[0].payload)));
    EXPECT_FALSE(rej.reason.empty());
  }

  // 2. Venue mismatch
  {
    SessionTestHarness h(Venue::DERIBIT);
    LoginRequest req{.proto_ver = 1, .venue = "BINANCE", .instance_id = "gw"};
    std::vector<std::uint8_t> wire;
    encode_frame(PacketType::LoginReq, to_json(req), wire);
    h.session->on_bytes(wire, 1100);

    EXPECT_TRUE(h.closed);
    const auto frames = h.drain_tx();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, PacketType::LoginReject);
  }

  // 3. Malformed login JSON
  {
    SessionTestHarness h;
    std::vector<std::uint8_t> wire;
    encode_frame(PacketType::LoginReq, "{bad_json", wire);
    h.session->on_bytes(wire, 1100);

    EXPECT_TRUE(h.closed);
    const auto frames = h.drain_tx();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, PacketType::LoginReject);
  }
}

TEST(OeSessionTest, UnauthenticatedDataFrameClosesSession) {
  SessionTestHarness h;
  WireEnvelope env{
      .msg_kind = std::string(abex::oe::msg_kind::kSendOrder),
      .req_id = "req-1",
      .payload_json = "{}",
  };
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::UnsequencedData, to_json(env), wire);

  h.session->on_bytes(wire, 1100);

  EXPECT_TRUE(h.closed);
  EXPECT_FALSE(h.session->is_authenticated());
  EXPECT_TRUE(h.commands.empty());
}

TEST(OeSessionTest, TrickleAndCoalescedFramesDispatchCommandsInOrder) {
  SessionTestHarness h;
  LoginRequest req{.proto_ver = 1, .venue = "BINANCE", .instance_id = "gw-1"};

  SendOrderCmd cmd1{
      .client_order_id = "cid-1",
      .venue = Venue::BINANCE,
      .symbol = "BTCUSDT",
      .side = Side::BUY,
      .quantity = *Decimal::parse("0.01"),
  };
  WireEnvelope env1{
      .msg_kind = std::string(abex::oe::msg_kind::kSendOrder),
      .req_id = "r-1",
      .payload_json = to_json(cmd1),
  };
  WireEnvelope env2{
      .msg_kind = std::string(abex::oe::msg_kind::kCancelOrder),
      .req_id = "r-2",
      .payload_json = R"({"client_order_id":"cid-1"})",
  };

  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::LoginReq, to_json(req), wire);
  encode_frame(PacketType::UnsequencedData, to_json(env1), wire);
  encode_frame(PacketType::SequencedData, to_json(env2), wire);

  // Feed 1 byte at a time across frame boundaries.
  for (std::size_t i = 0; i < wire.size(); ++i) {
    h.session->on_bytes(std::span<const std::uint8_t>(&wire[i], 1),
                        1100 + static_cast<std::int64_t>(i));
  }

  EXPECT_FALSE(h.closed);
  EXPECT_TRUE(h.session->is_authenticated());
  ASSERT_EQ(h.commands.size(), 2u);
  EXPECT_EQ(h.commands[0].msg_kind, abex::oe::msg_kind::kSendOrder);
  EXPECT_EQ(h.commands[0].req_id, "r-1");
  EXPECT_EQ(h.commands[1].msg_kind, abex::oe::msg_kind::kCancelOrder);
  EXPECT_EQ(h.commands[1].req_id, "r-2");

  SendOrderCmd decoded_cmd1;
  ASSERT_FALSE(bool(glz::read_json(decoded_cmd1, h.commands[0].payload_json)));
  EXPECT_EQ(decoded_cmd1.client_order_id, "cid-1");
  EXPECT_EQ(decoded_cmd1.symbol, "BTCUSDT");
}

TEST(OeSessionTest, HeartbeatReplyPeriodicServerHeartbeatAndTimeoutEviction) {
  SessionTestHarness h;
  LoginRequest req{.proto_ver = 1, .venue = "BINANCE", .instance_id = "gw-1"};
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::LoginReq, to_json(req), wire);
  h.session->on_bytes(wire, 1000);
  (void)h.drain_tx();  // discard LoginAccept

  // Client heartbeat refreshes last_rx_ms and triggers immediate 'H'.
  wire.clear();
  encode_frame(PacketType::ClientHeartbeat, "", wire);
  h.session->on_bytes(wire, 1500);
  EXPECT_EQ(h.session->last_rx_ms(), 1500);
  {
    const auto frames = h.drain_tx();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, PacketType::ServerHeartbeat);
    EXPECT_TRUE(frames[0].payload.empty());
  }

  // Periodic timer at 2500ms (1000ms after last TX) emits 'H' without closing.
  EXPECT_TRUE(h.session->on_timer_tick(2500, 1000, 3000));
  EXPECT_FALSE(h.closed);
  {
    const auto frames = h.drain_tx();
    ASSERT_EQ(frames.size(), 1u);
    EXPECT_EQ(frames[0].type, PacketType::ServerHeartbeat);
  }

  // At 4500ms (3000ms since last_rx_ms=1500), session is evicted on timeout.
  EXPECT_FALSE(h.session->on_timer_tick(4500, 1000, 3000));
  EXPECT_TRUE(h.closed);
  EXPECT_FALSE(h.close_reason.empty());
}

TEST(OeSessionTest, LogoutReqEmitsEndOfSessionAndCloses) {
  SessionTestHarness h;
  LoginRequest req{.proto_ver = 1, .venue = "BINANCE", .instance_id = "gw-1"};
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::LoginReq, to_json(req), wire);
  encode_frame(PacketType::LogoutReq, "", wire);
  h.session->on_bytes(wire, 1000);

  EXPECT_TRUE(h.closed);
  const auto frames = h.drain_tx();
  ASSERT_EQ(frames.size(), 2u);
  EXPECT_EQ(frames[0].type, PacketType::LoginAccept);
  EXPECT_EQ(frames[1].type, PacketType::EndOfSession);
}

TEST(OeSessionTest, OutboundSequencedAndTypedPayloadsRoundTrip) {
  SessionTestHarness h;
  // Unauthenticated outbound send fails cleanly.
  EXPECT_FALSE(h.session->send_sequenced("normalized_event", "r0", "{}", 1000));

  LoginRequest req{.proto_ver = 1, .venue = "BINANCE", .instance_id = "gw-1"};
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::LoginReq, to_json(req), wire);
  h.session->on_bytes(wire, 1000);
  (void)h.drain_tx();

  NormalizedEvent ev;
  ev.exec_key = 42;
  ev.venue = Venue::BINANCE;
  ev.symbol = "BTCUSDT";
  ev.client_order_id = "cid-99";
  ev.status = OrderStatus::LIVE;
  ev.price = *Decimal::parse("60000");
  ev.quantity = *Decimal::parse("0.1");

  EXPECT_TRUE(h.session->send_sequenced(
      abex::oe::msg_kind::kNormalizedEvent, "req-ev", to_json(ev), 1010));
  EXPECT_EQ(h.session->next_outbound_seq(), 2u);

  OeErrorAck ack{
      .req_id = "req-err",
      .client_order_id = "cid-100",
      .venue = Venue::BINANCE,
      .code = ErrorCode::RATE_LIMIT_EXCEEDED,
      .message = "local rate limit",
      .retry_after_ms = 500,
  };
  EXPECT_TRUE(h.session->send_sequenced(
      abex::oe::msg_kind::kErrorAck, "req-err", to_json(ack), 1020));
  EXPECT_EQ(h.session->next_outbound_seq(), 3u);

  const auto frames = h.drain_tx();
  ASSERT_EQ(frames.size(), 2u);
  EXPECT_EQ(frames[0].type, PacketType::SequencedData);
  EXPECT_EQ(frames[1].type, PacketType::SequencedData);

  WireEnvelope env0;
  ASSERT_TRUE(h.codecs.get(1)->decode_envelope(frames[0].payload, env0));
  EXPECT_EQ(env0.msg_kind, abex::oe::msg_kind::kNormalizedEvent);
  NormalizedEvent decoded_ev;
  ASSERT_FALSE(bool(glz::read_json(decoded_ev, env0.payload_json)));
  EXPECT_EQ(decoded_ev.exec_key, 42u);
  EXPECT_EQ(decoded_ev.status, OrderStatus::LIVE);

  WireEnvelope env1;
  ASSERT_TRUE(h.codecs.get(1)->decode_envelope(frames[1].payload, env1));
  EXPECT_EQ(env1.msg_kind, abex::oe::msg_kind::kErrorAck);
  OeErrorAck decoded_ack;
  ASSERT_FALSE(bool(glz::read_json(decoded_ack, env1.payload_json)));
  EXPECT_EQ(decoded_ack.code, ErrorCode::RATE_LIMIT_EXCEEDED);
  EXPECT_EQ(decoded_ack.retry_after_ms, 500);
}

TEST(OeSessionTest, CustomCodecNegotiationAndShmAuditHook) {
  constexpr std::size_t kRingCap = 16u * 1024u;
  const std::size_t shm_bytes = abex::logging::total_shm_bytes(1, kRingCap);
  struct alignas(64) AlignedBlock {
    std::byte bytes[64];
  };
  std::vector<AlignedBlock> shm_blocks((shm_bytes + 63u) / 64u);
  std::span<std::byte> shm_buf(reinterpret_cast<std::byte*>(shm_blocks.data()), shm_bytes);
  abex::logging::ShmLogProducer producer;
  std::string err;
  ASSERT_TRUE(producer.init_memory(shm_buf, 1, kRingCap, {}, &err)) << err;

  SessionTestHarness h(Venue::DERIBIT, true, &producer);
  h.codecs.register_codec(std::make_unique<abex::oe::test::PrefixCodecV2>());

  LoginRequest req{.proto_ver = 2, .venue = "DERIBIT", .instance_id = "gw-v2"};
  WireEnvelope env{
      .msg_kind = "send_order",
      .req_id = "r-v2",
      .payload_json = R"({"k":"v"})",
  };
  std::string encoded_v2;
  ASSERT_TRUE(h.codecs.get(2)->encode_envelope(env, encoded_v2));

  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::LoginReq, to_json(req), wire);
  encode_frame(PacketType::UnsequencedData, encoded_v2, wire);
  h.session->on_bytes(wire, 2000);

  EXPECT_TRUE(h.session->is_authenticated());
  EXPECT_EQ(h.session->proto_ver(), 2u);
  ASSERT_EQ(h.commands.size(), 1u);
  EXPECT_EQ(h.commands[0].req_id, "r-v2");
  EXPECT_EQ(producer.dropped(0), 0u);

  abex::logging::ShmLogConsumer consumer;
  ASSERT_TRUE(consumer.attach_memory(shm_buf, &err)) << err;
  const std::size_t records = consumer.poll_batch(
      [&](const abex::logging::LogRecordView&) {});
  EXPECT_GE(records, 1u);
}

// =============================================================================
// Full Loopback TCP Integration Tests (Requires localhost bind/connect)
// =============================================================================

TEST(OeServerLoopbackTest, FullHandshakeCommandAndBroadcastOverTcp) {
  abex::net::NetRuntime runtime;
  runtime.start();

  OeServerConfig cfg;
  cfg.bind_host = "127.0.0.1";
  cfg.port = 0;
  cfg.expected_venue = Venue::BINANCE;
  cfg.server_instance_id = "oe-binance-1";
  cfg.heartbeat_interval_ms = 500;
  cfg.heartbeat_timeout_ms = 3000;

  std::unique_ptr<OeServer> server;
  std::mutex mu;
  std::vector<WireEnvelope> server_cmds;
  std::uint64_t authed_session_id = 0;
  bool started = false;
  std::string start_err;

  runtime.reactor().post([&]() {
    server = std::make_unique<OeServer>(runtime.reactor(), cfg);
    server->set_on_session_authenticated(
        [&](std::uint64_t sid, const LoginRequest&) {
          std::lock_guard<std::mutex> lk(mu);
          authed_session_id = sid;
        });
    server->set_command_handler(
        [&](std::uint64_t, const WireEnvelope& env) {
          std::lock_guard<std::mutex> lk(mu);
          server_cmds.push_back(env);
        });
    started = server->start(&start_err);
  });

  ASSERT_TRUE(wait_until([&]() {
    return server != nullptr && (started || !start_err.empty());
  }));
  ASSERT_TRUE(started) << start_err;
  const std::uint16_t port = server->port();
  ASSERT_NE(port, 0u);

  abex::net::TcpClientConfig client_cfg;
  client_cfg.host = "127.0.0.1";
  client_cfg.port = port;

  std::unique_ptr<abex::net::TcpClient> client;
  FrameDecoder client_decoder;
  std::vector<DecodedFrame> client_frames;
  bool client_connected = false;
  bool client_disconnected = false;

  runtime.reactor().post([&]() {
    client = std::make_unique<abex::net::TcpClient>(runtime.reactor(), client_cfg);
    client->set_on_connected([&]() {
      std::lock_guard<std::mutex> lk(mu);
      client_connected = true;
    });
    client->set_on_disconnected([&](int, std::string_view) {
      std::lock_guard<std::mutex> lk(mu);
      client_disconnected = true;
    });
    client->set_on_data([&](abex::ByteBuffer& buf) {
      const auto sp = buf.readable_span();
      client_decoder.feed(std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(sp.data()), sp.size()));
      buf.consume(sp.size());
      DecodedFrame f;
      std::lock_guard<std::mutex> lk(mu);
      while (client_decoder.next_frame(f) == DecodeStatus::Ok) {
        client_frames.push_back(f);
      }
    });
    client->connect();
  });

  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lk(mu);
    return client_connected;
  }));

  // Send LoginReq + UnsequencedData command.
  runtime.reactor().post([&]() {
    LoginRequest req{.proto_ver = 1, .venue = "BINANCE", .instance_id = "gw-1"};
    std::vector<std::uint8_t> out;
    encode_frame(PacketType::LoginReq, to_json(req), out);

    SendOrderCmd cmd{
        .client_order_id = "tcp-cid-1",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .side = Side::BUY,
        .quantity = *Decimal::parse("0.25"),
    };
    WireEnvelope env{
        .msg_kind = std::string(abex::oe::msg_kind::kSendOrder),
        .req_id = "tcp-r-1",
        .payload_json = to_json(cmd),
    };
    std::string env_json;
    (void)server->codec_registry().get(1)->encode_envelope(env, env_json);
    encode_frame(PacketType::UnsequencedData, env_json, out);

    client->send(std::string_view(
        reinterpret_cast<const char*>(out.data()), out.size()));
  });

  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lk(mu);
    return authed_session_id != 0 && server_cmds.size() == 1u;
  }));

  // Broadcast NormalizedEvent and VenueHealthSnapshot from server.
  runtime.reactor().post([&]() {
    NormalizedEvent ev;
    ev.exec_key = 777;
    ev.venue = Venue::BINANCE;
    ev.symbol = "BTCUSDT";
    ev.client_order_id = "tcp-cid-1";
    ev.status = OrderStatus::LIVE;
    ev.price = *Decimal::parse("60000");
    ev.quantity = *Decimal::parse("0.25");
    EXPECT_EQ(server->broadcast_event("tcp-r-1", ev), 1u);

    VenueHealthSnapshot health;
    health.venue = Venue::BINANCE;
    health.oe_connected = true;
    health.ready = true;
    health.rate_limit_used_pct = 12;
    EXPECT_TRUE(server->send_health(authed_session_id, "h-1", health));
  });

  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lk(mu);
    int seq_count = 0;
    for (const auto& f : client_frames) {
      if (f.type == PacketType::SequencedData) ++seq_count;
    }
    return seq_count >= 2;
  }));

  // Graceful logout.
  runtime.reactor().post([&]() {
    std::vector<std::uint8_t> out;
    encode_frame(PacketType::LogoutReq, "", out);
    client->send(std::string_view(
        reinterpret_cast<const char*>(out.data()), out.size()));
  });

  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lk(mu);
    return client_disconnected;
  }));

  {
    std::lock_guard<std::mutex> lk(mu);
    ASSERT_GE(client_frames.size(), 4u);
    EXPECT_EQ(client_frames[0].type, PacketType::LoginAccept);

    std::vector<WireEnvelope> envs;
    for (const auto& f : client_frames) {
      if (f.type == PacketType::SequencedData) {
        WireEnvelope env;
        ASSERT_TRUE(server->codec_registry().get(1)->decode_envelope(f.payload, env));
        envs.push_back(std::move(env));
      }
    }
    ASSERT_EQ(envs.size(), 2u);
    EXPECT_EQ(envs[0].msg_kind, abex::oe::msg_kind::kNormalizedEvent);
    EXPECT_EQ(envs[1].msg_kind, abex::oe::msg_kind::kVenueHealth);
    EXPECT_EQ(client_frames.back().type, PacketType::EndOfSession);
  }

  std::latch done(1);
  runtime.reactor().post([&]() {
    client.reset();
    server.reset();
    done.count_down();
  });
  done.wait();
  runtime.stop();
}

TEST(OeServerLoopbackTest, HeartbeatTimeoutDisconnectsSilentClient) {
  abex::net::NetRuntime runtime;
  runtime.start();

  OeServerConfig cfg;
  cfg.bind_host = "127.0.0.1";
  cfg.port = 0;
  cfg.heartbeat_interval_ms = 50;
  cfg.heartbeat_timeout_ms = 180;

  std::unique_ptr<OeServer> server;
  bool started = false;
  bool session_closed = false;
  std::mutex mu;

  runtime.reactor().post([&]() {
    server = std::make_unique<OeServer>(runtime.reactor(), cfg);
    server->set_on_session_closed([&](std::uint64_t, std::string_view) {
      std::lock_guard<std::mutex> lk(mu);
      session_closed = true;
    });
    started = server->start();
  });

  ASSERT_TRUE(wait_until([&]() { return server != nullptr && started; }));

  std::unique_ptr<abex::net::TcpClient> client;
  runtime.reactor().post([&]() {
    abex::net::TcpClientConfig ccfg;
    ccfg.host = "127.0.0.1";
    ccfg.port = server->port();
    client = std::make_unique<abex::net::TcpClient>(runtime.reactor(), ccfg);
    client->connect();
  });

  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lk(mu);
    return session_closed;
  }));

  std::latch done(1);
  runtime.reactor().post([&]() {
    client.reset();
    server.reset();
    done.count_down();
  });
  done.wait();
  runtime.stop();
}

}  // namespace
