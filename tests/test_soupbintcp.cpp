#include <gtest/gtest.h>

#include "common/protocol/codec_registry.h"
#include "common/protocol/soupbintcp.h"

#include <glaze/glaze.hpp>

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

using abex::protocol::CodecRegistry;
using abex::protocol::DecodedFrame;
using abex::protocol::DecodeStatus;
using abex::protocol::encode_frame;
using abex::protocol::FrameDecoder;
using abex::protocol::IProtocolCodec;
using abex::protocol::LoginAccept;
using abex::protocol::LoginReject;
using abex::protocol::LoginRequest;
using abex::protocol::PacketType;
using abex::protocol::WireEnvelope;

TEST(SoupBinTcpTest, Exact5ByteHeaderAndEmptyHeartbeats) {
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::ClientHeartbeat, "", wire);
  ASSERT_EQ(wire.size(), 5u);
  EXPECT_EQ(wire[0], 0x00);
  EXPECT_EQ(wire[1], 0x00);
  EXPECT_EQ(wire[2], 0x00);
  EXPECT_EQ(wire[3], 0x01);
  EXPECT_EQ(wire[4], static_cast<std::uint8_t>('R'));

  wire.clear();
  encode_frame(PacketType::ServerHeartbeat, "", wire);
  ASSERT_EQ(wire.size(), 5u);
  EXPECT_EQ(wire[0], 0x00);
  EXPECT_EQ(wire[1], 0x00);
  EXPECT_EQ(wire[2], 0x00);
  EXPECT_EQ(wire[3], 0x01);
  EXPECT_EQ(wire[4], static_cast<std::uint8_t>('H'));

  wire.clear();
  encode_frame(PacketType::SequencedData, "hello", wire);
  ASSERT_EQ(wire.size(), 10u);
  EXPECT_EQ(wire[0], 0x00);
  EXPECT_EQ(wire[1], 0x00);
  EXPECT_EQ(wire[2], 0x00);
  EXPECT_EQ(wire[3], 0x06);  // 1 + 5
  EXPECT_EQ(wire[4], static_cast<std::uint8_t>('S'));
  EXPECT_EQ(std::string(wire.begin() + 5, wire.end()), "hello");
}

TEST(SoupBinTcpTest, LargePayloadAbove64KiB) {
  const std::string big_payload(70000, 'Z');
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::UnsequencedData, big_payload, wire);
  ASSERT_EQ(wire.size(), 5u + big_payload.size());
  // 70001 = 0x00011171
  EXPECT_EQ(wire[0], 0x00);
  EXPECT_EQ(wire[1], 0x01);
  EXPECT_EQ(wire[2], 0x11);
  EXPECT_EQ(wire[3], 0x71);
  EXPECT_EQ(wire[4], static_cast<std::uint8_t>('U'));

  FrameDecoder decoder;
  decoder.feed(wire);
  DecodedFrame frame;
  ASSERT_EQ(decoder.next_frame(frame), DecodeStatus::Ok);
  EXPECT_EQ(frame.type, PacketType::UnsequencedData);
  EXPECT_EQ(frame.payload, big_payload);
}

TEST(SoupBinTcpTest, StreamingOneByteTrickleFeedWithBinaryPayload) {
  const std::string payload = std::string("abc\0def", 7);
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::SequencedData, payload, wire);

  FrameDecoder decoder;
  DecodedFrame frame;
  for (std::size_t i = 0; i + 1 < wire.size(); ++i) {
    decoder.feed(std::span<const std::uint8_t>(&wire[i], 1));
    EXPECT_EQ(decoder.next_frame(frame), DecodeStatus::NeedMoreData);
  }
  decoder.feed(std::span<const std::uint8_t>(&wire.back(), 1));
  ASSERT_EQ(decoder.next_frame(frame), DecodeStatus::Ok);
  EXPECT_EQ(frame.type, PacketType::SequencedData);
  EXPECT_EQ(frame.payload, payload);
  EXPECT_EQ(decoder.buffered_bytes(), 0u);
  EXPECT_EQ(decoder.next_frame(frame), DecodeStatus::NeedMoreData);
}

TEST(SoupBinTcpTest, CoalescedThreeFramesInSingleChunk) {
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::LoginReq, R"({"proto_ver":1})", wire);
  encode_frame(PacketType::ClientHeartbeat, "", wire);
  encode_frame(PacketType::LogoutReq, "bye", wire);

  FrameDecoder decoder;
  decoder.feed(wire);

  DecodedFrame f1, f2, f3, f4;
  ASSERT_EQ(decoder.next_frame(f1), DecodeStatus::Ok);
  EXPECT_EQ(f1.type, PacketType::LoginReq);
  EXPECT_EQ(f1.payload, R"({"proto_ver":1})");

  ASSERT_EQ(decoder.next_frame(f2), DecodeStatus::Ok);
  EXPECT_EQ(f2.type, PacketType::ClientHeartbeat);
  EXPECT_TRUE(f2.payload.empty());

  ASSERT_EQ(decoder.next_frame(f3), DecodeStatus::Ok);
  EXPECT_EQ(f3.type, PacketType::LogoutReq);
  EXPECT_EQ(f3.payload, "bye");

  EXPECT_EQ(decoder.next_frame(f4), DecodeStatus::NeedMoreData);
  EXPECT_EQ(decoder.buffered_bytes(), 0u);
}

TEST(SoupBinTcpTest, RejectsZeroPacketLength) {
  const std::vector<std::uint8_t> bad{0x00, 0x00, 0x00, 0x00, 'S'};
  FrameDecoder decoder;
  decoder.feed(bad);

  DecodedFrame out;
  EXPECT_EQ(decoder.next_frame(out), DecodeStatus::ProtocolError);
  EXPECT_TRUE(decoder.has_error());
  EXPECT_FALSE(decoder.error_message().empty());
  // Sticky fault until reset.
  EXPECT_EQ(decoder.next_frame(out), DecodeStatus::ProtocolError);

  decoder.reset();
  EXPECT_FALSE(decoder.has_error());
  EXPECT_EQ(decoder.buffered_bytes(), 0u);
}

TEST(SoupBinTcpTest, RejectsUnknownPacketType) {
  const std::vector<std::uint8_t> bad{0x00, 0x00, 0x00, 0x02, 'X', 'a'};
  FrameDecoder decoder;
  decoder.feed(bad);

  DecodedFrame out;
  EXPECT_EQ(decoder.next_frame(out), DecodeStatus::ProtocolError);
  EXPECT_TRUE(decoder.has_error());
}

TEST(SoupBinTcpTest, RejectsOversizedFrameImmediatelyFromHeader) {
  FrameDecoder decoder(/*max_payload_bytes=*/64);

  // Exact boundary (64B payload => packet_length = 65) succeeds.
  std::vector<std::uint8_t> ok_wire;
  encode_frame(PacketType::UnsequencedData, std::string(64, 'A'), ok_wire);
  decoder.feed(ok_wire);
  DecodedFrame ok_frame;
  ASSERT_EQ(decoder.next_frame(ok_frame), DecodeStatus::Ok);
  EXPECT_EQ(ok_frame.payload.size(), 64u);

  // Header claiming 65B payload (packet_length = 66) must fail immediately
  // without waiting for payload bytes.
  const std::vector<std::uint8_t> oversized_hdr{0x00, 0x00, 0x00, 66, 'S'};
  decoder.feed(oversized_hdr);
  DecodedFrame bad_frame;
  EXPECT_EQ(decoder.next_frame(bad_frame), DecodeStatus::ProtocolError);
  EXPECT_TRUE(decoder.has_error());
}

TEST(SoupBinTcpTest, HandshakeStructsGlazeRoundTrip) {
  const LoginRequest req{
      .proto_ver = 1,
      .venue = "binance",
      .instance_id = "oe-binance-01",
      .next_expected_seq = 42,
      .reason = "",
  };
  std::string json;
  ASSERT_FALSE(glz::write_json(req, json));
  LoginRequest parsed_req{};
  ASSERT_FALSE(glz::read_json(parsed_req, json));
  EXPECT_EQ(parsed_req.proto_ver, req.proto_ver);
  EXPECT_EQ(parsed_req.venue, req.venue);
  EXPECT_EQ(parsed_req.instance_id, req.instance_id);
  EXPECT_EQ(parsed_req.next_expected_seq, req.next_expected_seq);

  const LoginAccept acc{
      .proto_ver = 1,
      .venue = "deribit",
      .instance_id = "oe-deribit-01",
      .next_expected_seq = 100,
      .reason = "",
  };
  json.clear();
  ASSERT_FALSE(glz::write_json(acc, json));
  LoginAccept parsed_acc{};
  ASSERT_FALSE(glz::read_json(parsed_acc, json));
  EXPECT_EQ(parsed_acc.venue, acc.venue);
  EXPECT_EQ(parsed_acc.next_expected_seq, acc.next_expected_seq);

  const LoginReject rej{
      .proto_ver = 2,
      .venue = "binance",
      .instance_id = "oe-binance-02",
      .next_expected_seq = 0,
      .reason = "unsupported proto_ver",
  };
  json.clear();
  ASSERT_FALSE(glz::write_json(rej, json));
  LoginReject parsed_rej{};
  ASSERT_FALSE(glz::read_json(parsed_rej, json));
  EXPECT_EQ(parsed_rej.proto_ver, 2);
  EXPECT_EQ(parsed_rej.reason, "unsupported proto_ver");
}

TEST(SoupBinTcpTest, CodecRegistryV1RoundTripAndUnknownVersion) {
  CodecRegistry registry;
  registry.register_default_codecs();

  EXPECT_EQ(registry.get(0), nullptr);
  EXPECT_EQ(registry.get(2), nullptr);
  EXPECT_EQ(registry.get(99), nullptr);

  const IProtocolCodec* codec = registry.get(1);
  ASSERT_NE(codec, nullptr);
  EXPECT_EQ(codec->proto_version(), 1);

  const WireEnvelope original{
      .msg_kind = "OrderNew",
      .req_id = "req-1001",
      .payload_json = R"({"symbol":"BTCUSDT","qty":"0.01"})",
  };
  std::string encoded;
  std::string err;
  ASSERT_TRUE(codec->encode_envelope(original, encoded, &err)) << err;

  // Also pass through SoupBinTCP SequencedData frame.
  std::vector<std::uint8_t> wire;
  encode_frame(PacketType::SequencedData, encoded, wire);
  FrameDecoder decoder;
  decoder.feed(wire);
  DecodedFrame frame;
  ASSERT_EQ(decoder.next_frame(frame), DecodeStatus::Ok);
  EXPECT_EQ(frame.type, PacketType::SequencedData);

  WireEnvelope decoded{};
  ASSERT_TRUE(codec->decode_envelope(frame.payload, decoded, &err)) << err;
  EXPECT_EQ(decoded.msg_kind, original.msg_kind);
  EXPECT_EQ(decoded.req_id, original.req_id);
  EXPECT_EQ(decoded.payload_json, original.payload_json);

  // Malformed JSON must fail cleanly.
  WireEnvelope bad_out{};
  err.clear();
  EXPECT_FALSE(codec->decode_envelope("{not-valid-json", bad_out, &err));
  EXPECT_FALSE(err.empty());

  // Custom codec version registration.
  struct DummyCodecV2 final : IProtocolCodec {
    std::uint16_t proto_version() const noexcept override { return 2; }
    bool encode_envelope(const WireEnvelope&, std::string& out, std::string*) const override {
      out = "v2";
      return true;
    }
    bool decode_envelope(std::string_view, WireEnvelope& out, std::string*) const override {
      out.msg_kind = "v2";
      return true;
    }
  };
  registry.register_codec(std::make_unique<DummyCodecV2>());
  ASSERT_NE(registry.get(2), nullptr);
  EXPECT_EQ(registry.get(2)->proto_version(), 2);
}

}  // namespace
