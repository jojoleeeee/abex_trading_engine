#include "common/protocol/codec_registry.h"

#include <glaze/glaze.hpp>

namespace abex::protocol {

bool JsonCodecV1::encode_envelope(const WireEnvelope& env,
                                  std::string& out,
                                  std::string* err) const {
  out.clear();
  const auto ec = glz::write_json(env, out);
  if (ec) {
    if (err != nullptr) {
      *err = glz::format_error(ec, out);
    }
    return false;
  }
  return true;
}

bool JsonCodecV1::decode_envelope(std::string_view bytes,
                                  WireEnvelope& out,
                                  std::string* err) const {
  out = WireEnvelope{};
  const auto ec = glz::read_json(out, bytes);
  if (ec) {
    if (err != nullptr) {
      *err = glz::format_error(ec, bytes);
    }
    return false;
  }
  return true;
}

void CodecRegistry::register_default_codecs() {
  register_codec(std::make_unique<JsonCodecV1>());
}

void CodecRegistry::register_codec(std::unique_ptr<IProtocolCodec> codec) {
  if (!codec) {
    return;
  }
  const std::uint16_t ver = codec->proto_version();
  lookup_[ver] = codec.get();
  owned_[ver] = std::move(codec);
}

void CodecRegistry::register_codec(const IProtocolCodec* codec) {
  if (codec == nullptr) {
    return;
  }
  const std::uint16_t ver = codec->proto_version();
  owned_.erase(ver);
  lookup_[ver] = codec;
}

const IProtocolCodec* CodecRegistry::get(std::uint16_t ver) const noexcept {
  const auto it = lookup_.find(ver);
  if (it == lookup_.end()) {
    return nullptr;
  }
  return it->second;
}

}  // namespace abex::protocol
