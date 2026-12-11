#pragma once

// Versioned inner protocol codec abstraction and registry used over the
// 5-byte SoupBinTCP transport.

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

namespace abex::protocol {

/// Glaze-serializable inner wire envelope carried inside SoupBinTCP payloads.
/// Must have external linkage in a named namespace for glaze reflection.
struct WireEnvelope {
  std::string msg_kind;
  std::string req_id;
  std::string payload_json;
};

/// Interface for inner payload serialization codecs selected by negotiated `proto_ver`.
///
/// Lifetime & thread safety:
/// - Registered codecs are stateless/immutable once initialized, so `encode_envelope`
///   and `decode_envelope` may be called concurrently from multiple threads.
class IProtocolCodec {
 public:
  virtual ~IProtocolCodec() = default;

  /// Protocol version number handled by this codec (e.g., 1 for JsonCodecV1).
  [[nodiscard]] virtual std::uint16_t proto_version() const noexcept = 0;

  /// Serializes `env` into `out`. Returns `false` and populates `err` (if non-null)
  /// on serialization failure.
  [[nodiscard]] virtual bool encode_envelope(const WireEnvelope& env,
                                             std::string& out,
                                             std::string* err = nullptr) const = 0;

  /// Deserializes `bytes` into `out`. Returns `false` and populates `err` (if non-null)
  /// if `bytes` is malformed or fails schema validation.
  [[nodiscard]] virtual bool decode_envelope(std::string_view bytes,
                                             WireEnvelope& out,
                                             std::string* err = nullptr) const = 0;
};

/// Protocol v1 codec using `glaze` JSON reflection.
class JsonCodecV1 final : public IProtocolCodec {
 public:
  [[nodiscard]] std::uint16_t proto_version() const noexcept override { return 1; }

  [[nodiscard]] bool encode_envelope(const WireEnvelope& env,
                                     std::string& out,
                                     std::string* err = nullptr) const override;

  [[nodiscard]] bool decode_envelope(std::string_view bytes,
                                     WireEnvelope& out,
                                     std::string* err = nullptr) const override;
};

/// Registry mapping `uint16_t proto_ver -> const IProtocolCodec*`.
///
/// Lifetime:
/// - Codecs registered via `register_default_codecs()` or `register_codec(unique_ptr)`
///   are owned by the registry and remain valid for the registry's lifetime.
/// - Codecs registered via raw pointer must outlive the `CodecRegistry`.
///
/// Thread safety:
/// - Populate via `register_*` during startup before concurrent read-only `get()` calls.
class CodecRegistry {
 public:
  /// Registers all built-in protocol codecs (currently `JsonCodecV1` for version 1).
  void register_default_codecs();

  /// Registers an owned codec under `codec->proto_version()`, replacing any
  /// existing entry for that version. Ignores null pointers.
  void register_codec(std::unique_ptr<IProtocolCodec> codec);

  /// Registers an externally owned codec under `codec->proto_version()`, replacing
  /// any existing entry for that version. Ignores null pointers.
  void register_codec(const IProtocolCodec* codec);

  /// Looks up the codec for `ver`, returning `nullptr` if no codec is registered.
  [[nodiscard]] const IProtocolCodec* get(std::uint16_t ver) const noexcept;

 private:
  std::unordered_map<std::uint16_t, std::unique_ptr<IProtocolCodec>> owned_;
  std::unordered_map<std::uint16_t, const IProtocolCodec*> lookup_;
};

}  // namespace abex::protocol
