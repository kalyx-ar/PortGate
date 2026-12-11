// Post-quantum inner layer of Link (EDC #712, PortGate #3): ML-KEM-768 agreed inside TLS, then every unit sealed with
// AES-256-GCM under keys derived from the ML-KEM secret. The TLS handshake (classical ECDHE) and this layer must both be
// broken to read the traffic: the connection is hybrid. Normative description: spec/link-v1.md § Post-quantum layer.
#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "portgate/transport.hpp"

namespace portgate::pq {

constexpr std::uint64_t kSuiteMlKem768 = 1;
constexpr std::size_t kEncapsulationKeyBytes = 1184, kCiphertextBytes = 1088, kSharedSecretBytes = 32, kKeyBytes = 32;
constexpr std::size_t kMaxRecordPlain = 16384, kTagBytes = 16;

using Key = std::array<std::uint8_t, kKeyBytes>;

struct Keys {
    Key controller_to_agent{};
    Key agent_to_controller{};
};

/// True when the agent was built with the layer (TLS and mlkem-native).
bool available();

/// HKDF-SHA256 of the shared secret with the transcript (agent epoch, encapsulation key, ciphertext) as salt.
bool derive(const std::uint8_t* shared_secret, const std::vector<std::uint8_t>& epoch, const std::vector<std::uint8_t>& encapsulation_key,
            const std::vector<std::uint8_t>& ciphertext, Keys& keys, std::string& error);

/// Agent side: encapsulates to the controller's key and derives the keys. The key is checked (FIPS 203 modulus check).
bool encapsulate(const std::vector<std::uint8_t>& epoch, const std::vector<std::uint8_t>& encapsulation_key, std::vector<std::uint8_t>& ciphertext,
                 Keys& keys, std::string& error);

/// Controller side (tests and native controllers): a new key pair, and the decapsulation of the agent's answer.
bool generate(std::vector<std::uint8_t>& encapsulation_key, std::vector<std::uint8_t>& decapsulation_key, std::string& error);
bool decapsulate(const std::vector<std::uint8_t>& epoch, const std::vector<std::uint8_t>& encapsulation_key,
                 const std::vector<std::uint8_t>& decapsulation_key, const std::vector<std::uint8_t>& ciphertext, Keys& keys, std::string& error);

/// One record: length (4 bytes, big-endian, of ciphertext and tag) then the ciphertext and the tag. `direction` is 0 for
/// controller → agent and 1 for agent → controller; `sequence` counts the records of that direction from 0.
bool seal_record(const Key& key, std::uint8_t direction, std::uint64_t sequence, const std::uint8_t* plain, std::size_t size,
                 std::vector<std::uint8_t>& record, std::string& error);
/// Opens the record body (ciphertext and tag) whose header was `length`.
bool open_record(const Key& key, std::uint8_t direction, std::uint64_t sequence, std::uint32_t length, const std::uint8_t* body,
                 std::vector<std::uint8_t>& plain, std::string& error);

/// Transport decorator of the agent: passes bytes through until it is armed, then seals what it sends and opens what it
/// receives. Sending switches right after the PqAccept unit leaves (so units queued before it stay as they were);
/// receiving switches as soon as it is armed (the controller sends nothing between PqOffer and PqAccept).
class LayeredTransport final : public Transport {
public:
    explicit LayeredTransport(std::unique_ptr<Transport> inner) : inner_(std::move(inner)) {}
    ~LayeredTransport() override;

    void arm(const Keys& keys, std::vector<std::uint8_t> accept_unit);
    bool active() const;

    bool send_all(const std::uint8_t* data, std::size_t size) override;
    int receive(std::uint8_t* buffer, std::size_t size, int timeout_ms) override;
    void shutdown() override { inner_->shutdown(); }
    std::string peer() const override { return inner_->peer(); }
    bool encrypted() const override { return inner_->encrypted(); }
    bool authenticated() const override { return inner_->authenticated(); }
    std::string peer_common_name() const override { return inner_->peer_common_name(); }
    std::string peer_certificate_sha256() const override { return inner_->peer_certificate_sha256(); }
    std::string psk_identity() const override { return inner_->psk_identity(); }

private:
    std::unique_ptr<Transport> inner_;
    mutable std::mutex send_mutex_;
    bool send_armed_ = false, send_active_ = false;
    std::vector<std::uint8_t> trigger_;
    Key send_key_{};
    std::uint64_t send_sequence_ = 0;
    // Receiving runs on the connection thread only.
    bool receive_active_ = false;
    Key receive_key_{};
    std::uint64_t receive_sequence_ = 0;
    std::vector<std::uint8_t> wire_, plain_;
    std::size_t plain_offset_ = 0;
};

}  // namespace portgate::pq
