// Post-quantum inner layer of Link (EDC #712, PortGate #3) over mlkem-native (ML-KEM-768) and PSA crypto (HKDF-SHA256,
// AES-256-GCM). See portgate/pq.hpp and spec/link-v1.md § Post-quantum layer.
#include "portgate/pq.hpp"

#include <mbedtls/platform_util.h>
#include <psa/crypto.h>

#include <cstring>

extern "C" {
#include "mlkem_native.h"
}


namespace portgate::pq {
namespace {

constexpr char kLabel[] = "portgate-pq/1";
constexpr std::size_t kLabelBytes = sizeof(kLabel) - 1;

bool ready(std::string& error) {
    if (psa_crypto_init() == PSA_SUCCESS) return true;
    error = "psa_crypto_init failed";
    return false;
}

bool hkdf(const std::uint8_t* secret, std::size_t secret_size, const std::uint8_t* salt, std::size_t salt_size, const std::string& info, Key& out) {
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    const bool ok = psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256)) == PSA_SUCCESS &&
                    psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_size) == PSA_SUCCESS &&
                    psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SECRET, secret, secret_size) == PSA_SUCCESS &&
                    psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_INFO, reinterpret_cast<const std::uint8_t*>(info.data()), info.size()) ==
                        PSA_SUCCESS &&
                    psa_key_derivation_output_bytes(&operation, out.data(), out.size()) == PSA_SUCCESS;
    psa_key_derivation_abort(&operation);
    return ok;
}

void nonce_of(std::uint64_t sequence, std::uint8_t (&nonce)[12]) {
    std::memset(nonce, 0, sizeof(nonce));
    for (int i = 0; i < 8; ++i) nonce[4 + i] = static_cast<std::uint8_t>(sequence >> (56 - 8 * i));
}

void aad_of(std::uint8_t direction, std::uint32_t length, std::uint8_t (&aad)[kLabelBytes + 5]) {
    std::memcpy(aad, kLabel, kLabelBytes);
    aad[kLabelBytes] = direction;
    for (int i = 0; i < 4; ++i) aad[kLabelBytes + 1 + i] = static_cast<std::uint8_t>(length >> (24 - 8 * i));
}

bool gcm(bool seal, const Key& key, std::uint8_t direction, std::uint64_t sequence, std::uint32_t length, const std::uint8_t* input, std::size_t input_size,
         std::uint8_t* output, std::size_t output_size, std::size_t& written, std::string& error) {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, seal ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_GCM);
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    if (psa_import_key(&attributes, key.data(), key.size(), &id) != PSA_SUCCESS) {
        error = "AES-256-GCM key import failed";
        return false;
    }
    std::uint8_t nonce[12];
    std::uint8_t aad[kLabelBytes + 5];
    nonce_of(sequence, nonce);
    aad_of(direction, length, aad);
    const auto status = seal ? psa_aead_encrypt(id, PSA_ALG_GCM, nonce, sizeof(nonce), aad, sizeof(aad), input, input_size, output, output_size, &written)
                             : psa_aead_decrypt(id, PSA_ALG_GCM, nonce, sizeof(nonce), aad, sizeof(aad), input, input_size, output, output_size, &written);
    psa_destroy_key(id);
    if (status != PSA_SUCCESS) error = seal ? "record seal failed" : "record authentication failed";
    return status == PSA_SUCCESS;
}

}  // namespace

bool available() { return true; }

bool derive(const std::uint8_t* shared_secret, const std::vector<std::uint8_t>& epoch, const std::vector<std::uint8_t>& encapsulation_key,
            const std::vector<std::uint8_t>& ciphertext, Keys& keys, std::string& error) {
    if (!ready(error)) return false;
    // Salt = SHA-256(label ‖ epoch ‖ ek ‖ ct): the keys belong to this agent start and to this exchange.
    std::vector<std::uint8_t> transcript(kLabel, kLabel + kLabelBytes);
    transcript.insert(transcript.end(), epoch.begin(), epoch.end());
    transcript.insert(transcript.end(), encapsulation_key.begin(), encapsulation_key.end());
    transcript.insert(transcript.end(), ciphertext.begin(), ciphertext.end());
    std::uint8_t salt[32];
    std::size_t length = 0;
    if (psa_hash_compute(PSA_ALG_SHA_256, transcript.data(), transcript.size(), salt, sizeof(salt), &length) != PSA_SUCCESS ||
        !hkdf(shared_secret, kSharedSecretBytes, salt, sizeof(salt), std::string(kLabel) + " controller->agent", keys.controller_to_agent) ||
        !hkdf(shared_secret, kSharedSecretBytes, salt, sizeof(salt), std::string(kLabel) + " agent->controller", keys.agent_to_controller)) {
        error = "key derivation failed";
        return false;
    }
    return true;
}

bool encapsulate(const std::vector<std::uint8_t>& epoch, const std::vector<std::uint8_t>& encapsulation_key, std::vector<std::uint8_t>& ciphertext,
                 Keys& keys, std::string& error) {
    if (!ready(error)) return false;
    if (encapsulation_key.size() != kEncapsulationKeyBytes || portgate_mlkem_check_pk(encapsulation_key.data()) != 0) {
        error = "invalid ML-KEM-768 encapsulation key";
        return false;
    }
    ciphertext.assign(kCiphertextBytes, 0);
    std::uint8_t secret[kSharedSecretBytes];
    if (portgate_mlkem_enc(ciphertext.data(), secret, encapsulation_key.data()) != 0) {
        error = "ML-KEM-768 encapsulation failed";
        return false;
    }
    const bool ok = derive(secret, epoch, encapsulation_key, ciphertext, keys, error);
    mbedtls_platform_zeroize(secret, sizeof(secret));
    return ok;
}

bool generate(std::vector<std::uint8_t>& encapsulation_key, std::vector<std::uint8_t>& decapsulation_key, std::string& error) {
    if (!ready(error)) return false;
    encapsulation_key.assign(kEncapsulationKeyBytes, 0);
    decapsulation_key.assign(MLKEM768_SECRETKEYBYTES, 0);
    if (portgate_mlkem_keypair(encapsulation_key.data(), decapsulation_key.data()) == 0) return true;
    error = "ML-KEM-768 key generation failed";
    return false;
}

bool decapsulate(const std::vector<std::uint8_t>& epoch, const std::vector<std::uint8_t>& encapsulation_key,
                 const std::vector<std::uint8_t>& decapsulation_key, const std::vector<std::uint8_t>& ciphertext, Keys& keys, std::string& error) {
    if (decapsulation_key.size() != MLKEM768_SECRETKEYBYTES || ciphertext.size() != kCiphertextBytes) {
        error = "invalid ML-KEM-768 decapsulation input";
        return false;
    }
    std::uint8_t secret[kSharedSecretBytes];
    if (portgate_mlkem_dec(secret, ciphertext.data(), decapsulation_key.data()) != 0) {
        error = "ML-KEM-768 decapsulation failed";
        return false;
    }
    const bool ok = derive(secret, epoch, encapsulation_key, ciphertext, keys, error);
    mbedtls_platform_zeroize(secret, sizeof(secret));
    return ok;
}

bool seal_record(const Key& key, std::uint8_t direction, std::uint64_t sequence, const std::uint8_t* plain, std::size_t size,
                 std::vector<std::uint8_t>& record, std::string& error) {
    if (size == 0 || size > kMaxRecordPlain) {
        error = "record size out of range";
        return false;
    }
    if (!ready(error)) return false;
    const auto length = static_cast<std::uint32_t>(size + kTagBytes);
    record.assign(4 + length, 0);
    for (int i = 0; i < 4; ++i) record[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(length >> (24 - 8 * i));
    std::size_t written = 0;
    return gcm(true, key, direction, sequence, length, plain, size, record.data() + 4, length, written, error);
}

bool open_record(const Key& key, std::uint8_t direction, std::uint64_t sequence, std::uint32_t length, const std::uint8_t* body,
                 std::vector<std::uint8_t>& plain, std::string& error) {
    if (length <= kTagBytes || length > kMaxRecordPlain + kTagBytes) {
        error = "record size out of range";
        return false;
    }
    if (!ready(error)) return false;
    plain.assign(length - kTagBytes, 0);
    std::size_t written = 0;
    return gcm(false, key, direction, sequence, length, body, length, plain.data(), plain.size(), written, error);
}

}  // namespace portgate::pq
