/* Randomness of mlkem-native in PortGate (EDC #712): the PSA DRBG that Mbed TLS already seeds from the system. */
#include <psa/crypto.h>
#include <stddef.h>
#include <stdint.h>

int portgate_pq_random(uint8_t *out, size_t length)
{
    if (psa_crypto_init() != PSA_SUCCESS) return -1;
    return psa_generate_random(out, length) == PSA_SUCCESS ? 0 : -1;
}
