/* PortGate configuration of mlkem-native (EDC #712, PortGate #3): ML-KEM-768 only, portable C, symbols under portgate_mlkem_,
 * randomness from PSA crypto (the same DRBG Mbed TLS uses). Passed to mlkem_native.c with -DMLK_CONFIG_FILE. */
#ifndef PORTGATE_MLKEM_CONFIG_H
#define PORTGATE_MLKEM_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX portgate_mlkem
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "src/sys.h"
/* Defined in tls/src/pq_layer.cpp over psa_generate_random: zero on success. */
#ifdef __cplusplus
extern "C" {
#endif
int portgate_pq_random(uint8_t *out, size_t length);
#ifdef __cplusplus
}
#endif
static MLK_INLINE int mlk_randombytes(uint8_t *out, size_t length) { return portgate_pq_random(out, length); }
#endif

#endif
