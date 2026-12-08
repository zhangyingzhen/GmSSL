/* SPDX-License-Identifier: Apache-2.0 */
#ifndef GMSSL_CORTEX_M_VERIFY_H
#define GMSSL_CORTEX_M_VERIFY_H

#include <stddef.h>
#include <stdint.h>
#include <gmssl/sm3.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GMSSL_SM2_PUBLIC_KEY_SIZE 64
#define GMSSL_SM2_SIGNATURE_SIZE 64
#define GMSSL_SM2_MAX_ID_SIZE 8191

/*
 * Verify a raw r||s signature of message using a raw X||Y public key.
 * Coordinates and scalars are big-endian. Pass the device's exact SM2 ID
 * bytes and length in bytes, excluding any C string terminator. The ID
 * pointer is required even for an explicitly configured empty ID.
 * A NULL message is allowed only when message_len is zero.
 * Both verification functions return 1 on success and 0 on failure.
 */
int gmssl_sm2_verify(const uint8_t public_key[GMSSL_SM2_PUBLIC_KEY_SIZE],
	const uint8_t *id, size_t id_len, const uint8_t *message, size_t message_len,
	const uint8_t signature[GMSSL_SM2_SIGNATURE_SIZE]);

/*
 * Compare SM3(app) with expected_digest, then verify a signature of the
 * original app bytes. app must refer to a nonempty, readable buffer that
 * stays unchanged through both passes. Keep the key and ID in trusted
 * device configuration.
 */
int gmssl_firmware_verify(const uint8_t *app, size_t app_len,
	const uint8_t expected_digest[SM3_DIGEST_SIZE],
	const uint8_t public_key[GMSSL_SM2_PUBLIC_KEY_SIZE],
	const uint8_t *id, size_t id_len,
	const uint8_t signature[GMSSL_SM2_SIGNATURE_SIZE]);

#ifdef __cplusplus
}
#endif

#endif
