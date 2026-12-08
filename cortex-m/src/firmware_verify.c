/* SPDX-License-Identifier: Apache-2.0 */
#include <gmssl/cortex_m_verify.h>

int gmssl_firmware_verify(const uint8_t *app, size_t app_len,
	const uint8_t expected_digest[SM3_DIGEST_SIZE],
	const uint8_t public_key[GMSSL_SM2_PUBLIC_KEY_SIZE],
	const uint8_t *id, size_t id_len,
	const uint8_t signature[GMSSL_SM2_SIGNATURE_SIZE])
{
	SM3_CTX ctx;
	uint8_t digest[SM3_DIGEST_SIZE];
	uint8_t diff = 0;

	if (!app || !app_len || !expected_digest) {
		return 0;
	}
	sm3_init(&ctx);
	sm3_update(&ctx, app, app_len);
	sm3_finish(&ctx, digest);
	for (size_t i = 0; i < sizeof(digest); i++) {
		diff |= digest[i] ^ expected_digest[i];
	}
	if (diff != 0) {
		return 0;
	}
	return gmssl_sm2_verify(public_key, id, id_len, app, app_len, signature);
}
