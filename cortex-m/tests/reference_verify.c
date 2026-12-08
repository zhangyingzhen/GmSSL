/* SPDX-License-Identifier: Apache-2.0 */
/* Raw-format adapter for the original GmSSL files in the reference image. */
#include <gmssl/cortex_m_verify.h>
#include <gmssl/sm2.h>

int memcmp(const void *a, const void *b, size_t len)
{
	const uint8_t *p = a;
	const uint8_t *q = b;

	for (size_t i = 0; i < len; i++) {
		if (p[i] != q[i]) {
			return (int)p[i] - (int)q[i];
		}
	}
	return 0;
}

int gmssl_sm2_verify(const uint8_t public_key[GMSSL_SM2_PUBLIC_KEY_SIZE],
	const uint8_t *id, size_t id_len, const uint8_t *message, size_t message_len,
	const uint8_t signature[GMSSL_SM2_SIGNATURE_SIZE])
{
	SM2_KEY key;
	SM2_SIGNATURE sig;
	SM3_CTX ctx;
	uint8_t za[SM3_DIGEST_SIZE];
	uint8_t e[SM3_DIGEST_SIZE];

	if (!public_key || !id || id_len > GMSSL_SM2_MAX_ID_SIZE ||
	    (!message && message_len) || !signature) {
		return 0;
	}
	if (sm2_z256_point_from_bytes(&key.public_key, public_key) != 1 ||
	    sm2_compute_z(za, &key.public_key, (const char *)id, id_len) != 1) {
		return 0;
	}
	sm3_init(&ctx);
	sm3_update(&ctx, za, sizeof(za));
	sm3_update(&ctx, message, message_len);
	sm3_finish(&ctx, e);
	memcpy(sig.r, signature, sizeof(sig.r));
	memcpy(sig.s, signature + sizeof(sig.r), sizeof(sig.s));
	return sm2_do_verify(&key, e, &sig) == 1;
}
