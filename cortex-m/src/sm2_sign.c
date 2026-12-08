/*
 *  Copyright 2014-2024 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

/* Modified for the Cortex-M verify-only port. */

#include <gmssl/cortex_m_verify.h>
#include <gmssl/endian.h>
#include "sm2_z256.h"

static int sm2_do_verify(const SM2_Z256_POINT *pub, const uint8_t dgst[32],
	const uint8_t sig[GMSSL_SM2_SIGNATURE_SIZE])
{
	SM2_Z256_POINT R;
	sm2_z256_t r;
	sm2_z256_t s;
	sm2_z256_t e;
	sm2_z256_t x;
	sm2_z256_t t;

	// check r, s in [1, n-1]
	sm2_z256_from_bytes(r, sig);
	if (sm2_z256_is_zero(r) == 1) {
		return 0;
	}
	if (sm2_z256_cmp(r, sm2_z256_order()) >= 0) {
		return 0;
	}
	sm2_z256_from_bytes(s, sig + 32);
	if (sm2_z256_is_zero(s) == 1) {
		return 0;
	}
	if (sm2_z256_cmp(s, sm2_z256_order()) >= 0) {
		return 0;
	}

	// t = r + s (mod n), check t != 0
	sm2_z256_modn_add(t, r, s);
	if (sm2_z256_is_zero(t)) {
		return 0;
	}

	// Q(x,y) = s * G + t * P
	sm2_z256_point_mul_sum(&R, t, pub, s);
	if (sm2_z256_point_get_xy(&R, x, NULL) != 1) {
		return 0;
	}

	// e = SM3(ZA || M)
	sm2_z256_from_bytes(e, dgst);
	if (sm2_z256_cmp(e, sm2_z256_order()) >= 0) {
		sm2_z256_sub(e, e, sm2_z256_order());
	}

	// r' = e + x (mod n)
	if (sm2_z256_cmp(x, sm2_z256_order()) >= 0) {
		sm2_z256_sub(x, x, sm2_z256_order());
	}
	sm2_z256_modn_add(e, e, x);

	// check if r == r'
	if (sm2_z256_cmp(e, r) != 0) {
		return 0;
	}
	return 1;
}

/* ZA = SM3(ENTLA || ID || a || b || xG || yG || xA || yA).
 * The curve parameters are copied from upstream sm2_compute_z.
 */
static void sm2_compute_z(uint8_t za[SM3_DIGEST_SIZE],
	const uint8_t public_key[GMSSL_SM2_PUBLIC_KEY_SIZE], const uint8_t *id, size_t id_len)
{
	static const uint8_t curve_params[32 * 4] = {
		0xFF,0xFF,0xFF,0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
		0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC,
		0x28,0xE9,0xFA,0x9E,0x9D,0x9F,0x5E,0x34,0x4D,0x5A,0x9E,0x4B,0xCF,0x65,0x09,0xA7,
		0xF3,0x97,0x89,0xF5,0x15,0xAB,0x8F,0x92,0xDD,0xBC,0xBD,0x41,0x4D,0x94,0x0E,0x93,
		0x32,0xC4,0xAE,0x2C,0x1F,0x19,0x81,0x19,0x5F,0x99,0x04,0x46,0x6A,0x39,0xC9,0x94,
		0x8F,0xE3,0x0B,0xBF,0xF2,0x66,0x0B,0xE1,0x71,0x5A,0x45,0x89,0x33,0x4C,0x74,0xC7,
		0xBC,0x37,0x36,0xA2,0xF4,0xF6,0x77,0x9C,0x59,0xBD,0xCE,0xE3,0x6B,0x69,0x21,0x53,
		0xD0,0xA9,0x87,0x7C,0xC6,0x2A,0x47,0x40,0x02,0xDF,0x32,0xE5,0x21,0x39,0xF0,0xA0,
	};
	uint8_t entla[2];
	SM3_CTX ctx;

	PUTU16(entla, id_len * 8);
	sm3_init(&ctx);
	sm3_update(&ctx, entla, sizeof(entla));
	sm3_update(&ctx, id, id_len);
	sm3_update(&ctx, curve_params, sizeof(curve_params));
	sm3_update(&ctx, public_key, GMSSL_SM2_PUBLIC_KEY_SIZE);
	sm3_finish(&ctx, za);
}

int gmssl_sm2_verify(const uint8_t public_key[GMSSL_SM2_PUBLIC_KEY_SIZE],
	const uint8_t *id, size_t id_len, const uint8_t *message, size_t message_len,
	const uint8_t signature[GMSSL_SM2_SIGNATURE_SIZE])
{
	SM2_Z256_POINT pub;
	SM3_CTX ctx;
	uint8_t za[SM3_DIGEST_SIZE];
	uint8_t e[SM3_DIGEST_SIZE];

	if (!public_key || !id || id_len > GMSSL_SM2_MAX_ID_SIZE ||
	    (!message && message_len) || !signature) {
		return 0;
	}
	if (sm2_z256_point_from_bytes(&pub, public_key) != 1) {
		return 0;
	}

	sm2_compute_z(za, public_key, id, id_len);
	sm3_init(&ctx);
	sm3_update(&ctx, za, sizeof(za));
	sm3_update(&ctx, message, message_len);
	sm3_finish(&ctx, e);
	return sm2_do_verify(&pub, e, signature);
}
