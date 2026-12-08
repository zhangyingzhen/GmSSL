/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>
#include <gmssl/cortex_m_verify.h>
#include <gmssl/endian.h>
#ifdef UPSTREAM_REFERENCE
#include <gmssl/sm2_z256.h>
#else
#include "sm2_z256.h"
#endif
#include <test_vectors.h>
#include "scalar_inputs.h"

static const uint8_t sm3_abc[32] = {
	0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9,
	0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
	0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2,
	0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0,
};

static const uint8_t order[32] = {
	0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0x72, 0x03, 0xdf, 0x6b, 0x21, 0xc6, 0x05, 0x2b,
	0x53, 0xbb, 0xf4, 0x09, 0x39, 0xd5, 0x41, 0x23,
};

volatile unsigned tests_passed;
/* Each row is one point status byte followed by its affine X||Y. */
volatile uint8_t scalar_results[sizeof(scalar_inputs) / sizeof(scalar_inputs[0])][65];

#define CHECK(condition) do { \
	if (!(condition)) { return __LINE__; } \
	tests_passed++; \
} while (0)

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		if (a[i] != b[i]) {
			return 0;
		}
	}
	return 1;
}

int main(void)
{
	SM3_CTX ctx;
	uint8_t digest[32];
	uint8_t app[sizeof(test_app)];
	uint8_t sig[64];
	uint8_t key[64] = {0};
	const size_t chunks[] = {1, 63, 64, 65};

	sm3_init(&ctx);
	sm3_update(&ctx, (const uint8_t *)"a", 1);
	sm3_update(&ctx, NULL, 0);
	sm3_update(&ctx, (const uint8_t *)"bc", 2);
	sm3_finish(&ctx, digest);
	CHECK(bytes_equal(digest, sm3_abc, sizeof(digest)));

	for (size_t i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
		sm3_init(&ctx);
		for (size_t offset = 0; offset < sizeof(test_app);) {
			size_t len = sizeof(test_app) - offset;
			if (len > chunks[i]) {
				len = chunks[i];
			}
			sm3_update(&ctx, test_app + offset, len);
			offset += len;
		}
		sm3_finish(&ctx, digest);
		CHECK(bytes_equal(digest, test_digest, sizeof(digest)));
	}

	CHECK(gmssl_firmware_verify(test_app, sizeof(test_app), test_digest,
		test_key, test_id, sizeof(test_id), test_sig) == 1);
	CHECK(gmssl_firmware_verify(test_app, sizeof(test_app), test_digest,
		test_key, test_other_id, sizeof(test_other_id), test_other_sig) == 1);
	CHECK(gmssl_sm2_verify(test_key, test_id, 0, NULL, 0, test_empty_sig) == 1);

	memcpy(app, test_app, sizeof(app));
	app[0] ^= 1;
	CHECK(gmssl_firmware_verify(app, sizeof(app), test_digest,
		test_key, test_id, sizeof(test_id), test_sig) == 0);
	CHECK(gmssl_firmware_verify(app, sizeof(app), test_tampered_digest,
		test_key, test_id, sizeof(test_id), test_sig) == 0);
	CHECK(gmssl_firmware_verify(test_app, sizeof(test_app), test_tampered_digest,
		test_key, test_id, sizeof(test_id), test_sig) == 0);
	CHECK(gmssl_firmware_verify(test_app, 0, test_digest,
		test_key, test_id, sizeof(test_id), test_sig) == 0);
	CHECK(gmssl_sm2_verify(test_key, test_id, sizeof(test_id), app, sizeof(app), test_sig) == 0);
	CHECK(gmssl_sm2_verify(test_wrong_key, test_id, sizeof(test_id),
		test_app, sizeof(test_app), test_sig) == 0);
	CHECK(gmssl_sm2_verify(key, test_id, sizeof(test_id), test_app, sizeof(test_app), test_sig) == 0);
	key[63] = 1; /* In-range point off the curve */
	CHECK(gmssl_sm2_verify(key, test_id, sizeof(test_id), test_app, sizeof(test_app), test_sig) == 0);
	memset(key, 0xff, sizeof(key));
	CHECK(gmssl_sm2_verify(key, test_id, sizeof(test_id), test_app, sizeof(test_app), test_sig) == 0);
	CHECK(gmssl_sm2_verify(test_key, test_other_id, sizeof(test_other_id),
		test_app, sizeof(test_app), test_sig) == 0);
	CHECK(gmssl_sm2_verify(test_key, test_id, sizeof(test_id),
		test_app, sizeof(test_app), test_other_sig) == 0);
	CHECK(gmssl_sm2_verify(test_key, test_id, GMSSL_SM2_MAX_ID_SIZE + 1,
		test_app, sizeof(test_app), test_sig) == 0);
	CHECK(gmssl_sm2_verify(test_key, NULL, 0, test_app, sizeof(test_app), test_sig) == 0);

	memcpy(sig, test_sig, sizeof(sig));
	sig[63] ^= 1;
	CHECK(gmssl_sm2_verify(test_key, test_id, sizeof(test_id), test_app, sizeof(test_app), sig) == 0);
	for (size_t component = 0; component < sizeof(sig); component += sizeof(order)) {
		memcpy(sig, test_sig, sizeof(sig));
		memset(sig + component, 0, sizeof(order));
		CHECK(gmssl_sm2_verify(test_key, test_id, sizeof(test_id),
			test_app, sizeof(test_app), sig) == 0);
		memcpy(sig + component, order, sizeof(order));
		CHECK(gmssl_sm2_verify(test_key, test_id, sizeof(test_id),
			test_app, sizeof(test_app), sig) == 0);
		sig[component + sizeof(order) - 1]++; /* n + 1 */
		CHECK(gmssl_sm2_verify(test_key, test_id, sizeof(test_id),
			test_app, sizeof(test_app), sig) == 0);
	}
	memset(sig, 0, sizeof(sig));
	memcpy(sig, order, sizeof(order));
	sig[31]--; /* r = n - 1 */
	sig[63] = 1; /* s = 1, so t = 0 */
	CHECK(gmssl_sm2_verify(test_key, test_id, sizeof(test_id), test_app, sizeof(test_app), sig) == 0);

	for (size_t i = 0; i < sizeof(scalar_inputs) / sizeof(scalar_inputs[0]); i++) {
		sm2_z256_t k;
		sm2_z256_t x, y;
		SM2_Z256_POINT point;
		uint8_t affine[64];

		sm2_z256_from_bytes(k, scalar_inputs[i]);
		sm2_z256_point_mul_generator(&point, k);
		int status = sm2_z256_point_get_xy(&point, x, y);
		CHECK(status == 0 || status == 1);
		scalar_results[i][0] = (uint8_t)status;
		for (size_t j = 0; j < 4; j++) {
			PUTU64(affine + 8 * j, x[3 - j]);
			PUTU64(affine + 32 + 8 * j, y[3 - j]);
		}
		for (size_t j = 0; j < sizeof(affine); j++) {
			scalar_results[i][1 + j] = affine[j];
		}
	}
	return 0;
}
