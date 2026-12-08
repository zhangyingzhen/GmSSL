/*
 *  Copyright 2014-2024 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */


/* Modified for the Cortex-M verify-only port. */

#ifndef GMSSL_SM2_Z256_H
#define GMSSL_SM2_Z256_H

#include <stdint.h>

// z256 means compact presentation of uint256
typedef uint64_t sm2_z256_t[4];
typedef uint64_t sm2_z512_t[8];

typedef struct {
	sm2_z256_t X;
	sm2_z256_t Y;
	sm2_z256_t Z;
} SM2_Z256_POINT;

typedef struct {
	sm2_z256_t x;
	sm2_z256_t y;
} SM2_Z256_AFFINE_POINT;

void sm2_z256_from_bytes(sm2_z256_t r, const uint8_t in[32]);
int sm2_z256_cmp(const sm2_z256_t a, const sm2_z256_t b);
uint64_t sm2_z256_is_zero(const sm2_z256_t a);
uint64_t sm2_z256_sub(sm2_z256_t r, const sm2_z256_t a, const sm2_z256_t b);
void sm2_z256_modn_add(sm2_z256_t r, const sm2_z256_t a, const sm2_z256_t b);
const uint64_t *sm2_z256_order(void);

int sm2_z256_point_from_bytes(SM2_Z256_POINT *P, const uint8_t in[64]);
int sm2_z256_point_get_xy(const SM2_Z256_POINT *P, uint64_t x[4], uint64_t y[4]);
void sm2_z256_point_mul_generator(SM2_Z256_POINT *R, const sm2_z256_t k);
void sm2_z256_point_mul_sum(SM2_Z256_POINT *R, const sm2_z256_t t,
	const SM2_Z256_POINT *P, const sm2_z256_t s);

#endif
