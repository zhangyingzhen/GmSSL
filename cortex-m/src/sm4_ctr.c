/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */


/* Modified for the Cortex-M port. */

#include <string.h>
#include <gmssl/sm4.h>


void sm4_ctr_encrypt(const SM4_KEY *key, uint8_t ctr[16], const uint8_t *in, size_t inlen, uint8_t *out)
{
	if (inlen >= 16) {
		size_t nblocks = inlen / 16;
		size_t len = nblocks * 16;
		sm4_ctr_encrypt_blocks(key, ctr, in, nblocks, out);
		in += len;
		out += len;
		inlen -= len;
	}
	if (inlen) {
		/* 尾段占用一个计数器分组，只把实际输入长度写给调用方。 */
		uint8_t block[16] = {0};
		memcpy(block, in, inlen);
		sm4_ctr_encrypt_blocks(key, ctr, block, 1, block);
		memcpy(out, block, inlen);
	}
}

int sm4_ctr_encrypt_init(SM4_CTR_CTX *ctx,
	const uint8_t key[SM4_BLOCK_SIZE], const uint8_t ctr[SM4_BLOCK_SIZE])
{
	if (!ctx || !key || !ctr) {
		return -1;
	}
	/* 加解密都用正序轮密钥。计数器复制进上下文，调用方的初值保持不变。 */
	sm4_set_encrypt_key(&ctx->sm4_key, key);
	memcpy(ctx->ctr, ctr, SM4_BLOCK_SIZE);
	memset(ctx->block, 0, SM4_BLOCK_SIZE);
	ctx->block_nbytes = 0;
	return 1;
}

int sm4_ctr_encrypt_update(SM4_CTR_CTX *ctx,
	const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
	size_t left;
	size_t nblocks;
	size_t len;

	if (!ctx || (!in && inlen) || !out || !outlen) {
		return -1;
	}
	if (ctx->block_nbytes >= SM4_BLOCK_SIZE) {
		return -1;
	}

	*outlen = 0;
	if (!in || !inlen) {
		return 1;
	}
	if (ctx->block_nbytes) {
		/* 先补齐上次缓存的尾段。尚不足 16 字节时先缓存，等后续输入。 */
		left = SM4_BLOCK_SIZE - ctx->block_nbytes;
		if (inlen < left) {
			memcpy(ctx->block + ctx->block_nbytes, in, inlen);
			ctx->block_nbytes += inlen;
			return 1;
		}
		memcpy(ctx->block + ctx->block_nbytes, in, left);
		sm4_ctr_encrypt_blocks(&ctx->sm4_key, ctx->ctr, ctx->block, 1, out);
		in += left;
		inlen -= left;
		out += SM4_BLOCK_SIZE;
		*outlen += SM4_BLOCK_SIZE;
	}
	if (inlen >= SM4_BLOCK_SIZE) {
		nblocks = inlen / SM4_BLOCK_SIZE;
		len = nblocks * SM4_BLOCK_SIZE;
		sm4_ctr_encrypt_blocks(&ctx->sm4_key, ctx->ctr, in, nblocks, out);
		in += len;
		inlen -= len;
		*outlen += len;
	}
	if (inlen) {
		/* 暂存新产生的不足一组的尾段，让下一次 update 接着处理。 */
		memcpy(ctx->block, in, inlen);
	}
	ctx->block_nbytes = inlen;
	return 1;
}

int sm4_ctr_encrypt_finish(SM4_CTR_CTX *ctx, uint8_t *out, size_t *outlen)
{
	if (!ctx || !out || !outlen) {
		return -1;
	}
	if (ctx->block_nbytes >= SM4_BLOCK_SIZE) {
		return -1;
	}

	if (ctx->block_nbytes) {
		/* 消耗最后一个计数器分组，仅回传已缓存的有效字节。 */
		sm4_ctr_encrypt_blocks(&ctx->sm4_key, ctx->ctr, ctx->block, 1, ctx->block);
		memcpy(out, ctx->block, ctx->block_nbytes);
	}
	*outlen = ctx->block_nbytes;
	return 1;
}
