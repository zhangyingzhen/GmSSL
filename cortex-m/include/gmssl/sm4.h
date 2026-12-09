/*
 * Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the License); you may
 * not use this file except in compliance with the License.
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/* Modified for the Cortex-M port. */

#ifndef GMSSL_SM4_H
#define GMSSL_SM4_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SM4_KEY_SIZE 16
#define SM4_BLOCK_SIZE 16
#define SM4_NUM_ROUNDS 32

typedef struct {
	uint32_t rk[SM4_NUM_ROUNDS];
} SM4_KEY;

void sm4_set_encrypt_key(SM4_KEY *key, const uint8_t raw_key[SM4_KEY_SIZE]);
void sm4_set_decrypt_key(SM4_KEY *key, const uint8_t raw_key[SM4_KEY_SIZE]);

/*
 * 单块和多块接口使用同一个分组变换。调用方选择正序轮密钥加密，
 * 或逆序轮密钥解密。输入输出可完全重合以原地处理，其他情况须完全不重叠。
 */
void sm4_encrypt(const SM4_KEY *key, const uint8_t in[SM4_BLOCK_SIZE],
	uint8_t out[SM4_BLOCK_SIZE]);
void sm4_encrypt_blocks(const SM4_KEY *key, const uint8_t *in, size_t nblocks, uint8_t *out);

/*
 * CBC 处理 nblocks 个完整分组，填充由上层协议负责。加密用正序轮密钥，
 * 解密用逆序轮密钥。IV 与输入和输出缓冲区分开，处理后更新为最后一个密文块。
 * in 与 out 可完全重合或完全分开。加密每条新消息时使用不可预测的 IV。
 */
void sm4_cbc_encrypt_blocks(const SM4_KEY *key, uint8_t iv[SM4_BLOCK_SIZE],
	const uint8_t *in, size_t nblocks, uint8_t *out);
void sm4_cbc_decrypt_blocks(const SM4_KEY *key, uint8_t iv[SM4_BLOCK_SIZE],
	const uint8_t *in, size_t nblocks, uint8_t *out);

/*
 * CTR 加解密都使用正序轮密钥。ctr 是独立的 16 字节可写计数器，每处理一个
 * 分组就按大端 128 位整数加一。相同密钥下，调用方须保证各消息使用的计数
 * 区间互不重叠且不回绕。in 与 out 可完全重合或完全分开。
 * 字节接口遇到不足 16 字节的尾段时会消耗整个计数器分组。若还要输入后续
 * 数据，可在完整分组边界处分块，或使用下面的流式接口承接任意分块。
 */
void sm4_ctr_encrypt_blocks(const SM4_KEY *key, uint8_t ctr[SM4_BLOCK_SIZE],
	const uint8_t *in, size_t nblocks, uint8_t *out);
void sm4_ctr_encrypt(const SM4_KEY *key, uint8_t ctr[SM4_BLOCK_SIZE],
	const uint8_t *in, size_t inlen, uint8_t *out);

typedef struct {
	SM4_KEY sm4_key;
	uint8_t ctr[SM4_BLOCK_SIZE];
	uint8_t block[SM4_BLOCK_SIZE];
	size_t block_nbytes;
} SM4_CTR_CTX;

/*
 * 同一套 init/update/finish 用于加密与解密，成功返回 1，参数或状态无效时
 * 返回 -1。update 逐次写回完整分组，缓冲区需容纳本次输入和此前缓存的尾段，
 * 输入与输出须分开。将输出游标推进 *outlen，最后调用一次 finish 取出尾段，
 * 并至少预留 SM4_BLOCK_SIZE - 1 字节。重新使用上下文前先调用 init。
 */
int sm4_ctr_encrypt_init(SM4_CTR_CTX *ctx, const uint8_t key[SM4_KEY_SIZE],
	const uint8_t ctr[SM4_BLOCK_SIZE]);
int sm4_ctr_encrypt_update(SM4_CTR_CTX *ctx, const uint8_t *in, size_t inlen,
	uint8_t *out, size_t *outlen);
int sm4_ctr_encrypt_finish(SM4_CTR_CTX *ctx, uint8_t *out, size_t *outlen);

#ifdef __cplusplus
}
#endif

#endif
