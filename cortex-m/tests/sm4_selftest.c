/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>
#include <gmssl/sm4.h>
#include <sm4_vectors.h>

/* 测试只比较公开数据，用逐字节比较避免为示例增加 memcmp 依赖。 */
static int equal_bytes(const uint8_t *a, const uint8_t *b, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		if (a[i] != b[i]) {
			return 0;
		}
	}
	return 1;
}

int sm4_selftest(void)
{
	/* 上游 sm4test.c 中的标准单块向量，明文和密钥取相同的 16 字节。 */
	static const uint8_t known_block[16] = {
		0x68, 0x1e, 0xdf, 0x34, 0xd2, 0x06, 0x96, 0x5e,
		0x86, 0xb3, 0xe9, 0x4f, 0x53, 0x6e, 0x42, 0x46,
	};
	SM4_KEY key;
	SM4_CTR_CTX stream;
	uint8_t input[2 * SM4_BLOCK_SIZE];
	_Alignas(4) uint8_t buf[1 + sizeof(sm4_test_plaintext) + SM4_BLOCK_SIZE - 1];
	uint8_t *out = buf + 1;
	uint8_t iv[SM4_BLOCK_SIZE];
	uint8_t expected_counter[SM4_BLOCK_SIZE];
	size_t written;
	size_t sent = 0;
	size_t received = 0;
	const size_t cbc_len = sizeof(sm4_test_cbc_ciphertext);
	const size_t ctr_len = sizeof(sm4_test_ctr_ciphertext);
	const size_t chunks[] = {1, 0, 2, 13, 17, 16};
	const size_t expected_writes[] = {0, 0, 0, 16, 16, 16};

	/* 单块走非对齐输出，再原地解密。 */
	sm4_set_encrypt_key(&key, sm4_test_key);
	sm4_encrypt(&key, sm4_test_key, out);
	if (!equal_bytes(out, known_block, sizeof(known_block))) {
		return 2;
	}
	sm4_set_decrypt_key(&key, sm4_test_key);
	sm4_encrypt(&key, out, out);
	if (!equal_bytes(out, sm4_test_key, SM4_BLOCK_SIZE)) {
		return 3;
	}

	sm4_set_encrypt_key(&key, sm4_test_key);
	memcpy(input, sm4_test_key, SM4_BLOCK_SIZE);
	memcpy(input + SM4_BLOCK_SIZE, sm4_test_key, SM4_BLOCK_SIZE);
	sm4_encrypt_blocks(&key, input, 2, out);
	if (!equal_bytes(out, known_block, SM4_BLOCK_SIZE)
		|| !equal_bytes(out + SM4_BLOCK_SIZE, known_block, SM4_BLOCK_SIZE)) {
		return 4;
	}

	/* CBC 空调用保留状态，分两次加密时沿用首段更新后的 IV。 */
	memcpy(iv, sm4_test_iv, sizeof(iv));
	sm4_cbc_encrypt_blocks(&key, iv, NULL, 0, NULL);
	if (!equal_bytes(iv, sm4_test_iv, sizeof(iv))) {
		return 5;
	}
	sm4_cbc_encrypt_blocks(&key, iv, sm4_test_plaintext, 1, out);
	sm4_cbc_encrypt_blocks(&key, iv, sm4_test_plaintext + SM4_BLOCK_SIZE,
		cbc_len / SM4_BLOCK_SIZE - 1, out + SM4_BLOCK_SIZE);
	if (!equal_bytes(out, sm4_test_cbc_ciphertext, cbc_len)
		|| !equal_bytes(iv, sm4_test_cbc_ciphertext + cbc_len - SM4_BLOCK_SIZE, sizeof(iv))) {
		return 6;
	}
	sm4_set_decrypt_key(&key, sm4_test_key);
	memcpy(iv, sm4_test_iv, sizeof(iv));
	sm4_cbc_decrypt_blocks(&key, iv, out, cbc_len / SM4_BLOCK_SIZE, out);
	if (!equal_bytes(out, sm4_test_plaintext, cbc_len)
		|| !equal_bytes(iv, sm4_test_cbc_ciphertext + cbc_len - SM4_BLOCK_SIZE, sizeof(iv))) {
		return 7;
	}

	/* CTR 匹配 OpenSSL 的 49 字节输出，并检查低 32 位溢出时向高位进位。 */
	sm4_set_encrypt_key(&key, sm4_test_key);
	memcpy(iv, sm4_test_ctr, sizeof(iv));
	memcpy(expected_counter, sm4_test_ctr, sizeof(expected_counter));
	expected_counter[11]++;
	memset(expected_counter + 12, 0, 3);
	expected_counter[15] = 3;
	sm4_ctr_encrypt(&key, iv, sm4_test_plaintext, ctr_len, out);
	if (!equal_bytes(out, sm4_test_ctr_ciphertext, ctr_len)
		|| !equal_bytes(iv, expected_counter, sizeof(iv))) {
		return 8;
	}
	memcpy(iv, sm4_test_ctr, sizeof(iv));
	sm4_ctr_encrypt(&key, iv, out, ctr_len, out);
	if (!equal_bytes(out, sm4_test_plaintext, ctr_len)) {
		return 9;
	}

	/* 流式接口逐次核对输出长度，并在 finish 取得最后一个字节。 */
	if (sm4_ctr_encrypt_init(&stream, sm4_test_key, sm4_test_ctr) != 1) {
		return 10;
	}
	for (size_t i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
		const uint8_t *data = chunks[i] ? sm4_test_plaintext + sent : NULL;
		if (sm4_ctr_encrypt_update(&stream, data, chunks[i], out + received, &written) != 1
			|| written != expected_writes[i]) {
			return 11;
		}
		sent += chunks[i];
		received += written;
	}
	if (sm4_ctr_encrypt_finish(&stream, out + received, &written) != 1
		|| written != 1 || received + written != ctr_len
		|| !equal_bytes(out, sm4_test_ctr_ciphertext, ctr_len)) {
		return 12;
	}
	if (sm4_ctr_encrypt_init(NULL, sm4_test_key, sm4_test_ctr) != -1
		|| sm4_ctr_encrypt_update(&stream, NULL, 1, out, &written) != -1
		|| sm4_ctr_encrypt_finish(&stream, out, NULL) != -1) {
		return 13;
	}
	return 0;
}
