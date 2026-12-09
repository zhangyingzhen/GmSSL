/* SPDX-License-Identifier: Apache-2.0 */
#include <gmssl/cortex_m_verify.h>
#include "test_vectors.h"

#ifdef GMSSL_SM4_SELFTEST
int sm4_selftest(void);
#endif

int main(void)
{
	int verified = gmssl_firmware_verify(test_app, sizeof(test_app), test_digest,
		test_key, test_id, sizeof(test_id), test_sig);
#ifdef GMSSL_SM4_SELFTEST
	/* 组合示例先验签，再用公开向量执行 SM4。SM4 测试返回码从 2 开始。 */
	return verified == 1 ? sm4_selftest() : 1;
#else
	return verified == 1 ? 0 : 1;
#endif
}
