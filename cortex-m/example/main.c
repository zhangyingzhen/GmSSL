/* SPDX-License-Identifier: Apache-2.0 */
#include <gmssl/cortex_m_verify.h>
#include "test_vectors.h"

int main(void)
{
	return gmssl_firmware_verify(test_app, sizeof(test_app), test_digest,
		test_key, test_id, sizeof(test_id), test_sig) == 1 ? 0 : 1;
}
