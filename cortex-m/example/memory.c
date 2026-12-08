/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

/* Local freestanding C runtime for the standalone image. */
void *memcpy(void *dest, const void *src, size_t len)
{
	unsigned char *out = dest;
	const unsigned char *in = src;

	for (size_t i = 0; i < len; i++) {
		out[i] = in[i];
	}
	return dest;
}

void *memset(void *dest, int c, size_t len)
{
	unsigned char *out = dest;

	for (size_t i = 0; i < len; i++) {
		out[i] = (unsigned char)c;
	}
	return dest;
}
