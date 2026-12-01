// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <shirudo/string.h>

#include "tpm.h"

static __u64 now_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;
	return (__u64)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static int read_single(struct tpm *tpm, __u32 mask,
		       __u8 values[24][TPM_DIGEST_LEN])
{
	__u32 i;
	int ret;

	for (i = 0; i < 24; i++) {
		if (!(mask & (1u << i)))
			continue;
		ret = tpm_pcr_read(tpm, i, values[i]);
		if (ret)
			return ret;
	}
	return 0;
}

static int read_batch(struct tpm *tpm, __u32 mask,
		      __u8 values[24][TPM_DIGEST_LEN])
{
	return tpm_pcr_read_mask(tpm, mask, values);
}

static int same_selected(__u32 mask, __u8 a[24][TPM_DIGEST_LEN],
			 __u8 b[24][TPM_DIGEST_LEN])
{
	__u32 i;

	for (i = 0; i < 24; i++) {
		if ((mask & (1u << i)) &&
		    memcmp(a[i], b[i], TPM_DIGEST_LEN))
			return 0;
	}
	return 1;
}

static int bench(const char *name, struct tpm *tpm, __u32 mask,
		 __u32 iterations,
		 int (*read)(struct tpm *, __u32,
			     __u8[24][TPM_DIGEST_LEN]))
{
	__u8 values[24][TPM_DIGEST_LEN] = {};
	__u64 start, end;
	__u32 i;
	int ret;

	for (i = 0; i < 3; i++) {
		ret = read(tpm, mask, values);
		if (ret)
			return ret;
	}
	start = now_ns();
	for (i = 0; i < iterations; i++) {
		ret = read(tpm, mask, values);
		if (ret)
			return ret;
	}
	end = now_ns();
	if (!start || end < start)
		return -EIO;
	printf("%s mask=0x%06x iterations=%u total_ns=%llu ns_per_iter=%llu\n",
	       name, mask, iterations, end - start,
	       (end - start) / iterations);
	return 0;
}

int main(int argc, char **argv)
{
	const char *mask_str;
	struct tpm *tpm = NULL;
	__u64 parsed;
	__u32 mask, iterations = 100;
	int ret;

	if (argc < 3 || argc > 4) {
		fprintf(stderr,
			"usage: %s single|batch|both <mask-hex> [iterations]\n",
			argv[0]);
		return 2;
	}
	mask_str = argv[2];
	str_skip_prefix(&mask_str, "0x");
	if (parse_x64(mask_str, strlen(mask_str), 0x00FFFFFFu, &parsed)) {
		fprintf(stderr, "bad mask '%s'\n", argv[2]);
		return 2;
	}
	mask = (__u32)parsed;
	if (argc == 4 &&
	    (parse_u64(argv[3], strlen(argv[3]), 1000000, &parsed) ||
	     !parsed)) {
		fprintf(stderr, "bad iteration count '%s'\n", argv[3]);
		return 2;
	}
	if (argc == 4)
		iterations = (__u32)parsed;
	ret = tpm_open(&tpm);
	if (ret) {
		fprintf(stderr, "tpm_open: %s\n", strerror(-ret));
		return 1;
	}
	if (!strcmp(argv[1], "single")) {
		ret = bench("single", tpm, mask, iterations, read_single);
	} else if (!strcmp(argv[1], "batch")) {
		ret = bench("batch", tpm, mask, iterations, read_batch);
	} else if (!strcmp(argv[1], "both")) {
		__u8 single[24][TPM_DIGEST_LEN] = {};
		__u8 batch[24][TPM_DIGEST_LEN] = {};

		ret = read_single(tpm, mask, single);
		if (!ret)
			ret = read_batch(tpm, mask, batch);
		if (!ret && !same_selected(mask, single, batch)) {
			fprintf(stderr, "single and batch reads differ\n");
			ret = -EIO;
		}
		if (!ret)
			ret = bench("single", tpm, mask, iterations,
				    read_single);
		if (!ret)
			ret = bench("batch", tpm, mask, iterations,
				    read_batch);
	} else {
		fprintf(stderr, "unknown mode '%s'\n", argv[1]);
		ret = 2;
	}
	if (ret)
		fprintf(stderr, "bench: %s\n", strerror(-ret));
	tpm_close(tpm);
	return ret ? 1 : 0;
}
