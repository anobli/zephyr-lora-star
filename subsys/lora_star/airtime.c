/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include "airtime.h"

/*
 * Semtech's formula (SX1261/2 datasheet, AN1200.13):
 *   Tsym     = 2^SF / BW
 *   Tpream   = (preamble + 4.25) * Tsym
 *   Npayload = 8 + max(ceil((8L - 4SF + 28 + 16CRC - 20IH) / (4(SF - 2DE))) * CR, 0)
 * with CRC = 1, IH = 0 (explicit header), DE = 1 at SF11/12 and 125 kHz,
 * CR = 5..8 (4/5..4/8). Computed in ns, exact for these bandwidths.
 */
uint32_t ls_airtime_ms(size_t len, unsigned int sf, unsigned int bw_khz, unsigned int cr,
		       unsigned int preamble)
{
	unsigned int de;
	int64_t num;
	int64_t blocks;
	uint64_t tsym_ns, npayload, total_ns;

	if (sf < 6 || sf > 12 || cr < 5 || cr > 8 ||
	    (bw_khz != 125 && bw_khz != 250 && bw_khz != 500)) {
		return 0;
	}

	de = (sf >= 11 && bw_khz == 125) ? 1 : 0;
	tsym_ns = ((uint64_t)1000000 << sf) / bw_khz;

	num = 8 * (int64_t)len - 4 * (int64_t)sf + 28 + 16;
	blocks = num > 0 ? (num + 4 * (sf - 2 * de) - 1) / (4 * (sf - 2 * de)) : 0;
	npayload = 8 + (uint64_t)blocks * cr;

	/* (preamble + 4.25) * Tsym, without the fraction. */
	total_ns = ((4 * (uint64_t)preamble + 17) * tsym_ns) / 4 + npayload * tsym_ns;

	return (uint32_t)((total_ns + 999999) / 1000000);
}
