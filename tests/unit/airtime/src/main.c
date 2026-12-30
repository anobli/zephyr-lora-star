/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Time on air: golden values from Semtech's formula, computed separately
 * (exact fractions, rounded up), and what the stack derives from it.
 */

#include <zephyr/ztest.h>

#include <lora_star/frame.h>
#include "airtime.h"
#include "radio.h"

struct golden {
	size_t len;
	unsigned int sf, bw, cr, preamble;
	uint32_t ms;
};

static const struct golden goldens[] = {
	/* LoRa Star: SF12, BW125, preamble 12, CR 4/8 and 4/5. */
	{14, 12, 125, 8, 12, 1582},
	{20, 12, 125, 8, 12, 1844},
	{34, 12, 125, 8, 12, 2630},
	{128, 12, 125, 8, 12, 7611},
	{255, 12, 125, 8, 12, 14164},
	{14, 12, 125, 5, 12, 1287},
	{34, 12, 125, 5, 12, 1942},
	{128, 12, 125, 5, 12, 5055},
	/* The test profile, SF7. */
	{14, 7, 125, 8, 12, 66},
	{128, 7, 125, 8, 12, 337},
	/* Others: no payload, SF11 (low data rate optimisation), wider bands. */
	{0, 7, 125, 5, 8, 26},
	{20, 11, 125, 8, 12, 1053},
	{51, 9, 250, 5, 8, 165},
	{20, 10, 500, 6, 8, 103},
};

ZTEST(airtime, test_golden_values)
{
	ARRAY_FOR_EACH_PTR(goldens, g) {
		uint32_t ms = ls_airtime_ms(g->len, g->sf, g->bw, g->cr, g->preamble);

		zassert_equal(ms, g->ms, "%zu B SF%u BW%u CR4/%u pre %u: %u ms, expected %u",
			      g->len, g->sf, g->bw, g->cr, g->preamble, ms, g->ms);
	}
}

ZTEST(airtime, test_invalid_settings)
{
	zassert_equal(ls_airtime_ms(10, 5, 125, 5, 8), 0);
	zassert_equal(ls_airtime_ms(10, 13, 125, 5, 8), 0);
	zassert_equal(ls_airtime_ms(10, 7, 100, 5, 8), 0);
	zassert_equal(ls_airtime_ms(10, 7, 125, 4, 8), 0);
	zassert_equal(ls_airtime_ms(10, 7, 125, 9, 8), 0);
}

/* Never shorter for a longer frame, or a slower setting. */
ZTEST(airtime, test_monotonic)
{
	for (unsigned int sf = 7; sf <= 12; sf++) {
		for (size_t len = 1; len <= 255; len++) {
			zassert_true(ls_airtime_ms(len, sf, 125, 8, 12) >=
				     ls_airtime_ms(len - 1, sf, 125, 8, 12));
			zassert_true(ls_airtime_ms(len, sf, 125, 8, 12) >=
				     ls_airtime_ms(len, sf, 125, 5, 12));
			if (sf > 7) {
				zassert_true(ls_airtime_ms(len, sf, 125, 8, 12) >
					     ls_airtime_ms(len, sf - 1, 125, 8, 12));
			}
		}
	}
}

/* The stack: its own frames at its coding rate, its peer's at 4/8. */
ZTEST(airtime, test_stack_airtime)
{
	size_t len = LS_FRAME_SIZE(LS_MAX_PAYLOAD_SIZE);

	zassert_equal(ls_radio_airtime_ms(NULL, len),
		      ls_airtime_ms(len, CONFIG_LORA_STAR_MODEM_SF, 125, LS_CODING_RATE, 12));
	zassert_equal(ls_radio_peer_airtime_ms(len),
		      ls_airtime_ms(len, CONFIG_LORA_STAR_MODEM_SF, 125, 8, 12));
	zassert_true(ls_radio_peer_airtime_ms(len) >= ls_radio_airtime_ms(NULL, len));
#ifdef CONFIG_LORA_STAR_CODING_RATE_4_5
	zassert_equal(LS_CODING_RATE, 5);
#else
	zassert_equal(LS_CODING_RATE, 8);
#endif
}

ZTEST_SUITE(airtime, NULL, NULL, NULL, NULL, NULL);
