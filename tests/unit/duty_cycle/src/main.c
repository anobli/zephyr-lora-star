/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/* Duty-cycle accounting, with the uptime given by the test. */

#include <zephyr/ztest.h>

#include <lora_star/duty_cycle.h>
#include "duty_cycle_internal.h"

#define MIN_MS  60000LL
#define HOUR_MS (60 * MIN_MS)
#define FULL_MS 7611U /* 128 B at SF12, CR 4/8 */
#define G1      LS_DC_BAND_G1
#define G3      LS_DC_BAND_G3

static struct ls_dc dc;

static void before(void *f)
{
	ARG_UNUSED(f);
	memset(&dc, 0, sizeof(dc));
}

ZTEST(lora_star_duty_cycle, test_empty)
{
	zassert_equal(ls_dc_used_ms(&dc, G1, 0), 0);
	zassert_equal(ls_dc_used_ms(&dc, G3, 5 * HOUR_MS), 0);
	zassert_equal(ls_dc_fit_ms(&dc, G1, 36000, 0), 0);
}

/* At uptime 0 (and below, never seen): minute 0, counted. */
ZTEST(lora_star_duty_cycle, test_uptime_zero)
{
	ls_dc_record(&dc, G1, 100, 0);
	ls_dc_record(&dc, G1, 50, -5);
	zassert_equal(ls_dc_used_ms(&dc, G1, 0), 150);
	zassert_equal(ls_dc_used_ms(&dc, G1, HOUR_MS + MIN_MS - 1), 150);
	zassert_equal(ls_dc_used_ms(&dc, G1, HOUR_MS + MIN_MS), 0);
}

ZTEST(lora_star_duty_cycle, test_sum_in_a_minute)
{
	ls_dc_record(&dc, G1, 1582, 10 * MIN_MS);
	ls_dc_record(&dc, G1, 1844, 10 * MIN_MS + 30000);
	zassert_equal(ls_dc_used_ms(&dc, G1, 10 * MIN_MS + 59999), 3426);
}

/* A frame over the end of a minute: each minute gets its part. */
ZTEST(lora_star_duty_cycle, test_split)
{
	const struct ls_dc_band_state *b = &dc.band[G1];

	ls_dc_record(&dc, G1, FULL_MS, 11 * MIN_MS - 1000);
	zassert_equal(ls_dc_state_minute_ms(b, 1, 11 * MIN_MS), 1000);
	zassert_equal(ls_dc_state_minute_ms(b, 0, 11 * MIN_MS), FULL_MS - 1000);
	zassert_equal(ls_dc_used_ms(&dc, G1, 11 * MIN_MS), FULL_MS);
	zassert_equal(ls_dc_used_ms(&dc, G1, 71 * MIN_MS), FULL_MS - 1000);
	zassert_equal(ls_dc_used_ms(&dc, G1, 72 * MIN_MS), 0);
}

/* A frame at the very end of a minute counts for the whole hour after it. */
ZTEST(lora_star_duty_cycle, test_expiry)
{
	int64_t t = 3 * HOUR_MS + 18 * MIN_MS - 500;

	ls_dc_record(&dc, G1, 500, t);
	zassert_equal(ls_dc_used_ms(&dc, G1, t + HOUR_MS), 500);
	zassert_equal(ls_dc_used_ms(&dc, G1, t + HOUR_MS + 499), 500);
	zassert_equal(ls_dc_used_ms(&dc, G1, t + HOUR_MS + 500), 0);
}

/* A box used again 61 minutes later starts afresh. */
ZTEST(lora_star_duty_cycle, test_box_reused)
{
	ls_dc_record(&dc, G1, 500, 5 * MIN_MS);
	ls_dc_record(&dc, G1, 70, 66 * MIN_MS);
	zassert_equal(ls_dc_used_ms(&dc, G1, 66 * MIN_MS), 70);
}

/* The minutes without a frame are emptied: an hour before, they had some. */
ZTEST(lora_star_duty_cycle, test_skipped_minutes)
{
	ls_dc_record(&dc, G1, 500, 5 * MIN_MS);
	ls_dc_record(&dc, G1, 600, 10 * MIN_MS);
	ls_dc_record(&dc, G1, 70, 67 * MIN_MS);
	zassert_equal(ls_dc_used_ms(&dc, G1, 67 * MIN_MS), 670);
	zassert_equal(ls_dc_used_ms(&dc, G1, 71 * MIN_MS), 70);
}

/* Restored airtime fills the minutes back in time, 60 s in each. */
ZTEST(lora_star_duty_cycle, test_restore)
{
	struct ls_dc_band_state *b = &dc.band[G3];
	int64_t now = 90 * MIN_MS + 1234;

	ls_dc_record(&dc, G3, 5000, 88 * MIN_MS);
	ls_dc_state_restore(b, 100000, 1, now);
	zassert_equal(ls_dc_state_minute_ms(b, 0, now), 0);
	zassert_equal(ls_dc_state_minute_ms(b, 1, now), 60000);
	zassert_equal(ls_dc_state_minute_ms(b, 2, now), 45000, "40 s with the 5 s sent");
	zassert_equal(ls_dc_state_minute_ms(b, 3, now), 0);
	zassert_equal(ls_dc_used_ms(&dc, G3, now), 105000);

	/* Up to an hour ago; what is left is dropped. */
	ls_dc_state_restore(b, 130000, 59, now);
	zassert_equal(ls_dc_state_minute_ms(b, 59, now), 60000);
	zassert_equal(ls_dc_state_minute_ms(b, 60, now), 60000);
	zassert_equal(ls_dc_used_ms(&dc, G3, now), 225000);
	ls_dc_state_restore(b, 1000, 61, now);
	zassert_equal(ls_dc_used_ms(&dc, G3, now), 225000);
}

/* Not before the clock started. */
ZTEST(lora_star_duty_cycle, test_restore_early)
{
	ls_dc_state_restore(&dc.band[G1], 90000, 1, MIN_MS);
	zassert_equal(ls_dc_used_ms(&dc, G1, MIN_MS), 60000);
}

ZTEST(lora_star_duty_cycle, test_minute)
{
	const struct ls_dc_band_state *b = &dc.band[G1];

	ls_dc_record(&dc, G1, 20, 30 * MIN_MS);
	ls_dc_record(&dc, G1, 100, 90 * MIN_MS);
	zassert_equal(ls_dc_state_minute_ms(b, 0, 90 * MIN_MS), 100);
	zassert_equal(ls_dc_state_minute_ms(b, 1, 90 * MIN_MS), 0);
	zassert_equal(ls_dc_state_minute_ms(b, 60, 90 * MIN_MS), 20);
	zassert_equal(ls_dc_state_minute_ms(b, 61, 90 * MIN_MS), 0, "out of the last hour");
	zassert_equal(ls_dc_state_minute_ms(b, 0, 91 * MIN_MS), 0);
	zassert_equal(ls_dc_state_minute_ms(b, 1, 91 * MIN_MS), 100);
	zassert_equal(ls_dc_state_minute_ms(b, 5, 2 * MIN_MS), 0, "before the clock started");
}

ZTEST(lora_star_duty_cycle, test_long_gap)
{
	ls_dc_record(&dc, G1, 500, MIN_MS);
	zassert_equal(ls_dc_used_ms(&dc, G1, 3LL * 24 * HOUR_MS), 0);
	ls_dc_record(&dc, G1, 40, 3LL * 24 * HOUR_MS);
	zassert_equal(ls_dc_used_ms(&dc, G1, 3LL * 24 * HOUR_MS), 40);
}

/* Uptime beyond 2^32 minutes is not reached; well past 2^32 ms is fine. */
ZTEST(lora_star_duty_cycle, test_large_uptime)
{
	int64_t t = 400LL * 24 * HOUR_MS;

	ls_dc_record(&dc, G1, 900, t);
	zassert_equal(ls_dc_used_ms(&dc, G1, t + 30 * MIN_MS), 900);
	zassert_equal(ls_dc_fit_ms(&dc, G1, 36000, t), (uint32_t)(HOUR_MS + MIN_MS - (t % MIN_MS)));
}

ZTEST(lora_star_duty_cycle, test_bands_apart)
{
	ls_dc_record(&dc, G1, 100, 0);
	ls_dc_record(&dc, G3, 7000, 0);
	zassert_equal(ls_dc_used_ms(&dc, G1, 0), 100);
	zassert_equal(ls_dc_used_ms(&dc, G3, 0), 7000);
}

/* Frames back to back for two minutes: both full, at 60 s. */
ZTEST(lora_star_duty_cycle, test_full_minute)
{
	const struct ls_dc_band_state *b = &dc.band[G3];

	for (int i = 0; i < 17; i++) {
		ls_dc_record(&dc, G3, FULL_MS, 2 * MIN_MS + i * FULL_MS);
	}
	zassert_equal(ls_dc_state_minute_ms(b, 2, 4 * MIN_MS), 60000);
	zassert_equal(ls_dc_state_minute_ms(b, 1, 4 * MIN_MS), 60000);
	zassert_equal(ls_dc_state_minute_ms(b, 0, 4 * MIN_MS), 17 * FULL_MS - 120000);
}

ZTEST(lora_star_duty_cycle, test_band_of)
{
	zassert_equal(ls_dc_band_of(868100000), G1);
	zassert_equal(ls_dc_band_of(868000000), G1);
	zassert_equal(ls_dc_band_of(868600000), G1);
	zassert_equal(ls_dc_band_of(869400000), G3);
	zassert_equal(ls_dc_band_of(869525000), G3);
	zassert_equal(ls_dc_band_of(869650000), G3);
	zassert_equal(ls_dc_band_of(869399999), G1, "off band: the strictest");
	zassert_equal(ls_dc_band_of(869650001), G1);
	zassert_equal(ls_dc_band_of(915000000), G1);

	zassert_true(ls_dc_in_band(868100000));
	zassert_true(ls_dc_in_band(869525000));
	zassert_false(ls_dc_in_band(868700000));
	zassert_false(ls_dc_in_band(915000000));
}

ZTEST(lora_star_duty_cycle, test_limits)
{
	zassert_equal(ls_dc_limit_ms(G1), 36000);
	zassert_equal(ls_dc_limit_ms(G3), 360000);
}

/* Fits now, never (beyond the limit), or once the oldest minutes leave. */
ZTEST(lora_star_duty_cycle, test_fit)
{
	int64_t now = 30 * MIN_MS + 20000;

	zassert_equal(ls_dc_fit_ms(&dc, G1, 36001, now), UINT32_MAX);

	ls_dc_record(&dc, G1, 20000, 10 * MIN_MS + 5000); /* leaves at 71 min */
	ls_dc_record(&dc, G1, 10000, 20 * MIN_MS);        /* leaves at 81 min */
	zassert_equal(ls_dc_fit_ms(&dc, G1, 6000, now), 0);
	zassert_equal(ls_dc_fit_ms(&dc, G1, 6001, now), 71 * MIN_MS - now);
	zassert_equal(ls_dc_fit_ms(&dc, G1, 26001, now), 81 * MIN_MS - now);
	zassert_equal(ls_dc_fit_ms(&dc, G1, 36000, now), 81 * MIN_MS - now);
	/* Once it is due, it fits. */
	zassert_equal(ls_dc_fit_ms(&dc, G1, 6001, 71 * MIN_MS), 0);
}

/* The minute in progress leaves last, an hour after it ended. */
ZTEST(lora_star_duty_cycle, test_fit_current_minute)
{
	int64_t now = 2 * HOUR_MS + 20000;

	ls_dc_record(&dc, G1, 36000, now);
	zassert_equal(ls_dc_fit_ms(&dc, G1, 1, now), HOUR_MS + 40000);
}

ZTEST_SUITE(lora_star_duty_cycle, NULL, NULL, before, NULL, NULL);
