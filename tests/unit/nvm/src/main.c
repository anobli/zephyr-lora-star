/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The duty cycle kept across reboots (lora_star/nvm.h). A reboot is
 * ls_nvm_boot() again, in the LoRa Star thread: the backend (flash, the
 * emulated BBRAM, the test's own) and the emulated RTC keep their state,
 * as across a real reboot. The RTC is moved to stand for the time off;
 * without its time (TEST_RTC_UNSET, or no CONFIG_RTC), the time off is not
 * known and counts as none.
 */

#include <errno.h>
#include <string.h>
#include <time.h>

#include <zephyr/kernel.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/rtc.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/timeutil.h>
#include <zephyr/ztest.h>
#include "ls_fake_radio.h"

#ifdef CONFIG_BBRAM
#include <zephyr/drivers/bbram.h>
#endif

#include <lora_star/lora_star.h>
#include <lora_star/duty_cycle.h>
#include <lora_star/nvm.h>

#include "duty_cycle_internal.h"
#include "event.h"
#include "mac.h"
#include "nvm_internal.h"

#define NODE_LIMIT 36000U
/* Over 100 ms at SF7: each frame changes the record. */
#define FRAME_LEN  100U

#define FLASH IS_ENABLED(CONFIG_LORA_STAR_NVM_FLASH)
#define RAM                                                                                        \
	(IS_ENABLED(CONFIG_LORA_STAR_NVM_BBRAM) || IS_ENABLED(CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM))
/* No RTC time: the time off is not known. */
#define UNSET (IS_ENABLED(TEST_RTC_UNSET) || !IS_ENABLED(CONFIG_RTC))

#ifdef CONFIG_LORA_STAR_NVM_FLASH_GUARD_PERCENT
#define GUARD_MS (NODE_LIMIT * CONFIG_LORA_STAR_NVM_FLASH_GUARD_PERCENT / 100U)
#else
#define GUARD_MS 0U
#endif

static struct ls_ctx *g_ctx;

/* ---------------------------------------------------------------------- */
/* The test's own backend: RAM, as BBRAM would be. */

static uint8_t custom_rec[sizeof(struct ls_nvm_dc_rec)];
static bool custom_has;
static uint32_t custom_loads;

static int custom_load(enum ls_nvm_group group, void *buf, size_t len, void *user_data)
{
	/* In the LoRa Star thread: counted, checked by the test. */
	if (group == LS_NVM_GROUP_DC && user_data == &custom_has) {
		custom_loads++;
	}
	if (!custom_has) {
		return -ENOENT;
	}
	memcpy(buf, custom_rec, MIN(len, sizeof(custom_rec)));
	return 0;
}

static int custom_store(enum ls_nvm_group group, const void *buf, size_t len, void *user_data)
{
	if (group != LS_NVM_GROUP_DC || len != sizeof(custom_rec)) {
		return -EINVAL;
	}
	memcpy(custom_rec, buf, len);
	custom_has = true;
	return 0;
}

static int custom_erase(enum ls_nvm_group group, void *user_data)
{
	custom_has = false;
	return 0;
}

static const struct ls_nvm_backend custom_backend = {
	.load = custom_load,
	.store = custom_store,
	.erase = custom_erase,
	.ram_like = true,
	.user_data = &custom_has,
};

/* ---------------------------------------------------------------------- */

static int boot_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	ls_nvm_boot(ctx);
	return 0;
}

static void reboot(void)
{
	zassert_ok(ls_call_sync(g_ctx, boot_fn, NULL));
}

static int raw_fn(struct ls_ctx *ctx, void *arg)
{
	static const uint8_t frame[FRAME_LEN] = {0x5A};

	ARG_UNUSED(arg);
	return ls_mac_send_raw(ctx, frame, sizeof(frame));
}

/* Send n frames, never refused: their airtime. */
static uint32_t send(uint32_t n)
{
	for (uint32_t i = 0; i < n; i++) {
		zassert_ok(ls_call_sync(g_ctx, raw_fn, NULL));
	}
	return n * ls_mac_airtime_ms(g_ctx, FRAME_LEN);
}

static uint32_t used(void)
{
	struct ls_dc_info info;

	zassert_ok(ls_dc_get(g_ctx, &info));
	return info.used_ms;
}

static uint32_t stores(void)
{
	return ls_nvm_store_count(LS_NVM_GROUP_DC);
}

/* What a store of ms restores: rounded up to the record's unit. */
static uint32_t rounded(uint32_t ms)
{
	return ROUND_UP(ms, LS_NVM_DC_UNIT_MS);
}

/* The airtime a reboot starts with, nothing kept: the guard on flash. */
static uint32_t fresh(void)
{
	return FLASH ? GUARD_MS : 0U;
}

#ifdef CONFIG_RTC
static const struct device *const rtc = DEVICE_DT_GET(DT_ALIAS(rtc));

/* 2026-01-01 00:00:00, a Thursday. */
static void rtc_set(void)
{
	static const struct rtc_time t = {
		.tm_year = 126,
		.tm_mon = 0,
		.tm_mday = 1,
		.tm_wday = 4,
		.tm_isdst = -1,
	};

	zassert_ok(rtc_set_time(rtc, &t));
}

/* Move the RTC by s seconds: the time off. */
static void rtc_shift(int64_t s)
{
	struct rtc_time rt;
	struct tm tm;
	time_t t;

	zassert_ok(rtc_get_time(rtc, &rt));
	t = (time_t)(timeutil_timegm64(rtc_time_to_tm(&rt)) + s);
	zassert_not_null(gmtime_r(&t, &tm));
	memset(&rt, 0, sizeof(rt));
	memcpy(&rt, &tm, sizeof(tm));
	rt.tm_isdst = -1;
	zassert_ok(rtc_set_time(rtc, &rt));
}
#else
static void rtc_set(void)
{
}

static void rtc_shift(int64_t s)
{
	ARG_UNUSED(s);
}
#endif

/* The record stored is damaged. */
static void corrupt(void)
{
	static const uint8_t junk[sizeof(struct ls_nvm_dc_rec)] = {
		1, 0, sizeof(struct ls_nvm_dc_rec), LS_NVM_DC_BANDS, 0xAA, 0xBB};

#if defined(CONFIG_LORA_STAR_NVM_BBRAM)
	const struct device *bb = DEVICE_DT_GET(DT_CHOSEN(lora_star_bbram));

	zassert_ok(bbram_write(bb, CONFIG_LORA_STAR_NVM_BBRAM_OFFSET, sizeof(junk), junk));
#elif defined(CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM)
	memcpy(custom_rec, junk, sizeof(junk));
#else
	zassert_ok(settings_save_one("ls/nvm/0", junk, sizeof(junk)));
#endif
}

static void *nvm_setup(void)
{
	if (IS_ENABLED(CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM)) {
		zassert_equal(ls_nvm_set_backend(NULL), -EINVAL);
		zassert_ok(ls_nvm_set_backend(&custom_backend));
	}
	if (!UNSET) {
		rtc_set();
	}
	ls_fake_radio_reset();
	g_ctx = ls_init(ls_fake_radio_dev());
	zassert_not_null(g_ctx);
	return NULL;
}

static void nvm_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	g_ctx->role = LS_ROLE_NODE;
	/* The flash timer started again, then nothing spent, nothing kept. */
	reboot();
	zassert_ok(ls_dc_reset(g_ctx));
}

/* ---------------------------------------------------------------------- */

/* The record: pure encoding and decoding. */
ZTEST(lora_star_nvm, test_record_encode)
{
	static const enum ls_dc_band g3 = LS_DC_BAND_G3;
	struct ls_dc dc = {0};
	struct ls_nvm_dc_rec rec;
	int64_t now = LS_DC_CLOCK_BASE_MS + 30 * 60000LL + 1234;
	struct ls_dc_band_state *b = &dc.band[LS_DC_BAND_G3];

	/* Ages 60 and 59 (slot 11), 5 (slot 1), 4 and 0 (slot 0). */
	ls_dc_state_record(b, 500, now - 60 * 60000LL);
	ls_dc_state_record(b, 700, now - 59 * 60000LL);
	ls_dc_state_record(b, 100, now - 5 * 60000LL);
	ls_dc_state_record(b, 150, now - 4 * 60000LL);
	ls_dc_state_record(b, 1, now);
	/* Another band, not listed: not in the record. */
	ls_dc_state_record(&dc.band[LS_DC_BAND_G1], 900, now);

	ls_nvm_dc_encode(&dc, &g3, 1, now, 1000, &rec);
	zassert_equal(rec.bands, LS_NVM_DC_BANDS);
	zassert_equal(rec.time_s, 1000);
	zassert_equal(rec.b[0].band, LS_DC_BAND_G3);
	zassert_equal(rec.b[0].slot[0], 2, "151 ms rounded up");
	zassert_equal(rec.b[0].slot[1], 1);
	zassert_equal(rec.b[0].slot[11], 12);
	for (int k = 2; k < 11; k++) {
		zassert_equal(rec.b[0].slot[k], 0);
	}
	for (size_t j = 1; j < LS_NVM_DC_BANDS; j++) {
		zassert_equal(rec.b[j].band, UINT8_MAX, "an entry not listed");
	}
}

ZTEST(lora_star_nvm, test_record_decode)
{
	static const enum ls_dc_band g1 = LS_DC_BAND_G1;
	struct ls_dc src = {0};
	struct ls_nvm_dc_rec rec, bad;
	struct ls_dc dc;
	int64_t now = LS_DC_CLOCK_BASE_MS + 30 * 60000LL;

	ls_dc_state_record(&src.band[LS_DC_BAND_G1], 2000, now - 7 * 60000LL);
	ls_dc_state_record(&src.band[LS_DC_BAND_G1], 1000, now);
	ls_nvm_dc_encode(&src, &g1, 1, now, 100000, &rec);

	/* No time off: slot 1 at age 5. */
	memset(&dc, 0, sizeof(dc));
	zassert_true(ls_nvm_dc_decode(&rec, now, 100000, &dc));
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now), 3000);
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now + 55 * 60000LL), 3000);
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now + 56 * 60000LL), 1000);
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G3, now), 0);

	/* 54.5 minutes off: counted as 53, the slots at ages 53 and 58. */
	memset(&dc, 0, sizeof(dc));
	zassert_true(ls_nvm_dc_decode(&rec, now, 100000 + 54 * 60 + 30, &dc));
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now), 3000);
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now + 3 * 60000LL), 1000);
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now + 8 * 60000LL), 0);

	/* An hour and more off: nothing. */
	memset(&dc, 0, sizeof(dc));
	zassert_true(ls_nvm_dc_decode(&rec, now, 100000 + 62 * 60, &dc));
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now), 0);

	/* Time off not known (RTC set back, no time now): as if none. */
	memset(&dc, 0, sizeof(dc));
	zassert_true(ls_nvm_dc_decode(&rec, now, 99999, &dc));
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now + 55 * 60000LL), 3000);
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now + 60 * 60000LL), 0);
	memset(&dc, 0, sizeof(dc));
	zassert_true(ls_nvm_dc_decode(&rec, now, 0, &dc));
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now + 55 * 60000LL), 3000);

	/* Nor if saved without the time, though the RTC has it now. */
	ls_nvm_dc_encode(&src, &g1, 1, now, 0, &bad);
	memset(&dc, 0, sizeof(dc));
	zassert_true(ls_nvm_dc_decode(&bad, now, 100000, &dc));
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now + 55 * 60000LL), 3000);

	/* Refused: damaged, unknown. */
	bad = rec;
	bad.b[0].slot[3] ^= 1;
	zassert_false(ls_nvm_dc_decode(&bad, now, 100000, &dc));
	bad = rec;
	bad.version++;
	zassert_false(ls_nvm_dc_decode(&bad, now, 100000, &dc));
	memset(&bad, 0, sizeof(bad));
	zassert_false(ls_nvm_dc_decode(&bad, now, 100000, &dc));
}

/* A busy slot: its airtime goes back in time from its latest minute, 60 s in each. */
ZTEST(lora_star_nvm, test_record_decode_busy)
{
	static const enum ls_dc_band g1 = LS_DC_BAND_G1;
	struct ls_dc src = {0}, dc = {0};
	const struct ls_dc_band_state *b = &dc.band[LS_DC_BAND_G1];
	struct ls_nvm_dc_rec rec;
	int64_t now = LS_DC_CLOCK_BASE_MS;

	ls_dc_state_restore(&src.band[LS_DC_BAND_G1], 100000, 1, now);
	ls_nvm_dc_encode(&src, &g1, 1, now, 100000, &rec);
	zassert_equal(rec.b[0].slot[0], 1000);

	zassert_true(ls_nvm_dc_decode(&rec, now, 100000, &dc));
	zassert_equal(ls_dc_state_minute_ms(b, 0, now), 0);
	zassert_equal(ls_dc_state_minute_ms(b, 1, now), 60000);
	zassert_equal(ls_dc_state_minute_ms(b, 2, now), 40000);
	zassert_equal(ls_dc_used_ms(&dc, LS_DC_BAND_G1, now), 100000);
}

/* ---------------------------------------------------------------------- */

/* The airtime spent before a reboot is still spent after it. */
ZTEST(lora_star_nvm, test_restored)
{
	uint32_t spent = send(3);

	zassert_equal(used(), spent);
	/* Not flushed: on flash, under the guard, which the boot counts. */
	reboot();
	zassert_true(used() >= spent, "%u < %u: a reboot forgot the airtime", used(), spent);
	if (RAM) {
		zassert_equal(used(), rounded(spent));
	}
}

/* Flushed, on flash: the airtime stored, plus the guard. */
ZTEST(lora_star_nvm, test_flushed)
{
	uint32_t spent = send(3);

	zassert_ok(ls_nvm_flush(g_ctx));
	reboot();
	zassert_equal(used(), rounded(spent) + fresh());
}

/* The time off counts: half an hour later still spent, an hour later gone. */
ZTEST(lora_star_nvm, test_time_off)
{
	uint32_t spent;

	if (UNSET) {
		ztest_test_skip();
	}

	spent = send(3);
	zassert_ok(ls_nvm_flush(g_ctx));
	rtc_shift(30 * 60);
	reboot();
	zassert_equal(used(), rounded(spent) + fresh());

	zassert_ok(ls_dc_reset(g_ctx));
	spent = send(3);
	zassert_ok(ls_nvm_flush(g_ctx));
	rtc_shift(62 * 60);
	reboot();
	zassert_equal(used(), fresh(), "an hour off, the airtime is still spent");
}

/* The RTC set back: the time off is not known, all of it is kept. */
ZTEST(lora_star_nvm, test_rtc_back)
{
	uint32_t spent;

	if (UNSET) {
		ztest_test_skip();
	}
	spent = send(3);
	zassert_ok(ls_nvm_flush(g_ctx));
	rtc_shift(-10 * 60);
	reboot();
	zassert_equal(used(), rounded(spent) + fresh());
}

/* A damaged record: nothing is kept. */
ZTEST(lora_star_nvm, test_damaged)
{
	send(3);
	zassert_ok(ls_nvm_flush(g_ctx));
	corrupt();
	reboot();
	zassert_equal(used(), fresh());

#ifdef CONFIG_LORA_STAR_NVM_BBRAM
	/* The battery lost. */
	send(3);
	zassert_ok(bbram_emul_set_invalid(DEVICE_DT_GET(DT_CHOSEN(lora_star_bbram)), true));
	reboot();
	zassert_equal(used(), 0);
#endif
#ifdef CONFIG_LORA_STAR_NVM_FLASH
	/* Wrong length. */
	zassert_ok(settings_save_one("ls/nvm/0", "junk", 4));
	reboot();
	zassert_equal(used(), fresh());
#endif
}

/* ls_dc_reset() and ls_factory_reset() erase it. */
ZTEST(lora_star_nvm, test_erased)
{
	send(3);
	zassert_ok(ls_nvm_flush(g_ctx));
	zassert_ok(ls_dc_reset(g_ctx));
	reboot();
	zassert_equal(used(), fresh());

	send(3);
	zassert_ok(ls_nvm_flush(g_ctx));
	zassert_ok(ls_factory_reset());
	reboot();
	zassert_equal(used(), fresh());
}

/* Restored into the band it was spent on, whatever the role now. */
struct band_used {
	enum ls_dc_band band;
	uint32_t ms;
};

static int band_used_fn(struct ls_ctx *ctx, void *arg)
{
	struct band_used *b = arg;

	b->ms = ls_dc_used_ms(&ctx->_dc, b->band, ls_dc_now());
	return 0;
}

ZTEST(lora_star_nvm, test_band_kept)
{
	struct band_used b = {.band = LS_DC_BAND_G3};
	uint32_t spent;

	g_ctx->role = LS_ROLE_COORDINATOR;
	spent = send(3);
	zassert_ok(ls_nvm_flush(g_ctx));
	g_ctx->role = LS_ROLE_NODE;
	reboot();
	zassert_ok(ls_call_sync(g_ctx, band_used_fn, &b));
	zassert_true(b.ms >= spent, "the coordinator's airtime not restored");
	/* Booting as a node again and again keeps it. */
	reboot();
	reboot();
	zassert_ok(ls_call_sync(g_ctx, band_used_fn, &b));
	zassert_true(b.ms >= spent, "the coordinator's airtime lost by later boots");
}

/* RAM-like: stored before each frame goes out, nothing else. */
ZTEST(lora_star_nvm, test_ram_each_frame)
{
	uint32_t n;

	if (!RAM) {
		ztest_test_skip();
	}
	n = stores();
	send(1);
	zassert_equal(stores(), n + 1);
	send(1);
	zassert_equal(stores(), n + 2);
	zassert_ok(ls_nvm_flush(g_ctx));
	zassert_equal(stores(), n + 2, "flushed with nothing to store");
}

/* Flash: each boot counts the guard and stores it, until full. */
ZTEST(lora_star_nvm, test_flash_boot_guard)
{
	/* (No guard without flash: skipped.) */
	uint32_t boots = DIV_ROUND_UP(NODE_LIMIT, MAX(GUARD_MS, 1U));

	if (!FLASH) {
		ztest_test_skip();
	}
	for (uint32_t i = 1; i <= boots; i++) {
		reboot();
		zassert_equal(used(), MIN(i * GUARD_MS, NODE_LIMIT), "boot %u", i);
		zassert_equal(stores(), 1, "boot %u: the guard not stored", i);
	}
	/* Full: a reboot loop sends nothing, and writes no flash. */
	zassert_true(ls_dc_wait_ms(g_ctx, 1) > 0);
	reboot();
	zassert_equal(used(), NODE_LIMIT);
	zassert_equal(stores(), 0, "stored while full");
}

/* A crash during a frame (SF12, 128 bytes: longer than the flash guard): still counted. */
static int crash_mid_frame_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	/* What the stack does before a frame goes out; the reboot comes before it ends. */
	ls_nvm_dc_pre_tx(ctx, LS_DC_BAND_G1, 7611, ls_dc_now());
	return 0;
}

ZTEST(lora_star_nvm, test_crash_during_frame)
{
	zassert_ok(ls_call_sync(g_ctx, crash_mid_frame_fn, NULL));
	reboot();
	zassert_true(used() >= 7611, "%u: the frame on air at the crash forgotten", used());
}

/* Flash: a reboot loop sending under the guard each time loses nothing. */
ZTEST(lora_star_nvm, test_flash_reboot_loop)
{
	uint32_t air = ls_mac_airtime_ms(g_ctx, FRAME_LEN);
	uint32_t per_boot = (GUARD_MS - 1) / air;
	uint32_t real = 0;

	if (!FLASH) {
		ztest_test_skip();
	}
	reboot();
	for (int i = 0; i < 5; i++) {
		real += send(per_boot);
		reboot();
		zassert_true(used() >= real, "boot %d: %u < %u sent", i, used(), real);
	}
}

/* Flash: stored once the guard went unsaved. */
ZTEST(lora_star_nvm, test_flash_early_save)
{
	uint32_t air = ls_mac_airtime_ms(g_ctx, FRAME_LEN);
	uint32_t frames = DIV_ROUND_UP(GUARD_MS, air);
	uint32_t n;

	if (!FLASH) {
		ztest_test_skip();
	}
	n = stores();
	send(frames - 1);
	zassert_equal(stores(), n, "stored under the guard");
	send(1);
	zassert_equal(stores(), n + 1, "not stored at the guard");
}

/* Flash: every CONFIG_LORA_STAR_NVM_FLASH_SAVE_MIN minutes, if it changed. */
ZTEST(lora_star_nvm, test_flash_periodic)
{
	uint32_t n;

	if (!FLASH) {
		ztest_test_skip();
	}
	n = stores();
	send(1);
	k_sleep(K_SECONDS(61));
	zassert_equal(stores(), n + 1, "not stored by the timer");
	k_sleep(K_SECONDS(61));
	zassert_equal(stores(), n + 1, "stored, nothing changed");
}

/* Flash: ls_nvm_flush() stores what changed only. */
ZTEST(lora_star_nvm, test_flash_flush)
{
	uint32_t n;

	if (!FLASH) {
		ztest_test_skip();
	}
	n = stores();
	zassert_ok(ls_nvm_flush(g_ctx));
	zassert_equal(stores(), n);
	send(1);
	zassert_ok(ls_nvm_flush(g_ctx));
	zassert_equal(stores(), n + 1);
	zassert_ok(ls_nvm_flush(g_ctx));
	zassert_equal(stores(), n + 1);
}

/* No RTC time: kept across the reboot, then an hour of uptime clears it. */
ZTEST(lora_star_nvm, test_no_time_kept)
{
	uint32_t spent;

	if (!UNSET) {
		ztest_test_skip();
	}
	spent = send(3);
	zassert_ok(ls_nvm_flush(g_ctx));
	reboot();
	zassert_equal(used(), rounded(spent) + fresh());
	k_sleep(K_MINUTES(50));
	zassert_equal(used(), rounded(spent) + fresh());
	k_sleep(K_MINUTES(11));
	zassert_equal(used(), 0);
}

/*
 * No RTC time: the airtime ages in the record while the device is up and
 * silent, else one rebooting within the hour would never get it back.
 */
ZTEST(lora_star_nvm, test_no_time_ages)
{
	if (!UNSET) {
		ztest_test_skip();
	}
	send(3);
	for (int i = 0; i < 12; i++) {
		k_sleep(K_MINUTES(20));
		reboot();
	}
	if (RAM) {
		zassert_equal(used(), 0, "%u ms never aged", used());
	} else {
		/* Each boot counts the guard: 12 of them would fill the band. */
		zassert_true(used() < NODE_LIMIT, "the guards never aged");
	}
}

/* The backend is given before ls_init(), and only a custom one. */
ZTEST(lora_star_nvm, test_set_backend)
{
	if (IS_ENABLED(CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM)) {
		zassert_equal(ls_nvm_set_backend(&custom_backend), -EBUSY);
		zassert_true(custom_loads > 0, "the custom backend not used");
	} else {
		zassert_equal(ls_nvm_set_backend(&custom_backend), -ENOTSUP);
	}
}

ZTEST_SUITE(lora_star_nvm, NULL, nvm_setup, nvm_before, NULL, NULL);
