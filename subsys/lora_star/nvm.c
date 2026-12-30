/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 *
 * State kept across reboots (see lora_star/nvm.h): the duty cycle.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/devicetree.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/util.h>

#include <lora_star/lora_star.h>
#include <lora_star/nvm.h>

#include "duty_cycle_internal.h"
#include "event.h"
#include "nvm_internal.h"
#include "radio.h"

#ifdef CONFIG_LORA_STAR_NVM
#include <zephyr/drivers/rtc.h>
#include <zephyr/sys/timeutil.h>
#endif
#ifdef CONFIG_LORA_STAR_NVM_BBRAM
#include <zephyr/drivers/bbram.h>
#endif
#ifdef CONFIG_LORA_STAR_NVM_BACKEND_RETENTION
#include <zephyr/retention/retention.h>
#endif
#ifdef CONFIG_LORA_STAR_NVM_FLASH
#include "storage.h"
#endif

#include <zephyr/logging/log.h>
LOG_MODULE_REGISTER(ls_nvm, CONFIG_LORA_STAR_LOG_LEVEL);

#define MINUTE_MS      60000LL
#define DC_REC_VERSION 1U

BUILD_ASSERT(sizeof(struct ls_nvm_dc_rec) == (LS_NVM_DC_BANDS == 1 ? 40 : 64), "record layout");
BUILD_ASSERT(LS_DC_MINUTES == LS_NVM_DC_SLOTS * LS_NVM_DC_SLOT_MIN);
/* Restored minutes stay positive: the dc clock starts an hour past them. */
BUILD_ASSERT(LS_DC_CLOCK_BASE_MS >= 2 * LS_DC_MINUTES * MINUTE_MS);

int64_t ls_dc_now(void)
{
	return k_uptime_get() + LS_DC_CLOCK_BASE_MS;
}

/*
 * Record encoding (pure)
 */

static uint32_t ls_nvm_rec_crc(const struct ls_nvm_dc_rec *rec)
{
	return crc32_ieee((const uint8_t *)rec, offsetof(struct ls_nvm_dc_rec, crc));
}

/*
 * Encode the bands listed, x_ms more on x_band in the current minute (the
 * frame about to go out).
 */
static void ls_nvm_dc_encode_x(const struct ls_dc *dc, const enum ls_dc_band *bands, size_t n,
			       int64_t now, uint32_t time_s, enum ls_dc_band x_band, uint32_t x_ms,
			       struct ls_nvm_dc_rec *rec)
{
	/* Padding included: it is in the CRC. */
	memset(rec, 0, sizeof(*rec));
	rec->version = DC_REC_VERSION;
	rec->group = LS_NVM_GROUP_DC;
	rec->len = sizeof(*rec);
	rec->bands = LS_NVM_DC_BANDS;
	rec->time_s = time_s;

	for (size_t j = 0; j < LS_NVM_DC_BANDS; j++) {
		uint32_t acc[LS_NVM_DC_SLOTS] = {0};
		const struct ls_dc_band_state *b;

		/* An entry unused: a band no slot is restored to. */
		if (j >= n) {
			rec->b[j].band = UINT8_MAX;
			continue;
		}
		b = &dc->band[bands[j]];
		rec->b[j].band = (uint8_t)bands[j];
		for (uint32_t age = 0; age <= LS_DC_MINUTES; age++) {
			/* The minute of age 60 goes in the last slot. */
			uint32_t k = MIN(age / LS_NVM_DC_SLOT_MIN, LS_NVM_DC_SLOTS - 1U);

			acc[k] += ls_dc_state_minute_ms(b, age, now);
		}
		if (bands[j] == x_band) {
			acc[0] += x_ms;
		}
		for (uint32_t k = 0; k < LS_NVM_DC_SLOTS; k++) {
			/* Rounded up: never less than spent. */
			uint32_t units = DIV_ROUND_UP(acc[k], LS_NVM_DC_UNIT_MS);

			rec->b[j].slot[k] = (uint16_t)MIN(units, UINT16_MAX);
		}
	}
	rec->crc = ls_nvm_rec_crc(rec);
}

void ls_nvm_dc_encode(const struct ls_dc *dc, const enum ls_dc_band *bands, size_t n, int64_t now,
		      uint32_t time_s, struct ls_nvm_dc_rec *rec)
{
	ls_nvm_dc_encode_x(dc, bands, MIN(n, LS_NVM_DC_BANDS), now, time_s, LS_DC_BAND_COUNT, 0,
			   rec);
}

bool ls_nvm_dc_decode(const struct ls_nvm_dc_rec *rec, int64_t now, uint32_t now_s,
		      struct ls_dc *dc)
{
	uint32_t off_min = 0;

	if (rec->version != DC_REC_VERSION || rec->group != LS_NVM_GROUP_DC ||
	    rec->len != sizeof(*rec) || rec->bands != LS_NVM_DC_BANDS ||
	    rec->crc != ls_nvm_rec_crc(rec)) {
		return false;
	}

	/*
	 * Whole minutes off, one less: the dc minutes and the RTC's are out
	 * of phase by up to a minute, so the airtime stays (up to) a minute
	 * longer rather than shorter.  Not known (no time then or now, the
	 * RTC set back): as if none, the airtime stays the longest.
	 */
	if (rec->time_s != LS_NVM_TIME_NONE && now_s > rec->time_s) {
		off_min = (now_s - rec->time_s) / 60U;
		off_min = off_min > 0 ? off_min - 1 : 0;
	}

	for (size_t j = 0; j < LS_NVM_DC_BANDS; j++) {
		if (rec->b[j].band >= LS_DC_BAND_COUNT) {
			continue;
		}
		for (uint32_t k = 0; k < LS_NVM_DC_SLOTS; k++) {
			/*
			 * From the latest minute of the slot back; before the
			 * boot, so from the minute before the current one.
			 */
			uint32_t age = MAX(off_min + k * LS_NVM_DC_SLOT_MIN, 1U);

			ls_dc_state_restore(&dc->band[rec->b[j].band],
					    (uint32_t)rec->b[j].slot[k] * LS_NVM_DC_UNIT_MS, age,
					    now);
		}
	}
	return true;
}

#ifdef CONFIG_LORA_STAR_NVM

/*
 * Backends
 */

/* Offset of each group's record in a RAM backend. */
static const uint16_t __maybe_unused ram_offset[LS_NVM_GROUP_COUNT] = {
	[LS_NVM_GROUP_DC] = 0,
};

#ifdef CONFIG_LORA_STAR_NVM_BBRAM
static const struct device *const bbram_dev = DEVICE_DT_GET(DT_CHOSEN(lora_star_bbram));

static int ls_nvm_bbram_load(enum ls_nvm_group group, void *buf, size_t len, void *user_data)
{
	ARG_UNUSED(user_data);

	size_t size;

	if (!device_is_ready(bbram_dev)) {
		return -ENODEV;
	}
	if (bbram_get_size(bbram_dev, &size) == 0 &&
	    CONFIG_LORA_STAR_NVM_BBRAM_OFFSET + ram_offset[group] + len > size) {
		LOG_ERR("BBRAM too small for the records: %zu bytes from offset %d", len,
			CONFIG_LORA_STAR_NVM_BBRAM_OFFSET);
		return -ENOSPC;
	}
	/* Lost with the battery: as if never stored. */
	if (bbram_check_invalid(bbram_dev) > 0) {
		return -ENOENT;
	}
	return bbram_read(bbram_dev, CONFIG_LORA_STAR_NVM_BBRAM_OFFSET + ram_offset[group], len,
			  buf);
}

static int ls_nvm_bbram_store(enum ls_nvm_group group, const void *buf, size_t len, void *user_data)
{
	ARG_UNUSED(user_data);

	if (!device_is_ready(bbram_dev)) {
		return -ENODEV;
	}
	return bbram_write(bbram_dev, CONFIG_LORA_STAR_NVM_BBRAM_OFFSET + ram_offset[group], len,
			   buf);
}

static int ls_nvm_bbram_erase(enum ls_nvm_group group, void *user_data)
{
	/* A zero record fails its checks. */
	static const uint8_t zero[sizeof(struct ls_nvm_dc_rec)];

	ARG_UNUSED(group);
	return ls_nvm_bbram_store(group, zero, sizeof(zero), user_data);
}

static const struct ls_nvm_backend builtin_backend = {
	.load = ls_nvm_bbram_load,
	.store = ls_nvm_bbram_store,
	.erase = ls_nvm_bbram_erase,
	.ram_like = true,
};
#elif defined(CONFIG_LORA_STAR_NVM_BACKEND_RETENTION)
static const struct device *const ret_dev = DEVICE_DT_GET(DT_CHOSEN(lora_star_retention));

static int ls_nvm_ret_load(enum ls_nvm_group group, void *buf, size_t len, void *user_data)
{
	ARG_UNUSED(user_data);

	if (!device_is_ready(ret_dev)) {
		return -ENODEV;
	}
	return retention_read(ret_dev, ram_offset[group], buf, len);
}

static int ls_nvm_ret_store(enum ls_nvm_group group, const void *buf, size_t len, void *user_data)
{
	ARG_UNUSED(user_data);

	if (!device_is_ready(ret_dev)) {
		return -ENODEV;
	}
	return retention_write(ret_dev, ram_offset[group], buf, len);
}

static int ls_nvm_ret_erase(enum ls_nvm_group group, void *user_data)
{
	static const uint8_t zero[sizeof(struct ls_nvm_dc_rec)];

	return ls_nvm_ret_store(group, zero, sizeof(zero), user_data);
}

static const struct ls_nvm_backend builtin_backend = {
	.load = ls_nvm_ret_load,
	.store = ls_nvm_ret_store,
	.erase = ls_nvm_ret_erase,
	.ram_like = true,
};
#elif defined(CONFIG_LORA_STAR_NVM_FLASH)
static int ls_nvm_flash_load(enum ls_nvm_group group, void *buf, size_t len, void *user_data)
{
	ARG_UNUSED(user_data);
	return ls_storage_nvm_load(group, buf, len);
}

static int ls_nvm_flash_store(enum ls_nvm_group group, const void *buf, size_t len, void *user_data)
{
	ARG_UNUSED(user_data);
	return ls_storage_nvm_save(group, buf, len);
}

static int ls_nvm_flash_erase(enum ls_nvm_group group, void *user_data)
{
	ARG_UNUSED(user_data);
	return ls_storage_nvm_delete(group);
}

static const struct ls_nvm_backend builtin_backend = {
	.load = ls_nvm_flash_load,
	.store = ls_nvm_flash_store,
	.erase = ls_nvm_flash_erase,
	.ram_like = false,
};
#endif

#ifdef CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM
static const struct ls_nvm_backend *backend;
#else
static const struct ls_nvm_backend *const backend = &builtin_backend;
#endif

/* ls_init() ran: the backend can no longer change. */
static bool booted;

int ls_nvm_set_backend(const struct ls_nvm_backend *be)
{
#ifdef CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM
	if (be == NULL || be->load == NULL || be->store == NULL || be->erase == NULL) {
		return -EINVAL;
	}
	if (booted) {
		return -EBUSY;
	}
	backend = be;
	return 0;
#else
	ARG_UNUSED(be);
	return -ENOTSUP;
#endif
}

/*
 * RTC
 */

#if DT_HAS_CHOSEN(lora_star_rtc)
#define LS_RTC_NODE DT_CHOSEN(lora_star_rtc)
#else
#define LS_RTC_NODE DT_ALIAS(rtc)
#endif

/* RTC time in seconds since 1970; LS_NVM_TIME_NONE if there is none. */
static uint32_t ls_nvm_rtc_now_s(void)
{
#if defined(CONFIG_RTC) && DT_NODE_HAS_STATUS_OKAY(LS_RTC_NODE)
	const struct device *const rtc_dev = DEVICE_DT_GET(LS_RTC_NODE);
	struct rtc_time rt;
	int64_t t;

	if (!device_is_ready(rtc_dev) || rtc_get_time(rtc_dev, &rt) < 0) {
		return LS_NVM_TIME_NONE;
	}
	t = timeutil_timegm64(rtc_time_to_tm(&rt));
	return t > 0 && t <= UINT32_MAX ? (uint32_t)t : LS_NVM_TIME_NONE;
#else
	return LS_NVM_TIME_NONE;
#endif
}

/*
 * The duty-cycle group
 */

static struct {
	/* The record last stored, at the dc minute last_minute. */
	struct ls_nvm_dc_rec last;
	uint32_t last_minute;
	bool last_valid;
	/* Airtime counted since the last store, per band (flash). */
	uint32_t unsaved_ms[LS_DC_BAND_COUNT];
	bool dirty;
	/* The frame being sent is in the record already. */
	bool pre_stored;
	uint32_t stores;
} dc_nvm;

static struct ls_ctx *timer_ctx;

static enum ls_dc_band __maybe_unused ls_nvm_tx_band(struct ls_ctx *ctx)
{
	return ls_dc_band_of(ls_radio_tx_frequency(ls_is_coordinator(ctx)));
}

/* The bands kept: those the device may send on. */
static size_t ls_nvm_kept_bands(struct ls_ctx *ctx, enum ls_dc_band bands[LS_NVM_DC_BANDS])
{
#if LS_NVM_DC_BANDS > 1
	ARG_UNUSED(ctx);
	for (size_t j = 0; j < LS_NVM_DC_BANDS; j++) {
		bands[j] = (enum ls_dc_band)j;
	}
	return LS_NVM_DC_BANDS;
#else
	bands[0] = ls_nvm_tx_band(ctx);
	return 1;
#endif
}

static uint32_t ls_nvm_guard_ms(enum ls_dc_band band)
{
#ifdef CONFIG_LORA_STAR_NVM_FLASH_GUARD_PERCENT
	return (uint32_t)((uint64_t)ls_dc_limit_ms(band) *
			  CONFIG_LORA_STAR_NVM_FLASH_GUARD_PERCENT / 100U);
#else
	ARG_UNUSED(band);
	return 0;
#endif
}

static void ls_nvm_save_timer_cb(struct k_timer *timer);
static K_TIMER_DEFINE(save_timer, ls_nvm_save_timer_cb, NULL);

/*
 * The record last stored has airtime and no time: the next boot cannot age
 * it, so it is stored again as it ages, else a device rebooting within the
 * hour would never get the airtime back.
 */
static bool ls_nvm_must_age(void)
{
	if (!dc_nvm.last_valid || dc_nvm.last.time_s != LS_NVM_TIME_NONE) {
		return false;
	}
	for (size_t j = 0; j < LS_NVM_DC_BANDS; j++) {
		for (uint32_t k = 0; k < LS_NVM_DC_SLOTS; k++) {
			if (dc_nvm.last.b[j].slot[k] != 0) {
				return true;
			}
		}
	}
	return false;
}

/*
 * Store the airtime of the kept bands at dc time now, x_ms more on x_band
 * (the frame about to go out; LS_DC_BAND_COUNT: none).  0; -EAGAIN if
 * nothing can be kept (no backend); the backend's error.
 */
static int ls_nvm_dc_store_x(struct ls_ctx *ctx, int64_t now, enum ls_dc_band x_band, uint32_t x_ms)
{
	enum ls_dc_band bands[LS_NVM_DC_BANDS];
	struct ls_nvm_dc_rec rec;
	uint32_t minute = (uint32_t)(now / MINUTE_MS);
	int ret;

	if (backend == NULL) {
		return -EAGAIN;
	}
	ls_nvm_dc_encode_x(&ctx->_dc, bands, ls_nvm_kept_bands(ctx, bands), now, ls_nvm_rtc_now_s(),
			   x_band, x_ms, &rec);
	/*
	 * The same slots in the same dc minute, or both without the time:
	 * the record stored restores as much. (With the time, a later minute
	 * moves the slots' ages: written again.)
	 */
	if (dc_nvm.last_valid &&
	    (minute == dc_nvm.last_minute ||
	     (rec.time_s == LS_NVM_TIME_NONE && dc_nvm.last.time_s == LS_NVM_TIME_NONE)) &&
	    memcmp(rec.b, dc_nvm.last.b, sizeof(rec.b)) == 0) {
		ret = 0;
	} else {
		ret = backend->store(LS_NVM_GROUP_DC, &rec, sizeof(rec), backend->user_data);
		if (ret < 0) {
			LOG_ERR("Duty cycle not stored: %d", ret);
			dc_nvm.last_valid = false;
			return ret;
		}
		dc_nvm.last = rec;
		dc_nvm.last_minute = minute;
		dc_nvm.last_valid = true;
		dc_nvm.stores++;
	}
	dc_nvm.dirty = false;
	memset(dc_nvm.unsaved_ms, 0, sizeof(dc_nvm.unsaved_ms));
	/* (On flash, the timer runs anyway.) */
	if (backend->ram_like && ls_nvm_must_age()) {
		k_timer_start(&save_timer, K_MINUTES(LS_NVM_DC_SLOT_MIN), K_NO_WAIT);
	}
	return 0;
}

static int ls_nvm_dc_store(struct ls_ctx *ctx)
{
	return ls_nvm_dc_store_x(ctx, ls_dc_now(), LS_DC_BAND_COUNT, 0);
}

static void ls_nvm_save_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	if (dc_nvm.dirty || ls_nvm_must_age()) {
		(void)ls_nvm_dc_store(ctx);
	}
}

/*
 * In the thread.  Flash: every CONFIG_LORA_STAR_NVM_FLASH_SAVE_MIN minutes;
 * RAM: while the record must age, started again by each store.
 */
static void ls_nvm_save_timer_cb(struct k_timer *timer)
{
	if (timer_ctx == NULL || ls_post_call(timer_ctx, ls_nvm_save_fn, NULL) < 0) {
		/* The queue full: try again shortly. */
		k_timer_start(timer, K_MSEC(10), K_NO_WAIT);
		return;
	}
#ifdef CONFIG_LORA_STAR_NVM_FLASH_SAVE_MIN
	if (!backend->ram_like) {
		k_timer_start(timer, K_MINUTES(CONFIG_LORA_STAR_NVM_FLASH_SAVE_MIN), K_NO_WAIT);
	}
#endif
}

void ls_nvm_boot(struct ls_ctx *ctx)
{
	enum ls_dc_band bands[LS_NVM_DC_BANDS];
	struct ls_nvm_dc_rec rec;
	int64_t now = ls_dc_now();
	uint32_t now_s = ls_nvm_rtc_now_s();
	bool charged = false;
	size_t n;
	int ret;

	booted = true;
	timer_ctx = ctx;
	k_timer_stop(&save_timer);
	memset(&ctx->_dc, 0, sizeof(ctx->_dc));
	memset(&dc_nvm, 0, sizeof(dc_nvm));

	if (backend == NULL) {
		LOG_WRN("No NVM backend: the duty cycle is not kept across reboots");
		return;
	}

	if (now_s == LS_NVM_TIME_NONE) {
		LOG_INF("No RTC time: the time off counts as none");
	}

	ret = backend->load(LS_NVM_GROUP_DC, &rec, sizeof(rec), backend->user_data);
	if (ret == -ENOENT) {
		LOG_INF("No duty cycle stored: it starts from nothing");
	} else if (ret < 0 || !ls_nvm_dc_decode(&rec, now, now_s, &ctx->_dc)) {
		LOG_WRN("Duty cycle stored damaged (%d): it starts from nothing", ret);
		memset(&ctx->_dc, 0, sizeof(ctx->_dc));
	}

	if (backend->ram_like) {
		(void)ls_nvm_dc_store(ctx);
		return;
	}

	/*
	 * Flash: up to the guard may have gone unsaved on each band: count it
	 * as spent, unless the band is full (a reboot loop wears no flash then).
	 */
	n = ls_nvm_kept_bands(ctx, bands);
	for (size_t j = 0; j < n; j++) {
		uint32_t used = ls_dc_used_ms(&ctx->_dc, bands[j], now);
		uint32_t limit = ls_dc_limit_ms(bands[j]);

		/* A band never sent on (the other role's) owes nothing. */
		if (used == 0 && bands[j] != ls_nvm_tx_band(ctx)) {
			continue;
		}
		if (used < limit) {
			ls_dc_state_restore(&ctx->_dc.band[bands[j]],
					    MIN(ls_nvm_guard_ms(bands[j]), limit - used), 1, now);
			charged = true;
		}
	}
	if (charged) {
		(void)ls_nvm_dc_store(ctx);
	}
#ifdef CONFIG_LORA_STAR_NVM_FLASH_SAVE_MIN
	k_timer_start(&save_timer, K_MINUTES(CONFIG_LORA_STAR_NVM_FLASH_SAVE_MIN), K_NO_WAIT);
#endif
}

void ls_nvm_dc_pre_tx(struct ls_ctx *ctx, enum ls_dc_band band, uint32_t air_ms, int64_t now)
{
	dc_nvm.pre_stored = false;
	if (backend == NULL) {
		return;
	}
	/*
	 * Stored with the frame before it goes out, so that a crash during
	 * it loses nothing: always in RAM; on flash if the frame would take
	 * the airtime unsaved to the guard (it may be longer than the guard).
	 */
	if (backend->ram_like || dc_nvm.unsaved_ms[band] + air_ms >= ls_nvm_guard_ms(band)) {
		dc_nvm.pre_stored = ls_nvm_dc_store_x(ctx, now, band, air_ms) == 0;
	}
}

void ls_nvm_dc_tx_done(struct ls_ctx *ctx, enum ls_dc_band band, uint32_t air_ms, bool on_air)
{
	bool pre_stored = dc_nvm.pre_stored;

	dc_nvm.pre_stored = false;
	if (backend == NULL) {
		return;
	}
	if (pre_stored) {
		/* Not on air: the record counted it, store the truth. */
		if (!on_air) {
			if (backend->ram_like) {
				(void)ls_nvm_dc_store(ctx);
			} else {
				dc_nvm.dirty = true;
			}
		}
		return;
	}
	if (!on_air) {
		return;
	}
	if (backend->ram_like) {
		(void)ls_nvm_dc_store(ctx);
		return;
	}
	dc_nvm.dirty = true;
	dc_nvm.unsaved_ms[band] += air_ms;
	if (dc_nvm.unsaved_ms[band] >= ls_nvm_guard_ms(band)) {
		(void)ls_nvm_dc_store(ctx);
	}
}

void ls_nvm_erase_all(void)
{
	int ret;

	dc_nvm.last_valid = false;
	dc_nvm.dirty = false;
	memset(dc_nvm.unsaved_ms, 0, sizeof(dc_nvm.unsaved_ms));
	if (backend == NULL) {
		return;
	}
	ret = backend->erase(LS_NVM_GROUP_DC, backend->user_data);
	if (ret < 0 && ret != -ENOENT) {
		LOG_ERR("Duty cycle record not erased: %d", ret);
	}
}

static int ls_nvm_erase_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);
	ls_nvm_erase_all();
	return 0;
}

void ls_nvm_erase_all_sync(void)
{
	/* In the thread that stores; else (not started, work queue) here. */
	if (ls_call_sync(ls_get_ctx(), ls_nvm_erase_fn, NULL) < 0) {
		ls_nvm_erase_all();
	}
}

static int ls_nvm_flush_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	return dc_nvm.dirty ? ls_nvm_dc_store(ctx) : 0;
}

int ls_nvm_flush(struct ls_ctx *ctx)
{
	int ret = ls_call_sync(ctx, ls_nvm_flush_fn, NULL);

	/* No backend: nothing can be kept, not an error. */
	return ret == -EAGAIN ? 0 : ret;
}

uint32_t ls_nvm_store_count(enum ls_nvm_group group)
{
	return group == LS_NVM_GROUP_DC ? dc_nvm.stores : 0;
}

#else /* !CONFIG_LORA_STAR_NVM */

int ls_nvm_set_backend(const struct ls_nvm_backend *be)
{
	ARG_UNUSED(be);
	return -ENOTSUP;
}

void ls_nvm_boot(struct ls_ctx *ctx)
{
	memset(&ctx->_dc, 0, sizeof(ctx->_dc));
}

void ls_nvm_dc_pre_tx(struct ls_ctx *ctx, enum ls_dc_band band, uint32_t air_ms, int64_t now)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(band);
	ARG_UNUSED(air_ms);
	ARG_UNUSED(now);
}

void ls_nvm_dc_tx_done(struct ls_ctx *ctx, enum ls_dc_band band, uint32_t air_ms, bool on_air)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(band);
	ARG_UNUSED(air_ms);
	ARG_UNUSED(on_air);
}

void ls_nvm_erase_all(void)
{
}

void ls_nvm_erase_all_sync(void)
{
}

int ls_nvm_flush(struct ls_ctx *ctx)
{
	if (ctx == NULL || ctx->radio_dev == NULL) {
		return -ENODEV;
	}
	return 0;
}

uint32_t ls_nvm_store_count(enum ls_nvm_group group)
{
	ARG_UNUSED(group);
	return 0;
}

#endif /* CONFIG_LORA_STAR_NVM */
