/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Duty-cycle accounting: how much was sent in the last hour, and when the
 * next frame fits in the limit.
 *
 * The airtime is summed per minute, and each minute is forgotten an hour
 * after it ended. Example, on a node (limit 36 s per hour), at 10:30:
 *
 *   sent at 9:40: 20 s, forgotten at 10:41
 *   sent at 9:50: 14 s, forgotten at 10:51
 *
 * 34 s are used. A frame of 7 s would make 41 s: it has to wait. Once the
 * 20 s of 9:40 are forgotten, 14 + 7 = 21 s fits: the wait is 11 minutes.
 */

#include <string.h>

#include <zephyr/sys/util.h>

#include <lora_star/duty_cycle.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <lora_star/frame.h>
#include <lora_star/lora_star.h>
#include "duty_cycle_internal.h"
#include "event.h"
#include "lora_star_internal.h"
#include "mac.h"
#include "radio.h"
#include "nvm_internal.h"

LOG_MODULE_REGISTER(ls_duty_cycle, CONFIG_LORA_STAR_LOG_LEVEL);

#define MINUTE_MS 60000U

static uint32_t ls_dc_minute_of(int64_t now_ms)
{
	return now_ms <= 0 ? 0U : (uint32_t)(now_ms / MINUTE_MS);
}

bool ls_dc_in_band(uint32_t frequency_hz)
{
	return (frequency_hz >= 868000000U && frequency_hz <= 868600000U) ||
	       (frequency_hz >= 869400000U && frequency_hz <= 869650000U);
}

enum ls_dc_band ls_dc_band_of(uint32_t frequency_hz)
{
	if (frequency_hz >= 869400000U && frequency_hz <= 869650000U) {
		return LS_DC_BAND_G3;
	}
	/* 868.0-868.6 MHz, and the strictest limit off band. */
	return LS_DC_BAND_G1;
}

uint32_t ls_dc_limit_ms(enum ls_dc_band band)
{
	/* Per hour: 1 % and 10 %. */
	return band == LS_DC_BAND_G3 ? 360000U : 36000U;
}

/* Move on to a later minute: empty the boxes from the one after last up to it. */
static void ls_dc_advance_to(struct ls_dc_band_state *b, uint32_t minute)
{
	if (minute <= b->last) {
		return;
	}
	if (minute - b->last >= LS_DC_BOXES) {
		memset(b->ms, 0, sizeof(b->ms));
	} else {
		for (uint32_t m = b->last + 1; m <= minute; m++) {
			b->ms[m % LS_DC_BOXES] = 0;
		}
	}
	b->last = minute;
}

/* Fill the box of a minute, up to room_ms and to 60 s in all. Returns what it took. */
static uint32_t ls_dc_fill(struct ls_dc_band_state *b, uint32_t minute, uint32_t airtime_ms,
			   uint32_t room_ms)
{
	uint16_t *box = &b->ms[minute % LS_DC_BOXES];
	uint32_t taken = MIN(airtime_ms, MIN(room_ms, MINUTE_MS - *box));

	*box += taken;
	return taken;
}

void ls_dc_state_record(struct ls_dc_band_state *b, uint32_t airtime_ms, int64_t now_ms)
{
	uint32_t minute = ls_dc_minute_of(now_ms);
	/* Time left in the minute the frame starts in. */
	uint32_t room_ms = MINUTE_MS - (uint32_t)(MAX(now_ms, 0) % MINUTE_MS);

	while (airtime_ms > 0) {
		ls_dc_advance_to(b, minute);
		airtime_ms -= ls_dc_fill(b, minute, airtime_ms, room_ms);
		minute++;
		room_ms = MINUTE_MS;
	}
}

void ls_dc_state_restore(struct ls_dc_band_state *b, uint32_t airtime_ms, uint32_t age,
			 int64_t now_ms)
{
	uint32_t cur = ls_dc_minute_of(now_ms);

	ls_dc_advance_to(b, cur);
	for (; age <= MIN(cur, LS_DC_MINUTES); age++) {
		airtime_ms -= ls_dc_fill(b, cur - age, airtime_ms, MINUTE_MS);
	}
}

uint32_t ls_dc_state_minute_ms(const struct ls_dc_band_state *b, uint32_t age, int64_t now_ms)
{
	uint32_t cur = ls_dc_minute_of(now_ms);
	uint32_t minute = cur - age;

	if (age > MIN(cur, LS_DC_MINUTES)) {
		return 0;
	}
	/* After the last minute counted, or over an hour before it: nothing is stored. */
	if (minute > b->last || b->last - minute >= LS_DC_BOXES) {
		return 0;
	}
	return b->ms[minute % LS_DC_BOXES];
}

uint32_t ls_dc_state_used_ms(const struct ls_dc_band_state *b, int64_t now_ms)
{
	uint32_t used = 0;

	for (uint32_t age = 0; age <= LS_DC_MINUTES; age++) {
		used += ls_dc_state_minute_ms(b, age, now_ms);
	}
	return used;
}

uint32_t ls_dc_state_fit_ms(const struct ls_dc_band_state *b, uint32_t limit_ms, uint32_t need_ms,
			    int64_t now_ms)
{
	uint32_t used = ls_dc_state_used_ms(b, now_ms);
	uint32_t wait_ms;

	if (need_ms > limit_ms) {
		return UINT32_MAX;
	}
	if (used + need_ms <= limit_ms) {
		return 0;
	}

	/*
	 * Forget the minutes one by one, the oldest first, until the frame
	 * fits. The oldest is forgotten when the current minute ends, the
	 * next one a minute later, and so on.
	 */
	wait_ms = MINUTE_MS - (uint32_t)(MAX(now_ms, 0) % MINUTE_MS);
	for (uint32_t age = LS_DC_MINUTES; age > 0; age--) {
		used -= ls_dc_state_minute_ms(b, age, now_ms);
		if (used + need_ms <= limit_ms) {
			break;
		}
		wait_ms += MINUTE_MS;
	}
	return wait_ms;
}

void ls_dc_record(struct ls_dc *dc, enum ls_dc_band band, uint32_t airtime_ms, int64_t now_ms)
{
	ls_dc_state_record(&dc->band[band], airtime_ms, now_ms);
}

uint32_t ls_dc_used_ms(const struct ls_dc *dc, enum ls_dc_band band, int64_t now_ms)
{
	return ls_dc_state_used_ms(&dc->band[band], now_ms);
}

uint32_t ls_dc_fit_ms(const struct ls_dc *dc, enum ls_dc_band band, uint32_t need_ms,
		      int64_t now_ms)
{
	return ls_dc_state_fit_ms(&dc->band[band], ls_dc_limit_ms(band), need_ms, now_ms);
}

/*
 * The duty cycle of this device
 */

/* What a frame may use of the device's hourly airtime. */
enum dc_class {
	/* ACKs and accepts: up to the limit. */
	DC_PRIO,
	/* The coordinator's notices: also capped on their own. */
	DC_NOTICE,
	/* The rest: some room left for the replies. */
	DC_STD,
};

static enum dc_class ls_dc_class_of(enum ls_frame_type type)
{
	switch (type) {
	case LS_TYPE_ACK:
	case LS_TYPE_JOIN_ACCEPT:
	case LS_TYPE_PAIR_ACCEPT:
		return DC_PRIO;
	case LS_TYPE_SESSION_UNKNOWN:
	case LS_TYPE_COORD_HELLO:
		return DC_NOTICE;
	default:
		return DC_STD;
	}
}

static enum ls_dc_band ls_dc_tx_band(struct ls_ctx *ctx)
{
	return ls_dc_band_of(ls_radio_tx_frequency(ls_is_coordinator(ctx)));
}

/*
 * Least wait until a frame of frame_len bytes of this class fits: the
 * coordinator's own frames leave its reserve free, a node's leave room
 * for one ACK it may owe; notices also stay within their cap.
 */
uint32_t ls_dc_frame_wait_ms(struct ls_ctx *ctx, enum ls_frame_type type, uint8_t sf,
			     size_t frame_len)
{
	enum dc_class class = ls_dc_class_of(type);
	enum ls_dc_band band = ls_dc_tx_band(ctx);
	uint32_t need = ls_mac_airtime_sf_ms(ctx, sf, frame_len);
	uint32_t floor = 0;
	int64_t now = ls_dc_now();
	uint32_t wait;

	if (class == DC_STD) {
#ifdef CONFIG_LORA_STAR_COORDINATOR
		if (ls_is_coordinator(ctx)) {
			floor = (uint32_t)((uint64_t)ls_dc_limit_ms(band) *
					   CONFIG_LORA_STAR_DC_COORD_RESERVE_PERCENT / 100U);
		}
#endif
		if (!ls_is_coordinator(ctx)) {
			floor = ls_mac_airtime_ms(ctx, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE));
		}
	}

	wait = ls_dc_fit_ms(&ctx->_dc, band, need + floor, now);

#ifdef CONFIG_LORA_STAR_COORDINATOR
	if (class == DC_NOTICE) {
		uint32_t cap = (uint32_t)((uint64_t)ls_dc_limit_ms(band) *
					  CONFIG_LORA_STAR_DC_NOTICE_PERCENT / 100U);

		wait = MAX(wait, ls_dc_state_fit_ms(&ctx->_dc.notice, cap, need, now));
	}
#endif
	return wait;
}

/* The frame, sent at sf, fits in the duty cycle now (always, without enforcement). */
bool ls_dc_fits(struct ls_ctx *ctx, enum ls_frame_type type, uint8_t sf, size_t frame_len)
{
	if (!IS_ENABLED(CONFIG_LORA_STAR_DUTY_CYCLE) ||
	    ls_dc_frame_wait_ms(ctx, type, sf, frame_len) == 0) {
		return true;
	}
	LS_STAT_INC(ctx, tx_dc_refused);
	LOG_DBG("Frame type 0x%02x does not fit in the duty cycle", type);
	return false;
}

/*
 * Duty cycle: the application's view
 */

BUILD_ASSERT(CONFIG_LORA_STAR_DC_OK_PERCENT < CONFIG_LORA_STAR_DC_LOW_PERCENT,
	     "CONFIG_LORA_STAR_DC_OK_PERCENT must be below CONFIG_LORA_STAR_DC_LOW_PERCENT");

struct ls_dc_watcher {
	ls_dc_watch_cb cb;
	void *user_data;
};

static struct ls_dc_watcher dc_watchers[CONFIG_LORA_STAR_MAX_DC_WATCHERS];
/* Held while the callbacks run: unwatching waits for them. Recursive. */
static K_MUTEX_DEFINE(dc_watch_lock);
/* The level the watchers were last told (LoRa Star thread). */
static enum ls_dc_level dc_level;

/* Wakes the thread when a minute leaves the window, while not OK. */
static void ls_dc_timer_cb(struct k_timer *timer);
static K_TIMER_DEFINE(dc_timer, ls_dc_timer_cb, NULL);

/* A minute left the window: the level may have changed. */
static void ls_dc_tick_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	ls_dc_level_update(ctx, NULL);
}

static void ls_dc_timer_cb(struct k_timer *timer)
{
	/* The queue full: try again shortly, or the level would stay. */
	if (ls_post_call(ls_get_ctx(), ls_dc_tick_fn, NULL) < 0) {
		k_timer_start(timer, K_MSEC(1), K_NO_WAIT);
	}
}

/* The state now, its level following from the previous one. */
static void ls_dc_info_fill(struct ls_ctx *ctx, struct ls_dc_info *info, enum ls_dc_level prev)
{
	enum ls_dc_band band = ls_dc_tx_band(ctx);
	int64_t now = ls_dc_now();
	uint64_t pct100;

	info->used_ms = ls_dc_used_ms(&ctx->_dc, band, now);
	info->limit_ms = ls_dc_limit_ms(band);
	pct100 = (uint64_t)info->used_ms * 100U;

	/* Not even the smallest frame, at the highest priority. */
	if (ls_dc_fit_ms(&ctx->_dc, band, ls_mac_airtime_ms(ctx, LS_FRAME_SIZE(1)), now) > 0) {
		info->level = LS_DC_FULL;
	} else if (pct100 >= (uint64_t)info->limit_ms * CONFIG_LORA_STAR_DC_LOW_PERCENT) {
		info->level = LS_DC_LOW;
	} else if (pct100 < (uint64_t)info->limit_ms * CONFIG_LORA_STAR_DC_OK_PERCENT) {
		info->level = LS_DC_OK;
	} else {
		/* Between the two: OK stays OK, else LOW until below. */
		info->level = prev == LS_DC_OK ? LS_DC_OK : LS_DC_LOW;
	}
}

/*
 * Tell the watchers if the level changed. After each event in the thread,
 * and on the minute while not OK (the airtime of a minute leaves the
 * window on a minute boundary).
 */
void ls_dc_level_update(struct ls_ctx *ctx, struct ls_dc_info *out)
{
	struct ls_dc_info info;

	ls_dc_info_fill(ctx, &info, dc_level);
	if (info.level != dc_level) {
		dc_level = info.level;
		k_mutex_lock(&dc_watch_lock, K_FOREVER);
		for (size_t i = 0; i < ARRAY_SIZE(dc_watchers); i++) {
			if (dc_watchers[i].cb != NULL) {
				dc_watchers[i].cb(ctx, &info, dc_watchers[i].user_data);
			}
		}
		k_mutex_unlock(&dc_watch_lock);
	}

	if (dc_level == LS_DC_OK) {
		k_timer_stop(&dc_timer);
	} else if (k_timer_remaining_get(&dc_timer) == 0) {
		int64_t now = ls_dc_now();

		k_timer_start(&dc_timer, K_MSEC(60000 - now % 60000 + 1), K_NO_WAIT);
	}

	if (out != NULL) {
		*out = info;
	}
}

static int ls_dc_get_fn(struct ls_ctx *ctx, void *arg)
{
	ls_dc_level_update(ctx, arg);
	return 0;
}

struct ls_dc_watcher *ls_dc_watch(struct ls_ctx *ctx, ls_dc_watch_cb cb, void *user_data)
{
	struct ls_dc_watcher *w = NULL;

	ARG_UNUSED(ctx);

	if (cb == NULL) {
		return NULL;
	}
	k_mutex_lock(&dc_watch_lock, K_FOREVER);
	for (size_t i = 0; i < ARRAY_SIZE(dc_watchers); i++) {
		if (dc_watchers[i].cb == NULL) {
			dc_watchers[i].cb = cb;
			dc_watchers[i].user_data = user_data;
			w = &dc_watchers[i];
			break;
		}
	}
	k_mutex_unlock(&dc_watch_lock);
	return w;
}

void ls_dc_unwatch(struct ls_ctx *ctx, struct ls_dc_watcher *watcher)
{
	ARG_UNUSED(ctx);

	if (watcher == NULL) {
		return;
	}
	__ASSERT(watcher >= &dc_watchers[0] && watcher < &dc_watchers[ARRAY_SIZE(dc_watchers)],
		 "not a duty-cycle watcher");
	k_mutex_lock(&dc_watch_lock, K_FOREVER);
	watcher->cb = NULL;
	watcher->user_data = NULL;
	k_mutex_unlock(&dc_watch_lock);
}

int ls_dc_get(struct ls_ctx *ctx, struct ls_dc_info *info)
{
	if (info == NULL) {
		return -EINVAL;
	}

	return ls_call_sync(ctx, ls_dc_get_fn, info);
}

struct dc_wait_arg {
	size_t len;
	uint32_t wait_ms;
};

static int ls_dc_wait_fn(struct ls_ctx *ctx, void *arg)
{
	struct dc_wait_arg *a = arg;

	a->wait_ms = ls_dc_frame_wait_ms(ctx, LS_TYPE_DATA, 0, LS_FRAME_SIZE(a->len));
	return 0;
}

uint32_t ls_dc_wait_ms(struct ls_ctx *ctx, size_t len)
{
	struct dc_wait_arg a = {.len = len, .wait_ms = UINT32_MAX};

	if (len > LS_MAX_PAYLOAD_SIZE) {
		return UINT32_MAX;
	}
	if (ls_call_sync(ctx, ls_dc_wait_fn, &a) < 0) {
		return UINT32_MAX;
	}
	return a.wait_ms;
}

static int ls_dc_reset_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	memset(&ctx->_dc, 0, sizeof(ctx->_dc));
	ls_nvm_erase_all();
	return 0;
}

int ls_dc_reset(struct ls_ctx *ctx)
{
	return ls_call_sync(ctx, ls_dc_reset_fn, NULL);
}

void ls_dc_init(struct ls_ctx *ctx)
{
	memset(&ctx->_dc, 0, sizeof(ctx->_dc));

	/* No watcher, level OK. */
	k_timer_stop(&dc_timer);
	k_mutex_lock(&dc_watch_lock, K_FOREVER);
	memset(dc_watchers, 0, sizeof(dc_watchers));
	dc_level = LS_DC_OK;
	k_mutex_unlock(&dc_watch_lock);

	if (!ls_dc_in_band(CONFIG_LORA_STAR_UPLINK_FREQUENCY) ||
	    !ls_dc_in_band(CONFIG_LORA_STAR_DOWNLINK_FREQUENCY)) {
		LOG_WRN("Frequency off the EU868 sub-bands: 1%% duty-cycle limit");
	}
}
