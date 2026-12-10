/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Duty-cycle enforcement (CONFIG_LORA_STAR_DUTY_CYCLE=y): what each frame
 * may use of the device's hourly airtime. The tests set the airtime spent
 * with ls_dc_state_restore(), in the LoRa Star thread.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/ztest.h>
#include "ls_fake_radio.h"

#include <lora_star/lora_star.h>
#include <lora_star/coord.h>
#include <lora_star/frame.h>
#include <lora_star/join.h>

#include "coord_internal.h"
#include "crypto.h"
#include "duty_cycle_internal.h"
#include "event.h"
#include "frame_internal.h"
#include "lora_star_internal.h"
#include "mac.h"

BUILD_ASSERT(IS_ENABLED(CONFIG_LORA_STAR_DUTY_CYCLE));
BUILD_ASSERT(CONFIG_LORA_STAR_TX_MAX_RETRIES == 2);

#define NODE_LIMIT  36000U
#define COORD_LIMIT 360000U
#define NODE_ADDR   0x0005
#define BARE_NODE   0x0006

static struct ls_ctx *g_ctx;

static const uint8_t test_key[LS_NETWORK_KEY_SIZE] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
};

/* Airtime spent just before now, counted in the LoRa Star thread, which owns it. */
struct dc_spend {
	enum ls_dc_band band;
	uint32_t ms;
	bool notice;
};

static int spend_fn(struct ls_ctx *ctx, void *arg)
{
	struct dc_spend *s = arg;
	int64_t now = k_uptime_get();

	ls_dc_state_restore(&ctx->_dc.band[s->band], s->ms, 1, now);
	if (s->notice) {
		ls_dc_state_restore(&ctx->_dc.notice, s->ms, 1, now);
	}
	return 0;
}

static void spend(enum ls_dc_band band, uint32_t ms)
{
	zassert_ok(ls_call_sync(g_ctx, spend_fn, &(struct dc_spend){.band = band, .ms = ms}));
}

static uint32_t used(void)
{
	struct ls_dc_info info;

	zassert_ok(ls_dc_get(g_ctx, &info));
	return info.used_ms;
}

static uint32_t air(size_t payload_len)
{
	return ls_mac_airtime_ms(g_ctx, LS_FRAME_SIZE(payload_len));
}

static uint32_t refused(void)
{
	struct ls_stats st;

	ls_get_stats(g_ctx, &st);
	return st.tx_dc_refused;
}

static void *dc_setup(void)
{
	ls_fake_radio_reset();
	g_ctx = ls_init(ls_fake_radio_dev());
	zassert_not_null(g_ctx);
	zassert_ok(ls_coord_table_init(g_ctx));
	/* The airtime spent is counted in the hour before. */
	k_sleep(K_MINUTES(61));
	return NULL;
}

static void become_node(void)
{
	g_ctx->role = LS_ROLE_NODE;
	ls_set_own_addr(g_ctx, 0x0001);
	ls_set_network_key(g_ctx, test_key);
	ls_session_start(&g_ctx->_session, test_key);
}

static void become_coordinator(void)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xDC, 0, 0, 0, 0, 0, 0, 0x05};
	static const uint8_t bare_eui[LS_DEV_EUI_SIZE] = {0xDC, 0, 0, 0, 0, 0, 0, 0x06};

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	ls_set_network_key(g_ctx, test_key);
	zassert_equal(ls_coord_add_node(g_ctx, eui, NODE_ADDR, NULL), NODE_ADDR);
	zassert_equal(ls_coord_add_node(g_ctx, bare_eui, BARE_NODE, NULL), BARE_NODE);
	ls_coord_set_session(NODE_ADDR, test_key);
}

static void dc_before(void *fixture)
{
	struct ls_status st;

	ARG_UNUSED(fixture);
	zassert_ok(ls_get_status(g_ctx, &st));
	zassert_false(st.busy, "the previous test's request is not over");
	ls_fake_radio_reset();
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	zassert_ok(ls_dc_reset(g_ctx));
	ls_reset_stats(g_ctx);
}

/* A DATA frame from src to the coordinator, asking for an ACK, echoing seq. */
static void inject_uplink_echo(uint16_t src, uint32_t fcnt, uint8_t seq)
{
	static const uint8_t data[] = {0x42};
	struct ls_frame frame;

	ls_frame_build(&frame, LS_TYPE_DATA, src, LS_COORD_ADDR,
		       LS_FLAG_ACK_REQ | LS_DLSEQ_FLAGS(seq));
	ls_frame_set_fcnt(&frame, fcnt);
	zassert_ok(ls_frame_set_payload(&frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(&frame, test_key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, test_key));
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(data)), -50, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(50);
}

static void inject_uplink(uint16_t src, uint32_t fcnt)
{
	inject_uplink_echo(src, fcnt, 0);
}

/* ---------------------------------------------------------------------- */

/*
 * A node's send fits if it leaves room for one ACK it may owe; else it is
 * refused, nothing sent, and ls_dc_wait_ms() agrees.
 */
ZTEST(lora_star_dc_enforce, test_node_send_boundary)
{
	static const uint8_t data[] = {0x01};
	uint32_t need = air(1) + air(LS_ACK_FCNT_SIZE);

	become_node();
	spend(LS_DC_BAND_G1, NODE_LIMIT - need + 1);
	zassert_true(ls_dc_wait_ms(g_ctx, 1) > 0);
	zassert_equal(ls_send_data(g_ctx, LS_COORD_ADDR, data, 1), -EAGAIN);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "a refused frame was sent");
	zassert_equal(refused(), 1);

	zassert_ok(ls_dc_reset(g_ctx));
	spend(LS_DC_BAND_G1, NODE_LIMIT - need);
	zassert_equal(ls_dc_wait_ms(g_ctx, 1), 0);
	zassert_ok(ls_send_data(g_ctx, LS_COORD_ADDR, data, 1));
	zassert_not_null(ls_fake_radio_get_tx(NULL));
}

static int req_ret;
static atomic_t req_done;

static void req_done_cb(int ret, void *user_data)
{
	ARG_UNUSED(user_data);
	req_ret = ret;
	atomic_set(&req_done, 1);
}

/* Retries are not reserved: one that no longer fits ends the send. */
ZTEST(lora_star_dc_enforce, test_retry_refused)
{
	static const uint8_t data[] = {0x01};
	struct ls_stats st;

	become_node();
	atomic_clear(&req_done);
	zassert_ok(ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, 1, req_done_cb, NULL));
	for (int i = 0; i < 1000 && ls_fake_radio_get_tx(NULL) == NULL; i++) {
		k_msleep(1);
	}
	zassert_not_null(ls_fake_radio_get_tx(NULL), "first attempt not sent");
	ls_get_stats(g_ctx, &st);
	zassert_equal(st.tx_frames, 1);

	/* No ACK comes; meanwhile the hour fills up. */
	spend(LS_DC_BAND_G1, NODE_LIMIT);
	for (int i = 0; i < 300 && !atomic_get(&req_done); i++) {
		k_msleep(10);
	}
	zassert_true(atomic_get(&req_done));
	zassert_equal(req_ret, -EAGAIN);
	ls_get_stats(g_ctx, &st);
	zassert_equal(st.tx_frames, 1, "a retry was sent over the limit");
	zassert_equal(st.tx_dc_refused, 1);
}

/* A join refused by the duty cycle reports it, and the stack is idle. */
static int join_ret;
static atomic_t join_done;

static void join_done_cb(struct ls_ctx *ctx, int result, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);
	join_ret = result;
	atomic_set(&join_done, 1);
}

ZTEST(lora_star_dc_enforce, test_join_refused)
{
	uint8_t eui[LS_DEV_EUI_SIZE];
	struct ls_status st;

	become_node();
	spend(LS_DC_BAND_G1, NODE_LIMIT);
	atomic_clear(&join_done);
	ls_get_dev_eui(eui);
	zassert_ok(ls_join_start(g_ctx, eui, join_done_cb, NULL));
	for (int i = 0; i < 100 && !atomic_get(&join_done); i++) {
		k_msleep(10);
	}
	zassert_true(atomic_get(&join_done));
	zassert_equal(join_ret, -EAGAIN);
	zassert_is_null(ls_fake_radio_get_tx(NULL));
	zassert_ok(ls_get_status(g_ctx, &st));
	zassert_false(st.busy);
}

/* Raw frames (shell, tests) are never refused, but counted. */
static int raw_fn(struct ls_ctx *ctx, void *arg)
{
	static const uint8_t frame[20];

	ARG_UNUSED(arg);
	return ls_mac_send_raw(ctx, frame, sizeof(frame));
}

ZTEST(lora_star_dc_enforce, test_raw_not_refused)
{
	become_node();
	spend(LS_DC_BAND_G1, NODE_LIMIT);
	zassert_ok(ls_call_sync(g_ctx, raw_fn, NULL));
	zassert_not_null(ls_fake_radio_get_tx(NULL));
	zassert_equal(used(), NODE_LIMIT + ls_mac_airtime_ms(g_ctx, 20));
}

/* The coordinator's own sends leave its reserve free; its ACKs use it. */
ZTEST(lora_star_dc_enforce, test_coord_reserve)
{
	static const uint8_t data[] = {0x01};
	uint32_t reserve = COORD_LIMIT * CONFIG_LORA_STAR_DC_COORD_RESERVE_PERCENT / 100;

	become_coordinator();
	spend(LS_DC_BAND_G3, COORD_LIMIT - reserve - air(1) + 1);
	zassert_true(ls_dc_wait_ms(g_ctx, 1) > 0, "the reserve is not in the wait");
	zassert_equal(ls_send_data(g_ctx, NODE_ADDR, data, 1), -EAGAIN);
	zassert_is_null(ls_fake_radio_get_tx(NULL));

	zassert_ok(ls_dc_reset(g_ctx));
	spend(LS_DC_BAND_G3, COORD_LIMIT - reserve - air(1));
	zassert_equal(ls_dc_wait_ms(g_ctx, 1), 0);

	/* At 95 %: an uplink is still acknowledged. */
	zassert_ok(ls_dc_reset(g_ctx));
	spend(LS_DC_BAND_G3, COORD_LIMIT * 95 / 100);
	inject_uplink(NODE_ADDR, 1);
	zassert_not_null(ls_fake_radio_get_tx(NULL), "ACK refused within the limit");
}

static atomic_t dl_done;
static int dl_ret;

static void dl_done_cb(int ret, void *user_data)
{
	ARG_UNUSED(user_data);
	dl_ret = ret;
	atomic_inc(&dl_done);
}

/* A downlink that does not fit stays queued; the bare ACK goes. */
ZTEST(lora_star_dc_enforce, test_downlink_waits)
{
	static const uint8_t dl[] = {1, 2, 3, 4, 5};
	struct ls_frame ack;
	const uint8_t *tx;
	uint32_t len;

	become_coordinator();
	atomic_clear(&dl_done);
	zassert_ok(ls_coord_send(g_ctx, NODE_ADDR, dl, sizeof(dl), dl_done_cb, NULL));
	spend(LS_DC_BAND_G3, COORD_LIMIT * 95 / 100);

	inject_uplink(NODE_ADDR, 1);
	zassert_not_null(ls_fake_radio_get_tx(&len));
	zassert_equal(len, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE), "the downlink went over the reserve");
	zassert_equal(atomic_get(&dl_done), 0);
	zassert_equal(ls_coord_downlink_len(NODE_ADDR), sizeof(dl));

	zassert_ok(ls_dc_reset(g_ctx));
	ls_fake_radio_reset();
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	inject_uplink(NODE_ADDR, 2);
	tx = ls_fake_radio_get_tx(&len);
	zassert_not_null(tx);
	zassert_equal(len, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE + sizeof(dl)));
	ls_frame_init(&ack);
	memcpy(ack.buf, tx, LS_HDR_SIZE);

	/* The node's next uplink confirms it. */
	inject_uplink_echo(NODE_ADDR, 3, LS_FLAG_DLSEQ(ls_frame_get_flags(&ack)));
	zassert_equal(atomic_get(&dl_done), 1);
	zassert_ok(dl_ret);
}

/* Over the limit, even an ACK is refused (and counted). */
ZTEST(lora_star_dc_enforce, test_ack_refused_at_limit)
{
	become_coordinator();
	spend(LS_DC_BAND_G3, COORD_LIMIT - air(LS_ACK_FCNT_SIZE) + 1);
	inject_uplink(NODE_ADDR, 1);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "ACK sent over the limit");
	zassert_equal(refused(), 1);
}

/* Notices stay within their cap, whatever room is left. */
ZTEST(lora_star_dc_enforce, test_notice_cap)
{
	uint32_t cap = COORD_LIMIT * CONFIG_LORA_STAR_DC_NOTICE_PERCENT / 100;

	become_coordinator();
	zassert_ok(
		ls_call_sync(g_ctx, spend_fn,
			     &(struct dc_spend){.band = LS_DC_BAND_G3, .ms = cap, .notice = true}));
	inject_uplink(BARE_NODE, 1);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "notice over its cap");
	zassert_equal(refused(), 1);

	/* With room again: the node is told. */
	zassert_ok(ls_dc_reset(g_ctx));
	k_msleep(CONFIG_LORA_STAR_SESSION_UNKNOWN_COOLDOWN_MS + 10);
	inject_uplink(BARE_NODE, 2);
	zassert_not_null(ls_fake_radio_get_tx(NULL), "no SESSION_UNKNOWN");
}

/* ---------------------------------------------------------------------- */

struct watch_log {
	atomic_t calls;
	enum ls_dc_level level;
	int sync_send_ret;
};

static struct watch_log wlog[2];

static void watch_cb(struct ls_ctx *ctx, const struct ls_dc_info *info, void *user_data)
{
	static const uint8_t data[] = {0x01};
	struct watch_log *log = user_data;

	log->level = info->level;
	/* In the LoRa Star thread: a synchronous send cannot wait there. */
	log->sync_send_ret = ls_send_data(ctx, LS_COORD_ADDR, data, 1);
	atomic_inc(&log->calls);
}

/* Spent a minute ago, or 60: it leaves the window within a minute. */
struct dc_spend_at {
	uint32_t ms;
	bool long_ago;
};

static int spend_ago_fn(struct ls_ctx *ctx, void *arg)
{
	struct dc_spend_at *s = arg;

	ls_dc_state_restore(&ctx->_dc.band[LS_DC_BAND_G1], s->ms, s->long_ago ? LS_DC_MINUTES : 1,
			    k_uptime_get());
	return 0;
}

/* Only pct used: no event in between, the level goes straight there. */
static int set_used_fn(struct ls_ctx *ctx, void *arg)
{
	memset(&ctx->_dc, 0, sizeof(ctx->_dc));
	ls_dc_state_restore(&ctx->_dc.band[LS_DC_BAND_G1], NODE_LIMIT * POINTER_TO_UINT(arg) / 100,
			    1, k_uptime_get());
	return 0;
}

static void set_used_pct(uint32_t pct)
{
	zassert_ok(ls_call_sync(g_ctx, set_used_fn, UINT_TO_POINTER(pct)));
	k_msleep(5);
}

static void spend_pct(uint32_t pct, bool long_ago)
{
	zassert_ok(ls_call_sync(
		g_ctx, spend_ago_fn,
		&(struct dc_spend_at){.ms = NODE_LIMIT * pct / 100, .long_ago = long_ago}));
	/* The thread looks at the level after each event. */
	k_msleep(5);
}

static enum ls_dc_level level(void)
{
	struct ls_dc_info info;

	zassert_ok(ls_dc_get(g_ctx, &info));
	return info.level;
}

/*
 * Every watcher is told each change of level, only changes: LOW at 80 %,
 * FULL when nothing fits, and back to OK only below 70 %.
 */
ZTEST(lora_star_dc_enforce, test_watch_levels)
{
	struct ls_dc_watcher *w0, *w1;

	become_node();
	memset(wlog, 0, sizeof(wlog));
	w0 = ls_dc_watch(g_ctx, watch_cb, &wlog[0]);
	w1 = ls_dc_watch(g_ctx, watch_cb, &wlog[1]);
	zassert_not_null(w0);
	zassert_not_null(w1);
	zassert_is_null(ls_dc_watch(g_ctx, watch_cb, NULL), "more watchers than room for");
	zassert_is_null(ls_dc_watch(g_ctx, NULL, NULL));

	spend_pct(79, false);
	zassert_equal(atomic_get(&wlog[0].calls), 0, "told of no change");
	spend_pct(1, false);
	zassert_equal(atomic_get(&wlog[0].calls), 1);
	zassert_equal(atomic_get(&wlog[1].calls), 1);
	zassert_equal(wlog[0].level, LS_DC_LOW);
	zassert_equal(wlog[0].sync_send_ret, -EDEADLK);

	spend_pct(20, false);
	zassert_equal(atomic_get(&wlog[0].calls), 2);
	zassert_equal(wlog[0].level, LS_DC_FULL);

	/* At 75 % after FULL: LOW, not OK. */
	set_used_pct(75);
	zassert_equal(atomic_get(&wlog[0].calls), 3);
	zassert_equal(wlog[0].level, LS_DC_LOW);
	zassert_equal(level(), LS_DC_LOW);

	/* Below 70 %: OK. Then 75 % again: still OK. */
	set_used_pct(69);
	zassert_equal(wlog[0].level, LS_DC_OK);
	set_used_pct(75);
	zassert_equal(level(), LS_DC_OK);
	zassert_equal(atomic_get(&wlog[0].calls), 4);

	/* Unwatched: no longer told. */
	ls_dc_unwatch(g_ctx, w1);
	set_used_pct(90);
	zassert_equal(atomic_get(&wlog[0].calls), 5);
	zassert_equal(atomic_get(&wlog[1].calls), 4);

	ls_dc_unwatch(g_ctx, w0);
	zassert_ok(ls_dc_reset(g_ctx));
}

/* The level comes down as time passes, with no frame sent. */
ZTEST(lora_star_dc_enforce, test_watch_level_expires)
{
	struct ls_dc_watcher *w;

	become_node();
	/* The level of the tests before comes down within a minute. */
	k_msleep(61000);
	memset(wlog, 0, sizeof(wlog));
	w = ls_dc_watch(g_ctx, watch_cb, &wlog[0]);
	zassert_not_null(w);

	spend_pct(100, true);
	zassert_equal(wlog[0].level, LS_DC_FULL);

	/* That minute leaves the window within the next minute. */
	k_msleep(61000);
	zassert_equal(wlog[0].level, LS_DC_OK, "the level did not come down");
	zassert_equal(atomic_get(&wlog[0].calls), 2);

	ls_dc_unwatch(g_ctx, w);
}

ZTEST_SUITE(lora_star_dc_enforce, NULL, dc_setup, dc_before, NULL, NULL);
