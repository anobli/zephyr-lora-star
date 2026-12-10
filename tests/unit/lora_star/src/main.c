/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>
#include <zephyr/drivers/lora.h>
#include "ls_fake_radio.h"
#include "ls_test_frames.h"

#include <lora_star/lora_star.h>
#include <lora_star/frame.h>
#include <lora_star/coord.h>

#include "coord_internal.h"
#include "crypto.h"
#include "duty_cycle_internal.h"
#include "event.h"
#include "frame_internal.h"
#include "lora_star_internal.h"
#include "mac.h"
#include "storage.h"

/*
 * Shared state
 */

static struct ls_ctx *g_ctx;

static const uint8_t test_network_key[LS_NETWORK_KEY_SIZE] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
};

/*
 * Callbacks used across dispatch tests
 */

static struct k_sem g_cb_sem;
static uint8_t g_last_type;
static uint16_t g_last_src;
static uint16_t g_last_dst;

static int record_frame_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);
	g_last_type = ls_frame_get_type(frame);
	g_last_src = ls_frame_get_src(frame);
	g_last_dst = ls_frame_get_dst(frame);
	k_sem_give(&g_cb_sem);
	return 0;
}

static int stop_dispatch_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);
	g_last_type = ls_frame_get_type(frame);
	k_sem_give(&g_cb_sem);
	return -EIO;
}

static int never_called_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	zassert_unreachable("this callback must not be invoked");
	return 0;
}

static int dummy_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	return 0;
}

/*
 * Helpers
 */

/*
 * Push a frame as an LS_EVENT_RX directly into the LS dispatch queue,
 * bypassing the MAC/radio layers.
 */
static void push_frame(struct ls_ctx *ctx, uint8_t type, uint16_t src, uint16_t dst)
{
	struct ls_event ev;
	int ret;

	ev.type = LS_EVENT_RX;
	ls_frame_init(&ev.rx);
	ls_frame_set_type(&ev.rx, type);
	ls_frame_set_src(&ev.rx, src);
	ls_frame_set_dst(&ev.rx, dst);
	ls_frame_set_fcnt(&ev.rx, 0);
	ls_frame_set_flags(&ev.rx, 0);
	ret = k_msgq_put(&ctx->_msgq, &ev, K_MSEC(100));
	zassert_equal(ret, 0, "k_msgq_put failed: %d", ret);
}

/* Give this device (acting as a node) a session with the coordinator. */
static void fake_node_session(void)
{
	/* Counters from 0: the first uplink is frame 1. */
	ls_session_start(&g_ctx->_session, test_network_key);
}

/*
 * Suite setup (runs once per suite, g_ctx is a singleton)
 */

static void *suite_setup(void)
{
	if (!g_ctx) {
		/* Hooks first: the stack may arm RX right away. */
		ls_fake_radio_reset();
		g_ctx = ls_init(ls_fake_radio_dev());
		zassert_not_null(g_ctx, "ls_init failed");
	}
	return NULL;
}

/*
 * Suite 1: lora_star_init
 * Covers ls_init, ls_is_network_key_set, ls_set_network_key, ls_set_own_addr.
 */

static void init_before(void *fixture)
{
	static const uint8_t zero[LS_NETWORK_KEY_SIZE] = {0};

	ARG_UNUSED(fixture);
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	ls_set_network_key(g_ctx, zero);
	g_ctx->fcnt = 0;
}

ZTEST(lora_star_init, test_init_null_device)
{
	struct ls_ctx *ctx;

	ctx = ls_init(NULL);

	zassert_is_null(ctx, "ls_init(NULL) must return NULL");
}

ZTEST(lora_star_init, test_network_key_unset)
{
	zassert_false(ls_is_network_key_set(g_ctx),
		      "an all-zero network key must not count as set");
}

ZTEST(lora_star_init, test_network_key_set)
{
	ls_set_network_key(g_ctx, test_network_key);

	zassert_true(ls_is_network_key_set(g_ctx), "a non-zero network key must count as set");
}

ZTEST(lora_star_init, test_set_own_addr)
{
	ls_set_own_addr(g_ctx, 0x0042);

	zassert_equal(g_ctx->own_addr, 0x0042);
}

ZTEST(lora_star_init, test_set_network_key)
{
	ls_set_network_key(g_ctx, test_network_key);

	zassert_mem_equal(g_ctx->network_key, test_network_key, LS_NETWORK_KEY_SIZE);
}

ZTEST_SUITE(lora_star_init, NULL, suite_setup, init_before, NULL, NULL);

/*
 * Suite 2: lora_star_callbacks
 * Covers ls_register_frame_cb, ls_register_data_cb, ls_unregister_frame_cb,
 * and the frame dispatch logic.
 */

static void callbacks_before(void *fixture)
{
	int i;

	ARG_UNUSED(fixture);

	k_mutex_lock(&g_ctx->_handlers_lock, K_FOREVER);
	for (i = 0; i < CONFIG_LORA_STAR_MAX_FRAME_CBS; i++) {
		g_ctx->_handlers[i].cb = NULL;
	}
	k_mutex_unlock(&g_ctx->_handlers_lock);

	k_sem_init(&g_cb_sem, 0, 1);
	g_last_type = 0;
	g_last_src = 0;
	g_last_dst = 0;
}

ZTEST(lora_star_callbacks, test_register_cb_success)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_DATA,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_frame_handler *hdl;

	hdl = ls_register_frame_cb(g_ctx, &filter, dummy_cb, NULL);

	zassert_not_null(hdl, "registration into an empty registry must succeed");
}

ZTEST(lora_star_callbacks, test_register_cb_full)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_NONE,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_frame_handler *hdl;
	int i;

	for (i = 0; i < CONFIG_LORA_STAR_MAX_FRAME_CBS; i++) {
		hdl = ls_register_frame_cb(g_ctx, &filter, dummy_cb, NULL);
		zassert_not_null(hdl, "registration %d should succeed", i);
	}

	hdl = ls_register_frame_cb(g_ctx, &filter, dummy_cb, NULL);

	zassert_is_null(hdl, "registration into a full registry must return NULL");
}

ZTEST(lora_star_callbacks, test_register_after_unregister)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_NONE,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_frame_handler *hdl;
	int i;

	for (i = 0; i < CONFIG_LORA_STAR_MAX_FRAME_CBS; i++) {
		hdl = ls_register_frame_cb(g_ctx, &filter, dummy_cb, NULL);
		zassert_not_null(hdl);
	}

	ls_unregister_frame_cb(g_ctx, hdl);

	hdl = ls_register_frame_cb(g_ctx, &filter, dummy_cb, NULL);
	zassert_not_null(hdl, "freed slot must be reusable");
}

ZTEST(lora_star_callbacks, test_unregister_null_safe)
{
	ls_unregister_frame_cb(g_ctx, NULL);
	/* no crash or assertion — test passes if we reach here */
}

static K_SEM_DEFINE(cb_entered, 0, 1);
static K_SEM_DEFINE(cb_release, 0, 1);
static K_SEM_DEFINE(unregistered, 0, 1);
static bool cb_saw_freed;

/* Stays in the callback until cb_release is given. */
static int blocking_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(frame);
	k_sem_give(&cb_entered);
	k_sem_take(&cb_release, K_FOREVER);
	/* The registrant may free user_data once unregistered. */
	cb_saw_freed = *(uint32_t *)user_data != 0xC0FFEE;
	return 0;
}

static struct ls_frame_handler *unregister_hdl;

static void unregister_thread_fn(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	ls_unregister_frame_cb(p1, unregister_hdl);
	k_sem_give(&unregistered);
}

static K_THREAD_STACK_DEFINE(unregister_stack, 2048);
static struct k_thread unregister_thread;

/*
 * Unregistered while it runs: ls_unregister_frame_cb() returns once the
 * callback has returned, so the caller can then free what user_data
 * points to.
 */
ZTEST(lora_star_callbacks, test_unregister_waits_for_running_cb)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_PAIR_REQ,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	static uint32_t owned = 0xC0FFEE;
	bool early;

	k_sem_reset(&cb_entered);
	cb_saw_freed = false;
	k_sem_reset(&cb_release);
	k_sem_reset(&unregistered);
	unregister_hdl = ls_register_frame_cb(g_ctx, &filter, blocking_cb, &owned);
	zassert_not_null(unregister_hdl);

	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0001, LS_COORD_ADDR);
	zassert_ok(k_sem_take(&cb_entered, K_MSEC(500)));

	k_thread_create(&unregister_thread, unregister_stack,
			K_THREAD_STACK_SIZEOF(unregister_stack), unregister_thread_fn, g_ctx, NULL,
			NULL, K_PRIO_PREEMPT(1), 0, K_NO_WAIT);
	early = k_sem_take(&unregistered, K_MSEC(100)) == 0;
	if (early) {
		/* What the caller may do once unregistered. */
		owned = 0;
	}

	k_sem_give(&cb_release);
	zassert_ok(k_thread_join(&unregister_thread, K_MSEC(500)), "unregister blocked");
	/* Let the callback return before the next test. */
	k_msleep(10);
	owned = 0xC0FFEE;

	zassert_false(early, "unregistered while the callback still runs");
	zassert_false(cb_saw_freed, "user_data used after unregister");
}

/* A callback may unregister itself (from the LoRa Star thread). */
static struct ls_frame_handler *self_hdl;

static int self_unregister_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	ls_unregister_frame_cb(ctx, self_hdl);
	k_sem_give(&g_cb_sem);
	return 0;
}

ZTEST(lora_star_callbacks, test_unregister_from_own_cb)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_PAIR_REQ,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};

	self_hdl = ls_register_frame_cb(g_ctx, &filter, self_unregister_cb, NULL);
	zassert_not_null(self_hdl);

	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0001, LS_COORD_ADDR);
	zassert_ok(k_sem_take(&g_cb_sem, K_MSEC(500)));
	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0001, LS_COORD_ADDR);
	zassert_equal(k_sem_take(&g_cb_sem, K_MSEC(200)), -EAGAIN, "called after unregister");
}

ZTEST(lora_star_callbacks, test_register_data_cb_filter)
{
	struct ls_frame_handler *hdl;

	hdl = ls_register_data_cb(g_ctx, 0x0005, dummy_cb, NULL);
	zassert_not_null(hdl);

	zassert_equal(hdl->filter.type, LS_TYPE_DATA);
	zassert_equal(hdl->filter.src, LS_BCAST_ADDR);
	zassert_equal(hdl->filter.dst, 0x0005);
}

ZTEST(lora_star_callbacks, test_dispatch_type_match)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_PAIR_REQ,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_frame_handler *hdl;
	int ret;

	hdl = ls_register_frame_cb(g_ctx, &filter, record_frame_cb, NULL);
	zassert_not_null(hdl);

	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0001, LS_COORD_ADDR);
	ret = k_sem_take(&g_cb_sem, K_MSEC(500));

	zassert_equal(ret, 0, "callback must fire for matching type");
	zassert_equal(g_last_type, LS_TYPE_PAIR_REQ);
}

ZTEST(lora_star_callbacks, test_dispatch_type_wildcard)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_NONE,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_frame_handler *hdl;
	int ret;

	hdl = ls_register_frame_cb(g_ctx, &filter, record_frame_cb, NULL);
	zassert_not_null(hdl);

	push_frame(g_ctx, LS_TYPE_PAIR_ACCEPT, 0x0001, LS_COORD_ADDR);
	ret = k_sem_take(&g_cb_sem, K_MSEC(500));

	zassert_equal(ret, 0, "wildcard-type handler must fire for any frame type");
}

ZTEST(lora_star_callbacks, test_dispatch_src_match)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_NONE,
		.src = 0x0002,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_frame_handler *hdl;
	int ret;

	hdl = ls_register_frame_cb(g_ctx, &filter, record_frame_cb, NULL);
	zassert_not_null(hdl);

	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0002, LS_COORD_ADDR);
	ret = k_sem_take(&g_cb_sem, K_MSEC(500));

	zassert_equal(ret, 0, "callback must fire for matching src");
	zassert_equal(g_last_src, 0x0002);
}

ZTEST(lora_star_callbacks, test_dispatch_dst_match)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_NONE,
		.src = LS_BCAST_ADDR,
		.dst = 0x0003,
	};
	struct ls_frame_handler *hdl;
	int ret;

	hdl = ls_register_frame_cb(g_ctx, &filter, record_frame_cb, NULL);
	zassert_not_null(hdl);

	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0001, 0x0003);
	ret = k_sem_take(&g_cb_sem, K_MSEC(500));

	zassert_equal(ret, 0, "callback must fire for matching dst");
	zassert_equal(g_last_dst, 0x0003);
}

ZTEST(lora_star_callbacks, test_dispatch_no_match_type)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_DATA,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_frame_handler *hdl;
	int ret;

	hdl = ls_register_frame_cb(g_ctx, &filter, record_frame_cb, NULL);
	zassert_not_null(hdl);

	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0001, LS_COORD_ADDR);
	ret = k_sem_take(&g_cb_sem, K_MSEC(200));

	zassert_equal(ret, -EAGAIN, "callback must not fire when type does not match");
}

ZTEST(lora_star_callbacks, test_dispatch_no_match_src)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_NONE,
		.src = 0x0010,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_frame_handler *hdl;
	int ret;

	hdl = ls_register_frame_cb(g_ctx, &filter, record_frame_cb, NULL);
	zassert_not_null(hdl);

	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0001, LS_COORD_ADDR);
	ret = k_sem_take(&g_cb_sem, K_MSEC(200));

	zassert_equal(ret, -EAGAIN, "callback must not fire when src does not match");
}

ZTEST(lora_star_callbacks, test_dispatch_no_match_dst)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_NONE,
		.src = LS_BCAST_ADDR,
		.dst = 0x0010,
	};
	struct ls_frame_handler *hdl;
	int ret;

	hdl = ls_register_frame_cb(g_ctx, &filter, record_frame_cb, NULL);
	zassert_not_null(hdl);

	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0001, LS_COORD_ADDR);
	ret = k_sem_take(&g_cb_sem, K_MSEC(200));

	zassert_equal(ret, -EAGAIN, "callback must not fire when dst does not match");
}

ZTEST(lora_star_callbacks, test_dispatch_stops_on_error)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_NONE,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_frame_handler *hdl1;
	struct ls_frame_handler *hdl2;
	struct ls_stats before, after;
	int ret;

	ls_get_stats(g_ctx, &before);

	/*
	 * Register stop_dispatch_cb first so it occupies the lower-indexed
	 * slot and is invoked before never_called_cb.
	 */
	hdl1 = ls_register_frame_cb(g_ctx, &filter, stop_dispatch_cb, NULL);
	hdl2 = ls_register_frame_cb(g_ctx, &filter, never_called_cb, NULL);
	zassert_not_null(hdl1);
	zassert_not_null(hdl2);

	push_frame(g_ctx, LS_TYPE_PAIR_REQ, 0x0001, LS_COORD_ADDR);
	ret = k_sem_take(&g_cb_sem, K_MSEC(500));

	/* If never_called_cb fires, it calls zassert_unreachable. */
	zassert_equal(ret, 0, "first handler must be invoked");

	/* Its error is counted. */
	k_msleep(10);
	ls_get_stats(g_ctx, &after);
	zassert_equal(after.rx_handler_errors, before.rx_handler_errors + 1);
}

/* The public functions refuse NULL arguments. */
ZTEST(lora_star_callbacks, test_null_arguments)
{
	static const struct ls_frame_filter filter = {
		.type = LS_TYPE_NONE,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	struct ls_stats stats;

	zassert_is_null(ls_register_frame_cb(NULL, &filter, dummy_cb, NULL));
	zassert_is_null(ls_register_frame_cb(g_ctx, NULL, dummy_cb, NULL));
	zassert_is_null(ls_register_frame_cb(g_ctx, &filter, NULL, NULL));
	ls_unregister_frame_cb(NULL, NULL);
	zassert_false(ls_is_network_key_set(NULL));
	zassert_false(ls_is_session_active(NULL));
	zassert_false(ls_is_coordinator(NULL));
	ls_get_stats(NULL, &stats);
	ls_get_stats(g_ctx, NULL);
	ls_reset_stats(NULL);
#ifdef CONFIG_LORA_STAR_NODE
	zassert_equal(ls_get_dev_eui(NULL), -EINVAL);
#endif
#ifdef CONFIG_LORA_STAR_COORDINATOR
	zassert_equal(ls_init_coord(NULL), -EINVAL);
#endif
	zassert_equal(ls_network_key_kcv(g_ctx, NULL), -EINVAL);
	zassert_equal(ls_set_boot_role(NULL, LS_ROLE_NODE), -EINVAL);
	ls_notify_register(NULL, NULL);
	ls_notify_register(g_ctx, NULL);
	ls_notify_unregister(g_ctx, NULL);
	zassert_equal(ls_send_data_async(NULL, LS_COORD_ADDR, NULL, 0, NULL, NULL), -EINVAL);
	zassert_equal(ls_send_data_ack_async(NULL, LS_COORD_ADDR, NULL, 0, NULL, NULL), -EINVAL);
}

ZTEST_SUITE(lora_star_callbacks, NULL, suite_setup, callbacks_before, NULL, NULL);

/*
 * Suite 3: lora_star_send
 * Covers ls_send_ack, ls_send_data, ls_send_data_ack.
 */

static void send_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	g_ctx->role = LS_ROLE_NODE;
	ls_set_own_addr(g_ctx, 0x0001);
	ls_set_network_key(g_ctx, test_network_key);
	g_ctx->fcnt = 0;
	g_ctx->always_on_rx = false;

	/*
	 * DATA/ACK traffic is keyed off the session, not the network key —
	 * fake an already-established session so these tests don't need to
	 * run the join handshake first. Reusing test_network_key's bytes as
	 * the session key too means test_send_data_ack_success's frame, built
	 * and signed with g_ctx->network_key, verifies correctly against
	 * whatever the session lookup resolves to on receive.
	 */
	fake_node_session();

	/* clear any registered handlers */
	k_mutex_lock(&g_ctx->_handlers_lock, K_FOREVER);
	memset(g_ctx->_handlers, 0, sizeof(g_ctx->_handlers));
	k_mutex_unlock(&g_ctx->_handlers_lock);
}

/* DATA from the coordinator, to this node, with key test_network_key. */
static void inject_coord_data(uint32_t fcnt, uint8_t flags)
{
	static const uint8_t data[] = {0x5A};
	struct ls_frame frame;

	ls_frame_build(&frame, LS_TYPE_DATA, LS_COORD_ADDR, g_ctx->own_addr, flags);
	ls_frame_set_fcnt(&frame, fcnt);
	zassert_ok(ls_frame_set_payload(&frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(&frame, test_network_key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, test_network_key));
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(data)), -50, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(20);
}

/* The stack acknowledges DATA sent with ACK_REQ, naming its counter. */
ZTEST(lora_star_send, test_data_with_ack_req_is_acknowledged)
{
	const uint8_t *sent;
	uint32_t sent_len;
	struct ls_frame ack;
	uint8_t *payload;
	size_t len;

	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	inject_coord_data(7, LS_FLAG_ACK_REQ);

	sent = ls_fake_radio_get_tx(&sent_len);
	zassert_not_null(sent, "no ACK sent");
	zassert_equal(sent_len, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE), "got %u", sent_len);
	zassert_equal(sent[0], LS_VT(LS_TYPE_ACK), "got 0x%02x", sent[0]);
	ls_frame_init(&ack);
	memcpy(ack.buf, sent, sent_len);
	ack.payload_len = LS_ACK_FCNT_SIZE;
	zassert_ok(ls_frame_check_signature(&ack, test_network_key));
	zassert_ok(ls_frame_decrypt(&ack, test_network_key));
	zassert_equal(ls_frame_get_dst(&ack), LS_COORD_ADDR);
	ls_frame_get_payload(&ack, &payload, &len);
	zassert_equal(sys_get_le32(payload), 7, "names frame %u", sys_get_le32(payload));

	/* Without ACK_REQ: no ACK. */
	ls_fake_radio_reset();
	inject_coord_data(8, 0);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "ACK for a frame that did not ask");
	zassert_ok(ls_set_rx_always_on(g_ctx, false));
}

static int slow_data_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	k_msleep(LS_ACK_MAX_DELAY_MS + 50);
	return 0;
}

/* An ACK that would come after its sender stopped listening is not sent. */
ZTEST(lora_star_send, test_late_ack_not_sent)
{
	struct ls_stats before, after;

	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, slow_data_cb, NULL));
	ls_get_stats(g_ctx, &before);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	inject_coord_data(9, LS_FLAG_ACK_REQ);
	k_msleep(LS_ACK_MAX_DELAY_MS + 100);

	zassert_is_null(ls_fake_radio_get_tx(NULL), "late ACK sent");
	ls_get_stats(g_ctx, &after);
	zassert_equal(after.tx_ack_late, before.tx_ack_late + 1);
	zassert_ok(ls_set_rx_always_on(g_ctx, false));
}

ZTEST(lora_star_send, test_send_data_ok)
{
	static const uint8_t payload[] = {0xDE, 0xAD, 0xBE, 0xEF};
	int ret;

	ret = ls_send_data(g_ctx, LS_COORD_ADDR, payload, sizeof(payload));

	zassert_equal(ret, 0);
}

/* A node only has a session with the coordinator. */
ZTEST(lora_star_send, test_send_data_node_to_other_node)
{
	static const uint8_t payload[] = {0x01};

	zassert_equal(ls_send_data(g_ctx, 0x0005, payload, sizeof(payload)), -ENOTCONN);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "nothing must be sent");
}

ZTEST(lora_star_send, test_send_data_frame_type_and_size)
{
	static const uint8_t payload[] = {0x01, 0x02, 0x03};
	const uint8_t *sent;
	uint32_t sent_len;

	ls_send_data(g_ctx, LS_COORD_ADDR, payload, sizeof(payload));
	sent = ls_fake_radio_get_tx(&sent_len);

	zassert_equal(sent_len, LS_FRAME_SIZE(sizeof(payload)),
		      "DATA frame size mismatch: got %u, expected %zu", sent_len,
		      LS_FRAME_SIZE(sizeof(payload)));
	zassert_equal(sent[0], LS_VT(LS_TYPE_DATA), "first byte must be LS_TYPE_DATA, got 0x%02x",
		      sent[0]);
}

ZTEST(lora_star_send, test_send_data_ack_timeout)
{
	static const uint8_t payload[] = {0xAB};
	int ret;

	/* No ACK injected — must time out after all retries are exhausted. */
	ret = ls_send_data_ack(g_ctx, LS_COORD_ADDR, payload, sizeof(payload));

	zassert_equal(ret, -ETIMEDOUT,
		      "ls_send_data_ack must return -ETIMEDOUT with no ACK, got %d", ret);
}

/* Thread context for test_send_data_ack_success */

static K_THREAD_STACK_DEFINE(ack_thread_stack, 4096);
static struct k_thread ack_thread;
static int ack_thread_ret;

struct ack_send_args {
	struct ls_ctx *ctx;
	uint16_t dst;
};

static void ack_send_fn(void *p1, void *p2, void *p3)
{
	struct ack_send_args *args = p1;
	static const uint8_t payload[] = {0xCA, 0xFE};

	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	ack_thread_ret = ls_send_data_ack(args->ctx, args->dst, payload, sizeof(payload));
}

ZTEST(lora_star_send, test_send_data_ack_success)
{
	struct ack_send_args args;
	struct ls_frame ack_frame;
	int ret;

	/*
	 * Build a valid ACK frame (src=coordinator, dst=our node address)
	 * encrypted and signed with the test network key so it passes the
	 * MAC layer's signature check in mac_recv_cb.
	 */
	ls_frame_init(&ack_frame);
	ls_frame_set_type(&ack_frame, LS_TYPE_ACK);
	ls_frame_set_src(&ack_frame, LS_COORD_ADDR);
	ls_frame_set_dst(&ack_frame, g_ctx->own_addr);
	ls_frame_set_fcnt(&ack_frame, 1);
	ls_frame_set_flags(&ack_frame, 0);
	/* The uplink is the session's first frame. */
	ls_test_ack_payload(&ack_frame, 1, NULL, 0);
	ret = ls_frame_encrypt(&ack_frame, g_ctx->network_key);
	zassert_equal(ret, 0, "ls_frame_encrypt failed: %d", ret);
	ls_frame_set_netid(&ack_frame, ls_get_network_id(g_ctx));
	ret = ls_frame_sign(&ack_frame, g_ctx->network_key);
	zassert_equal(ret, 0, "ls_frame_sign failed: %d", ret);

	/* Stage the ACK in the fake radio — delivered when ls_fake_radio_trigger_rx() is called. */
	ls_fake_radio_set_rx(ack_frame.buf, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE), -50, 5);

	args.ctx = g_ctx;
	args.dst = LS_COORD_ADDR;
	k_thread_create(&ack_thread, ack_thread_stack, K_THREAD_STACK_SIZEOF(ack_thread_stack),
			ack_send_fn, &args, NULL, NULL,
			K_PRIO_PREEMPT(CONFIG_LORA_STAR_THREAD_PRIORITY), 0, K_NO_WAIT);

	/*
	 * Yield to let the helper thread send with ls_send_data_ack and open
	 * its response window.
	 */
	k_msleep(50);

	ls_fake_radio_trigger_rx();

	ret = k_thread_join(&ack_thread, K_SECONDS(5));
	zassert_equal(ret, 0, "helper thread did not finish: %d", ret);
	zassert_equal(ack_thread_ret, 0, "ls_send_data_ack must return 0 on ACK receipt, got %d",
		      ack_thread_ret);
}

ZTEST_SUITE(lora_star_send, NULL, suite_setup, send_before, NULL, NULL);

/*
 * Suite 4: lora_star_downlink
 * Covers ls_coord_send() and its delivery in an ACK (LS_FLAG_ACK_PENDING),
 * on both sides.
 */

#define DL_NODE_ADDR 0x0005

static const uint8_t dl_node_eui[LS_DEV_EUI_SIZE] = {0xD0, 0x01, 0x02, 0x03,
						     0x04, 0x05, 0x06, 0x07};

static int g_dl_done_ret;
static int g_dl_done_calls;

static void dl_done_cb(int ret, void *user_data)
{
	ARG_UNUSED(user_data);
	g_dl_done_ret = ret;
	g_dl_done_calls++;
}

static atomic_t g_node_up_done;
static int g_node_up_ret;

static void node_up_done_cb(int ret, void *user_data)
{
	ARG_UNUSED(user_data);
	g_node_up_ret = ret;
	atomic_set(&g_node_up_done, 1);
}

static uint8_t g_rx_payload[LS_MAX_PAYLOAD_SIZE];
static size_t g_rx_payload_len;

static int record_payload_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	uint8_t *payload;

	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);
	ls_frame_get_payload(frame, &payload, &g_rx_payload_len);
	memcpy(g_rx_payload, payload, g_rx_payload_len);
	g_last_type = ls_frame_get_type(frame);
	k_sem_give(&g_cb_sem);
	return 0;
}

/* Decode the last transmitted frame, checking and decrypting it with key. */
static void get_sent_frame(struct ls_frame *frame, const uint8_t *key)
{
	const uint8_t *sent;
	uint32_t sent_len;

	sent = ls_fake_radio_get_tx(&sent_len);
	zassert_not_null(sent, "nothing transmitted");
	ls_frame_init(frame);
	memcpy(frame->buf, sent, sent_len);
	frame->payload_len = sent_len - LS_OVERHEAD_SIZE;
	zassert_ok(ls_frame_check_signature(frame, key));
	zassert_ok(ls_frame_decrypt(frame, key));
}

static void *downlink_setup(void)
{
	suite_setup();
	/*
	 * Only the node table is needed; ls_init_coord() would also persist a
	 * network key, which this image has no Settings storage for.
	 */
	zassert_ok(ls_coord_table_init(g_ctx));
	return NULL;
}

static void downlink_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	g_ctx->always_on_rx = false;
	k_sem_init(&g_cb_sem, 0, 1);

	zassert_equal(ls_coord_add_node(g_ctx, dl_node_eui, DL_NODE_ADDR, NULL), DL_NODE_ADDR);
	ls_coord_set_session(DL_NODE_ADDR, test_network_key);

	/* Drop whatever a previous test left queued. */
	(void)ls_coord_cancel(g_ctx, DL_NODE_ADDR);
	g_dl_done_calls = 0;
	g_dl_done_ret = 1;
}

/*
 * An uplink from DL_NODE_ADDR asking for an ACK, frame fcnt, echoing
 * downlink seq (0: none): the coordinator answers.
 */
static void dl_uplink_ext(uint32_t fcnt, uint8_t seq)
{
	static const uint8_t data[] = {0x10};
	struct ls_frame frame;

	ls_frame_build(&frame, LS_TYPE_DATA, DL_NODE_ADDR, LS_COORD_ADDR,
		       LS_FLAG_ACK_REQ | LS_DLSEQ_FLAGS(seq));
	ls_frame_set_fcnt(&frame, fcnt);
	zassert_ok(ls_frame_set_payload(&frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(&frame, test_network_key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, test_network_key));
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(data)), -50, 5);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	ls_fake_radio_trigger_rx();
	k_msleep(20);
}

static uint32_t g_dl_fcnt;

static void dl_uplink(void)
{
	dl_uplink_ext(++g_dl_fcnt, 0);
}

ZTEST(lora_star_downlink, test_coord_send_bad_args)
{
	static const uint8_t big[LS_MAX_DOWNLINK_SIZE + 1];

	zassert_equal(ls_coord_send(g_ctx, DL_NODE_ADDR, NULL, 1, NULL, NULL), -EINVAL);
	zassert_equal(ls_coord_send(g_ctx, DL_NODE_ADDR, big, 0, NULL, NULL), -EINVAL);
	zassert_equal(ls_coord_send(g_ctx, DL_NODE_ADDR, big, sizeof(big), NULL, NULL), -EINVAL);
	zassert_equal(ls_coord_send(g_ctx, 0x0777, big, 1, NULL, NULL), -ENOENT,
		      "unknown node must be refused");
}

ZTEST(lora_star_downlink, test_coord_send_one_at_a_time)
{
	static const uint8_t data[] = {0x01};

	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), NULL, NULL));
	zassert_equal(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), NULL, NULL), -EBUSY,
		      "a second downlink must not replace the queued one");
}

ZTEST(lora_star_downlink, test_ack_carries_queued_downlink)
{
	static const uint8_t data[] = {0xCA, 0xFE, 0x42};
	struct ls_frame frame;
	uint8_t *payload;
	size_t len;

	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
	zassert_equal(g_dl_done_calls, 0, "done_cb must wait for the ACK");

	dl_uplink();

	get_sent_frame(&frame, test_network_key);
	zassert_equal(ls_frame_get_type(&frame), LS_TYPE_ACK);
	zassert_true(ls_frame_get_flags(&frame) & LS_FLAG_ACK_PENDING);
	ls_frame_get_payload(&frame, &payload, &len);
	zassert_equal(len, LS_ACK_FCNT_SIZE + sizeof(data));
	zassert_mem_equal(payload + LS_ACK_FCNT_SIZE, data, sizeof(data));

	/* Confirmed: the next uplink echoes it; that ACK is a plain one. */
	ls_fake_radio_reset();
	dl_uplink_ext(++g_dl_fcnt, LS_FLAG_DLSEQ(ls_frame_get_flags(&frame)));
	zassert_equal(g_dl_done_calls, 1);
	zassert_equal(g_dl_done_ret, 0);
	get_sent_frame(&frame, test_network_key);
	zassert_false(ls_frame_get_flags(&frame) & LS_FLAG_ACK_PENDING);
	zassert_equal(frame.payload_len, LS_ACK_FCNT_SIZE);
	zassert_equal(g_dl_done_calls, 1);

	/* And another downlink can be queued. */
	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, 1, NULL, NULL));
}

/*
 * The node missed the ACK carrying the downlink and sends its uplink
 * again: the copy's ACK carries the downlink again (not confirmed yet).
 */
ZTEST(lora_star_downlink, test_reack_carries_downlink_again)
{
	static const uint8_t data[] = {0xD1};
	static const uint8_t up[] = {0x10};
	struct ls_frame frame, ack;
	uint8_t *payload;
	size_t len;

	ls_frame_build(&frame, LS_TYPE_DATA, DL_NODE_ADDR, LS_COORD_ADDR, LS_FLAG_ACK_REQ);
	ls_frame_set_fcnt(&frame, 1);
	zassert_ok(ls_frame_set_payload(&frame, up, sizeof(up)));
	zassert_ok(ls_frame_encrypt(&frame, test_network_key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, test_network_key));
	zassert_ok(ls_set_rx_always_on(g_ctx, true));

	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
	for (int i = 0; i < 2; i++) {
		ls_fake_radio_reset();
		ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(up)), -50, 5);
		ls_fake_radio_trigger_rx();
		k_msleep(20);
		get_sent_frame(&ack, test_network_key);
		ls_frame_get_payload(&ack, &payload, &len);
		zassert_equal(sys_get_le32(payload), 1);
		zassert_true(ls_frame_get_flags(&ack) & LS_FLAG_ACK_PENDING,
			     "ACK %d does not carry the downlink", i);
		zassert_equal(len, LS_ACK_FCNT_SIZE + sizeof(data));
	}
	zassert_equal(g_dl_done_calls, 0, "done before the node confirmed");
}

/* Sends the downlink in an ACK, and returns its DLSEQ. */
static uint8_t dl_carried_seq(void)
{
	struct ls_frame ack;

	get_sent_frame(&ack, test_network_key);
	zassert_equal(ls_frame_get_type(&ack), LS_TYPE_ACK);
	zassert_true(ls_frame_get_flags(&ack) & LS_FLAG_ACK_PENDING, "no downlink carried");
	return LS_FLAG_DLSEQ(ls_frame_get_flags(&ack));
}

/* done_cb(0) means the node has it: it echoes the DLSEQ in its next uplink. */
ZTEST(lora_star_downlink, test_done_waits_for_confirmation)
{
	static const uint8_t data[] = {0xC0};
	uint8_t seq;

	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
	dl_uplink();
	seq = dl_carried_seq();
	zassert_equal(g_dl_done_calls, 0, "done when only sent, not received");
	zassert_true(seq != 0, "no DLSEQ");

	ls_fake_radio_reset();
	dl_uplink_ext(++g_dl_fcnt, seq);
	zassert_equal(g_dl_done_calls, 1);
	zassert_equal(g_dl_done_ret, 0);
}

/* Not confirmed: the next uplink's ACK carries it again, same DLSEQ. */
ZTEST(lora_star_downlink, test_unconfirmed_downlink_sent_again)
{
	static const uint8_t data[] = {0xC1};
	uint8_t seq;

	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
	dl_uplink();
	seq = dl_carried_seq();

	ls_fake_radio_reset();
	dl_uplink();
	zassert_equal(dl_carried_seq(), seq, "not sent again, or with another DLSEQ");
	zassert_equal(g_dl_done_calls, 0);
}

/* Never confirmed: -ETIMEDOUT once, after MAX_ATTEMPTS uplinks carried it. */
ZTEST(lora_star_downlink, test_timeout_after_max_attempts)
{
	static const uint8_t data[] = {0xC2};

	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
	for (int i = 0; i < CONFIG_LORA_STAR_DOWNLINK_MAX_ATTEMPTS + 1; i++) {
		ls_fake_radio_reset();
		dl_uplink();
	}
	zassert_equal(g_dl_done_calls, 1);
	zassert_equal(g_dl_done_ret, -ETIMEDOUT);
	ls_fake_radio_reset();
	dl_uplink();
	zassert_equal(g_dl_done_calls, 1, "done called twice");
}

static int dl_remove_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	return ls_coord_remove_node(ctx, DL_NODE_ADDR);
}

/* Sent but not confirmed when the node is removed: cancelled. */
ZTEST(lora_star_downlink, test_remove_after_send_cancels)
{
	static const uint8_t data[] = {0xC3};

	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
	dl_uplink();
	zassert_ok(ls_call_sync(g_ctx, dl_remove_fn, NULL));
	zassert_equal(g_dl_done_calls, 1);
	zassert_equal(g_dl_done_ret, -ECANCELED);
}

/* The node joins again before it confirms: its new session confirms it. */
ZTEST(lora_star_downlink, test_downlink_survives_rejoin)
{
	static const uint8_t data[] = {0xC4};
	uint8_t seq;

	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
	dl_uplink();
	seq = dl_carried_seq();
	zassert_equal(g_dl_done_calls, 0);

	ls_coord_set_session(DL_NODE_ADDR, test_network_key);
	ls_fake_radio_reset();
	dl_uplink_ext(1, seq);
	zassert_equal(g_dl_done_calls, 1);
	zassert_equal(g_dl_done_ret, 0);
	g_dl_fcnt = 1;
}

/*
 * Node side: an ACK answering request rq_fcnt, with a downlink of DLSEQ seq.
 * Sends an uplink and answers it; returns the uplink's flags.
 */
static uint8_t node_uplink_answered(uint8_t seq, const uint8_t *dl, size_t dl_len)
{
	static const uint8_t up[] = {0x10};
	static uint32_t ack_fcnt;
	struct ls_frame sent, ack;
	const uint8_t *tx;
	uint32_t tx_len;
	uint8_t flags;

	ls_fake_radio_reset();
	atomic_clear(&g_node_up_done);
	zassert_ok(ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, up, sizeof(up), node_up_done_cb,
					  NULL));
	for (int i = 0; i < 200 && (tx = ls_fake_radio_get_tx(&tx_len)) == NULL; i++) {
		k_msleep(1);
	}
	zassert_not_null(tx, "uplink not sent");
	ls_frame_init(&sent);
	memcpy(sent.buf, tx, tx_len);
	flags = ls_frame_get_flags(&sent);

	ls_frame_build(&ack, LS_TYPE_ACK, LS_COORD_ADDR, 0x0001,
		       dl_len > 0 ? (LS_FLAG_ACK_PENDING | LS_DLSEQ_FLAGS(seq)) : 0);
	ls_frame_set_fcnt(&ack, ++ack_fcnt);
	ls_test_ack_payload(&ack, ls_frame_get_fcnt(&sent), dl, dl_len);
	zassert_ok(ls_frame_encrypt(&ack, test_network_key));
	ls_frame_set_netid(&ack, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&ack, test_network_key));
	ls_fake_radio_set_rx(ack.buf, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE + dl_len), -50, 5);
	ls_fake_radio_trigger_rx();
	for (int i = 0; i < 200 && !atomic_get(&g_node_up_done); i++) {
		k_msleep(1);
	}
	zassert_true(atomic_get(&g_node_up_done), "uplink not completed");
	zassert_ok(g_node_up_ret, "the ACK did not complete the uplink");
	return flags;
}

static void node_dl_setup(void)
{
	g_ctx->role = LS_ROLE_NODE;
	ls_set_own_addr(g_ctx, 0x0001);
	fake_node_session();
	k_mutex_lock(&g_ctx->_handlers_lock, K_FOREVER);
	memset(g_ctx->_handlers, 0, sizeof(g_ctx->_handlers));
	k_mutex_unlock(&g_ctx->_handlers_lock);
	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, record_payload_cb, NULL));
}

/* The same downlink again (its confirmation was lost): delivered once. */
ZTEST(lora_star_downlink, test_node_drops_repeated_dlseq)
{
	static const uint8_t dl[] = {0xAB};

	node_dl_setup();
	(void)node_uplink_answered(7, dl, sizeof(dl));
	zassert_ok(k_sem_take(&g_cb_sem, K_NO_WAIT), "downlink not delivered");
	(void)node_uplink_answered(7, dl, sizeof(dl));
	zassert_equal(k_sem_take(&g_cb_sem, K_NO_WAIT), -EBUSY, "downlink delivered twice");
}

/* The node's next uplink echoes the DLSEQ of the downlink it got. */
ZTEST(lora_star_downlink, test_node_uplink_echoes_dlseq)
{
	static const uint8_t dl[] = {0xAC};
	uint8_t flags;

	node_dl_setup();
	flags = node_uplink_answered(5, dl, sizeof(dl));
	zassert_equal(LS_FLAG_DLSEQ(flags), 0, "echo before any downlink");
	flags = node_uplink_answered(0, NULL, 0);
	zassert_equal(LS_FLAG_DLSEQ(flags), 5, "the downlink is not confirmed");
}

/* Cancelled by the application: -ECANCELED, once. */
ZTEST(lora_star_downlink, test_coord_cancel)
{
	static const uint8_t data[] = {0xC5};

	zassert_equal(ls_coord_cancel(g_ctx, 0x0777), -ENOENT);
	zassert_equal(ls_coord_cancel(g_ctx, DL_NODE_ADDR), -EALREADY);
	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
	dl_uplink();
	zassert_ok(ls_coord_cancel(g_ctx, DL_NODE_ADDR));
	zassert_equal(g_dl_done_calls, 1);
	zassert_equal(g_dl_done_ret, -ECANCELED);
	zassert_equal(ls_coord_cancel(g_ctx, DL_NODE_ADDR), -EALREADY);

	/* Its echo, late, confirms nothing. */
	ls_fake_radio_reset();
	dl_uplink();
	zassert_equal(g_dl_done_calls, 1);
}

/*
 * A new downlink never takes the DLSEQ the node echoes: a stale echo
 * would confirm it at once. All around the 6-bit range.
 */
ZTEST(lora_star_downlink, test_dlseq_skips_last_echo)
{
	static const uint8_t data[] = {0xC6};

	for (uint8_t echo = 1; echo <= LS_DLSEQ_MAX + 1; echo++) {
		uint8_t seq;

		ls_fake_radio_reset();
		dl_uplink_ext(++g_dl_fcnt, echo % (LS_DLSEQ_MAX + 1));
		g_dl_done_calls = 0;
		zassert_ok(
			ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
		ls_fake_radio_reset();
		dl_uplink_ext(++g_dl_fcnt, echo % (LS_DLSEQ_MAX + 1));
		seq = dl_carried_seq();
		zassert_not_equal(seq, echo % (LS_DLSEQ_MAX + 1), "took the echoed DLSEQ");
		zassert_true(seq >= 1 && seq <= LS_DLSEQ_MAX);
		zassert_equal(g_dl_done_calls, 0, "confirmed by a stale echo");

		ls_fake_radio_reset();
		dl_uplink_ext(++g_dl_fcnt, seq);
		zassert_equal(g_dl_done_calls, 1);
		zassert_ok(g_dl_done_ret);
	}
}

/* A broadcast is not acknowledged, nor are its copies. */
ZTEST(lora_star_downlink, test_broadcast_not_acknowledged)
{
	static const uint8_t data[] = {0xB0};
	struct ls_frame frame;

	g_ctx->role = LS_ROLE_NODE;
	ls_set_own_addr(g_ctx, 0x0001);
	fake_node_session();
	ls_frame_build(&frame, LS_TYPE_DATA, LS_COORD_ADDR, LS_BCAST_ADDR, LS_FLAG_ACK_REQ);
	ls_frame_set_fcnt(&frame, 5);
	zassert_ok(ls_frame_set_payload(&frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(&frame, test_network_key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, test_network_key));
	zassert_ok(ls_set_rx_always_on(g_ctx, true));

	for (int i = 0; i < 2; i++) {
		ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(data)), -50, 5);
		ls_fake_radio_trigger_rx();
		k_msleep(20);
		zassert_is_null(ls_fake_radio_get_tx(NULL), "broadcast copy %d acknowledged", i);
	}
	zassert_ok(ls_set_rx_always_on(g_ctx, false));
}

ZTEST(lora_star_downlink, test_ack_without_session_keeps_downlink)
{
	static const uint8_t data[] = {0x77};

	zassert_ok(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), dl_done_cb, NULL));
	/* The node's session is gone: its uplink gets no ACK, nor the downlink. */
	ls_coord_clear_sessions();
	dl_uplink();
	zassert_equal(g_dl_done_calls, 0);
	zassert_equal(ls_coord_send(g_ctx, DL_NODE_ADDR, data, sizeof(data), NULL, NULL), -EBUSY,
		      "the downlink must still be queued");
}

/* Node side: the downlink in the ACK reaches the DATA callback. */

static int downlink_send_ret;

static void downlink_send_fn(void *p1, void *p2, void *p3)
{
	static const uint8_t up[] = {0x10};

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	downlink_send_ret = ls_send_data_ack(g_ctx, LS_COORD_ADDR, up, sizeof(up));
}

ZTEST(lora_star_downlink, test_node_delivers_ack_downlink_to_data_cb)
{
	static const uint8_t data[] = {0x0D, 0x0E, 0x0A, 0x0D};
	struct ls_frame ack;

	/* Act as node 0x0001 with a session to the coordinator. */
	g_ctx->role = LS_ROLE_NODE;
	ls_set_own_addr(g_ctx, 0x0001);
	fake_node_session();
	k_mutex_lock(&g_ctx->_handlers_lock, K_FOREVER);
	memset(g_ctx->_handlers, 0, sizeof(g_ctx->_handlers));
	k_mutex_unlock(&g_ctx->_handlers_lock);
	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, record_payload_cb, NULL));

	ls_frame_init(&ack);
	ls_frame_set_type(&ack, LS_TYPE_ACK);
	ls_frame_set_src(&ack, LS_COORD_ADDR);
	ls_frame_set_dst(&ack, 0x0001);
	ls_frame_set_fcnt(&ack, 1);
	ls_frame_set_flags(&ack, LS_FLAG_ACK_PENDING);
	/* Acknowledges the uplink, the session's first frame. */
	ls_test_ack_payload(&ack, 1, data, sizeof(data));
	zassert_ok(ls_frame_encrypt(&ack, test_network_key));
	ls_frame_set_netid(&ack, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&ack, test_network_key));
	ls_fake_radio_set_rx(ack.buf, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE + sizeof(data)), -50, 5);

	k_thread_create(&ack_thread, ack_thread_stack, K_THREAD_STACK_SIZEOF(ack_thread_stack),
			downlink_send_fn, NULL, NULL, NULL,
			K_PRIO_PREEMPT(CONFIG_LORA_STAR_THREAD_PRIORITY), 0, K_NO_WAIT);
	k_msleep(50);
	ls_fake_radio_trigger_rx();

	zassert_ok(k_thread_join(&ack_thread, K_SECONDS(5)));
	zassert_ok(downlink_send_ret, "the ACK must complete the uplink");
	zassert_ok(k_sem_take(&g_cb_sem, K_NO_WAIT), "DATA callback not called");
	zassert_equal(g_last_type, LS_TYPE_ACK);
	zassert_equal(g_rx_payload_len, sizeof(data));
	zassert_mem_equal(g_rx_payload, data, sizeof(data));
}

/*
 * An unaddressed node must not take itself for the coordinator: a DATA frame
 * from a node in the (dual-role) coordinator table must not be accepted with
 * that node's session key, nor answered with SESSION_UNKNOWN.
 */
ZTEST(lora_star_downlink, test_unaddressed_node_is_not_coordinator)
{
	static const uint8_t data[] = {0x55};
	struct ls_frame frame;
	uint32_t len;

	g_ctx->role = LS_ROLE_NODE;
	ls_set_own_addr(g_ctx, LS_ADDR_UNASSIGNED);
	g_ctx->_session.active = false;
	zassert_false(ls_is_coordinator(g_ctx));

	k_mutex_lock(&g_ctx->_handlers_lock, K_FOREVER);
	memset(g_ctx->_handlers, 0, sizeof(g_ctx->_handlers));
	k_mutex_unlock(&g_ctx->_handlers_lock);
	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, record_payload_cb, NULL));

	ls_frame_init(&frame);
	ls_frame_set_type(&frame, LS_TYPE_DATA);
	ls_frame_set_src(&frame, DL_NODE_ADDR);
	ls_frame_set_dst(&frame, LS_ADDR_UNASSIGNED);
	ls_frame_set_fcnt(&frame, 100);
	ls_frame_set_flags(&frame, 0);
	zassert_ok(ls_frame_set_payload(&frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(&frame, test_network_key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, test_network_key));
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(data)), -50, 5);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	ls_fake_radio_trigger_rx();

	zassert_equal(k_sem_take(&g_cb_sem, K_MSEC(200)), -EAGAIN,
		      "frame accepted with a coordinator session key");
	zassert_is_null(ls_fake_radio_get_tx(&len), "an unaddressed node must not answer");
}

/* A new session (JOIN_ACCEPT): the same DLSEQ is a new downlink again. */
ZTEST(lora_star_downlink, test_node_redelivers_after_join_accept)
{
	static const uint8_t dl[] = {0xAD};

	node_dl_setup();
	(void)node_uplink_answered(9, dl, sizeof(dl));
	zassert_ok(k_sem_take(&g_cb_sem, K_NO_WAIT));

	fake_node_session();
	(void)node_uplink_answered(9, dl, sizeof(dl));
	zassert_ok(k_sem_take(&g_cb_sem, K_NO_WAIT), "not delivered in the new session");
}

ZTEST_SUITE(lora_star_downlink, NULL, downlink_setup, downlink_before, NULL, NULL);

/*
 * Suite 5: lora_star_status
 * Covers ls_post_call(), ls_get_status() and the ls_stats counters.
 */

#define ST_NODE_ADDR 0x0009

static const uint8_t st_node_eui[LS_DEV_EUI_SIZE] = {0x5A, 0x01, 0x02, 0x03,
						     0x04, 0x05, 0x06, 0x07};

static k_tid_t g_call_thread;
static struct ls_status g_call_status;
static int g_call_ret;

static void record_thread_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	g_call_thread = k_current_get();
	k_sem_give(arg);
}

static void status_in_thread_fn(struct ls_ctx *ctx, void *arg)
{
	g_call_ret = ls_get_status(ctx, &g_call_status);
	k_sem_give(arg);
}

/*
 * Releases the LoRa Star thread held by block_thread_fn().  Given before each
 * test too, so a test failing while it holds the thread does not hang the rest.
 */
static struct k_sem st_release;

static void *status_setup(void)
{
	suite_setup();
	k_sem_init(&st_release, 0, 1);
	zassert_ok(ls_coord_table_init(g_ctx));
	return NULL;
}

/* Act as node 0x0001 with a session to the coordinator. */
static void st_become_node(void)
{
	g_ctx->role = LS_ROLE_NODE;
	ls_set_own_addr(g_ctx, 0x0001);
	ls_set_network_key(g_ctx, test_network_key);
	fake_node_session();
}

/* Inject a DATA frame from src to the coordinator, signed and encrypted with key. */
/* Returns the frame's MIC (little-endian). */
static uint32_t st_inject_data_flags(uint16_t src, uint32_t fcnt, const uint8_t *key, uint8_t flags)
{
	static const uint8_t data[] = {0x42};
	struct ls_frame frame;

	ls_frame_init(&frame);
	ls_frame_set_type(&frame, LS_TYPE_DATA);
	ls_frame_set_src(&frame, src);
	ls_frame_set_dst(&frame, LS_COORD_ADDR);
	ls_frame_set_fcnt(&frame, fcnt);
	ls_frame_set_flags(&frame, flags);
	zassert_ok(ls_frame_set_payload(&frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(&frame, key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, key));
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(data)), -50, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(50);
	return sys_get_le32(frame.buf + LS_FRAME_SIZE(sizeof(data)) - LS_MIC_SIZE);
}

static void st_inject_data(uint16_t src, uint32_t fcnt, const uint8_t *key)
{
	(void)st_inject_data_flags(src, fcnt, key, 0);
}

static void status_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	/* Frames are injected at any time. */
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	k_mutex_lock(&g_ctx->_handlers_lock, K_FOREVER);
	memset(g_ctx->_handlers, 0, sizeof(g_ctx->_handlers));
	k_mutex_unlock(&g_ctx->_handlers_lock);
	ls_reset_stats(g_ctx);
	k_sem_give(&st_release);
}

ZTEST(lora_star_status, test_post_call_runs_in_lora_star_thread)
{
	struct k_sem sem;

	k_sem_init(&sem, 0, 1);
	g_call_thread = NULL;

	zassert_ok(ls_post_call(g_ctx, record_thread_fn, &sem));
	zassert_ok(k_sem_take(&sem, K_SECONDS(1)), "call did not run");
	zassert_not_null(g_call_thread);
	zassert_not_equal(g_call_thread, k_current_get(),
			  "the call must run in the LoRa Star thread");
}

ZTEST(lora_star_status, test_status_bad_args)
{
	struct ls_status status;

	zassert_equal(ls_get_status(g_ctx, NULL), -EINVAL);
	zassert_equal(ls_get_status(NULL, &status), -ENODEV);
}

ZTEST(lora_star_status, test_status_node)
{
	struct ls_status status;

	st_become_node();
	g_ctx->_session.tx_fcnt = 7;

	zassert_ok(ls_get_status(g_ctx, &status));
	zassert_equal(status.role, LS_ROLE_NODE);
	zassert_equal(status.addr, 0x0001);
	zassert_true(status.network_key_set);
	zassert_true(status.session_active);
	zassert_false(status.busy);
	zassert_equal(status.fcnt, 7);
	zassert_equal(status.nodes, 0, "a node reports no node table");
	zassert_equal(status.sessions, 0);

	g_ctx->_session.active = false;
	ls_set_own_addr(g_ctx, LS_ADDR_UNASSIGNED);
	zassert_ok(ls_get_status(g_ctx, &status));
	zassert_false(status.session_active);
	zassert_equal(status.addr, LS_ADDR_UNASSIGNED);
}

ZTEST(lora_star_status, test_status_coordinator_counts_nodes)
{
	/* A node no other test adds, so it is new here. */
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0x5A, 0x0C, 0x02, 0x03,
						     0x04, 0x05, 0x06, 0x07};
	const uint16_t addr = 0x000C;
	struct ls_status before, after;

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);

	zassert_ok(ls_get_status(g_ctx, &before));
	zassert_equal(before.role, LS_ROLE_COORDINATOR);
	zassert_equal(before.addr, LS_COORD_ADDR);

	zassert_equal(ls_coord_add_node(g_ctx, eui, addr, NULL), addr);
	zassert_ok(ls_get_status(g_ctx, &after));
	zassert_equal(after.nodes, before.nodes + 1);
	zassert_equal(after.sessions, before.sessions, "no session before a join");

	ls_coord_set_session(addr, test_network_key);
	zassert_ok(ls_get_status(g_ctx, &after));
	zassert_equal(after.sessions, before.sessions + 1);
}

ZTEST(lora_star_status, test_status_from_lora_star_thread)
{
	struct k_sem sem;

	st_become_node();
	k_sem_init(&sem, 0, 1);
	g_call_ret = 1;

	zassert_ok(ls_post_call(g_ctx, status_in_thread_fn, &sem));
	zassert_ok(k_sem_take(&sem, K_SECONDS(1)), "ls_get_status() blocked its own thread");
	zassert_ok(g_call_ret);
	zassert_equal(g_call_status.addr, 0x0001);
}

ZTEST(lora_star_status, test_stats_tx_frames_and_reset)
{
	static const uint8_t data[] = {0x01};
	struct ls_stats stats;

	st_become_node();
	zassert_ok(ls_send_data(g_ctx, LS_COORD_ADDR, data, sizeof(data)));
	zassert_ok(ls_send_data(g_ctx, LS_COORD_ADDR, data, sizeof(data)));

	ls_get_stats(g_ctx, &stats);
	zassert_equal(stats.tx_frames, 2, "got %u", stats.tx_frames);
	zassert_equal(stats.tx_errors, 0);

	ls_reset_stats(g_ctx);
	ls_get_stats(g_ctx, &stats);
	zassert_equal(stats.tx_frames, 0);
}

ZTEST(lora_star_status, test_stats_tx_timeout)
{
	static const uint8_t data[] = {0x01};
	struct ls_stats stats;

	/* No ACK will come; CONFIG_LORA_STAR_TX_MAX_RETRIES=0 in this image. */
	st_become_node();
	zassert_equal(ls_send_data_ack(g_ctx, LS_COORD_ADDR, data, sizeof(data)), -ETIMEDOUT);

	ls_get_stats(g_ctx, &stats);
	zassert_equal(stats.tx_timeouts, 1);
	zassert_equal(stats.tx_retries, 0);
}

ZTEST(lora_star_status, test_stats_rx)
{
	static const uint8_t short_frame[3] = {0};
	static const uint8_t wrong_key[LS_NETWORK_KEY_SIZE] = {0xEE};
	struct ls_stats stats;

	/* The coordinator, with a session with node ST_NODE_ADDR. */
	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	zassert_equal(ls_coord_add_node(g_ctx, st_node_eui, ST_NODE_ADDR, NULL), ST_NODE_ADDR);
	ls_coord_set_session(ST_NODE_ADDR, test_network_key);

	st_inject_data(ST_NODE_ADDR, 1, test_network_key); /* accepted */
	st_inject_data(ST_NODE_ADDR, 1, test_network_key); /* same FCNT: replay */
	st_inject_data(ST_NODE_ADDR, 2, wrong_key);        /* bad MIC */
	st_inject_data(0x0777, 1, test_network_key);       /* no session */

	ls_fake_radio_set_rx(short_frame, sizeof(short_frame), -50, 5);
	ls_fake_radio_trigger_rx();

	ls_get_stats(g_ctx, &stats);
	zassert_equal(stats.rx_frames, 4, "got %u", stats.rx_frames);
	zassert_equal(stats.rx_replays, 1, "got %u", stats.rx_replays);
	zassert_equal(stats.rx_mic_errors, 1, "got %u", stats.rx_mic_errors);
	zassert_equal(stats.rx_malformed, 1, "got %u", stats.rx_malformed);
	zassert_equal(stats.rx_no_session, 1, "got %u", stats.rx_no_session);
	zassert_equal(stats.rx_queue_full, 0);
}

/* Holds the LoRa Star thread until the test gives the semaphore. */
static void block_thread_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	k_sem_take(arg, K_FOREVER);
}

static void new_session_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ls_coord_set_session(ST_NODE_ADDR, arg);
}

static atomic_t st_data_calls;

static int count_data_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	atomic_inc(&st_data_calls);
	return 0;
}

/*
 * A frame received under the old session but processed after a new one is
 * installed (a join) is checked against the new session: dropped.
 */
ZTEST(lora_star_status, test_rx_checked_against_session_at_processing)
{
	static const uint8_t new_key[LS_NETWORK_KEY_SIZE] = {0x77, 0x01};
	struct ls_stats stats;

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	zassert_equal(ls_coord_add_node(g_ctx, st_node_eui, ST_NODE_ADDR, NULL), ST_NODE_ADDR);
	ls_coord_set_session(ST_NODE_ADDR, test_network_key);
	atomic_clear(&st_data_calls);
	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, count_data_cb, NULL));

	k_sem_reset(&st_release);
	zassert_ok(ls_post_call(g_ctx, block_thread_fn, &st_release));
	zassert_ok(ls_post_call(g_ctx, new_session_fn, (void *)new_key));
	st_inject_data(ST_NODE_ADDR, 1, test_network_key); /* old session */
	k_sem_give(&st_release);
	k_msleep(50);

	ls_get_stats(g_ctx, &stats);
	zassert_equal(stats.rx_mic_errors, 1, "got %u", stats.rx_mic_errors);
	zassert_equal(atomic_get(&st_data_calls), 0, "frame of the old session delivered");

	/* The new session's counter was not advanced by the dropped frame. */
	st_inject_data(ST_NODE_ADDR, 1, new_key);
	zassert_equal(atomic_get(&st_data_calls), 1);
}

/* The coordinator keeps one replay counter per node. */
ZTEST(lora_star_status, test_replay_counters_per_node)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0x5A, 0x0F, 0x02, 0x03,
						     0x04, 0x05, 0x06, 0x07};
	const uint16_t other = 0x000F;
	struct ls_stats stats;

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	zassert_equal(ls_coord_add_node(g_ctx, st_node_eui, ST_NODE_ADDR, NULL), ST_NODE_ADDR);
	zassert_equal(ls_coord_add_node(g_ctx, eui, other, NULL), other);
	ls_coord_set_session(ST_NODE_ADDR, test_network_key);
	ls_coord_set_session(other, test_network_key);
	atomic_clear(&st_data_calls);
	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, count_data_cb, NULL));

	st_inject_data(ST_NODE_ADDR, 5, test_network_key);
	st_inject_data(other, 5, test_network_key); /* same FCNT, other node */
	st_inject_data(other, 5, test_network_key); /* again: a replay */

	ls_get_stats(g_ctx, &stats);
	zassert_equal(atomic_get(&st_data_calls), 2);
	zassert_equal(stats.rx_replays, 1, "got %u", stats.rx_replays);
}

/*
 * A frame below the highest accepted, not seen yet, is accepted once (a
 * retransmission overtaken by frames sent meanwhile), up to 31 below.
 */
ZTEST(lora_star_status, test_replay_window)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0x5A, 0x0D, 0x02, 0x03,
						     0x04, 0x05, 0x06, 0x07};
	const uint16_t node = 0x000D;
	struct ls_stats stats;

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	ls_set_network_key(g_ctx, test_network_key);
	zassert_equal(ls_coord_add_node(g_ctx, eui, node, NULL), node);
	ls_coord_set_session(node, test_network_key);
	atomic_clear(&st_data_calls);
	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, count_data_cb, NULL));

	st_inject_data(node, 40, test_network_key);
	st_inject_data(node, 38, test_network_key); /* overtaken: accepted */
	st_inject_data(node, 9, test_network_key);  /* 31 below: accepted */
	st_inject_data(node, 38, test_network_key); /* seen: replay */
	st_inject_data(node, 8, test_network_key);  /* 32 below: replay */
	st_inject_data(node, 41, test_network_key);
	st_inject_data(node, 9, test_network_key); /* out of the window now */

	ls_get_stats(g_ctx, &stats);
	zassert_equal(atomic_get(&st_data_calls), 4, "got %ld", atomic_get(&st_data_calls));
	zassert_equal(stats.rx_replays, 3, "got %u", stats.rx_replays);
}

/*
 * A retransmission of an acknowledged DATA (its sender missed the ACK) is
 * acknowledged again, naming the same frame, but not delivered again; a
 * few times only.
 */
ZTEST(lora_star_status, test_duplicate_reacknowledged)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0x5A, 0x10, 0x02, 0x03,
						     0x04, 0x05, 0x06, 0x07};
	const uint16_t node = 0x0010;
	static const uint8_t data[] = {0x42};
	struct ls_frame frame, ack;
	struct ls_stats stats;
	const uint8_t *tx;
	uint32_t len;
	uint8_t *payload;
	size_t plen;

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	ls_set_network_key(g_ctx, test_network_key);
	zassert_equal(ls_coord_add_node(g_ctx, eui, node, NULL), node);
	ls_coord_set_session(node, test_network_key);
	atomic_clear(&st_data_calls);
	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, count_data_cb, NULL));

	ls_frame_build(&frame, LS_TYPE_DATA, node, LS_COORD_ADDR, LS_FLAG_ACK_REQ);
	ls_frame_set_fcnt(&frame, 3);
	zassert_ok(ls_frame_set_payload(&frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(&frame, test_network_key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, test_network_key));

	for (int i = 0; i < 2 + LS_MAX_REACKS; i++) {
		ls_fake_radio_reset();
		ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(data)), -50, 5);
		ls_fake_radio_trigger_rx();
		k_msleep(50);

		tx = ls_fake_radio_get_tx(&len);
		if (i > LS_MAX_REACKS) {
			zassert_is_null(tx, "acknowledged again and again");
			break;
		}
		zassert_not_null(tx, "copy %d not acknowledged", i);
		ls_frame_init(&ack);
		memcpy(ack.buf, tx, len);
		ack.payload_len = len - LS_OVERHEAD_SIZE;
		zassert_ok(ls_frame_check_signature(&ack, test_network_key));
		zassert_ok(ls_frame_decrypt(&ack, test_network_key));
		ls_frame_get_payload(&ack, &payload, &plen);
		zassert_equal(sys_get_le32(payload), 3);
	}

	ls_get_stats(g_ctx, &stats);
	zassert_equal(atomic_get(&st_data_calls), 1, "delivered %ld times",
		      atomic_get(&st_data_calls));
	zassert_equal(stats.rx_dup_reacked, LS_MAX_REACKS);
}

/*
 * Another version's, another network's, or another device's frame is
 * dropped before any crypto, and counted as such, even with a valid MIC:
 * not delivered, not a MIC error, and no notice sent back.
 */
static void st_inject_variant(uint8_t vt, uint16_t netid, uint16_t dst)
{
	static const uint8_t data[] = {0x42};
	static uint32_t fcnt = 1000;
	struct ls_frame frame;

	ls_frame_build(&frame, LS_TYPE_DATA, ST_NODE_ADDR, dst, LS_FLAG_ACK_REQ);
	ls_frame_set_fcnt(&frame, ++fcnt);
	zassert_ok(ls_frame_set_payload(&frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(&frame, test_network_key));
	frame.buf[0] = vt;
	ls_frame_set_netid(&frame, netid);
	zassert_ok(ls_frame_sign(&frame, test_network_key));
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(data)), -50, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(50);
}

ZTEST(lora_star_status, test_rx_filters)
{
	uint16_t own;
	struct ls_stats st;

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	ls_set_network_key(g_ctx, test_network_key);
	own = ls_get_network_id(g_ctx);
	zassert_equal(ls_coord_add_node(g_ctx, st_node_eui, ST_NODE_ADDR, NULL), ST_NODE_ADDR);
	ls_coord_set_session(ST_NODE_ADDR, test_network_key);
	atomic_clear(&st_data_calls);
	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, count_data_cb, NULL));

	st_inject_variant((1 << 4) | LS_TYPE_DATA, own, LS_COORD_ADDR);
	st_inject_variant(LS_VT(LS_TYPE_DATA), own ^ 0x0100, LS_COORD_ADDR);
	st_inject_variant(LS_VT(LS_TYPE_DATA), LS_NETID_NONE, LS_COORD_ADDR);
	st_inject_variant(LS_VT(LS_TYPE_DATA), own, 0x0002);

	ls_get_stats(g_ctx, &st);
	zassert_equal(st.rx_bad_version, 1);
	zassert_equal(st.rx_foreign_net, 2);
	zassert_equal(st.rx_not_mine, 1);
	zassert_equal(st.rx_mic_errors + st.rx_no_session + st.rx_replays, 0);
	zassert_equal(atomic_get(&st_data_calls), 0, "a filtered frame was delivered");
	zassert_is_null(ls_fake_radio_get_tx(NULL), "a filtered frame got an answer");

	/* The same frame, as it should be: delivered. */
	st_inject_variant(LS_VT(LS_TYPE_DATA), own, LS_COORD_ADDR);
	zassert_equal(atomic_get(&st_data_calls), 1);
}

/* A known node without a session is told to join, at most once per cooldown. */
ZTEST(lora_star_status, test_session_unknown_reply)
{
	/* A node no other test adds, so it never had a session. */
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0x5A, 0x0E, 0x02, 0x03,
						     0x04, 0x05, 0x06, 0x07};
	const uint16_t addr = 0x000E;
	struct ls_frame sent;
	const uint8_t *tx;
	uint32_t len, mic;

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	ls_set_network_key(g_ctx, test_network_key);
	zassert_equal(ls_coord_add_node(g_ctx, eui, addr, NULL), addr);

	/* Not asking for an ACK: the node is not listening. */
	st_inject_data(addr, 1, test_network_key);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "notice for a frame without ACK_REQ");

	mic = st_inject_data_flags(addr, 2, test_network_key, LS_FLAG_ACK_REQ);
	tx = ls_fake_radio_get_tx(&len);
	zassert_not_null(tx, "no SESSION_UNKNOWN sent");
	zassert_equal(len, LS_FRAME_SIZE(LS_MIC_SIZE));
	zassert_equal(sys_get_le32(tx + LS_HDR_SIZE), mic, "the notice must echo the MIC");
	ls_frame_init(&sent);
	memcpy(sent.buf, tx, len);
	sent.payload_len = LS_MIC_SIZE;
	zassert_equal(ls_frame_get_type(&sent), LS_TYPE_SESSION_UNKNOWN);
	zassert_equal(ls_frame_get_dst(&sent), addr);
	zassert_ok(ls_frame_check_signature(&sent, test_network_key));

	/* Within the cooldown: no second notice. */
	ls_fake_radio_reset();
	(void)st_inject_data_flags(addr, 3, test_network_key, LS_FLAG_ACK_REQ);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "notice not rate-limited");
}

static int dc_raw_tx_fn(struct ls_ctx *ctx, void *arg)
{
	static const uint8_t frame[20];

	ARG_UNUSED(arg);
	return ls_mac_send_raw(ctx, frame, sizeof(frame));
}

/*
 * Each frame sent counts its airtime on the band of the role's frequency;
 * one that never reached the radio does not.
 */
ZTEST(lora_star_status, test_duty_cycle_accounting)
{
	uint32_t airtime = ls_mac_airtime_ms(g_ctx, 20);
	struct ls_dc_info node0, node, coord0, coord;

	g_ctx->role = LS_ROLE_NODE;
	zassert_ok(ls_dc_get(g_ctx, &node0));
	zassert_equal(node0.limit_ms, 36000);
	zassert_ok(ls_call_sync(g_ctx, dc_raw_tx_fn, NULL));
	zassert_ok(ls_dc_get(g_ctx, &node));
	zassert_equal(node.used_ms, node0.used_ms + airtime);

	/*
	 * The radio refused its settings: nothing went on air.  (Receiving
	 * fails to restart too: the next send restarts it.)
	 */
	fake_lora_config_fake.return_val = -EIO;
	zassert_equal(ls_call_sync(g_ctx, dc_raw_tx_fn, NULL), -EIO);
	fake_lora_config_fake.return_val = 0;
	zassert_ok(ls_dc_get(g_ctx, &node0));
	zassert_equal(node0.used_ms, node.used_ms, "a frame never sent was counted");

	g_ctx->role = LS_ROLE_COORDINATOR;
	zassert_ok(ls_dc_get(g_ctx, &coord0));
	zassert_equal(coord0.limit_ms, 360000);
	zassert_ok(ls_call_sync(g_ctx, dc_raw_tx_fn, NULL));
	zassert_ok(ls_dc_get(g_ctx, &coord));
	zassert_equal(coord.used_ms, coord0.used_ms + airtime);
	zassert_equal(coord.level, LS_DC_OK);

	/* The node's band did not move. */
	g_ctx->role = LS_ROLE_NODE;
	zassert_ok(ls_dc_get(g_ctx, &node));
	zassert_equal(node.used_ms, node0.used_ms);
	zassert_equal(ls_dc_wait_ms(g_ctx, LS_MAX_PAYLOAD_SIZE + 1), UINT32_MAX);
	zassert_equal(ls_dc_get(g_ctx, NULL), -EINVAL);
}

/* Airtime spent just before now, counted in the LoRa Star thread, which owns the accounting. */
struct dc_add {
	uint32_t ms;
	int64_t now;
};

static int dc_add_fn(struct ls_ctx *ctx, void *arg)
{
	struct dc_add *a = arg;

	ls_dc_state_restore(&ctx->_dc.band[LS_DC_BAND_G1], a->ms, 1, a->now);
	return 0;
}

/* Levels: LOW above the threshold, FULL when nothing fits; wait told. */
ZTEST(lora_star_status, test_duty_cycle_levels)
{
	struct ls_dc_info info;
	uint32_t used;
	int64_t now;

	g_ctx->role = LS_ROLE_NODE;
	zassert_ok(ls_dc_get(g_ctx, &info));
	used = info.used_ms;
	/* The airtime spent is counted in the minutes before. */
	k_sleep(K_MINUTES(2));
	now = k_uptime_get();

	/* Up to the LOW threshold. */
	zassert_ok(ls_call_sync(
		g_ctx, dc_add_fn,
		&(struct dc_add){.ms = 36000 * CONFIG_LORA_STAR_DC_LOW_PERCENT / 100 - used,
				 .now = now}));
	zassert_ok(ls_dc_get(g_ctx, &info));
	zassert_equal(info.level, LS_DC_LOW);
	zassert_equal(ls_dc_wait_ms(g_ctx, 1), 0);

	/* Full: not even a 1-byte frame fits, for about an hour. */
	zassert_ok(ls_call_sync(g_ctx, dc_add_fn, &(struct dc_add){.ms = 36000, .now = now}));
	zassert_ok(ls_dc_get(g_ctx, &info));
	zassert_equal(info.level, LS_DC_FULL);
	zassert_true(ls_dc_wait_ms(g_ctx, 1) > 59 * 60 * 1000U);

	/* As a new init does: the other tests send freely. */
	zassert_ok(ls_dc_reset(g_ctx));
}

ZTEST_SUITE(lora_star_status, NULL, status_setup, status_before, NULL, NULL);

/*
 * Suite 6: lora_star_keys
 * Covers the network key, session and boot role management API.
 */

static const uint8_t other_network_key[LS_NETWORK_KEY_SIZE] = {
	0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
	0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
};

#define KEYS_NODE_ADDR 0x000D

static const uint8_t keys_node_eui[LS_DEV_EUI_SIZE] = {0x5A, 0x0D, 0x02, 0x03,
						       0x04, 0x05, 0x06, 0x07};

/* Read the stored network key back, without touching g_ctx. */
static void load_stored_key(uint8_t key[LS_NETWORK_KEY_SIZE])
{
	struct ls_ctx saved = *g_ctx;

	memset(g_ctx->network_key, 0, LS_NETWORK_KEY_SIZE);
	zassert_ok(ls_storage_load_network_key(g_ctx));
	memcpy(key, g_ctx->network_key, LS_NETWORK_KEY_SIZE);
	memcpy(g_ctx->network_key, saved.network_key, LS_NETWORK_KEY_SIZE);
}

static void *keys_setup(void)
{
	suite_setup();
	zassert_ok(ls_coord_table_init(g_ctx));
	return NULL;
}

static void keys_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	st_become_node();
}

ZTEST(lora_star_keys, test_kcv_known_vector)
{
	/* AES-CMAC(01..10, "lora_star kcv")[0..3], from an independent implementation. */
	static const uint8_t expected[LS_KCV_SIZE] = {0x8c, 0xd3, 0x70, 0x01};
	uint8_t kcv[LS_KCV_SIZE];

	zassert_ok(ls_network_key_kcv(g_ctx, kcv));
	zassert_mem_equal(kcv, expected, LS_KCV_SIZE, "KCV %02x%02x%02x%02x", kcv[0], kcv[1],
			  kcv[2], kcv[3]);
}

ZTEST(lora_star_keys, test_kcv_without_key)
{
	static const uint8_t zero[LS_NETWORK_KEY_SIZE];
	uint8_t kcv[LS_KCV_SIZE];

	ls_set_network_key(g_ctx, zero);
	zassert_equal(ls_network_key_kcv(g_ctx, kcv), -ENOENT);
}

ZTEST(lora_star_keys, test_key_update_rejects_zero_key)
{
	static const uint8_t zero[LS_NETWORK_KEY_SIZE];

	zassert_equal(ls_network_key_update(g_ctx, zero), -EINVAL);
	zassert_equal(ls_network_key_update(g_ctx, NULL), -EINVAL);
	zassert_mem_equal(g_ctx->network_key, test_network_key, LS_NETWORK_KEY_SIZE);
}

ZTEST(lora_star_keys, test_key_update_node)
{
	uint8_t stored[LS_NETWORK_KEY_SIZE];
	uint8_t kcv_before[LS_KCV_SIZE], kcv_after[LS_KCV_SIZE];

	zassert_ok(ls_network_key_kcv(g_ctx, kcv_before));
	zassert_ok(ls_network_key_update(g_ctx, other_network_key));

	zassert_mem_equal(g_ctx->network_key, other_network_key, LS_NETWORK_KEY_SIZE);
	zassert_false(ls_is_session_active(g_ctx), "the old session must be dropped");
	zassert_equal(g_ctx->own_addr, LS_ADDR_UNASSIGNED, "the node must forget its address");

	zassert_ok(ls_network_key_kcv(g_ctx, kcv_after));
	zassert_true(memcmp(kcv_before, kcv_after, LS_KCV_SIZE) != 0, "KCV must change");

	load_stored_key(stored);
	zassert_mem_equal(stored, other_network_key, LS_NETWORK_KEY_SIZE, "key not persisted");
}

ZTEST(lora_star_keys, test_key_update_coordinator_drops_sessions)
{
	struct ls_status status;

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	zassert_equal(ls_coord_add_node(g_ctx, keys_node_eui, KEYS_NODE_ADDR, NULL),
		      KEYS_NODE_ADDR);
	ls_coord_set_session(KEYS_NODE_ADDR, test_network_key);

	zassert_ok(ls_network_key_update(g_ctx, other_network_key));

	zassert_ok(ls_get_status(g_ctx, &status));
	zassert_equal(status.sessions, 0, "every node session must be dropped");
	zassert_true(status.nodes > 0, "the node table must be kept");
	zassert_equal(status.addr, LS_COORD_ADDR);
}

ZTEST(lora_star_keys, test_key_generate)
{
	zassert_ok(ls_network_key_generate(g_ctx));
	zassert_true(ls_is_network_key_set(g_ctx));
	zassert_true(memcmp(g_ctx->network_key, test_network_key, LS_NETWORK_KEY_SIZE) != 0,
		     "a new key must be generated");
}

ZTEST(lora_star_keys, test_key_clear)
{
	uint8_t stored[LS_NETWORK_KEY_SIZE];
	uint8_t kcv[LS_KCV_SIZE];

	zassert_ok(ls_network_key_update(g_ctx, other_network_key));
	zassert_ok(ls_network_key_clear(g_ctx));

	zassert_false(ls_is_network_key_set(g_ctx));
	zassert_false(ls_is_session_active(g_ctx));
	zassert_equal(ls_network_key_kcv(g_ctx, kcv), -ENOENT);

	load_stored_key(stored);
	zassert_false(memcmp(stored, other_network_key, LS_NETWORK_KEY_SIZE) == 0,
		      "the stored key must be deleted");
}

ZTEST(lora_star_keys, test_session_clear_node)
{
	zassert_ok(ls_session_clear(g_ctx));

	zassert_false(ls_is_session_active(g_ctx));
	zassert_equal(g_ctx->own_addr, 0x0001, "the address is kept");
	zassert_mem_equal(g_ctx->network_key, test_network_key, LS_NETWORK_KEY_SIZE,
			  "the key is kept");
}

ZTEST(lora_star_keys, test_session_clear_coordinator)
{
	struct ls_status before, after;

	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	zassert_equal(ls_coord_add_node(g_ctx, keys_node_eui, KEYS_NODE_ADDR, NULL),
		      KEYS_NODE_ADDR);
	ls_coord_set_session(KEYS_NODE_ADDR, test_network_key);
	zassert_ok(ls_get_status(g_ctx, &before));
	zassert_true(before.sessions > 0);

	zassert_ok(ls_session_clear(g_ctx));

	zassert_ok(ls_get_status(g_ctx, &after));
	zassert_equal(after.sessions, 0);
	zassert_equal(after.nodes, before.nodes, "nodes are kept");
	zassert_is_null(ls_coord_session(KEYS_NODE_ADDR));
}

ZTEST(lora_star_keys, test_boot_role)
{
	enum ls_role initial = ls_get_boot_role(g_ctx);
	uint8_t stored = 0xFF;

	zassert_equal(initial,
		      IS_ENABLED(CONFIG_LORA_STAR_NODE) ? LS_ROLE_NODE : LS_ROLE_COORDINATOR,
		      "default boot role");

	if (!IS_ENABLED(CONFIG_LORA_STAR_NODE)) {
		zassert_equal(ls_set_boot_role(g_ctx, LS_ROLE_NODE), -ENOTSUP);
	}

	zassert_ok(ls_set_boot_role(g_ctx, LS_ROLE_COORDINATOR));
	zassert_equal(ls_get_boot_role(g_ctx), LS_ROLE_COORDINATOR);
	zassert_ok(ls_storage_load_role(&stored));
	zassert_equal(stored, LS_ROLE_COORDINATOR, "boot role not persisted");

	/* Back to the default, for the tests that follow. */
	zassert_ok(ls_set_boot_role(g_ctx, initial));
}

ZTEST_SUITE(lora_star_keys, NULL, keys_setup, keys_before, NULL, NULL);

/*
 * Suite: lora_star_requests
 * Only one request listens for its response at a time; the others wait.
 */

#define REQ_WINDOW_MS 50
#define REQ_COUNT     (1 + 4 + 1) /* in flight, waiting, refused */

static int req_result[REQ_COUNT];
static int req_order[REQ_COUNT];
static atomic_t req_done;

static void req_done_cb(int ret, void *user_data)
{
	int i = POINTER_TO_INT(user_data);

	req_result[i] = ret;
	req_order[atomic_inc(&req_done)] = i;
}

/* A JOIN_REQ: signed with the network key, needs no session. */
static int req_start(int i)
{
	uint8_t payload = (uint8_t)i;

	return ls_send_async(g_ctx, &(struct ls_send_req){
					    .type = LS_TYPE_JOIN_REQ,
					    .src = LS_BCAST_ADDR,
					    .dst = LS_BCAST_ADDR,
					    .payload = &payload,
					    .payload_len = 1,
					    .key = test_network_key,
					    .resp_type = LS_TYPE_JOIN_ACCEPT,
					    .resp_src = LS_COORD_ADDR,
					    .timeout_ms = REQ_WINDOW_MS,
					    .done_cb = req_done_cb,
					    .user_data = INT_TO_POINTER(i),
				    });
}

static uint8_t last_sent_payload(void)
{
	uint32_t len;
	const uint8_t *sent = ls_fake_radio_get_tx(&len);

	zassert_not_null(sent, "nothing sent");
	return sent[LS_HDR_SIZE];
}

static void requests_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	ls_set_network_key(g_ctx, test_network_key);
	g_ctx->always_on_rx = false;
	atomic_set(&req_done, 0);
	for (int i = 0; i < REQ_COUNT; i++) {
		req_result[i] = 1;
		req_order[i] = -1;
	}
}

ZTEST(lora_star_requests, test_second_request_waits_for_the_first)
{
	struct ls_status st;

	zassert_ok(req_start(0));
	zassert_ok(req_start(1));
	k_msleep(REQ_WINDOW_MS / 2);

	zassert_equal(last_sent_payload(), 0, "the second request must wait");
	zassert_equal(atomic_get(&req_done), 0);
	zassert_ok(ls_get_status(g_ctx, &st));
	zassert_true(st.busy);

	k_msleep(3 * REQ_WINDOW_MS);
	zassert_equal(atomic_get(&req_done), 2, "both requests must complete");
	zassert_equal(req_order[0], 0);
	zassert_equal(req_order[1], 1);
	zassert_equal(req_result[0], -ETIMEDOUT);
	zassert_equal(req_result[1], -ETIMEDOUT);
	zassert_equal(last_sent_payload(), 1, "the second request was sent after");
}

ZTEST(lora_star_requests, test_too_many_waiting_requests)
{
	for (int i = 0; i < REQ_COUNT; i++) {
		zassert_ok(req_start(i));
	}
	k_msleep(REQ_WINDOW_MS / 2);
	zassert_equal(atomic_get(&req_done), 1);
	zassert_equal(req_result[REQ_COUNT - 1], -EBUSY, "no room left to wait");

	k_msleep((REQ_COUNT + 1) * REQ_WINDOW_MS);
	zassert_equal(atomic_get(&req_done), REQ_COUNT);
	for (int i = 0; i < REQ_COUNT - 1; i++) {
		zassert_equal(req_result[i], -ETIMEDOUT, "request %d", i);
		zassert_equal(req_order[i + 1], i, "requests are sent in order");
	}
}

static int cancel_sync_fn(struct ls_ctx *ctx, void *arg)
{
	return ls_cancel_request(ctx, req_done_cb, arg);
}

ZTEST(lora_star_requests, test_cancel_waiting_request)
{
	zassert_ok(req_start(0));
	zassert_ok(req_start(1));
	zassert_ok(req_start(2));
	k_msleep(REQ_WINDOW_MS / 2);

	zassert_ok(ls_call_sync(g_ctx, cancel_sync_fn, INT_TO_POINTER(1)));
	zassert_equal(req_result[1], -ECANCELED);
	zassert_equal(ls_call_sync(g_ctx, cancel_sync_fn, INT_TO_POINTER(1)), -ENOENT);

	k_msleep(4 * REQ_WINDOW_MS);
	zassert_equal(atomic_get(&req_done), 3);
	zassert_equal(req_result[0], -ETIMEDOUT);
	zassert_equal(req_result[2], -ETIMEDOUT);
	zassert_equal(last_sent_payload(), 2, "the cancelled request is never sent");
}

/* Holds the LoRa Star thread until req_release is given. */
static struct k_sem req_release;

static void req_block_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);
	k_sem_take(&req_release, K_FOREVER);
}

/*
 * The response arrives just before the window ends, but is processed after:
 * the window's timeout is then queued behind it.  It must not end the next
 * request, which starts as soon as the first one completes.
 */
ZTEST(lora_star_requests, test_stale_timeout_ignored)
{
	static const uint8_t data[] = {0x01};
	uint32_t window = ls_resp_window_ms(g_ctx, sizeof(data), LS_MAX_PAYLOAD_SIZE);
	struct ls_frame ack;

	/* A node with a session with the coordinator. */
	g_ctx->role = LS_ROLE_NODE;
	ls_set_own_addr(g_ctx, 0x0001);
	fake_node_session();
	k_sem_init(&req_release, 0, 1);

	zassert_ok(ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), req_done_cb,
					  INT_TO_POINTER(0)));
	zassert_ok(req_start(1)); /* waits for the first one */

	k_msleep(window - 20);
	zassert_ok(ls_post_call(g_ctx, req_block_fn, NULL));

	ls_frame_build(&ack, LS_TYPE_ACK, LS_COORD_ADDR, 0x0001, 0);
	ls_frame_set_fcnt(&ack, 1);
	ls_test_ack_payload(&ack, 1, NULL, 0);
	zassert_ok(ls_frame_encrypt(&ack, test_network_key));
	ls_frame_set_netid(&ack, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&ack, test_network_key));
	ls_fake_radio_set_rx(ack.buf, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE), -50, 5);
	ls_fake_radio_trigger_rx();

	k_msleep(40); /* the window ends: its timeout is queued */
	k_sem_give(&req_release);
	k_msleep(REQ_WINDOW_MS / 2);

	zassert_equal(atomic_get(&req_done), 1, "the second request ended early");
	zassert_equal(req_result[0], 0, "the response was in time");

	k_msleep(2 * REQ_WINDOW_MS);
	zassert_equal(atomic_get(&req_done), 2);
	zassert_equal(req_result[1], -ETIMEDOUT);
}

ZTEST_SUITE(lora_star_requests, NULL, suite_setup, requests_before, NULL, NULL);
