/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Requests that wait for a response, with retransmissions
 * (CONFIG_LORA_STAR_TX_MAX_RETRIES=2 in this image).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/ztest.h>
#include <zephyr/drivers/lora.h>
#include "ls_fake_radio.h"
#include "ls_test_frames.h"

#include <lora_star/lora_star.h>
#include <lora_star/frame.h>

#include "crypto.h"
#include "event.h"
#include "frame_internal.h"
#include "lora_star_internal.h"

BUILD_ASSERT(CONFIG_LORA_STAR_TX_MAX_RETRIES == 2);
BUILD_ASSERT(CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS == 20);

#define WINDOW_MS      50
/* Longest backoff: base + jitter below base. */
#define BACKOFF_MAX_MS (2 * CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS)

static struct ls_ctx *g_ctx;

static const uint8_t test_key[LS_NETWORK_KEY_SIZE] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
};

static int done_ret;
static atomic_t done_calls;

/* When the request ended. */
static int64_t done_at;

static void done_cb(int ret, void *user_data)
{
	ARG_UNUSED(user_data);
	done_ret = ret;
	done_at = k_uptime_get();
	atomic_inc(&done_calls);
}

/* A JOIN_REQ waiting WINDOW_MS for a JOIN_ACCEPT that never comes. */
static int start_join_req(void)
{
	static const uint8_t payload = 0x42;

	return ls_send_async(g_ctx, &(struct ls_send_req){
					    .type = LS_TYPE_JOIN_REQ,
					    .src = LS_BCAST_ADDR,
					    .dst = LS_BCAST_ADDR,
					    .payload = &payload,
					    .payload_len = 1,
					    .key = test_key,
					    .resp_type = LS_TYPE_JOIN_ACCEPT,
					    .resp_src = LS_COORD_ADDR,
					    .timeout_ms = WINDOW_MS,
					    .done_cb = done_cb,
				    });
}

static unsigned int sends;
static struct ls_frame last_sent;
static bool rx_armed_at_tx;

/* Counts the transmissions, and keeps the last frame. */
static int send_count(const struct device *dev, uint8_t *data, uint32_t len)
{
	ARG_UNUSED(dev);
	sends++;
	rx_armed_at_tx = ls_fake_radio_rx_armed();
	ls_frame_init(&last_sent);
	memcpy(last_sent.buf, data, MIN(len, sizeof(last_sent.buf)));
	return 0;
}

/* Fails from the second transmission on. */
static int send_fail_second(const struct device *dev, uint8_t *data, uint32_t len)
{
	send_count(dev, data, len);
	return sends >= 2 ? -EIO : 0;
}

static void *requests_setup(void)
{
	/* Hooks first: the stack may arm RX right away. */
	ls_fake_radio_reset();
	g_ctx = ls_init(ls_fake_radio_dev());
	zassert_not_null(g_ctx);
	return NULL;
}

static void requests_before(void *fixture)
{
	struct ls_status st;

	ARG_UNUSED(fixture);

	/* The previous test's request must be over. */
	zassert_ok(ls_get_status(g_ctx, &st));
	zassert_false(st.busy);

	ls_fake_radio_reset();
	sends = 0;
	fake_lora_send_fake.custom_fake = send_count;

	/* A node with a session with the coordinator. */
	g_ctx->role = LS_ROLE_NODE;
	ls_set_own_addr(g_ctx, 0x0001);
	ls_set_network_key(g_ctx, test_key);
	zassert_ok(ls_set_rx_always_on(g_ctx, false));
	zassert_false(ls_fake_radio_rx_armed());
	ls_session_start(&g_ctx->_session, test_key);

	ls_reset_stats(g_ctx);
	done_ret = 1;
	atomic_clear(&done_calls);
}

static int noop_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);
	return 0;
}

/*
 * The thread updates the radio after the event that ended a test's request,
 * maybe after the test returned: let it, while the fake radio still sees it
 * (the next test's FFF reset removes the fake's hooks).
 */
static void requests_after(void *fixture)
{
	ARG_UNUSED(fixture);
	zassert_ok(ls_call_sync(g_ctx, noop_fn, NULL));
}

/*
 * Every attempt is the same frame, with the same FCNT: the coordinator
 * delivers it once, and its ACK names it, whichever attempt it answers.
 */
ZTEST(requests, test_retries_then_timeout)
{
	static const uint8_t data[] = {0x01};
	struct ls_stats stats;
	uint32_t fcnt0 = g_ctx->_session.tx_fcnt;

	zassert_equal(ls_send_data_ack(g_ctx, LS_COORD_ADDR, data, sizeof(data)), -ETIMEDOUT);

	zassert_equal(sends, 1 + CONFIG_LORA_STAR_TX_MAX_RETRIES, "got %u", sends);
	ls_get_stats(g_ctx, &stats);
	zassert_equal(stats.tx_retries, CONFIG_LORA_STAR_TX_MAX_RETRIES);
	zassert_equal(stats.tx_timeouts, 1);

	zassert_equal(g_ctx->_session.tx_fcnt, fcnt0 + 1, "one counter for all attempts");
	zassert_equal(ls_frame_get_fcnt(&last_sent), fcnt0 + 1, "the last attempt keeps it");
}

static int cancel_sync_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	return ls_cancel_request(ctx, done_cb, NULL);
}

ZTEST(requests, test_cancel_during_backoff)
{
	zassert_ok(start_join_req());

	/* The window ended: waiting to send it again. */
	k_msleep(WINDOW_MS + CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS / 2);
	zassert_equal(sends, 1);
	zassert_ok(ls_call_sync(g_ctx, cancel_sync_fn, NULL));
	zassert_equal(done_ret, -ECANCELED);

	k_msleep(3 * (WINDOW_MS + BACKOFF_MAX_MS));
	zassert_equal(sends, 1, "a cancelled request is not sent again");
	zassert_equal(atomic_get(&done_calls), 1);
}

ZTEST(requests, test_send_error_on_retry)
{
	struct ls_status st;

	fake_lora_send_fake.custom_fake = send_fail_second;
	zassert_ok(start_join_req());

	/* Window and backoff timers, each up to a tick late. */
	k_msleep(WINDOW_MS + BACKOFF_MAX_MS + 2 * k_ticks_to_ms_ceil32(1) + 10);
	zassert_equal(atomic_get(&done_calls), 1, "the failed attempt ends the request");
	zassert_equal(done_ret, -EIO);
	zassert_ok(ls_get_status(g_ctx, &st));
	zassert_false(st.busy);

	k_msleep(2 * (WINDOW_MS + BACKOFF_MAX_MS));
	zassert_equal(sends, 2, "no attempt after the failed one");
	zassert_equal(atomic_get(&done_calls), 1);
}

/* A node receives only while it waits for a response. */
ZTEST(requests, test_rx_only_in_window)
{
	static const uint8_t data[] = {0x01};
	struct ls_frame ack;

	zassert_ok(ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), done_cb, NULL));
	k_msleep(10);
	zassert_equal(sends, 1);
	zassert_false(rx_armed_at_tx, "RX stopped to transmit");
	zassert_true(ls_fake_radio_rx_armed(), "RX on in the response window");

	ls_frame_build(&ack, LS_TYPE_ACK, LS_COORD_ADDR, 0x0001, 0);
	ls_frame_set_fcnt(&ack, 1);
	ls_test_ack_payload(&ack, ls_frame_get_fcnt(&last_sent), NULL, 0);
	zassert_ok(ls_frame_encrypt(&ack, test_key));
	ls_frame_set_netid(&ack, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&ack, test_key));
	ls_fake_radio_set_rx(ack.buf, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE), -50, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(10);

	zassert_equal(atomic_get(&done_calls), 1);
	zassert_equal(done_ret, 0);
	zassert_false(ls_fake_radio_rx_armed(), "RX off once acknowledged");
}

ZTEST(requests, test_rx_off_in_backoff_and_after_timeout)
{
	zassert_ok(start_join_req());
	k_msleep(10);
	zassert_true(ls_fake_radio_rx_armed(), "RX on in the response window");

	/* The window ended: waiting to send it again. */
	k_msleep(WINDOW_MS + CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS / 2 - 10);
	zassert_equal(sends, 1);
	zassert_false(ls_fake_radio_rx_armed(), "RX off during the backoff");

	k_msleep(3 * (WINDOW_MS + BACKOFF_MAX_MS));
	zassert_equal(atomic_get(&done_calls), 1);
	zassert_equal(done_ret, -ETIMEDOUT);
	zassert_false(ls_fake_radio_rx_armed(), "RX off after the timeout");
}

/* A frame sent in a response window: the request keeps listening. */
ZTEST(requests, test_tx_in_window_keeps_listening)
{
	zassert_ok(start_join_req());
	k_msleep(10);
	zassert_true(ls_fake_radio_rx_armed());

	zassert_ok(
		ls_send_data_async(g_ctx, LS_COORD_ADDR, (const uint8_t[]){0x01}, 1, NULL, NULL));
	zassert_ok(ls_call_sync(g_ctx, noop_fn, NULL));
	zassert_equal(sends, 2);
	zassert_false(rx_armed_at_tx, "RX stopped to transmit");
	zassert_true(ls_fake_radio_rx_armed(), "still waiting for the response");

	zassert_ok(ls_call_sync(g_ctx, cancel_sync_fn, NULL));
	k_msleep(10);
	zassert_false(ls_fake_radio_rx_armed(), "RX off once the request ended");
}

static K_SEM_DEFINE(thread_release, 0, 1);

/* Holds the LoRa Star thread until thread_release is given. */
static void hold_thread_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);
	k_sem_take(&thread_release, K_FOREVER);
}

static void noop_call_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);
}

/*
 * The event queue is full when the response window, then the backoff,
 * end (e.g. a burst of frames from another network while the thread is
 * busy): the request must still end, not wait forever.
 */
static void request_ends_after_full_queue(int (*start)(void), uint32_t window_ms)
{
	uint32_t attempt_ms = window_ms + BACKOFF_MAX_MS;
	int64_t released_at;
	/* Each retry: a backoff and a window timer, each up to a tick late. */
	uint32_t max_ms =
		CONFIG_LORA_STAR_TX_MAX_RETRIES * (attempt_ms + 2 * k_ticks_to_ms_ceil32(1)) + 50;
	struct ls_status st;
	int queued = 0;

	zassert_ok(start());
	k_msleep(10);
	zassert_equal(sends, 1);

	k_sem_reset(&thread_release);
	zassert_ok(ls_post_call(g_ctx, hold_thread_fn, NULL));
	k_msleep(1);
	while (ls_post_call(g_ctx, noop_call_fn, NULL) == 0) {
		queued++;
	}
	zassert_equal(queued, CONFIG_LORA_STAR_MSGQ_DEPTH);

	/* Every timer of the request fires while the queue is full. */
	k_msleep((1 + CONFIG_LORA_STAR_TX_MAX_RETRIES) * attempt_ms);
	released_at = k_uptime_get();
	k_sem_give(&thread_release);

	k_msleep((2 + CONFIG_LORA_STAR_TX_MAX_RETRIES) * attempt_ms);
	zassert_equal(atomic_get(&done_calls), 1, "the request never ended");
	/*
	 * Not only eventually: the timeout delayed by the full queue is
	 * handled once it drains, then each retry takes at most one attempt.
	 */
	zassert_true(done_at - released_at <= max_ms,
		     "ended %lld ms after the queue drained, at most %u expected",
		     done_at - released_at, max_ms);
	zassert_equal(done_ret, -ETIMEDOUT);
	zassert_ok(ls_get_status(g_ctx, &st));
	zassert_false(st.busy);
	zassert_equal(sends, 1 + CONFIG_LORA_STAR_TX_MAX_RETRIES, "got %u", sends);
}

static int start_data_ack(void)
{
	static const uint8_t data[] = {0x01};

	return ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), done_cb, NULL);
}

ZTEST(requests, test_window_ends_while_queue_full)
{
	request_ends_after_full_queue(start_join_req, WINDOW_MS);
}

ZTEST(requests, test_data_ack_ends_while_queue_full)
{
	/* A node waits for an ACK that may carry a downlink. */
	request_ends_after_full_queue(start_data_ack,
				      ls_resp_window_ms(g_ctx, 1, LS_MAX_PAYLOAD_SIZE));
}

/* The radio is started or stopped only when that changes something. */
ZTEST(requests, test_rx_set_only_on_change)
{
	uint32_t calls;

	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	zassert_true(ls_fake_radio_rx_armed());
	calls = fake_lora_recv_async_fake.call_count;

	zassert_ok(ls_call_sync(g_ctx, noop_fn, NULL));
	zassert_ok(ls_set_rx_always_on(g_ctx, true), "already on");
	k_msleep(10);
	zassert_equal(fake_lora_recv_async_fake.call_count, calls, "radio armed again");

	zassert_ok(ls_set_rx_always_on(g_ctx, false));
	zassert_false(ls_fake_radio_rx_armed());
	zassert_ok(ls_set_rx_always_on(g_ctx, false), "already off");
	zassert_equal(fake_lora_recv_async_fake.call_count, calls + 1);
}

/* An ACK from the coordinator naming the frame counter it acknowledges. */
static void inject_ack(uint32_t coord_fcnt, uint32_t acked_fcnt)
{
	struct ls_frame ack;
	uint8_t payload[4];

	sys_put_le32(acked_fcnt, payload);
	ls_frame_build(&ack, LS_TYPE_ACK, LS_COORD_ADDR, 0x0001, 0);
	ls_frame_set_fcnt(&ack, coord_fcnt);
	zassert_ok(ls_frame_set_payload(&ack, payload, sizeof(payload)));
	zassert_ok(ls_frame_encrypt(&ack, test_key));
	ls_frame_set_netid(&ack, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&ack, test_key));
	ls_fake_radio_set_rx(ack.buf, LS_FRAME_SIZE(sizeof(payload)), -50, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(10);
}

/*
 * B4: an ACK for an earlier request, arriving late (its frame was
 * retransmitted, or the coordinator answered late), must not complete the
 * request being sent now: that uplink would be reported delivered while
 * the coordinator never got it. An ACK names the frame counter it
 * acknowledges; only the request's own completes it.
 */
ZTEST(requests, test_stale_ack_does_not_complete_next_request)
{
	static const uint8_t data[] = {0x01};
	uint32_t window = ls_resp_window_ms(g_ctx, sizeof(data), LS_MAX_PAYLOAD_SIZE);
	uint32_t first_fcnt, second_fcnt;

	/* A first uplink, never acknowledged in time. */
	zassert_ok(ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), done_cb, NULL));
	k_msleep(10);
	first_fcnt = ls_frame_get_fcnt(&last_sent);
	for (int i = 0; i < 100 && atomic_get(&done_calls) == 0; i++) {
		k_msleep(window / 10);
	}
	zassert_equal(atomic_get(&done_calls), 1);
	zassert_equal(done_ret, -ETIMEDOUT);

	/* A second one; the first one's ACK arrives meanwhile. */
	atomic_clear(&done_calls);
	done_ret = 1;
	zassert_ok(ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), done_cb, NULL));
	k_msleep(10);
	second_fcnt = ls_frame_get_fcnt(&last_sent);
	zassert_not_equal(first_fcnt, second_fcnt);
	inject_ack(1, first_fcnt);
	zassert_equal(atomic_get(&done_calls), 0,
		      "an ACK for frame %u completed the request of frame %u", first_fcnt,
		      second_fcnt);

	/* Its own ACK does. */
	inject_ack(2, ls_frame_get_fcnt(&last_sent));
	zassert_equal(atomic_get(&done_calls), 1);
	zassert_equal(done_ret, 0);
}

/*
 * The ACK of the first attempt arrives after its window, during the backoff
 * (the radio always on): it names the request's frame, so it ends the
 * request; no retry is sent.
 */
ZTEST(requests, test_ack_during_backoff_completes)
{
	static const uint8_t data[] = {0x01};
	uint32_t window = ls_resp_window_ms(g_ctx, sizeof(data), LS_MAX_PAYLOAD_SIZE);

	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	zassert_ok(ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), done_cb, NULL));
	k_msleep(window + 2);
	zassert_equal(sends, 1, "retried before the backoff ended");
	zassert_equal(atomic_get(&done_calls), 0);

	inject_ack(1, ls_frame_get_fcnt(&last_sent));
	zassert_equal(atomic_get(&done_calls), 1, "the ACK did not end the request");
	zassert_equal(done_ret, 0);
	k_msleep(BACKOFF_MAX_MS + 10);
	zassert_equal(sends, 1, "sent again after its ACK");
	zassert_ok(ls_set_rx_always_on(g_ctx, false));
}

static int rejoin_fn(struct ls_ctx *ctx, void *arg)
{
	static const uint8_t new_key[LS_NETWORK_KEY_SIZE] = {0xA5, 0x5A};

	ARG_UNUSED(arg);
	ls_session_start(&ctx->_session, new_key);
	ctx->_session.tx_fcnt = 10;
	return 0;
}

/* A rejoin between two attempts: the retry takes the new session's counter. */
ZTEST(requests, test_retry_after_rejoin_new_counter)
{
	static const uint8_t data[] = {0x01};

	zassert_ok(ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), done_cb, NULL));
	k_msleep(10);
	zassert_equal(sends, 1);
	zassert_ok(ls_call_sync(g_ctx, rejoin_fn, NULL));

	for (int i = 0; i < 100 && sends < 2; i++) {
		k_msleep(10);
	}
	zassert_equal(sends, 2, "no retry");
	zassert_equal(ls_frame_get_fcnt(&last_sent), 11, "retry sent with fcnt %u",
		      ls_frame_get_fcnt(&last_sent));
	zassert_ok(ls_call_sync(g_ctx, cancel_sync_fn, NULL));
}

ZTEST_SUITE(requests, NULL, requests_setup, requests_before, requests_after, NULL);
