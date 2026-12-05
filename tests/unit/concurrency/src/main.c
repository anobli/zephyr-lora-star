/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The API used from several threads at once, while frames arrive from an
 * ISR (a timer): every operation accepted must end exactly once, nothing
 * may reach the wrong node, and the stack must end idle. Each scenario
 * builds one role; tests of the other role are skipped.
 *
 * Races are not reproduced deterministically: each test repeats its mix
 * many times, with threads above and below the LoRa Star thread's
 * priority. Run it under ASan/UBSan too.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/ztest.h>
#include "ls_fake_radio.h"

#include <lora_star/lora_star.h>
#include <lora_star/coord.h>
#include <lora_star/frame.h>
#include <lora_star/pairing.h>

#include "coord_internal.h"
#include "crypto.h"
#include "event.h"
#include "frame_internal.h"
#include "lora_star_internal.h"

#define NODE_ADDR   0x0001
#define WORKERS     4
#define STACK_SIZE  4096
#define WAIT_IDLE_S 30

static struct ls_ctx *g_ctx;

static const uint8_t network_key[LS_NETWORK_KEY_SIZE] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
};
static const uint8_t session_key[LS_NETWORK_KEY_SIZE] = {
	0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
	0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0,
};

static K_THREAD_STACK_ARRAY_DEFINE(stacks, WORKERS + 2, STACK_SIZE);
static struct k_thread threads[WORKERS + 2];
static atomic_t stop;

/* Priorities around the LoRa Star thread's. */
static int worker_prio(int i)
{
	return CONFIG_LORA_STAR_THREAD_PRIORITY + (i % 2 ? 1 : -1);
}

static void start_thread(int i, k_thread_entry_t fn, void *arg)
{
	k_thread_create(&threads[i], stacks[i], STACK_SIZE, fn, arg, INT_TO_POINTER(i), NULL,
			worker_prio(i), 0, K_NO_WAIT);
}

static void join_threads(int n)
{
	for (int i = 0; i < n; i++) {
		zassert_ok(k_thread_join(&threads[i], K_SECONDS(60)), "thread %d stuck", i);
	}
}

static void wait_idle(void)
{
	struct ls_status st;

	for (int i = 0; i < WAIT_IDLE_S * 10; i++) {
		zassert_ok(ls_get_status(g_ctx, &st));
		if (!st.busy) {
			return;
		}
		k_msleep(100);
	}
	zassert_unreachable("the stack stayed busy");
}

static int noop_sync(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);
	return 0;
}

/*
 * Frames from an ISR
 */

#define RX_FRAMES 64

/* Valid ACKs from the coordinator, counters increasing, then garbage. */
static struct {
	uint8_t buf[LS_MAX_FRAME_SIZE];
	uint8_t len;
} rx_frames[RX_FRAMES];
static uint32_t rx_fcnt;
static atomic_t rx_next;

static void build_acks(void)
{
	for (int i = 0; i < RX_FRAMES; i++) {
		struct ls_frame f;

		if (i % 4 == 3) {
			/* Garbage: a damaged ACK. */
			sys_rand_get(rx_frames[i].buf, LS_FRAME_SIZE(0));
			rx_frames[i].buf[0] = LS_TYPE_ACK;
			rx_frames[i].len = LS_FRAME_SIZE(0);
			continue;
		}
		ls_frame_build(&f, LS_TYPE_ACK, LS_COORD_ADDR, NODE_ADDR, 0);
		ls_frame_set_fcnt(&f, ++rx_fcnt);
		zassert_ok(ls_frame_encrypt(&f, session_key));
		zassert_ok(ls_frame_sign(&f, session_key));
		memcpy(rx_frames[i].buf, f.buf, LS_FRAME_SIZE(0));
		rx_frames[i].len = LS_FRAME_SIZE(0);
	}
	atomic_set(&rx_next, 0);
}

static void rx_timer_fn(struct k_timer *timer)
{
	atomic_val_t i = atomic_inc(&rx_next);

	if (i >= RX_FRAMES) {
		k_timer_stop(timer);
		return;
	}
	ls_fake_radio_set_rx(rx_frames[i].buf, rx_frames[i].len, -40, 5);
	ls_fake_radio_trigger_rx();
}

static K_TIMER_DEFINE(rx_timer, rx_timer_fn, NULL);

/*
 * Completion accounting
 */

#define MAX_OPS 2048

static atomic_t done_calls[MAX_OPS];
static atomic_t accepted[MAX_OPS];
static atomic_t next_op;

static void reset_ops(void)
{
	for (int i = 0; i < MAX_OPS; i++) {
		atomic_clear(&done_calls[i]);
		atomic_clear(&accepted[i]);
	}
	atomic_clear(&next_op);
}

static int new_op(void)
{
	int op = atomic_inc(&next_op);

	zassert_true(op < MAX_OPS);
	return op;
}

static void op_done(int ret, void *user_data)
{
	ARG_UNUSED(ret);
	atomic_inc(&done_calls[POINTER_TO_INT(user_data)]);
}

/* Every accepted operation ended once, every refused one never. */
static void check_ops(void)
{
	int n = atomic_get(&next_op);
	int ok = 0;

	for (int op = 0; op < n; op++) {
		long expected = atomic_get(&accepted[op]) ? 1 : 0;

		zassert_equal(atomic_get(&done_calls[op]), expected,
			      "operation %d: %ld completion(s), expected %ld", op,
			      atomic_get(&done_calls[op]), expected);
		ok += expected;
	}
	TC_PRINT("%d operations, %d accepted\n", n, ok);
	zassert_true(ok > 0, "nothing was accepted");
}

/*
 * Setup
 */

static void *conc_setup(void)
{
	ls_fake_radio_reset();
	g_ctx = ls_init(ls_fake_radio_dev());
	zassert_not_null(g_ctx);
	ls_set_network_key(g_ctx, network_key);
#ifdef CONFIG_LORA_STAR_COORDINATOR
	zassert_ok(ls_init_coord(g_ctx));
#endif
	return NULL;
}

static void conc_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	ls_set_network_key(g_ctx, network_key);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	atomic_clear(&stop);
	reset_ops();
}

static void conc_after(void *fixture)
{
	ARG_UNUSED(fixture);
	k_timer_stop(&rx_timer);
	atomic_set(&stop, 1);
	ls_fake_radio_reset();
}

static void __maybe_unused require_node(void)
{
	if (ls_is_coordinator(g_ctx)) {
		ztest_test_skip();
	}
}

static void __maybe_unused require_coordinator(void)
{
	if (!ls_is_coordinator(g_ctx)) {
		ztest_test_skip();
	}
}

static int node_install_session(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	ls_set_own_addr(ctx, NODE_ADDR);
	ctx->_session.active = true;
	ctx->_session.rx_fcnt = 0;
	memcpy(ctx->_session.key, session_key, LS_NETWORK_KEY_SIZE);
	return 0;
}

/*
 * Blocking sends from the LoRa Star thread
 */

static int blocking_ret;
static K_SEM_DEFINE(blocking_sem, 0, 1);

static void blocking_send_call(struct ls_ctx *ctx, void *arg)
{
	static const uint8_t data[] = {0x01};
	uint16_t dst = ls_is_coordinator(ctx) ? NODE_ADDR : LS_COORD_ADDR;

	blocking_ret = arg ? ls_send_data_ack(ctx, dst, data, sizeof(data))
			   : ls_send_data(ctx, dst, data, sizeof(data));
	k_sem_give(&blocking_sem);
}

/*
 * A frame callback replying with a blocking send: the frame is sent by the
 * thread that would wait for it. It must fail, not wait forever.
 */
static void blocking_send_from_thread(bool ack)
{
	zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	k_sem_reset(&blocking_sem);
	zassert_ok(ls_post_call(g_ctx, blocking_send_call, ack ? g_ctx : NULL));
	zassert_ok(k_sem_take(&blocking_sem, K_SECONDS(10)),
		   "the LoRa Star thread waits for itself");
	zassert_equal(blocking_ret, -EDEADLK, "got %d", blocking_ret);
}

ZTEST(concurrency, test_blocking_send_from_thread)
{
	require_node();
	blocking_send_from_thread(false);
}

ZTEST(concurrency, test_blocking_send_ack_from_thread)
{
	require_node();
	blocking_send_from_thread(true);
}

/*
 * Node: uplinks from several threads
 */

#define SENDS_PER_WORKER 40

static void sender_fn(void *p1, void *p2, void *p3)
{
	static const uint8_t data[] = {0xAB, 0xCD};

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	for (int n = 0; n < SENDS_PER_WORKER && !atomic_get(&stop); n++) {
		int op = new_op();
		int ret;

		/* Mostly acknowledged; some not. */
		if (n % 5 == 0) {
			ret = ls_send_data_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), op_done,
						 INT_TO_POINTER(op));
		} else {
			ret = ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data),
						     op_done, INT_TO_POINTER(op));
		}
		/* Refused: busy, queue full, or no session (being dropped). */
		zassert_true(ret == 0 || ret == -EBUSY || ret == -ENOMSG || ret == -EAGAIN ||
				     ret == -ENOTCONN,
			     "unexpected %d", ret);
		if (ret == 0) {
			atomic_set(&accepted[op], 1);
		}
		k_msleep(sys_rand32_get() % 8);
	}
}

/* Readers of the state, meanwhile. */
static void observer_fn(void *p1, void *p2, void *p3)
{
	struct ls_status st;
	struct ls_stats stats;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	while (!atomic_get(&stop)) {
		zassert_ok(ls_get_status(g_ctx, &st));
		ls_get_stats(g_ctx, &stats);
		if (sys_rand32_get() % 16 == 0) {
			ls_reset_stats(g_ctx);
		}
		k_msleep(1);
	}
}

ZTEST(concurrency, test_node_send_storm)
{
	require_node();
	zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	build_acks();
	k_timer_start(&rx_timer, K_MSEC(3), K_MSEC(3));

	for (int i = 0; i < WORKERS; i++) {
		start_thread(i, sender_fn, NULL);
	}
	start_thread(WORKERS, observer_fn, NULL);

	join_threads(WORKERS);
	wait_idle();
	atomic_set(&stop, 1);
	join_threads(WORKERS + 1);
	check_ops();
}

/* Sessions dropped while uplinks are queued and in flight. */
static void session_dropper_fn(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	while (!atomic_get(&stop)) {
		k_msleep(5 + sys_rand32_get() % 20);
		if (sys_rand32_get() % 2) {
			zassert_ok(ls_session_clear(g_ctx));
		} else {
			zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
		}
	}
}

ZTEST(concurrency, test_node_session_cleared_while_sending)
{
	require_node();
	zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	build_acks();
	k_timer_start(&rx_timer, K_MSEC(3), K_MSEC(3));

	for (int i = 0; i < WORKERS; i++) {
		start_thread(i, sender_fn, NULL);
	}
	start_thread(WORKERS, session_dropper_fn, NULL);

	join_threads(WORKERS);
	atomic_set(&stop, 1);
	join_threads(WORKERS + 1);
	wait_idle();
	check_ops();
}

/*
 * Coordinator: downlinks queued while nodes come and go
 */

#ifdef CONFIG_LORA_STAR_COORDINATOR

#define DL_NODES  4
#define DL_ROUNDS 3000

static atomic_t dl_wrong;

static void dl_eui_of(uint8_t eui[LS_DEV_EUI_SIZE], int n, uint8_t gen)
{
	memset(eui, 0, LS_DEV_EUI_SIZE);
	eui[0] = 0xD0;
	eui[6] = gen;
	eui[7] = n;
}

/* Queues downlinks whose payload is the address they are queued for. */
static void dl_sender_fn(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	for (int n = 0; n < MAX_OPS / 4 && !atomic_get(&stop); n++) {
		uint16_t addr = LS_ADDR_MIN + sys_rand32_get() % (2 * DL_NODES);
		uint8_t data[2];
		int op = new_op();
		int ret;

		sys_put_le16(addr, data);
		ret = ls_coord_send(g_ctx, addr, data, sizeof(data), op_done, INT_TO_POINTER(op));
		zassert_true(ret == 0 || ret == -EBUSY || ret == -ENOENT, "unexpected %d", ret);
		if (ret == 0) {
			atomic_set(&accepted[op], 1);
		}
		k_yield();
	}
}

/* In the LoRa Star thread: remove a node, add another, take a downlink. */
static int dl_churn(struct ls_ctx *ctx, void *arg)
{
	uint16_t addr = LS_ADDR_MIN + sys_rand32_get() % (2 * DL_NODES);
	uint8_t eui[LS_DEV_EUI_SIZE];
	uint8_t buf[LS_MAX_PAYLOAD_SIZE];
	size_t len;
	ls_send_cb cb;
	void *ud;

	ARG_UNUSED(arg);

	switch (sys_rand32_get() % 3) {
	case 0:
		(void)ls_coord_remove_node(ctx, addr);
		break;
	case 1:
		dl_eui_of(eui, addr, sys_rand32_get());
		(void)ls_coord_add_node(ctx, eui, addr, NULL);
		break;
	default:
		/* What ls_send_ack() does: the payload must be for this node. */
		if (ls_coord_take_downlink(addr, buf, &len, &cb, &ud)) {
			if (len != 2 || sys_get_le16(buf) != addr) {
				atomic_inc(&dl_wrong);
			}
			if (cb != NULL) {
				cb(0, ud);
			}
		}
		break;
	}
	return 0;
}

static void dl_churn_fn(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	for (int n = 0; n < DL_ROUNDS; n++) {
		zassert_ok(ls_call_sync(g_ctx, dl_churn, NULL));
		k_yield();
	}
}

/* Remove every node: what is still queued completes with -ECANCELED. */
static int dl_cleanup(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	for (uint16_t a = LS_ADDR_MIN; a < LS_ADDR_MIN + 2 * DL_NODES; a++) {
		(void)ls_coord_remove_node(ctx, a);
	}
	return 0;
}

ZTEST(concurrency, test_coord_downlinks_while_nodes_change)
{
	require_coordinator();
	atomic_clear(&dl_wrong);

	start_thread(0, dl_sender_fn, NULL);
	start_thread(1, dl_sender_fn, NULL);
	start_thread(2, dl_churn_fn, NULL);
	start_thread(3, dl_churn_fn, NULL);
	start_thread(4, observer_fn, NULL);

	zassert_ok(k_thread_join(&threads[2], K_SECONDS(60)));
	zassert_ok(k_thread_join(&threads[3], K_SECONDS(60)));
	atomic_set(&stop, 1);
	zassert_ok(k_thread_join(&threads[0], K_SECONDS(10)));
	zassert_ok(k_thread_join(&threads[1], K_SECONDS(10)));
	zassert_ok(k_thread_join(&threads[4], K_SECONDS(10)));

	zassert_ok(ls_call_sync(g_ctx, dl_cleanup, NULL));
	zassert_equal(atomic_get(&dl_wrong), 0, "%ld downlink(s) taken by the wrong node",
		      atomic_get(&dl_wrong));
	check_ops();
}

#endif /* CONFIG_LORA_STAR_COORDINATOR */

/*
 * Pairing started and stopped from several threads
 */

static void pairing_done(struct ls_ctx *ctx, int result, const uint8_t *dev_eui, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(dev_eui);
	op_done(result, user_data);
}

static void pairing_fn(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	for (int n = 0; n < 100; n++) {
		if (sys_rand32_get() % 2) {
			int op = new_op();
			int ret = ls_pairing_trigger(pairing_done, INT_TO_POINTER(op));

			zassert_true(ret == 0 || ret == -EALREADY, "unexpected %d", ret);
			if (ret == 0) {
				atomic_set(&accepted[op], 1);
			}
		} else {
			int ret = ls_pairing_cancel();

			zassert_true(ret == 0 || ret == -EALREADY, "unexpected %d", ret);
		}
		k_msleep(sys_rand32_get() % 3);
	}
}

ZTEST(concurrency, test_pairing_start_stop_storm)
{
	if (!ls_is_coordinator(g_ctx)) {
		zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	}
	for (int i = 0; i < WORKERS; i++) {
		start_thread(i, pairing_fn, NULL);
	}
	join_threads(WORKERS);

	(void)ls_pairing_cancel();
	zassert_false(ls_pairing_in_progress());
	zassert_ok(ls_call_sync(g_ctx, noop_sync, NULL));
	wait_idle();
	check_ops();
}

ZTEST_SUITE(concurrency, NULL, conc_setup, conc_before, conc_after, NULL);
