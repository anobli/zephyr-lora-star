/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The API used from several threads at once, while frames arrive from an
 * ISR (a timer): every operation accepted must end exactly once, nothing
 * may reach the wrong node, frame counters never repeat, and the stack
 * must end idle. Each scenario builds one role; tests of the other role
 * are skipped.
 *
 * Races are not reproduced deterministically: each test repeats its mix
 * many times, with threads above and below the LoRa Star thread's
 * priority. On native_sim, a thread is only preempted at kernel calls:
 * run it on a board or QEMU too, with a different --seed each run, and
 * under ASan/UBSan.
 *
 * Worker threads never assert: they record their first failure (see
 * WCHECK) and stop; the test checks it once they are all joined.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/ztest.h>
#include "ls_fake_radio.h"
#include "ls_test_frames.h"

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
#define THREADS     (WORKERS + 2)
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

/*
 * Worker threads
 */

static K_THREAD_STACK_ARRAY_DEFINE(stacks, THREADS, STACK_SIZE);
static struct k_thread threads[THREADS];
static bool started[THREADS];
static atomic_t stop;

static atomic_t worker_failed;
static char worker_msg[160];

/* In a worker: on failure, record the first one, stop everyone, return. */
#define WCHECK(cond, fmt, ...)                                                                     \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			if (atomic_cas(&worker_failed, 0, 1)) {                                    \
				snprintf(worker_msg, sizeof(worker_msg), "%s:%d: " fmt, __func__,  \
					 __LINE__, ##__VA_ARGS__);                                 \
			}                                                                          \
			atomic_set(&stop, 1);                                                      \
			return;                                                                    \
		}                                                                                  \
	} while (0)

/* Priorities around the LoRa Star thread's. */
static int worker_prio(int i)
{
	return CONFIG_LORA_STAR_THREAD_PRIORITY + (i % 2 ? 1 : -1);
}

static void start_thread(int i, k_thread_entry_t fn)
{
	k_thread_create(&threads[i], stacks[i], STACK_SIZE, fn, NULL, INT_TO_POINTER(i), NULL,
			worker_prio(i), 0, K_NO_WAIT);
	started[i] = true;
}

static void join_thread(int i)
{
	zassert_ok(k_thread_join(&threads[i], K_SECONDS(60)), "thread %d stuck", i);
	started[i] = false;
}

static void join_threads(int from, int to)
{
	for (int i = from; i < to; i++) {
		join_thread(i);
	}
}

static void check_workers(void)
{
	zassert_false(atomic_get(&worker_failed), "%s", worker_msg);
}

static bool stack_idle(void)
{
	struct ls_status st;

	return ls_get_status(g_ctx, &st) == 0 && !st.busy;
}

static void wait_idle(void)
{
	for (int i = 0; i < WAIT_IDLE_S * 10; i++) {
		if (stack_idle()) {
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
 * Frames from an ISR, and frames sent
 */

#define RX_FRAMES 1024
#define RX_PERIOD K_MSEC(10)

/*
 * Valid ACKs from the coordinator: rx_frames[n] acknowledges the node's
 * frame n, with counter n; one in 4 damaged. The ISR sends the one for the
 * last DATA the node sent, so that requests complete.
 */
static struct {
	uint8_t buf[LS_FRAME_SIZE(LS_ACK_FCNT_SIZE)];
} rx_frames[RX_FRAMES];
static atomic_t rx_count;
static atomic_t last_data_fcnt;

static void build_acks(void)
{
	for (int i = 0; i < RX_FRAMES; i++) {
		struct ls_frame f;

		ls_frame_build(&f, LS_TYPE_ACK, LS_COORD_ADDR, NODE_ADDR, 0);
		ls_frame_set_fcnt(&f, i + 1);
		ls_test_ack_payload(&f, i, NULL, 0);
		zassert_ok(ls_frame_encrypt(&f, session_key));
		ls_frame_set_netid(&f, ls_get_network_id(g_ctx));
		zassert_ok(ls_frame_sign(&f, session_key));
		memcpy(rx_frames[i].buf, f.buf, sizeof(rx_frames[i].buf));
		if (i % 4 == 3) {
			rx_frames[i].buf[sys_rand32_get() % sizeof(rx_frames[i].buf)] ^= 0x01;
		}
	}
	atomic_clear(&rx_count);
	atomic_clear(&last_data_fcnt);
}

/* Runs until the test stops it, or RX_FRAMES were sent. */
static void rx_timer_fn(struct k_timer *timer)
{
	atomic_val_t i = atomic_get(&last_data_fcnt) % RX_FRAMES;

	if (atomic_inc(&rx_count) >= RX_FRAMES) {
		k_timer_stop(timer);
		return;
	}
	ls_fake_radio_set_rx(rx_frames[i].buf, sizeof(rx_frames[i].buf), -40, 5);
	ls_fake_radio_trigger_rx();
}

static K_TIMER_DEFINE(rx_timer, rx_timer_fn, NULL);

static atomic_t sent[256];
static atomic_t fcnt_errors;

/*
 * The frames the node sent, by counter: one counter must never carry two
 * different frames (a retransmission is the same frame). Reset with the
 * session (a join starts counters from 0 with a new key).
 */
#define SEEN_FCNTS 4096
static struct {
	uint32_t fcnt;
	uint32_t crc;
} seen[SEEN_FCNTS];
/* Highest counter of a new frame (not a retransmission): new ones go up. */
static uint32_t max_new_fcnt;

static uint32_t frame_crc(const uint8_t *data, uint32_t len)
{
	uint32_t h = 2166136261u;

	for (uint32_t i = 0; i < len; i++) {
		h = (h ^ data[i]) * 16777619u;
	}
	return h;
}

/* Counts frames by type; checks the counters of the node's DATA and ACKs. */
static int send_hook(const struct device *dev, uint8_t *data, uint32_t len)
{
	struct ls_frame f;
	uint32_t fcnt, crc;
	uint8_t type;

	ARG_UNUSED(dev);
	if (len < LS_OVERHEAD_SIZE) {
		return 0;
	}
	type = LS_VT_TYPE(data[0]);
	atomic_inc(&sent[type]);

	ls_frame_init(&f);
	memcpy(f.buf, data, MIN(len, sizeof(f.buf)));
	fcnt = ls_frame_get_fcnt(&f);
	if (type == LS_TYPE_DATA) {
		atomic_set(&last_data_fcnt, fcnt);
	}
	if ((type == LS_TYPE_DATA || type == LS_TYPE_ACK) && !ls_is_coordinator(g_ctx)) {
		crc = frame_crc(data, len);
		if (fcnt == 0) {
			atomic_inc(&fcnt_errors);
		} else if (seen[fcnt % SEEN_FCNTS].fcnt == fcnt) {
			if (seen[fcnt % SEEN_FCNTS].crc != crc) {
				atomic_inc(&fcnt_errors);
			}
		} else if (fcnt <= max_new_fcnt) {
			atomic_inc(&fcnt_errors);
		} else {
			max_new_fcnt = fcnt;
		}
		seen[fcnt % SEEN_FCNTS].fcnt = fcnt;
		seen[fcnt % SEEN_FCNTS].crc = crc;
	}
	return 0;
}

static void reset_seen(void)
{
	memset(seen, 0, sizeof(seen));
	max_new_fcnt = 0;
}

static void reset_sent(void)
{
	for (size_t i = 0; i < ARRAY_SIZE(sent); i++) {
		atomic_clear(&sent[i]);
	}
}

/*
 * Completion accounting
 */

#define MAX_OPS 2048

static atomic_t done_calls[MAX_OPS];
static int done_ret[MAX_OPS];
static atomic_t accepted[MAX_OPS];
static atomic_t next_op;

static void reset_ops(void)
{
	for (int i = 0; i < MAX_OPS; i++) {
		atomic_clear(&done_calls[i]);
		atomic_clear(&accepted[i]);
		done_ret[i] = 1;
	}
	atomic_clear(&next_op);
}

/* -1 once MAX_OPS are used: the worker stops. */
static int new_op(void)
{
	int op = atomic_inc(&next_op);

	return op < MAX_OPS ? op : -1;
}

static void op_done(int ret, void *user_data)
{
	int op = POINTER_TO_INT(user_data);

	done_ret[op] = ret;
	atomic_inc(&done_calls[op]);
}

/*
 * Every accepted operation ended once, every refused one never; returns
 * how many ended with 0.
 */
static int check_ops(void)
{
	int n = MIN(atomic_get(&next_op), MAX_OPS);
	int ok = 0, done = 0;

	for (int op = 0; op < n; op++) {
		long expected = atomic_get(&accepted[op]) ? 1 : 0;

		zassert_equal(atomic_get(&done_calls[op]), expected,
			      "operation %d: %ld completion(s), expected %ld", op,
			      atomic_get(&done_calls[op]), expected);
		done += expected;
		ok += expected && done_ret[op] == 0;
	}
	TC_PRINT("%d operations, %d accepted, %d succeeded\n", n, done, ok);
	zassert_true(done > 0, "nothing was accepted");
	return ok;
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
	fake_lora_send_fake.custom_fake = send_hook;
	ls_set_network_key(g_ctx, network_key);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	atomic_clear(&stop);
	atomic_clear(&worker_failed);
	atomic_clear(&fcnt_errors);
	reset_seen();
	reset_sent();
	reset_ops();
}

/*
 * Whatever happened, nothing of this test may run into the next one: stop
 * the workers and the frames, end what the stack still does.
 */
static void conc_after(void *fixture)
{
	ARG_UNUSED(fixture);
	atomic_set(&stop, 1);
	k_timer_stop(&rx_timer);
	for (int i = 0; i < THREADS; i++) {
		if (started[i]) {
			k_thread_abort(&threads[i]);
			started[i] = false;
		}
	}
	(void)ls_pairing_cancel();
	for (int i = 0; i < WAIT_IDLE_S * 10 && !stack_idle(); i++) {
		k_msleep(100);
	}
	fake_lora_send_fake.custom_fake = send_hook;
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

/* A new session each time: counters from 0, the frames seen forgotten. */
static int node_install_session(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	ls_set_own_addr(ctx, NODE_ADDR);
	ls_session_start(&ctx->_session, session_key);
	reset_seen();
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
 * thread that would wait for it. It must fail, not wait forever, and send
 * nothing.
 */
static void blocking_send_from_thread(bool ack)
{
	zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	k_sem_reset(&blocking_sem);
	zassert_ok(ls_post_call(g_ctx, blocking_send_call, ack ? g_ctx : NULL));
	zassert_ok(k_sem_take(&blocking_sem, K_SECONDS(10)),
		   "the LoRa Star thread waits for itself");
	zassert_equal(blocking_ret, -EDEADLK, "got %d", blocking_ret);
	zassert_ok(ls_call_sync(g_ctx, noop_sync, NULL));
	zassert_equal(atomic_get(&sent[LS_TYPE_DATA]), 0, "the refused frame was sent");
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

		if (op < 0) {
			return;
		}
		/* Mostly acknowledged; some not. */
		if (n % 5 == 0) {
			ret = ls_send_data_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), op_done,
						 INT_TO_POINTER(op));
		} else {
			ret = ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data),
						     op_done, INT_TO_POINTER(op));
		}
		/* Refused: busy, queue full, or no session (being dropped). */
		WCHECK(ret == 0 || ret == -EBUSY || ret == -ENOMSG || ret == -EAGAIN ||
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
		WCHECK(ls_get_status(g_ctx, &st) == 0, "ls_get_status failed");
		ls_get_stats(g_ctx, &stats);
		if (sys_rand32_get() % 16 == 0) {
			ls_reset_stats(g_ctx);
		}
		k_msleep(1);
	}
}

/* After the senders: stop the observer and the frames, let requests end. */
static void end_node_storm(void)
{
	join_threads(0, WORKERS);
	atomic_set(&stop, 1);
	join_thread(WORKERS);
	k_timer_stop(&rx_timer);
	wait_idle();
	check_workers();
	zassert_equal(atomic_get(&fcnt_errors), 0,
		      "a frame counter carried two frames, or went back");
}

ZTEST(concurrency, test_node_send_storm)
{
	require_node();
	zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	build_acks();
	k_timer_start(&rx_timer, RX_PERIOD, RX_PERIOD);

	for (int i = 0; i < WORKERS; i++) {
		start_thread(i, sender_fn);
	}
	start_thread(WORKERS, observer_fn);
	end_node_storm();

	zassert_true(check_ops() > 0, "no uplink succeeded");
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
			WCHECK(ls_session_clear(g_ctx) == 0, "ls_session_clear failed");
		} else {
			WCHECK(ls_call_sync(g_ctx, node_install_session, NULL) == 0,
			       "session not installed");
		}
	}
}

ZTEST(concurrency, test_node_session_cleared_while_sending)
{
	require_node();
	zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	build_acks();
	k_timer_start(&rx_timer, RX_PERIOD, RX_PERIOD);

	for (int i = 0; i < WORKERS; i++) {
		start_thread(i, sender_fn);
	}
	start_thread(WORKERS, session_dropper_fn);
	end_node_storm();

	check_ops();
}

/*
 * Coordinator: downlinks queued while nodes come and go
 */

#ifdef CONFIG_LORA_STAR_COORDINATOR

#define DL_ADDRS  8
#define DL_ROUNDS 1000

/*
 * Bumped by the LoRa Star thread each time the node at an address is
 * removed or added: a downlink queued for the node of one generation must
 * never be taken by the node of another.
 */
static atomic_t dl_gen[DL_ADDRS];
/* Per operation: generation before and after ls_coord_send() returned. */
static atomic_t op_gen_before[MAX_OPS], op_gen_after[MAX_OPS];
/* Per operation: generation when its downlink was taken, + 1 (0: never). */
static atomic_t op_taken_gen[MAX_OPS];

static void dl_eui_of(uint8_t eui[LS_DEV_EUI_SIZE], int idx, uint32_t gen)
{
	memset(eui, 0, LS_DEV_EUI_SIZE);
	eui[0] = 0xD0;
	sys_put_le32(gen, &eui[2]);
	eui[7] = idx;
}

/* Queues downlinks carrying their operation number. */
static void dl_sender_fn(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	while (!atomic_get(&stop)) {
		int idx = sys_rand32_get() % DL_ADDRS;
		uint8_t data[2];
		int op = new_op();
		int ret;

		if (op < 0) {
			return;
		}
		sys_put_le16(op, data);
		atomic_set(&op_gen_before[op], atomic_get(&dl_gen[idx]));
		ret = ls_coord_send(g_ctx, LS_ADDR_MIN + idx, data, sizeof(data), op_done,
				    INT_TO_POINTER(op));
		atomic_set(&op_gen_after[op], atomic_get(&dl_gen[idx]));
		WCHECK(ret == 0 || ret == -EBUSY || ret == -ENOENT, "unexpected %d", ret);
		if (ret == 0) {
			atomic_set(&accepted[op], 1);
		}
		k_msleep(1);
	}
}

/* In the LoRa Star thread: remove a node, add another, take a downlink. */
static int dl_churn(struct ls_ctx *ctx, void *arg)
{
	int idx = sys_rand32_get() % DL_ADDRS;
	uint16_t addr = LS_ADDR_MIN + idx;
	uint8_t eui[LS_DEV_EUI_SIZE];
	uint8_t buf[LS_MAX_PAYLOAD_SIZE];
	size_t len;
	uint8_t seq;

	ARG_UNUSED(arg);

	switch (sys_rand32_get() % 3) {
	case 0:
		/* Bumped first: a send that sees the old generation ran before. */
		atomic_inc(&dl_gen[idx]);
		(void)ls_coord_remove_node(ctx, addr);
		break;
	case 1:
		dl_eui_of(eui, idx, atomic_get(&dl_gen[idx]));
		if (ls_coord_add_node(ctx, eui, addr, NULL) == addr) {
			/* After: a send that sees the old generation ran before. */
			atomic_inc(&dl_gen[idx]);
		}
		break;
	default:
		/* What the ACK of an uplink does, then the node's next uplink. */
		if (ls_coord_dl_for_ack(addr, true, LS_MAX_DOWNLINK_SIZE, buf, &len, &seq)) {
			int op = sys_get_le16(buf);

			if (len == 2 && op < MAX_OPS) {
				atomic_set(&op_taken_gen[op], atomic_get(&dl_gen[idx]) + 1);
			}
			ls_coord_dl_uplink(addr, seq);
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

	for (int n = 0; n < DL_ROUNDS && !atomic_get(&stop); n++) {
		WCHECK(ls_call_sync(g_ctx, dl_churn, NULL) == 0, "churn failed");
		/* Paced with the senders. */
		if (sys_rand32_get() % 2) {
			k_msleep(1);
		} else {
			k_yield();
		}
	}
}

/* Remove every node: what is still queued completes with -ECANCELED. */
static int dl_cleanup(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	for (int idx = 0; idx < DL_ADDRS; idx++) {
		atomic_inc(&dl_gen[idx]);
		(void)ls_coord_remove_node(ctx, LS_ADDR_MIN + idx);
	}
	return 0;
}

ZTEST(concurrency, test_coord_downlinks_while_nodes_change)
{
	int n, wrong = 0, taken = 0;

	require_coordinator();
	for (int idx = 0; idx < DL_ADDRS; idx++) {
		atomic_clear(&dl_gen[idx]);
	}
	for (int op = 0; op < MAX_OPS; op++) {
		atomic_clear(&op_taken_gen[op]);
	}

	start_thread(0, dl_sender_fn);
	start_thread(1, dl_sender_fn);
	start_thread(2, dl_churn_fn);
	start_thread(3, dl_churn_fn);
	start_thread(4, observer_fn);

	join_threads(2, 4);
	atomic_set(&stop, 1);
	join_threads(0, 2);
	join_thread(4);
	check_workers();

	zassert_ok(ls_call_sync(g_ctx, dl_cleanup, NULL));
	check_ops();

	/*
	 * Queued entirely within one generation (no removal while
	 * ls_coord_send() ran): taken in that generation, or never.
	 */
	n = MIN(atomic_get(&next_op), MAX_OPS);
	for (int op = 0; op < n; op++) {
		long tg = atomic_get(&op_taken_gen[op]);

		if (tg == 0) {
			continue;
		}
		taken++;
		if (atomic_get(&op_gen_before[op]) == atomic_get(&op_gen_after[op]) &&
		    tg - 1 != atomic_get(&op_gen_before[op])) {
			wrong++;
		}
	}
	TC_PRINT("%d downlinks taken\n", taken);
	zassert_true(taken > 0, "no downlink was ever taken");
	zassert_equal(wrong, 0, "%d downlink(s) taken by another node", wrong);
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

	for (int n = 0; n < 100 && !atomic_get(&stop); n++) {
		int ret;

		if (sys_rand32_get() % 2) {
			int op = new_op();

			if (op < 0) {
				return;
			}
			ret = ls_pairing_trigger(pairing_done, INT_TO_POINTER(op));
			WCHECK(ret == 0 || ret == -EALREADY, "trigger: unexpected %d", ret);
			if (ret == 0) {
				atomic_set(&accepted[op], 1);
			}
		} else {
			ret = ls_pairing_cancel();
			WCHECK(ret == 0 || ret == -EALREADY, "cancel: unexpected %d", ret);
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
		start_thread(i, pairing_fn);
	}
	join_threads(0, WORKERS);
	check_workers();

	(void)ls_pairing_cancel();
	zassert_false(ls_pairing_in_progress());
	wait_idle();
	check_ops();

	/* Cancelled for good: nothing of pairing is sent any more. */
	reset_sent();
	k_msleep(500);
	zassert_ok(ls_call_sync(g_ctx, noop_sync, NULL));
	zassert_equal(atomic_get(&sent[LS_TYPE_PAIR_REQ]), 0, "PAIR_REQ after cancel");
	zassert_equal(atomic_get(&sent[LS_TYPE_PAIR_ACCEPT]), 0, "PAIR_ACCEPT after cancel");
	zassert_false(ls_pairing_in_progress());
}

ZTEST_SUITE(concurrency, NULL, conc_setup, conc_before, conc_after, NULL);
