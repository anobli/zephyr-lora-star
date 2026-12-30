/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Random frames on the radio, to a coordinator or a node (per scenario).
 *
 * Each frame is generated from a seeded generator: any type, sometimes
 * valid (right size, counter, key and MIC) and sometimes damaged (bits
 * flipped, cut, lengthened, header fields changed). Whatever arrives, the
 * stack must not crash (run under ASan/UBSan too), must account for every
 * frame, must never act as the other role, and must still work
 * afterwards.
 *
 * A failure prints the seed: rebuild with CONFIG_TEST_FUZZ_SEED=<seed>.
 */

#include <errno.h>
#include <stddef.h>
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
#include <lora_star/join.h>
#include <lora_star/pairing.h>

#include "coord_internal.h"
#include "crypto.h"
#include "event.h"
#include "frame_internal.h"
#include "join_internal.h"
#include "lora_star_internal.h"
#include "pairing_internal.h"

#define NODE_ADDR 0x0001

static struct ls_ctx *g_ctx;
static uint32_t rng_state;
/* Above every counter the peer has accepted from us so far. */
static uint32_t peer_fcnt;

static const uint8_t network_key[LS_NETWORK_KEY_SIZE] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
};
static const uint8_t session_key[LS_NETWORK_KEY_SIZE] = {
	0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
	0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0,
};
static const uint8_t node_eui[LS_DEV_EUI_SIZE] __maybe_unused = {
	0xF0, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
};

/* xorshift32: the same frames for the same seed. */
static uint32_t rnd(void)
{
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 17;
	rng_state ^= rng_state << 5;
	return rng_state;
}

static uint32_t rnd_below(uint32_t n)
{
	return rnd() % n;
}

static bool chance(uint32_t percent)
{
	return rnd_below(100) < percent;
}

static void rnd_fill(uint8_t *buf, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		buf[i] = rnd();
	}
}

static size_t expected_payload_len(uint8_t type)
{
	switch (type) {
	case LS_TYPE_PAIR_REQ:
		return LS_PAIR_REQ_PAYLOAD_SIZE;
	case LS_TYPE_PAIR_ACCEPT:
		return LS_PAIR_ACCEPT_PAYLOAD_SIZE;
	case LS_TYPE_JOIN_REQ:
		return LS_JOIN_REQ_PAYLOAD_SIZE;
	case LS_TYPE_JOIN_ACCEPT:
		return LS_JOIN_ACCEPT_PAYLOAD_SIZE;
	case LS_TYPE_ACK:
		return LS_ACK_FCNT_SIZE + rnd_below(LS_MAX_DOWNLINK_SIZE + 1);
	case LS_TYPE_SESSION_UNKNOWN:
		return LS_MIC_SIZE;
	case LS_TYPE_COORD_HELLO:
		return LS_HELLO_PAYLOAD_SIZE;
	default:
		return 1 + rnd_below(LS_MAX_PAYLOAD_SIZE);
	}
}

static uint16_t rnd_addr(uint16_t likely)
{
	switch (rnd_below(4)) {
	case 0:
		return LS_COORD_ADDR;
	case 1:
		return LS_BCAST_ADDR;
	case 2:
		return rnd();
	default:
		return likely;
	}
}

/* The longest frame a LoRa radio delivers. */
#define RADIO_MAX_LEN 255

/*
 * The peer's next counter: mostly the next one, else a replay, a gap
 * (frames lost), or any value. Never far ahead, or every later frame
 * would be a replay.
 */
static uint32_t gen_fcnt(void)
{
	switch (rnd_below(10)) {
	case 0:
		return rnd_below(peer_fcnt + 1);
	case 1:
		peer_fcnt += 1 + rnd_below(100);
		return peer_fcnt;
	case 2:
		/* Any value, but none far ahead: below, a replay. */
		if (chance(10)) {
			uint32_t v = rnd();

			return v <= peer_fcnt + 1000 ? v : v % (peer_fcnt + 1);
		}
		return peer_fcnt + rnd_below(1000);
	default:
		return ++peer_fcnt;
	}
}

/*
 * A frame as a peer of the device under test would send it, or a damaged
 * one, in out[RADIO_MAX_LEN]. Returns its length.
 */
static atomic_t dispatched;
static atomic_t delivered;

/* Highest counter the device under test accepted from its peer, as far as
 * the generator can tell (an upper bound: frames dropped for a full queue
 * are not accepted).
 */
static uint32_t accepted_fcnt;
/* Unchanged, valid DATA frames to the device: they must be delivered. */
static uint32_t must_deliver;

static size_t gen_frame(uint8_t *out, uint16_t peer, uint16_t own)
{
	struct ls_frame frame;
	struct ls_frame *f = &frame;
	bool intact = false;
	static const uint8_t types[] = {
		LS_TYPE_PAIR_REQ,
		LS_TYPE_PAIR_ACCEPT,
		LS_TYPE_DATA,
		LS_TYPE_ACK,
		LS_TYPE_JOIN_REQ,
		LS_TYPE_JOIN_ACCEPT,
		LS_TYPE_SESSION_UNKNOWN,
		LS_TYPE_COORD_HELLO,
	};
	uint8_t type = chance(95) ? types[rnd_below(ARRAY_SIZE(types))] : rnd();
	uint8_t payload[LS_MAX_PAYLOAD_SIZE];
	size_t plen = chance(90) ? expected_payload_len(type) : rnd_below(LS_MAX_PAYLOAD_SIZE + 1);
	uint8_t flags = chance(80) ? rnd_below(4) : rnd();
	const uint8_t *key;
	size_t len;

	ls_frame_build(f, type, chance(80) ? peer : rnd_addr(peer), rnd_addr(own), flags);
	/* The network's, none while pairing; or another network's. */
	ls_frame_set_netid(f, chance(5)                              ? rnd()
			      : LS_VT_TYPE(type) == LS_TYPE_PAIR_REQ ? LS_NETID_NONE
								     : ls_get_network_id(g_ctx));
	ls_frame_set_fcnt(f, gen_fcnt());
	rnd_fill(payload, plen);
	zassert_ok(ls_frame_set_payload(f, payload, plen));

	switch (rnd_below(10)) {
	case 0 ... 4:
		key = session_key;
		break;
	case 5 ... 7:
		key = network_key;
		break;
	default:
		key = NULL;
		break;
	}
	if (key != NULL) {
		if (type == LS_TYPE_DATA || type == LS_TYPE_ACK) {
			zassert_ok(ls_frame_encrypt(f, key));
		}
		zassert_ok(ls_frame_sign(f, key));
	} else {
		uint8_t mic[LS_MIC_SIZE];

		rnd_fill(mic, sizeof(mic));
		ls_frame_set_mic(f, mic);
	}
	len = LS_FRAME_SIZE(plen);

	/* Damage it, or not. */
	switch (rnd_below(8)) {
	case 0: /* bits flipped */
		for (int n = 1 + rnd_below(4); n > 0; n--) {
			f->buf[rnd_below(len)] ^= BIT(rnd_below(8));
		}
		break;
	case 1: /* cut, possibly below the overhead */
		len = rnd_below(len + 1);
		break;
	case 2: /* lengthened, possibly beyond a LoRa Star frame */
		len += 1 + rnd_below(RADIO_MAX_LEN - len);
		break;
	case 3: /* MIC kept, header changed (the version too, now and then) */
		f->buf[rnd_below(LS_OVERHEAD_SIZE - LS_MIC_SIZE)] = rnd();
		break;
	default: /* as sent */
		intact = true;
		break;
	}

	/*
	 * A DATA or ACK frame its peer could have sent, unchanged, moves the
	 * peer's counter on (sent to this device or not); DATA to this device
	 * is delivered.
	 */
	if (intact && key == session_key && (type == LS_TYPE_DATA || type == LS_TYPE_ACK) &&
	    ls_frame_get_netid(f) == ls_get_network_id(g_ctx) && ls_frame_get_src(f) == peer &&
	    ls_frame_get_fcnt(f) > accepted_fcnt) {
		accepted_fcnt = ls_frame_get_fcnt(f);
		if (type == LS_TYPE_DATA && ls_frame_get_dst(f) == own) {
			must_deliver++;
		}
	}

	rnd_fill(out, RADIO_MAX_LEN);
	memcpy(out, f->buf, MIN(len, sizeof(f->buf)));
	return len;
}

static void noop_call(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);
}

static int noop_sync(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);
	return 0;
}

/* Inject the frames; check that each was counted. */
static void fuzz(uint16_t peer, uint16_t own)
{
	struct ls_stats st;
	uint32_t processed, counted;
	uint8_t frame[RADIO_MAX_LEN];
	uint32_t seed = CONFIG_TEST_FUZZ_SEED;

	if (seed == 0) {
		seed = sys_rand32_get() | 1;
	}
	rng_state = seed;
	TC_PRINT("seed %u, %u frames\n", seed, CONFIG_TEST_FUZZ_ITERATIONS);

	ls_reset_stats(g_ctx);
	atomic_clear(&dispatched);
	atomic_clear(&delivered);
	accepted_fcnt = 0;
	must_deliver = 0;
	for (int i = 0; i < CONFIG_TEST_FUZZ_ITERATIONS; i++) {
		size_t len = gen_frame(frame, peer, own);

		zassert_true(ls_fake_radio_rx_armed(), "RX stopped (frame %d, seed %u)", i, seed);
		ls_fake_radio_set_rx(frame, len, -40 - rnd_below(100), rnd());
		ls_fake_radio_trigger_rx();

		/*
		 * First half: pairing open (again now and then), to receive
		 * its frames. Second half: not, so that recovery notices can
		 * start joins.
		 */
		if (i < CONFIG_TEST_FUZZ_ITERATIONS / 2 && i % 500 == 0) {
			(void)ls_pairing_trigger(NULL, NULL);
		} else if (i == CONFIG_TEST_FUZZ_ITERATIONS / 2) {
			(void)ls_pairing_cancel();
		}

		/* Mostly let the thread keep up; now and then flood it. */
		if (rnd_below(64) != 0) {
			zassert_ok(ls_call_sync(g_ctx, noop_sync, NULL));
		}
	}
	zassert_ok(ls_call_sync(g_ctx, noop_sync, NULL));
	(void)ls_pairing_cancel();

	/* Then a burst faster than the thread: the queue overflows. */
	for (int i = 0; i < 4 * CONFIG_LORA_STAR_MSGQ_DEPTH; i++) {
		size_t len = gen_frame(frame, peer, own);

		ls_fake_radio_set_rx(frame, len, -40, 5);
		ls_fake_radio_trigger_rx();
	}
	zassert_ok(ls_call_sync(g_ctx, noop_sync, NULL));

	ls_get_stats(g_ctx, &st);
	TC_PRINT("rx %u malformed %u queue_full %u no_session %u mic %u replay %u "
		 "dispatched %ld delivered %ld/%u tx %u\n",
		 st.rx_frames, st.rx_malformed, st.rx_queue_full, st.rx_no_session,
		 st.rx_mic_errors, st.rx_replays, atomic_get(&dispatched), atomic_get(&delivered),
		 must_deliver, st.tx_frames);
	zassert_equal(st.rx_frames + st.rx_malformed,
		      CONFIG_TEST_FUZZ_ITERATIONS + 4 * CONFIG_LORA_STAR_MSGQ_DEPTH,
		      "frames not received (seed %u)", seed);
	zassert_true(st.rx_queue_full > 0, "the burst never filled the queue");
	/* Each frame the thread got was rejected, or handed to the handlers. */
	processed = st.rx_frames - st.rx_queue_full;
	counted = atomic_get(&dispatched) + st.rx_no_session + st.rx_mic_errors + st.rx_replays +
		  st.rx_bad_version + st.rx_foreign_net + st.rx_not_mine + st.rx_bad_payload +
		  st.rx_dup_reacked;
	/* The recovery handler of a node comes first: what it fails on stops there. */
	if (!ls_is_coordinator(g_ctx)) {
		counted += st.rx_handler_errors;
	}
	TC_PRINT("processed %u counted %u\n", processed, counted);
	zassert_equal(counted, processed, "frames lost in the thread (seed %u)", seed);
	/* Valid DATA is delivered, unless dropped for a full queue. */
	zassert_true(atomic_get(&delivered) + st.rx_queue_full >= must_deliver,
		     "%ld of %u valid DATA frames delivered (seed %u)", atomic_get(&delivered),
		     must_deliver, seed);
	zassert_true(must_deliver > 0, "no valid DATA generated (seed %u)", seed);
}

/* Frames the thread handed to the handlers, and DATA delivered to this device. */
static const struct ls_frame_filter any_frame = {
	.type = LS_TYPE_NONE,
	.src = LS_BCAST_ADDR,
	.dst = LS_BCAST_ADDR,
};

static int count_dispatched(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	atomic_inc(&dispatched);
	return 0;
}

static int count_delivered(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(user_data);
	if (ls_frame_get_type(frame) == LS_TYPE_DATA && ls_frame_get_dst(frame) == ctx->own_addr) {
		atomic_inc(&delivered);
	}
	return 0;
}

/* Wait for the requests the frames started (e.g. joins) to end. */
static void wait_idle(void)
{
	struct ls_status status;

	for (int i = 0; i < 300; i++) {
		zassert_ok(ls_get_status(g_ctx, &status));
		if (!status.busy) {
			return;
		}
		k_msleep(100);
	}
	zassert_unreachable("the stack stayed busy");
}

static void *fuzz_setup(void)
{
	ls_fake_radio_reset();
	g_ctx = ls_init(ls_fake_radio_dev());
	zassert_not_null(g_ctx);
	/* Before the coordinator's and pairing's: a frame they fail on stops there. */
	zassert_not_null(ls_register_frame_cb(g_ctx, &any_frame, count_dispatched, NULL));
	zassert_not_null(ls_register_data_cb(g_ctx, LS_BCAST_ADDR, count_delivered, NULL));
#ifdef CONFIG_LORA_STAR_COORDINATOR
	ls_set_network_key(g_ctx, network_key);
	zassert_ok(ls_init_coord(g_ctx));
#endif
	return NULL;
}

/* Frames sent, per type. */
static atomic_t sent[256];

#ifdef CONFIG_LORA_STAR_COORDINATOR
/* When the last SESSION_UNKNOWN went to each node. */
static struct {
	uint16_t dst;
	int64_t at;
} su_last[CONFIG_LORA_STAR_MAX_NODES];
static atomic_t su_too_often;
#endif

static int send_count(const struct device *dev, uint8_t *data, uint32_t len)
{
	ARG_UNUSED(dev);
	if (len > 0) {
		atomic_inc(&sent[LS_VT_TYPE(data[0])]);
	}
#ifdef CONFIG_LORA_STAR_COORDINATOR
	/* SESSION_UNKNOWN: at most one per node per cooldown (no amplifier). */
	if (len >= LS_OVERHEAD_SIZE && LS_VT_TYPE(data[0]) == LS_TYPE_SESSION_UNKNOWN) {
		uint16_t dst = sys_get_le16(&data[offsetof(struct ls_frame_hdr, dst)]);
		int64_t now = k_uptime_get();

		for (size_t i = 0; i < ARRAY_SIZE(su_last); i++) {
			if (su_last[i].at != 0 && su_last[i].dst == dst) {
				if (now - su_last[i].at <
				    CONFIG_LORA_STAR_SESSION_UNKNOWN_COOLDOWN_MS) {
					atomic_inc(&su_too_often);
				}
				su_last[i].at = now;
				return 0;
			}
		}
		for (size_t i = 0; i < ARRAY_SIZE(su_last); i++) {
			if (su_last[i].at == 0) {
				su_last[i].dst = dst;
				su_last[i].at = now;
				break;
			}
		}
	}
#endif
	return 0;
}

/* The device under test never sent a frame of the other role. */
static void check_sent_by_role(void)
{
	static const uint8_t coord_only[] = {
		LS_TYPE_PAIR_ACCEPT,
		LS_TYPE_JOIN_ACCEPT,
		LS_TYPE_SESSION_UNKNOWN,
		LS_TYPE_COORD_HELLO,
	};
	static const uint8_t node_only[] = {LS_TYPE_PAIR_REQ, LS_TYPE_JOIN_REQ};
	bool coord = ls_is_coordinator(g_ctx);
	const uint8_t *other = coord ? node_only : coord_only;
	size_t n = coord ? ARRAY_SIZE(node_only) : ARRAY_SIZE(coord_only);

	for (size_t i = 0; i < n; i++) {
		zassert_equal(atomic_get(&sent[other[i]]), 0, "%s sent %ld frame(s) of type 0x%02x",
			      coord ? "coordinator" : "node", atomic_get(&sent[other[i]]),
			      other[i]);
	}
}

static void fuzz_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	fake_lora_send_fake.custom_fake = send_count;
	for (size_t i = 0; i < ARRAY_SIZE(sent); i++) {
		atomic_clear(&sent[i]);
	}
#ifdef CONFIG_LORA_STAR_COORDINATOR
	memset(su_last, 0, sizeof(su_last));
	atomic_clear(&su_too_often);
#endif
	ls_set_network_key(g_ctx, network_key);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	zassert_ok(ls_call_sync(g_ctx, noop_sync, NULL));
}

/* Restore the fake radio's hooks for whatever the thread still sends. */
static void fuzz_after(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	fake_lora_send_fake.custom_fake = send_count;
	(void)ls_post_call(g_ctx, noop_call, NULL);
}

#ifdef CONFIG_LORA_STAR_COORDINATOR
static struct k_sem data_sem;
static uint8_t data_rx[4];

static int data_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	uint8_t *payload;
	size_t len;

	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);
	ls_frame_get_payload(frame, &payload, &len);
	if (len == sizeof(data_rx)) {
		memcpy(data_rx, payload, len);
		k_sem_give(&data_sem);
	}
	return 0;
}

static int coord_install_session(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	if (ls_coord_find_node(NODE_ADDR) == NULL) {
		zassert_equal(ls_coord_add_node(ctx, node_eui, NODE_ADDR, NULL), NODE_ADDR);
	}
	ls_coord_set_session(NODE_ADDR, session_key);
	return 0;
}

ZTEST(fuzz_rx, test_coordinator)
{
	static const uint8_t magic[4] = {0xCA, 0xFE, 0xF0, 0x0D};
	struct ls_frame_handler *hdl;
	struct ls_frame f;

	if (!ls_is_coordinator(g_ctx)) {
		ztest_test_skip();
	}
	zassert_ok(ls_call_sync(g_ctx, coord_install_session, NULL));
	peer_fcnt = 0;

	fuzz(NODE_ADDR, LS_COORD_ADDR);
	wait_idle();
	check_sent_by_role();
	zassert_equal(atomic_get(&su_too_often), 0, "SESSION_UNKNOWN sent within its cooldown");

	/* The known node still gets its data through. */
	k_sem_init(&data_sem, 0, 1);
	hdl = ls_register_data_cb(g_ctx, LS_COORD_ADDR, data_cb, NULL);
	zassert_not_null(hdl);
	zassert_ok(ls_call_sync(g_ctx, coord_install_session, NULL));

	ls_frame_build(&f, LS_TYPE_DATA, NODE_ADDR, LS_COORD_ADDR, 0);
	ls_frame_set_fcnt(&f, ++peer_fcnt);
	zassert_ok(ls_frame_set_payload(&f, magic, sizeof(magic)));
	zassert_ok(ls_frame_encrypt(&f, session_key));
	ls_frame_set_netid(&f, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&f, session_key));
	ls_fake_radio_set_rx(f.buf, LS_FRAME_SIZE(sizeof(magic)), -40, 5);
	ls_fake_radio_trigger_rx();

	zassert_ok(k_sem_take(&data_sem, K_SECONDS(2)), "valid DATA not delivered");
	zassert_mem_equal(data_rx, magic, sizeof(magic));
	ls_unregister_frame_cb(g_ctx, hdl);
}
#endif /* CONFIG_LORA_STAR_COORDINATOR */

static int node_install_session(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	ls_set_own_addr(ctx, NODE_ADDR);
	ls_session_start(&ctx->_session, session_key);
	return 0;
}

static int send_ret;
static K_SEM_DEFINE(send_sem, 0, 1);

static void send_done(int ret, void *user_data)
{
	ARG_UNUSED(user_data);
	send_ret = ret;
	k_sem_give(&send_sem);
}

ZTEST(fuzz_rx, test_node)
{
	static const uint8_t data[] = {0x42};
	struct ls_frame ack;

	if (ls_is_coordinator(g_ctx)) {
		ztest_test_skip();
	}
	zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	peer_fcnt = 0;

	fuzz(LS_COORD_ADDR, NODE_ADDR);
	wait_idle();
	check_sent_by_role();

	/* No frame it got could complete a join: address and session kept. */
	zassert_equal(g_ctx->own_addr, NODE_ADDR, "address changed to 0x%04x", g_ctx->own_addr);
	zassert_true(g_ctx->_session.active, "session lost");
	zassert_mem_equal(g_ctx->_session.key, session_key, LS_NETWORK_KEY_SIZE,
			  "session key changed");

	/* Its uplink is still acknowledged. */
	zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	k_sem_reset(&send_sem);
	zassert_ok(
		ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), send_done, NULL));
	k_msleep(10);

	ls_frame_build(&ack, LS_TYPE_ACK, LS_COORD_ADDR, NODE_ADDR, 0);
	ls_frame_set_fcnt(&ack, ++peer_fcnt);
	/* The uplink is the new session's first frame. */
	ls_test_ack_payload(&ack, 1, NULL, 0);
	zassert_ok(ls_frame_encrypt(&ack, session_key));
	ls_frame_set_netid(&ack, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&ack, session_key));
	ls_fake_radio_set_rx(ack.buf, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE), -40, 5);
	ls_fake_radio_trigger_rx();

	zassert_ok(k_sem_take(&send_sem, K_SECONDS(5)), "uplink never ended");
	zassert_ok(send_ret, "uplink not acknowledged: %d", send_ret);
}

ZTEST_SUITE(fuzz_rx, NULL, fuzz_setup, fuzz_before, fuzz_after, NULL);
