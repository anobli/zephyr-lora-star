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
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/ztest.h>
#include "ls_fake_radio.h"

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
	case LS_TYPE_SESSION_UNKNOWN:
	case LS_TYPE_COORD_HELLO:
		return 0;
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
 * A frame as a peer of the device under test would send it, or a damaged
 * one, in out[RADIO_MAX_LEN]. Returns its length.
 */
static size_t gen_frame(uint8_t *out, uint16_t peer, uint16_t own)
{
	struct ls_frame frame;
	struct ls_frame *f = &frame;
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
	ls_frame_set_fcnt(f, chance(80) ? ++peer_fcnt : rnd());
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
	case 3: /* MIC kept, header changed */
		f->buf[rnd_below(LS_OVERHEAD_SIZE - LS_MIC_SIZE)] = rnd();
		break;
	default: /* as sent */
		break;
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
	uint8_t frame[RADIO_MAX_LEN];
	uint32_t seed = CONFIG_TEST_FUZZ_SEED;

	if (seed == 0) {
		seed = sys_rand32_get() | 1;
	}
	rng_state = seed;
	TC_PRINT("seed %u, %u frames\n", seed, CONFIG_TEST_FUZZ_ITERATIONS);

	ls_reset_stats(g_ctx);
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

	ls_get_stats(g_ctx, &st);
	TC_PRINT("rx %u malformed %u queue_full %u no_session %u mic %u replay %u tx %u\n",
		 st.rx_frames, st.rx_malformed, st.rx_queue_full, st.rx_no_session,
		 st.rx_mic_errors, st.rx_replays, st.tx_frames);
	zassert_equal(st.rx_frames + st.rx_malformed, CONFIG_TEST_FUZZ_ITERATIONS,
		      "frames not accounted for (seed %u)", seed);
	zassert_true(st.rx_queue_full <= st.rx_frames);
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
#ifdef CONFIG_LORA_STAR_COORDINATOR
	ls_set_network_key(g_ctx, network_key);
	zassert_ok(ls_init_coord(g_ctx));
#endif
	return NULL;
}

/* Frames sent, per type. */
static atomic_t sent[256];

static int send_count(const struct device *dev, uint8_t *data, uint32_t len)
{
	ARG_UNUSED(dev);
	if (len > 0) {
		atomic_inc(&sent[data[0]]);
	}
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

	/* The known node still gets its data through. */
	k_sem_init(&data_sem, 0, 1);
	hdl = ls_register_data_cb(g_ctx, LS_COORD_ADDR, data_cb, NULL);
	zassert_not_null(hdl);
	zassert_ok(ls_call_sync(g_ctx, coord_install_session, NULL));

	ls_frame_build(&f, LS_TYPE_DATA, NODE_ADDR, LS_COORD_ADDR, 0);
	ls_frame_set_fcnt(&f, ++peer_fcnt);
	zassert_ok(ls_frame_set_payload(&f, magic, sizeof(magic)));
	zassert_ok(ls_frame_encrypt(&f, session_key));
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
	ctx->_session.active = true;
	ctx->_session.rx_fcnt = 0;
	memcpy(ctx->_session.key, session_key, LS_NETWORK_KEY_SIZE);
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

	/* Its uplink is still acknowledged. */
	zassert_ok(ls_call_sync(g_ctx, node_install_session, NULL));
	k_sem_reset(&send_sem);
	zassert_ok(
		ls_send_data_ack_async(g_ctx, LS_COORD_ADDR, data, sizeof(data), send_done, NULL));
	k_msleep(10);

	ls_frame_build(&ack, LS_TYPE_ACK, LS_COORD_ADDR, NODE_ADDR, 0);
	ls_frame_set_fcnt(&ack, ++peer_fcnt);
	zassert_ok(ls_frame_encrypt(&ack, session_key));
	zassert_ok(ls_frame_sign(&ack, session_key));
	ls_fake_radio_set_rx(ack.buf, LS_FRAME_SIZE(0), -40, 5);
	ls_fake_radio_trigger_rx();

	zassert_ok(k_sem_take(&send_sem, K_SECONDS(5)), "uplink never ended");
	zassert_ok(send_ret, "uplink not acknowledged: %d", send_ret);
}

ZTEST_SUITE(fuzz_rx, NULL, fuzz_setup, fuzz_before, fuzz_after, NULL);
