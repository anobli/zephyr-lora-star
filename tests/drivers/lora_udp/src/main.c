/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Tests for the lora_udp driver: three radios (radio_a/b/c in app.overlay)
 * share one simulated channel.
 *
 * The channel is a host multicast group, so another run of this suite (e.g.
 * twister building native_sim and native_sim/native/64 in parallel) may be
 * on the same channel. Every test frame therefore starts with a per-run tag
 * drawn from the (randomly seeded) entropy source, and the receive callbacks
 * ignore frames that do not carry it.
 */

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/lora.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/ztest.h>

#define MAX_FRAME   255
#define TAG_LEN     4
#define RX_DEPTH    16
/* Long enough for the driver's 1 ms RX poll loop to pick up any frame. */
#define SETTLE_TIME K_MSEC(50)

static const struct device *const radios[] = {
	DEVICE_DT_GET(DT_NODELABEL(radio_a)),
	DEVICE_DT_GET(DT_NODELABEL(radio_b)),
	DEVICE_DT_GET(DT_NODELABEL(radio_c)),
};

enum {
	A,
	B,
	C,
	NUM_RADIOS
};

BUILD_ASSERT(ARRAY_SIZE(radios) == NUM_RADIOS);

#ifndef CONFIG_TEST_LORA_UDP_EXPECT_INIT_FAIL

struct rx_frame {
	uint16_t len;
	int16_t rssi;
	int8_t snr;
	uint8_t data[MAX_FRAME];
};

struct rx_capture {
	struct k_msgq q;
	char buf[RX_DEPTH * sizeof(struct rx_frame)] __aligned(4);
	atomic_t overflow;
};

static struct rx_capture captures[NUM_RADIOS];
static uint8_t run_tag[TAG_LEN];

static void rx_cb(const struct device *dev, uint8_t *data, uint16_t size, int16_t rssi, int8_t snr,
		  void *user_data)
{
	struct rx_capture *cap = user_data;
	struct rx_frame f = {.len = size, .rssi = rssi, .snr = snr};

	ARG_UNUSED(dev);

	if (size < TAG_LEN || memcmp(data, run_tag, TAG_LEN) != 0) {
		return; /* not from this run */
	}

	memcpy(f.data, data, MIN(size, sizeof(f.data)));
	if (k_msgq_put(&cap->q, &f, K_NO_WAIT) != 0) {
		atomic_set(&cap->overflow, 1);
	}
}

static void listen(int r)
{
	zassert_ok(lora_recv_async(radios[r], rx_cb, &captures[r]));
}

static void stop_listening(int r)
{
	zassert_ok(lora_recv_async(radios[r], NULL, NULL));
}

/* Build a tagged frame of total length len, filled with a pattern from seed. */
static void make_frame(uint8_t *buf, size_t len, uint8_t seed)
{
	memcpy(buf, run_tag, TAG_LEN);
	for (size_t i = TAG_LEN; i < len; i++) {
		buf[i] = (uint8_t)(seed + i * 7);
	}
}

static void send_frame(int r, const uint8_t *buf, size_t len)
{
	zassert_ok(lora_send(radios[r], (uint8_t *)buf, len), "send from radio %d failed", r);
}

static void expect_frame(int r, const uint8_t *buf, size_t len)
{
	struct rx_frame f;

	zassert_ok(k_msgq_get(&captures[r].q, &f, SETTLE_TIME),
		   "radio %d did not receive the frame", r);
	zassert_equal(f.len, len, "radio %d: got %u bytes, expected %zu", r, f.len, len);
	zassert_mem_equal(f.data, buf, len, "radio %d: payload corrupted", r);
	zassert_equal(f.rssi, CONFIG_TEST_LORA_UDP_RSSI, "radio %d: rssi %d", r, f.rssi);
	zassert_equal(f.snr, CONFIG_TEST_LORA_UDP_SNR, "radio %d: snr %d", r, f.snr);
}

static void expect_silence(int r)
{
	struct rx_frame f = {0};

	zassert_equal(k_msgq_get(&captures[r].q, &f, SETTLE_TIME), -EAGAIN,
		      "radio %d received an unexpected %u-byte frame", r, f.len);
}

static void *suite_setup(void)
{
	sys_rand_get(run_tag, sizeof(run_tag));

	for (int r = 0; r < NUM_RADIOS; r++) {
		zassert_true(device_is_ready(radios[r]), "radio %d not ready", r);
		k_msgq_init(&captures[r].q, captures[r].buf, sizeof(struct rx_frame), RX_DEPTH);
	}

	return NULL;
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);

	for (int r = 0; r < NUM_RADIOS; r++) {
		stop_listening(r);
		k_msgq_purge(&captures[r].q);
		atomic_clear(&captures[r].overflow);
	}
	/* Let any frame still in flight from a previous test be dropped. */
	k_sleep(SETTLE_TIME);
}

static void after(void *fixture)
{
	ARG_UNUSED(fixture);

	for (int r = 0; r < NUM_RADIOS; r++) {
		stop_listening(r);
		zassert_false(atomic_get(&captures[r].overflow), "radio %d RX queue overflow", r);
	}
}

ZTEST_SUITE(lora_udp, NULL, suite_setup, before, after, NULL);

/* Any radio can transmit; every other radio hears it once, the sender never. */
ZTEST(lora_udp, test_broadcast_reaches_every_other_radio)
{
	uint8_t frame[16];

	for (int r = 0; r < NUM_RADIOS; r++) {
		listen(r);
	}

	for (int tx = 0; tx < NUM_RADIOS; tx++) {
		make_frame(frame, sizeof(frame), tx);
		send_frame(tx, frame, sizeof(frame));

		for (int r = 0; r < NUM_RADIOS; r++) {
			if (r != tx) {
				expect_frame(r, frame, sizeof(frame));
			}
		}
		for (int r = 0; r < NUM_RADIOS; r++) {
			expect_silence(r);
		}
	}
}

/* Short, typical and maximum-size frames arrive byte-for-byte intact. */
ZTEST(lora_udp, test_payload_integrity)
{
	static const size_t lens[] = {TAG_LEN, TAG_LEN + 1, 128, MAX_FRAME};
	uint8_t frame[MAX_FRAME];

	listen(B);

	ARRAY_FOR_EACH(lens, i) {
		make_frame(frame, lens[i], 0x40 + i);
		send_frame(A, frame, lens[i]);
		expect_frame(B, frame, lens[i]);
	}
}

/* Back-to-back frames are delivered in order, none lost or duplicated. */
ZTEST(lora_udp, test_burst_in_order)
{
	uint8_t frame[RX_DEPTH][8];

	listen(B);

	for (int i = 0; i < RX_DEPTH; i++) {
		make_frame(frame[i], sizeof(frame[i]), i);
		send_frame(A, frame[i], sizeof(frame[i]));
	}
	for (int i = 0; i < RX_DEPTH; i++) {
		expect_frame(B, frame[i], sizeof(frame[i]));
	}
	expect_silence(B);
}

/*
 * A radio that is not listening misses what is sent meanwhile, like a real
 * half-duplex radio: the frame is not delivered later when it starts
 * listening again.
 */
ZTEST(lora_udp, test_frames_missed_while_not_listening)
{
	uint8_t missed[8], heard[8];

	make_frame(missed, sizeof(missed), 1);
	make_frame(heard, sizeof(heard), 2);

	send_frame(A, missed, sizeof(missed));
	k_sleep(SETTLE_TIME);

	listen(B);
	expect_silence(B);

	send_frame(A, heard, sizeof(heard));
	expect_frame(B, heard, sizeof(heard));
}

static uint8_t delayed_frame[12];
static int delayed_sender;

static void delayed_send_handler(struct k_work *work)
{
	ARG_UNUSED(work);
	lora_send(radios[delayed_sender], delayed_frame, sizeof(delayed_frame));
}

static K_WORK_DELAYABLE_DEFINE(delayed_send, delayed_send_handler);

/* Blocking lora_recv() returns a frame sent while it is waiting. */
ZTEST(lora_udp, test_sync_recv)
{
	uint8_t buf[MAX_FRAME];
	int16_t rssi = -1;
	int8_t snr = -1;
	int len;

	make_frame(delayed_frame, sizeof(delayed_frame), 3);
	delayed_sender = A;
	k_work_schedule(&delayed_send, K_MSEC(20));

	len = lora_recv(radios[B], buf, sizeof(buf), K_MSEC(500), &rssi, &snr);

	zassert_equal(len, sizeof(delayed_frame), "lora_recv returned %d", len);
	zassert_mem_equal(buf, delayed_frame, sizeof(delayed_frame));
	zassert_equal(rssi, CONFIG_TEST_LORA_UDP_RSSI, "rssi %d", rssi);
	zassert_equal(snr, CONFIG_TEST_LORA_UDP_SNR, "snr %d", snr);
}

/* Blocking lora_recv() gives up with -EAGAIN after its timeout. */
ZTEST(lora_udp, test_sync_recv_timeout)
{
	uint8_t buf[MAX_FRAME];
	int64_t start = k_uptime_get();
	int ret;

	ret = lora_recv(radios[B], buf, sizeof(buf), K_MSEC(100), NULL, NULL);

	zassert_equal(ret, -EAGAIN, "lora_recv returned %d", ret);
	zassert_true(k_uptime_get() - start >= 100, "returned before the timeout");
}

/* lora_send_async() raises the signal with the send result. */
ZTEST(lora_udp, test_send_async_signals)
{
	struct k_poll_signal sig;
	struct k_poll_event evt =
		K_POLL_EVENT_INITIALIZER(K_POLL_TYPE_SIGNAL, K_POLL_MODE_NOTIFY_ONLY, &sig);
	uint8_t frame[10];
	unsigned int signaled;
	int result;

	k_poll_signal_init(&sig);
	make_frame(frame, sizeof(frame), 4);
	listen(C);

	zassert_ok(lora_send_async(radios[A], frame, sizeof(frame), &sig));
	zassert_ok(k_poll(&evt, 1, K_MSEC(100)));
	k_poll_signal_check(&sig, &signaled, &result);
	zassert_true(signaled);
	zassert_ok(result);

	expect_frame(C, frame, sizeof(frame));
}

/* Modem configuration is accepted (and ignored); airtime is plausible. */
ZTEST(lora_udp, test_config_and_airtime)
{
	struct lora_modem_config cfg = {
		.frequency = 868100000,
		.bandwidth = BW_125_KHZ,
		.datarate = SF_7,
		.coding_rate = CR_4_5,
		.preamble_len = 8,
		.tx_power = 14,
		.tx = true,
	};

	zassert_ok(lora_config(radios[A], &cfg));
	cfg.tx = false;
	zassert_ok(lora_config(radios[A], &cfg));

	zassert_true(lora_airtime(radios[A], 1) > 0);
	zassert_true(lora_airtime(radios[A], MAX_FRAME) > lora_airtime(radios[A], 1));
}

#else /* CONFIG_TEST_LORA_UDP_EXPECT_INIT_FAIL */

ZTEST_SUITE(lora_udp_bad_group, NULL, NULL, NULL, NULL, NULL);

/* A group outside 224.0.0.0/4 is refused: no radio comes up. */
ZTEST(lora_udp_bad_group, test_non_multicast_group_rejected)
{
	for (int r = 0; r < NUM_RADIOS; r++) {
		zassert_false(device_is_ready(radios[r]), "radio %d came up", r);
	}
}

#endif /* CONFIG_TEST_LORA_UDP_EXPECT_INIT_FAIL */
