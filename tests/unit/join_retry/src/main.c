/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * A node with the network key whose join fails keeps joining, one JOIN_REQ
 * at a time, until it has a session: from boot (ls_init() in the setup).
 * The tests run in order, on the same boot.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/ztest.h>
#include <lora_star/lora_star.h>
#include <lora_star/join.h>
#include "crypto.h"
#include "join_internal.h"

#include "ls_fake_radio.h"
#include "ls_test_frames.h"

#define FIRST_MS   (CONFIG_LORA_STAR_JOIN_RETRY_FIRST_S * 1000)
#define MAX_MS     (CONFIG_LORA_STAR_JOIN_RETRY_MAX_S * 1000)
#define SLOW_MS    (CONFIG_LORA_STAR_JOIN_RETRY_SLOW_S * 1000)
/* The longest gap between two JOIN_REQs: a delay (+25%) and a response window. */
#define GAP_MAX_MS (MAX(MAX_MS, SLOW_MS) * 5 / 4 + 1000)

static struct ls_ctx *g_ctx;

/* The JOIN_REQs logged by the fake radio since its reset: count, JoinCnts and times. */
static size_t join_reqs(uint32_t *cnt, int64_t *at, size_t max)
{
	const struct ls_fake_tx_entry *log;
	size_t n = ls_fake_radio_tx_log(&log);
	size_t k = 0;

	for (size_t i = 0; i < n && k < max; i++) {
		if (log[i].type != LS_VT(LS_TYPE_JOIN_REQ)) {
			continue;
		}
		if (cnt != NULL) {
			const struct ls_join_req_payload *rq =
				(const void *)(log[i].data + LS_HDR_SIZE);

			cnt[k] = sys_get_le32(rq->join_cnt);
		}
		if (at != NULL) {
			at[k] = log[i].at_ms;
		}
		k++;
	}
	return k;
}

/* Waits until n JOIN_REQs were logged, at most ms. */
static bool join_reqs_within(size_t n, int ms)
{
	int64_t end = k_uptime_get() + ms;

	while (k_uptime_get() < end) {
		if (join_reqs(NULL, NULL, n) >= n) {
			return true;
		}
		k_msleep(10);
	}
	return join_reqs(NULL, NULL, n) >= n;
}

static void *retry_setup(void)
{
	ls_fake_radio_reset();
	struct ls_status st;

	g_ctx = ls_init(ls_fake_radio_dev());
	zassert_not_null(g_ctx);

	/* The boot join: sent, then unanswered. */
	zassert_true(join_reqs_within(1, 2000), "no join at boot");
	for (int i = 0; i < 300; i++) {
		zassert_ok(ls_get_status(g_ctx, &st));
		if (!st.busy) {
			break;
		}
		k_msleep(10);
	}
	zassert_false(st.busy, "the boot join is not over");
	return NULL;
}

static void retry_before(void *fixture)
{
	ARG_UNUSED(fixture);
	/* The fakes were reset by the radio's test rule: capture again. */
	ls_fake_radio_reset();
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
}

/* The boot join went unanswered: the node joins again, soon. */
ZTEST_EXPECT_FAIL(lora_star_join_retry, test_1_retried);
ZTEST(lora_star_join_retry, test_1_retried)
{
	struct ls_status st;

	zassert_true(join_reqs_within(1, FIRST_MS * 5 / 4 + 3000), "the join was not retried");
	zassert_ok(ls_get_status(g_ctx, &st));
	zassert_false(st.session_active);
}

/* One JOIN_REQ at a time, a new join each (JoinCnt), neither a burst nor a stop. */
ZTEST_EXPECT_FAIL(lora_star_join_retry, test_2_backoff);
ZTEST(lora_star_join_retry, test_2_backoff)
{
	uint32_t cnt[8];
	int64_t at[8];
	size_t n;

	k_msleep(12000);
	n = join_reqs(cnt, at, ARRAY_SIZE(cnt));
	zassert_true(n >= 3, "%u JOIN_REQs in 12 s", n);
	for (size_t i = 1; i < n; i++) {
		int64_t gap = at[i] - at[i - 1];

		zassert_true(cnt[i] > cnt[i - 1], "the same join again: JoinCnt %u", cnt[i]);
		zassert_true(gap >= FIRST_MS * 3 / 4 - 100, "JOIN_REQs %lld ms apart", gap);
		zassert_true(gap <= GAP_MAX_MS, "JOIN_REQs %lld ms apart", gap);
	}
	zassert_true(k_uptime_get() - at[n - 1] <= GAP_MAX_MS, "the retries stopped");
}

/* Joined: no more retries. */
ZTEST_EXPECT_FAIL(lora_star_join_retry, test_3_stops_once_joined);
ZTEST(lora_star_join_retry, test_3_stops_once_joined)
{
	uint8_t network_key[LS_NETWORK_KEY_SIZE];
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint8_t eui[LS_DEV_EUI_SIZE];
	struct ls_status st;
	struct ls_frame frame;
	uint32_t cnt;
	uint16_t netid;

	zassert_true(join_reqs_within(1, GAP_MAX_MS), "no JOIN_REQ to answer");
	(void)join_reqs(&cnt, NULL, 1);
	zassert_ok(hex2bin(CONFIG_LORA_STAR_DEFAULT_NETWORK_KEY_VALUE,
			   strlen(CONFIG_LORA_STAR_DEFAULT_NETWORK_KEY_VALUE), network_key,
			   sizeof(network_key)) == sizeof(network_key)
			   ? 0
			   : -EINVAL);
	zassert_ok(ls_crypto_netid(network_key, &netid));
	ls_get_dev_eui(eui);
	ls_test_join_accept(&frame, network_key, eui, cnt, 0x0042, 1, netid, key);
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(LS_JOIN_ACCEPT_PAYLOAD_SIZE), -40, 5);
	ls_fake_radio_trigger_rx();

	for (int i = 0; i < 100; i++) {
		zassert_ok(ls_get_status(g_ctx, &st));
		if (st.session_active) {
			break;
		}
		k_msleep(10);
	}
	zassert_true(st.session_active, "JOIN_ACCEPT not taken");

	ls_fake_radio_reset();
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	k_msleep(2 * GAP_MAX_MS);
	zassert_equal(join_reqs(NULL, NULL, 1), 0, "joined, but joins again");
}

ZTEST_SUITE(lora_star_join_retry, NULL, retry_setup, retry_before, NULL, NULL);
