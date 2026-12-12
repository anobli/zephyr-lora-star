/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <errno.h>

#include <zephyr/ztest.h>
#include <zephyr/drivers/lora.h>
#include "ls_fake_radio.h"
#include <zephyr/sys/byteorder.h>
#include <zephyr/settings/settings.h>

#include <lora_star/lora_star.h>
#include <lora_star/frame.h>
#include <lora_star/coord.h>
#include <lora_star/join.h>

#include "coord_internal.h"
#include "crypto.h"
#include "event.h"
#include "frame_internal.h"
#include "join_internal.h"
#include "lora_star_internal.h"
#include "storage.h"

/*
 * Coordinator side: exercises ls_join_req_cb() (subsys/lora_star/join.c) by
 * injecting JOIN_REQ frames built the same way a real node would build
 * them, and checking the JOIN_ACCEPT reply plus the resulting
 * node-table/session state.  Node side (dual-role image only): runs
 * ls_join_start() against JOIN_ACCEPT frames built by the test.
 */

/*
 * Shared test vectors
 */

static struct ls_ctx *g_ctx;

static const uint8_t test_network_key[LS_NETWORK_KEY_SIZE] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
};

/*
 * Helpers
 */

/*
 * Encode a complete, MIC-signed JOIN_REQ frame into buf[]. Unlike PAIR_REQ,
 * this is signed directly with the network key — no per-frame derived key,
 * since both sides already share the network key by the time join runs.
 */
static void build_join_req_flags(uint8_t *buf, size_t buf_size,
				 const uint8_t dev_eui[LS_DEV_EUI_SIZE],
				 const uint8_t node_nonce[LS_JOIN_NONCE_SIZE],
				 const uint8_t network_key[LS_NETWORK_KEY_SIZE], uint8_t flags);

static void build_join_req(uint8_t *buf, size_t buf_size, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			   const uint8_t node_nonce[LS_JOIN_NONCE_SIZE],
			   const uint8_t network_key[LS_NETWORK_KEY_SIZE])
{
	build_join_req_flags(buf, buf_size, dev_eui, node_nonce, network_key, 0);
}

static void build_join_req_flags(uint8_t *buf, size_t buf_size,
				 const uint8_t dev_eui[LS_DEV_EUI_SIZE],
				 const uint8_t node_nonce[LS_JOIN_NONCE_SIZE],
				 const uint8_t network_key[LS_NETWORK_KEY_SIZE], uint8_t flags)
{
	struct ls_join_req_payload rq;
	struct ls_frame frame;
	int ret;

	zassert_true(buf_size >= LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE),
		     "output buffer too small");

	memcpy(rq.dev_eui, dev_eui, LS_DEV_EUI_SIZE);
	memcpy(rq.join_cnt, node_nonce, LS_JOIN_NONCE_SIZE);

	ls_frame_init(&frame);
	ls_frame_set_type(&frame, LS_TYPE_JOIN_REQ);
	ls_frame_set_src(&frame, LS_BCAST_ADDR);
	ls_frame_set_dst(&frame, LS_BCAST_ADDR);
	ls_frame_set_fcnt(&frame, 0);
	ls_frame_set_flags(&frame, flags);
	ls_frame_set_payload(&frame, (const uint8_t *)&rq, LS_JOIN_REQ_PAYLOAD_SIZE);

	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	ret = ls_frame_sign(&frame, network_key);
	zassert_equal(ret, 0, "ls_frame_sign failed: %d", ret);

	memcpy(buf, frame.buf, LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE));
}

/*
 * Derive the same session key a real node would from the coordinator's
 * JOIN_ACCEPT reply, mirroring ls_join_hkdf_session_key() in join.c.
 * Kept independent of that internal function so the test doesn't just
 * trivially agree with itself.
 */
static void derive_session_key(const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			       const uint8_t node_nonce[LS_JOIN_NONCE_SIZE],
			       const uint8_t coord_nonce[LS_JOIN_NONCE_SIZE],
			       uint8_t key[LS_NETWORK_KEY_SIZE])
{
	uint8_t salt[LS_DEV_EUI_SIZE + LS_JOIN_NONCE_SIZE + LS_JOIN_NONCE_SIZE];
	const uint8_t info[] = "lora_star_session_v2";
	int ret;

	memcpy(salt, dev_eui, LS_DEV_EUI_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE, node_nonce, LS_JOIN_NONCE_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE + LS_JOIN_NONCE_SIZE, coord_nonce, LS_JOIN_NONCE_SIZE);

	ret = ls_crypto_hkdf(test_network_key, LS_NETWORK_KEY_SIZE, salt, sizeof(salt), info,
			     sizeof(info) - 1, key);
	zassert_equal(ret, 0, "ls_crypto_hkdf failed: %d", ret);
}

/*
 * Suite 1: Wire format / struct layout
 */

ZTEST(lora_star_join_format, test_join_req_payload_size)
{
	zassert_equal(sizeof(struct ls_join_req_payload), LS_JOIN_REQ_PAYLOAD_SIZE,
		      "struct size %zu != macro %d", sizeof(struct ls_join_req_payload),
		      LS_JOIN_REQ_PAYLOAD_SIZE);
}

ZTEST(lora_star_join_format, test_join_accept_payload_size)
{
	zassert_equal(sizeof(struct ls_join_accept_payload), LS_JOIN_ACCEPT_PAYLOAD_SIZE,
		      "struct size %zu != macro %d", sizeof(struct ls_join_accept_payload),
		      LS_JOIN_ACCEPT_PAYLOAD_SIZE);
}

ZTEST(lora_star_join_format, test_join_req_payload_field_offsets)
{
	zassert_equal(offsetof(struct ls_join_req_payload, dev_eui), 0);
	zassert_equal(offsetof(struct ls_join_req_payload, join_cnt), LS_DEV_EUI_SIZE);
}

ZTEST(lora_star_join_format, test_join_accept_payload_field_offsets)
{
	zassert_equal(offsetof(struct ls_join_accept_payload, coord_nonce), 0);
	zassert_equal(offsetof(struct ls_join_accept_payload, boot_cnt),
		      LS_JOIN_NONCE_SIZE + sizeof(uint16_t));
	zassert_equal(offsetof(struct ls_join_accept_payload, short_addr), LS_JOIN_NONCE_SIZE);
}

ZTEST_SUITE(lora_star_join_format, NULL, NULL, NULL, NULL, NULL);

/*
 * Suite 2: Coordinator join integration
 */

static void *join_suite_setup(void)
{
	int ret;

	/* ls_init() and ls_init_coord() only once per image. */
	if (g_ctx) {
		return NULL;
	}

	/* Hooks first: the stack may arm RX right away. */
	ls_fake_radio_reset();
	g_ctx = ls_init(ls_fake_radio_dev());
	zassert_not_null(g_ctx, "ls_init failed");

	ret = ls_init_coord(g_ctx);
	zassert_equal(ret, 0, "ls_init_coord failed: %d", ret);

	/* Fixed key so the test can sign JOIN_REQ frames itself. */
	ls_set_network_key(g_ctx, test_network_key);

	return NULL;
}

static void join_before(void *fixture)
{
	ARG_UNUSED(fixture);

	ls_fake_radio_reset();
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
}

#ifdef CONFIG_LORA_STAR_NODE
/* A dual role build has the node's join: the coordinator never runs it. */
ZTEST(lora_star_join_coord, test_coordinator_does_not_join)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xC0};

	zassert_true(ls_is_coordinator(g_ctx));
	zassert_equal(ls_join_start(g_ctx, eui, NULL, NULL), -ENOTSUP);
}
#endif

ZTEST(lora_star_join_coord, test_join_bad_mic_rejected)
{
	uint8_t nonce[LS_JOIN_NONCE_SIZE] = {0x11, 0x22, 0x33, 0x44};
	uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)] = {0};
	uint32_t sent_len;

	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, nonce, test_network_key);
	rq_buf[sizeof(rq_buf) - 1] ^= 0xFF; /* corrupt the MIC */

	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);

	zassert_is_null(ls_fake_radio_get_tx(&sent_len),
			"JOIN_REQ with a corrupted MIC must not get a reply");
	zassert_is_null(ls_coord_find_node_by_eui(dev_eui),
			"a rejected JOIN_REQ must not register a node");
}

ZTEST(lora_star_join_coord, test_join_new_device_registers)
{
	uint8_t nonce[LS_JOIN_NONCE_SIZE] = {0xAA, 0xBB, 0xCC, 0xDD};
	uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)] = {0};
	const uint8_t *sent;
	uint32_t sent_len;
	struct ls_frame accept_frame;
	uint8_t *payload;
	size_t payload_len;
	const struct ls_join_accept_payload *ra;
	uint8_t session_key[LS_NETWORK_KEY_SIZE];
	uint16_t short_addr;
	struct coord_node *node;
	int ret;

	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, nonce, test_network_key);

	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);

	sent = ls_fake_radio_get_tx(&sent_len);
	zassert_not_null(sent, "coordinator must reply to a valid JOIN_REQ");
	zassert_equal(sent_len, LS_FRAME_SIZE(LS_JOIN_ACCEPT_PAYLOAD_SIZE),
		      "unexpected JOIN_ACCEPT frame size: %u", sent_len);
	zassert_equal(sent[0], LS_VT(LS_TYPE_JOIN_ACCEPT),
		      "expected a JOIN_ACCEPT frame, got type 0x%02x", sent[0]);

	node = ls_coord_find_node_by_eui(dev_eui);
	zassert_not_null(node, "a new DevEUI must be registered in the node table");
	zassert_true(node->session.active, "node must have an active session after join");

	/* Verify the reply is authentic by deriving the session key ourselves. */
	ls_frame_init(&accept_frame);
	memcpy(accept_frame.buf, sent, sent_len);
	accept_frame.payload_len = LS_JOIN_ACCEPT_PAYLOAD_SIZE;

	ls_frame_get_payload(&accept_frame, &payload, &payload_len);
	zassert_equal(payload_len, LS_JOIN_ACCEPT_PAYLOAD_SIZE);
	ra = (const struct ls_join_accept_payload *)payload;

	short_addr = sys_get_le16(ra->short_addr);
	zassert_equal(short_addr, node->short_addr,
		      "JOIN_ACCEPT short_addr must match the node table entry");

	derive_session_key(dev_eui, nonce, ra->coord_nonce, session_key);
	ret = ls_frame_check_signature(&accept_frame, session_key);
	zassert_equal(ret, 0, "JOIN_ACCEPT MIC must verify against the derived session key");
	zassert_mem_equal(session_key, node->session.key, LS_NETWORK_KEY_SIZE,
			  "derived session key must match what the coordinator installed");
}

ZTEST(lora_star_join_coord, test_join_known_device_reuses_addr)
{
	uint8_t nonce1[LS_JOIN_NONCE_SIZE] = {0x01, 0x01, 0x01, 0x01};
	uint8_t nonce2[LS_JOIN_NONCE_SIZE] = {0x02, 0x02, 0x02, 0x02};
	uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)] = {0};
	struct coord_node *node;
	uint16_t addr_after_first;
	uint8_t session_key_after_first[LS_NETWORK_KEY_SIZE];
	uint32_t sent_len;

	/* First join: registers the node and installs an initial session. */
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, nonce1, test_network_key);
	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);
	zassert_not_null(ls_fake_radio_get_tx(&sent_len), "first join must be accepted");

	node = ls_coord_find_node_by_eui(dev_eui);
	zassert_not_null(node);
	addr_after_first = node->short_addr;
	memcpy(session_key_after_first, node->session.key, LS_NETWORK_KEY_SIZE);

	/*
	 * Second join, same DevEUI, higher JoinCnt: same address, a new
	 * session key, pending until the node uses it.
	 */
	ls_fake_radio_reset();
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, nonce2, test_network_key);
	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);
	zassert_not_null(ls_fake_radio_get_tx(&sent_len), "second join must be accepted");

	node = ls_coord_find_node_by_eui(dev_eui);
	zassert_not_null(node);
	zassert_equal(node->short_addr, addr_after_first,
		      "re-joining the same DevEUI must keep its existing address");
	zassert_mem_equal(node->session.key, session_key_after_first, LS_NETWORK_KEY_SIZE,
			  "the session the node uses must stay until it uses the new one");
	zassert_true(node->pending.active);
	zassert_true(memcmp(node->pending.key, session_key_after_first, LS_NETWORK_KEY_SIZE) != 0,
		     "each join must derive a fresh session key, even for the same node");
}

static struct ls_notify g_notify;
static uint8_t g_notify_eui[LS_DEV_EUI_SIZE];
static int g_notify_count;

static void test_notify_cb(struct ls_ctx *ctx, const struct ls_notify *notify, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);

	g_notify = *notify;
	if (notify->dev_eui) {
		memcpy(g_notify_eui, notify->dev_eui, LS_DEV_EUI_SIZE);
	}
	g_notify_count++;
}

ZTEST(lora_star_join_coord, test_join_notifies_node_join)
{
	static struct ls_notify_listener listener = {.cb = test_notify_cb};
	uint8_t nonce[LS_JOIN_NONCE_SIZE] = {0x5A, 0x5A, 0x5A, 0x5A};
	uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)] = {0};
	struct coord_node *node;

	g_notify_count = 0;
	ls_notify_register(g_ctx, &listener);

	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, nonce, test_network_key);
	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);

	ls_notify_unregister(g_ctx, &listener);

	node = ls_coord_find_node_by_eui(dev_eui);
	zassert_not_null(node);
	zassert_equal(g_notify_count, 1, "expected one notification, got %d", g_notify_count);
	zassert_equal(g_notify.type, LS_NOTIFY_NODE_JOIN);
	zassert_equal(g_notify.result, 0);
	zassert_equal(g_notify.addr, node->short_addr);
	zassert_mem_equal(g_notify_eui, dev_eui, LS_DEV_EUI_SIZE);

	/* Unregistered: the next join is not reported. */
	ls_fake_radio_reset();
	nonce[0]++;
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, nonce, test_network_key);
	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);
	zassert_equal(g_notify_count, 1, "unregistered listener must not be called");
}

/*
 * A node joins with nonce (JOIN_REQ given in rq_buf): returns the address
 * the coordinator assigned; key receives the session key.
 */
static uint16_t coord_join(const uint8_t *rq_buf, size_t rq_len,
			   const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			   const uint8_t nonce[LS_JOIN_NONCE_SIZE],
			   uint8_t key[LS_NETWORK_KEY_SIZE])
{
	const struct ls_join_accept_payload *ra;
	const uint8_t *sent;
	uint32_t len;

	ls_fake_radio_reset();
	ls_fake_radio_set_rx(rq_buf, rq_len, -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);
	sent = ls_fake_radio_get_tx(&len);
	zassert_not_null(sent, "no JOIN_ACCEPT");
	zassert_equal(sent[0], LS_VT(LS_TYPE_JOIN_ACCEPT));
	ra = (const struct ls_join_accept_payload *)(sent + LS_HDR_SIZE);
	derive_session_key(dev_eui, nonce, ra->coord_nonce, key);
	return sys_get_le16(ra->short_addr);
}

/* The node's uplink, with ACK_REQ, signed with key; returns its MIC. */
static uint32_t coord_inject_uplink(uint16_t src, uint32_t fcnt,
				    const uint8_t key[LS_NETWORK_KEY_SIZE])
{
	static const uint8_t data[] = {0x7E};
	struct ls_frame frame;

	ls_frame_build(&frame, LS_TYPE_DATA, src, LS_COORD_ADDR, LS_FLAG_ACK_REQ);
	ls_frame_set_fcnt(&frame, fcnt);
	zassert_ok(ls_frame_set_payload(&frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(&frame, key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, key));
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(data)), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(50);
	return sys_get_le32(frame.buf + LS_FRAME_SIZE(sizeof(data)) - LS_MIC_SIZE);
}

static int remove_node_fn(struct ls_ctx *ctx, void *arg)
{
	return ls_coord_remove_node(ctx, (uint16_t)POINTER_TO_UINT(arg));
}

static atomic_t g_uplinks;

static int count_uplink_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	atomic_inc(&g_uplinks);
	return 0;
}

/*
 * R2: a JOIN_REQ heard again (replayed, or a copy) must not end the
 * session the node uses: until the node uses a new session, its uplinks
 * with the current one are still accepted.
 */
ZTEST(lora_star_join_coord, test_replayed_join_req_keeps_session)
{
	const uint8_t nonce[LS_JOIN_NONCE_SIZE] = {0x3C, 0x3C, 0x3C, 0x01};
	const uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0, 0, 0, 0, 0, 0, 0x05};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)];
	uint8_t key[LS_NETWORK_KEY_SIZE];
	struct ls_frame_handler *hdl;
	uint16_t addr;

	hdl = ls_register_data_cb(g_ctx, LS_COORD_ADDR, count_uplink_cb, NULL);
	zassert_not_null(hdl);
	atomic_clear(&g_uplinks);

	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, nonce, test_network_key);
	addr = coord_join(rq_buf, sizeof(rq_buf), dev_eui, nonce, key);
	(void)coord_inject_uplink(addr, 1, key);
	zassert_equal(atomic_get(&g_uplinks), 1, "the session does not work");

	/* The same JOIN_REQ again: the node never sent it (a replay). */
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);

	(void)coord_inject_uplink(addr, 2, key);
	ls_unregister_frame_cb(g_ctx, hdl);
	zassert_equal(atomic_get(&g_uplinks), 2, "a replayed JOIN_REQ ended the node's session");
}

/*
 * R2: a known node's uplink fails its MIC (it lost its session, or the
 * coordinator has another one): it is told, with the MIC of that frame,
 * so that it joins again.
 */
ZTEST(lora_star_join_coord, test_mic_failure_gets_session_unknown)
{
	const uint8_t nonce[LS_JOIN_NONCE_SIZE] = {0x3C, 0x3C, 0x3C, 0x02};
	const uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0, 0, 0, 0, 0, 0, 0x06};
	const uint8_t other_key[LS_NETWORK_KEY_SIZE] = {0x0B, 0x50, 0x1E, 0x7E};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)];
	uint8_t key[LS_NETWORK_KEY_SIZE];
	struct ls_frame notice;
	const uint8_t *sent;
	uint8_t *payload;
	size_t plen;
	uint32_t len, mic;
	uint16_t addr;

	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, nonce, test_network_key);
	addr = coord_join(rq_buf, sizeof(rq_buf), dev_eui, nonce, key);

	mic = coord_inject_uplink(addr, 1, other_key);
	sent = ls_fake_radio_get_tx(&len);
	zassert_not_null(sent, "no SESSION_UNKNOWN for a MIC failure");
	ls_frame_init(&notice);
	memcpy(notice.buf, sent, len);
	notice.payload_len = len - LS_OVERHEAD_SIZE;
	zassert_equal(ls_frame_get_type(&notice), LS_TYPE_SESSION_UNKNOWN);
	zassert_equal(ls_frame_get_dst(&notice), addr);
	zassert_ok(ls_frame_check_signature(&notice, test_network_key));
	ls_frame_get_payload(&notice, &payload, &plen);
	zassert_equal(plen, LS_MIC_SIZE, "the notice must echo the frame's MIC");
	zassert_equal(sys_get_le32(payload), mic, "the notice names another frame");
}

/* A JoinCnt as JOIN_REQ bytes (little-endian). */
static void join_cnt_bytes(uint32_t cnt, uint8_t out[LS_JOIN_NONCE_SIZE])
{
	sys_put_le32(cnt, out);
}

/*
 * A node joins again while its session works: the new session is pending
 * until the node uses it; then it replaces the old one.
 */
ZTEST(lora_star_join_coord, test_pending_session_promoted_on_use)
{
	const uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0, 0, 0, 0, 0, 0, 0x07};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)];
	uint8_t cnt[LS_JOIN_NONCE_SIZE];
	uint8_t key1[LS_NETWORK_KEY_SIZE], key2[LS_NETWORK_KEY_SIZE];
	struct ls_frame_handler *hdl;
	uint16_t addr;

	hdl = ls_register_data_cb(g_ctx, LS_COORD_ADDR, count_uplink_cb, NULL);
	zassert_not_null(hdl);
	atomic_clear(&g_uplinks);

	join_cnt_bytes(1, cnt);
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, cnt, test_network_key);
	addr = coord_join(rq_buf, sizeof(rq_buf), dev_eui, cnt, key1);
	join_cnt_bytes(2, cnt);
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, cnt, test_network_key);
	zassert_equal(coord_join(rq_buf, sizeof(rq_buf), dev_eui, cnt, key2), addr);

	(void)coord_inject_uplink(addr, 1, key1); /* old: still works */
	(void)coord_inject_uplink(addr, 1, key2); /* new: promoted */
	(void)coord_inject_uplink(addr, 2, key1); /* old: gone */
	(void)coord_inject_uplink(addr, 2, key2);
	ls_unregister_frame_cb(g_ctx, hdl);
	zassert_equal(atomic_get(&g_uplinks), 3, "got %ld", atomic_get(&g_uplinks));
	zassert_false(ls_coord_find_node(addr)->pending.active);
}

/*
 * The same JoinCnt again (the node retries: its JOIN_ACCEPT was lost) gets
 * the same JOIN_ACCEPT; a lower one (a replay) gets nothing.
 */
ZTEST(lora_star_join_coord, test_join_cnt_retry_and_replay)
{
	const uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0, 0, 0, 0, 0, 0, 0x08};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)];
	uint8_t first[LS_FRAME_SIZE(LS_JOIN_ACCEPT_PAYLOAD_SIZE)];
	uint8_t cnt[LS_JOIN_NONCE_SIZE];
	uint8_t key[LS_NETWORK_KEY_SIZE];
	const uint8_t *sent;
	uint32_t len;

	join_cnt_bytes(5, cnt);
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, cnt, test_network_key);
	(void)coord_join(rq_buf, sizeof(rq_buf), dev_eui, cnt, key);
	sent = ls_fake_radio_get_tx(&len);
	zassert_equal(len, sizeof(first));
	memcpy(first, sent, len);

	/* The retry: the same JOIN_ACCEPT, with the same nonce. */
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);
	sent = ls_fake_radio_get_tx(&len);
	zassert_not_null(sent, "retry not answered");
	zassert_mem_equal(sent + LS_HDR_SIZE, first + LS_HDR_SIZE, LS_JOIN_ACCEPT_PAYLOAD_SIZE,
			  "another JOIN_ACCEPT for the same join");

	/* An older one. */
	join_cnt_bytes(4, cnt);
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, cnt, test_network_key);
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "replayed JOIN_REQ answered");
}

/*
 * A node removed from the table: its old JOIN_REQs, replayed, do not add
 * it back (tombstone); a new join does.
 */
ZTEST(lora_star_join_coord, test_removed_node_tombstone)
{
	const uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0, 0, 0, 0, 0, 0, 0x09};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)];
	uint8_t cnt[LS_JOIN_NONCE_SIZE];
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	join_cnt_bytes(9, cnt);
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, cnt, test_network_key);
	addr = coord_join(rq_buf, sizeof(rq_buf), dev_eui, cnt, key);
	zassert_ok(ls_call_sync(g_ctx, remove_node_fn, UINT_TO_POINTER(addr)));

	ls_fake_radio_reset();
	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "replay of a removed node answered");
	zassert_is_null(ls_coord_find_node_by_eui(dev_eui), "removed node added back");

	/* Added back by hand: the replay is still refused. */
	zassert_true(ls_coord_add_node_auto(g_ctx, dev_eui, NULL) > 0);
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(rq_buf, sizeof(rq_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);
	zassert_is_null(ls_fake_radio_get_tx(NULL), "replay accepted once added back");

	join_cnt_bytes(10, cnt);
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, cnt, test_network_key);
	(void)coord_join(rq_buf, sizeof(rq_buf), dev_eui, cnt, key);
	zassert_not_null(ls_coord_find_node_by_eui(dev_eui));
}

/* The JOIN_ACCEPT carries the BootCnt of this boot, saved at boot (above 0). */
ZTEST(lora_star_join_coord, test_join_accept_carries_boot_cnt)
{
	const uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0, 0, 0, 0, 0, 0, 0x0A};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)];
	uint8_t cnt[LS_JOIN_NONCE_SIZE];
	uint8_t key[LS_NETWORK_KEY_SIZE];
	const struct ls_join_accept_payload *ra;
	uint32_t saved;

	join_cnt_bytes(1, cnt);
	build_join_req(rq_buf, sizeof(rq_buf), dev_eui, cnt, test_network_key);
	(void)coord_join(rq_buf, sizeof(rq_buf), dev_eui, cnt, key);
	ra = (const struct ls_join_accept_payload *)(ls_fake_radio_get_tx(NULL) + LS_HDR_SIZE);

	zassert_ok(ls_storage_coord_load_boot_cnt(&saved));
	zassert_true(saved > 0);
	zassert_equal(sys_get_le32(ra->boot_cnt), saved);
}

/*
 * A node always listening (RX_ALWAYS in its JOIN_REQ) is sent its downlink
 * at once, in a DATA frame, not on the ACK of its next uplink.
 */
ZTEST(lora_star_join_coord, test_coord_rx_always_gets_downlink_at_once)
{
	const uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0, 0, 0, 0, 0, 0, 0x0B};
	static const uint8_t dl[] = {0xD0, 0x0D};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)];
	uint8_t cnt[LS_JOIN_NONCE_SIZE];
	uint8_t key[LS_NETWORK_KEY_SIZE];
	const uint8_t *sent = NULL;
	struct ls_frame frame;
	uint16_t addr;

	join_cnt_bytes(1, cnt);
	build_join_req_flags(rq_buf, sizeof(rq_buf), dev_eui, cnt, test_network_key,
			     LS_FLAG_RX_ALWAYS);
	addr = coord_join(rq_buf, sizeof(rq_buf), dev_eui, cnt, key);

	ls_fake_radio_reset();
	zassert_ok(ls_coord_send(g_ctx, addr, dl, sizeof(dl), NULL, NULL));
	for (int i = 0; i < 100 && sent == NULL; i++) {
		k_msleep(1);
		sent = ls_fake_radio_get_tx(NULL);
	}
	zassert_not_null(sent, "downlink waits for an uplink");
	ls_frame_init(&frame);
	memcpy(frame.buf, sent, LS_HDR_SIZE);
	zassert_equal(ls_frame_get_type(&frame), LS_TYPE_DATA);
	zassert_equal(ls_frame_get_dst(&frame), addr);
	(void)ls_call_sync(g_ctx, remove_node_fn, UINT_TO_POINTER(addr));
}

static atomic_t g_dl_calls;
static int g_dl_ret;

static void dl_done(int ret, void *user_data)
{
	ARG_UNUSED(user_data);
	g_dl_ret = ret;
	atomic_inc(&g_dl_calls);
}

/*
 * An RX_ALWAYS node that never acknowledges its direct downlink (out of
 * range): tried again, then -ETIMEDOUT after the last attempt, with no
 * uplink from the node.
 */
ZTEST(lora_star_join_coord, test_coord_rx_always_downlink_times_out)
{
	const uint8_t dev_eui[LS_DEV_EUI_SIZE] = {0xB0, 0, 0, 0, 0, 0, 0, 0x0C};
	static const uint8_t dl[] = {0xD1};
	uint8_t rq_buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)];
	uint8_t cnt[LS_JOIN_NONCE_SIZE];
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	join_cnt_bytes(1, cnt);
	build_join_req_flags(rq_buf, sizeof(rq_buf), dev_eui, cnt, test_network_key,
			     LS_FLAG_RX_ALWAYS);
	addr = coord_join(rq_buf, sizeof(rq_buf), dev_eui, cnt, key);

	atomic_clear(&g_dl_calls);
	zassert_ok(ls_coord_send(g_ctx, addr, dl, sizeof(dl), dl_done, NULL));
	for (int i = 0; i < 600 && atomic_get(&g_dl_calls) == 0; i++) {
		k_msleep(100);
	}
	zassert_equal(atomic_get(&g_dl_calls), 1);
	zassert_equal(g_dl_ret, -ETIMEDOUT);
	(void)ls_call_sync(g_ctx, remove_node_fn, UINT_TO_POINTER(addr));
}

ZTEST_SUITE(lora_star_join_coord, NULL, join_suite_setup, join_before, NULL, NULL);

/*
 * Suite 3: Node join (dual-role image)
 */

#ifdef CONFIG_LORA_STAR_NODE

static const uint8_t node_eui[LS_DEV_EUI_SIZE] = {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};

static int g_join_result;
static atomic_t g_join_calls;

static void join_done(struct ls_ctx *ctx, int result, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);
	g_join_result = result;
	atomic_inc(&g_join_calls);
}

static int failing_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	return -1;
}

static struct ls_frame_handler *g_fillers[CONFIG_LORA_STAR_MAX_FRAME_CBS];

static void node_join_before(void *fixture)
{
	ARG_UNUSED(fixture);

	g_ctx->role = LS_ROLE_NODE;
	g_ctx->always_on_rx = false;
	ls_set_own_addr(g_ctx, LS_ADDR_UNASSIGNED);
	memset(&g_ctx->_session, 0, sizeof(g_ctx->_session));
	ls_set_network_key(g_ctx, test_network_key);
	ls_fake_radio_reset();
	g_join_result = 1;
	atomic_clear(&g_join_calls);
}

static void node_join_after(void *fixture)
{
	ARG_UNUSED(fixture);
	struct ls_status st;

	/* A join a test started: let it end. */
	for (int i = 0; i < 300; i++) {
		zassert_ok(ls_get_status(g_ctx, &st));
		if (!st.busy) {
			break;
		}
		k_msleep(100);
	}

	ARRAY_FOR_EACH(g_fillers, i) {
		ls_unregister_frame_cb(g_ctx, g_fillers[i]);
		g_fillers[i] = NULL;
	}
	g_ctx->role = LS_ROLE_COORDINATOR;
	ls_set_own_addr(g_ctx, LS_COORD_ADDR);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
}

/* The node nonce of the JOIN_REQ just sent. */
static void sent_join_nonce(uint8_t nonce[LS_JOIN_NONCE_SIZE])
{
	const struct ls_join_req_payload *rq;
	const uint8_t *sent;
	uint32_t len;

	sent = ls_fake_radio_get_tx(&len);
	zassert_not_null(sent, "JOIN_REQ not sent");
	zassert_equal(len, LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE));
	zassert_equal(sent[0], LS_VT(LS_TYPE_JOIN_REQ));
	rq = (const struct ls_join_req_payload *)(sent + LS_HDR_SIZE);
	zassert_mem_equal(rq->dev_eui, node_eui, LS_DEV_EUI_SIZE);
	memcpy(nonce, rq->join_cnt, LS_JOIN_NONCE_SIZE);
}

/* BootCnt the JOIN_ACCEPTs the tests deliver carry. */
static uint32_t g_coord_boot_cnt = 1;

/* Deliver a JOIN_ACCEPT assigning addr, signed with key. */
static void inject_join_accept(const uint8_t coord_nonce[LS_JOIN_NONCE_SIZE], uint16_t addr,
			       const uint8_t key[LS_NETWORK_KEY_SIZE])
{
	struct ls_join_accept_payload ra;
	struct ls_frame frame;

	memcpy(ra.coord_nonce, coord_nonce, LS_JOIN_NONCE_SIZE);
	sys_put_le16(addr, ra.short_addr);
	sys_put_le32(g_coord_boot_cnt, ra.boot_cnt);
	ls_frame_build(&frame, LS_TYPE_JOIN_ACCEPT, LS_COORD_ADDR, LS_BCAST_ADDR, 0);
	ls_frame_set_fcnt(&frame, 1);
	zassert_ok(ls_frame_set_payload(&frame, (const uint8_t *)&ra, sizeof(ra)));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, key));
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(ra)), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(10);
}

ZTEST(lora_star_join_node, test_node_join)
{
	static const uint8_t coord_nonce[LS_JOIN_NONCE_SIZE] = {0xA1, 0xA2, 0xA3, 0xA4};
	static const uint8_t wrong_key[LS_NETWORK_KEY_SIZE] = {0xEE};
	uint8_t node_nonce[LS_JOIN_NONCE_SIZE];
	uint8_t session_key[LS_NETWORK_KEY_SIZE];

	zassert_ok(ls_join_start(g_ctx, node_eui, join_done, NULL));
	zassert_equal(ls_join_start(g_ctx, node_eui, join_done, NULL), -EBUSY);
	k_msleep(10);
	sent_join_nonce(node_nonce);

	/* Not signed with the session key: not for us, keep waiting. */
	inject_join_accept(coord_nonce, 0x0042, wrong_key);
	zassert_equal(atomic_get(&g_join_calls), 0, "a forged JOIN_ACCEPT ended the join");
	zassert_false(ls_is_session_active(g_ctx));

	derive_session_key(node_eui, node_nonce, coord_nonce, session_key);
	inject_join_accept(coord_nonce, 0x0042, session_key);

	zassert_equal(atomic_get(&g_join_calls), 1);
	zassert_equal(g_join_result, 0);
	zassert_true(ls_is_session_active(g_ctx));
	zassert_equal(g_ctx->own_addr, 0x0042);
	zassert_mem_equal(g_ctx->_session.key, session_key, LS_NETWORK_KEY_SIZE);
	zassert_equal(g_ctx->fcnt, 0);
}

/*
 * The JOIN_ACCEPT is checked by the join request itself: it takes no frame
 * handler slot, and handlers failing on JOIN_ACCEPT frames do not stop it.
 */
ZTEST(lora_star_join_node, test_node_join_with_handlers_full)
{
	static const struct ls_frame_filter filter = {
		.type = LS_TYPE_JOIN_ACCEPT,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	static const uint8_t coord_nonce[LS_JOIN_NONCE_SIZE] = {0xB1, 0xB2, 0xB3, 0xB4};
	uint8_t node_nonce[LS_JOIN_NONCE_SIZE];
	uint8_t session_key[LS_NETWORK_KEY_SIZE];

	ARRAY_FOR_EACH(g_fillers, i) {
		g_fillers[i] = ls_register_frame_cb(g_ctx, &filter, failing_cb, NULL);
	}
	zassert_is_null(ls_register_frame_cb(g_ctx, &filter, failing_cb, NULL),
			"the registry must be full");

	zassert_ok(ls_join_start(g_ctx, node_eui, join_done, NULL));
	k_msleep(10);
	sent_join_nonce(node_nonce);

	derive_session_key(node_eui, node_nonce, coord_nonce, session_key);
	inject_join_accept(coord_nonce, 0x0043, session_key);

	zassert_equal(atomic_get(&g_join_calls), 1);
	zassert_equal(g_join_result, 0);
	zassert_equal(g_ctx->own_addr, 0x0043);
}

/* Join as node addr; returns with the session established. */
static void node_session(uint16_t addr)
{
	static const uint8_t coord_nonce[LS_JOIN_NONCE_SIZE] = {0xC1, 0xC2, 0xC3, 0xC4};
	uint8_t node_nonce[LS_JOIN_NONCE_SIZE];
	uint8_t session_key[LS_NETWORK_KEY_SIZE];

	zassert_ok(ls_join_start(g_ctx, node_eui, join_done, NULL));
	k_msleep(10);
	sent_join_nonce(node_nonce);
	derive_session_key(node_eui, node_nonce, coord_nonce, session_key);
	inject_join_accept(coord_nonce, addr, session_key);
	zassert_equal(atomic_get(&g_join_calls), 1);
	zassert_equal(g_join_result, 0);
	atomic_clear(&g_join_calls);
	ls_fake_radio_reset();
}

/* True if the node sent a JOIN_REQ since the fake radio was reset. */
static bool join_req_sent(void)
{
	const uint8_t *sent = ls_fake_radio_get_tx(NULL);

	return sent != NULL && sent[0] == LS_VT(LS_TYPE_JOIN_REQ);
}

/*
 * R2: a SESSION_UNKNOWN that does not name one of the node's frames (its
 * MIC) is not about this session (late, replayed): the node keeps it, and
 * does not join again.
 */
ZTEST(lora_star_join_node, test_node_ignores_unrelated_session_unknown)
{
	static const uint8_t up[] = {0x01};
	uint8_t trig_mic[LS_MIC_SIZE] = {0xDE, 0xAD, 0xBE, 0xEF};
	struct ls_frame notice;

	node_session(0x0044);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	zassert_ok(ls_send_data(g_ctx, LS_COORD_ADDR, up, sizeof(up)));
	ls_fake_radio_reset();

	ls_frame_build(&notice, LS_TYPE_SESSION_UNKNOWN, LS_COORD_ADDR, 0x0044, 0);
	zassert_ok(ls_frame_set_payload(&notice, trig_mic, sizeof(trig_mic)));
	ls_frame_set_netid(&notice, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&notice, test_network_key));
	ls_fake_radio_set_rx(notice.buf, LS_FRAME_SIZE(sizeof(trig_mic)), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(50);

	zassert_false(join_req_sent(), "joined again for a notice about another frame");
	zassert_true(ls_is_session_active(g_ctx));
}

/* A SESSION_UNKNOWN naming the node's last uplink: it joins again. */
ZTEST(lora_star_join_node, test_node_rejoins_on_its_session_unknown)
{
	static const uint8_t up[] = {0x03};
	uint8_t trig_mic[LS_MIC_SIZE];
	struct ls_frame notice;
	const uint8_t *sent;
	uint32_t len;

	node_session(0x0046);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	zassert_ok(ls_send_data(g_ctx, LS_COORD_ADDR, up, sizeof(up)));
	sent = ls_fake_radio_get_tx(&len);
	zassert_not_null(sent);
	memcpy(trig_mic, sent + len - LS_MIC_SIZE, LS_MIC_SIZE);
	ls_fake_radio_reset();

	ls_frame_build(&notice, LS_TYPE_SESSION_UNKNOWN, LS_COORD_ADDR, 0x0046, 0);
	zassert_ok(ls_frame_set_payload(&notice, trig_mic, sizeof(trig_mic)));
	ls_frame_set_netid(&notice, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&notice, test_network_key));
	ls_fake_radio_set_rx(notice.buf, LS_FRAME_SIZE(sizeof(trig_mic)), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(50);

	zassert_true(join_req_sent(), "no join for a notice about its own frame");
}

/*
 * R2: the coordinator lost the session without telling (e.g. the notice
 * was lost): after 3 uplinks in a row get no ACK, the node joins again.
 */
ZTEST(lora_star_join_node, test_node_rejoins_after_timeouts)
{
	static const uint8_t up[] = {0x02};

	node_session(0x0045);
	for (int i = 0; i < 3; i++) {
		zassert_equal(ls_send_data_ack(g_ctx, LS_COORD_ADDR, up, sizeof(up)), -ETIMEDOUT);
	}
	ls_fake_radio_reset();
	k_msleep(100);
	zassert_true(join_req_sent(), "no join after 3 uplinks without ACK");

	/* That join fails too; 3 more timeouts soon after: no join (rate limit). */
	for (int i = 0; i < 600; i++) {
		struct ls_status st;

		zassert_ok(ls_get_status(g_ctx, &st));
		if (!st.busy) {
			break;
		}
		k_msleep(50);
	}
	for (int i = 0; i < 3; i++) {
		zassert_equal(ls_send_data_ack(g_ctx, LS_COORD_ADDR, up, sizeof(up)), -ETIMEDOUT);
	}
	ls_fake_radio_reset();
	k_msleep(100);
	zassert_false(join_req_sent(), "joined again within the minimum interval");
}

/* Each join has the next JoinCnt, kept in flash (a retry keeps it). */
/* Above any JoinCnt the coordinator may have seen from the node. */
#define JOIN_CNT_JUMP 65536U

static atomic_t g_storage_errors;
static int g_storage_result;

static void storage_notify_cb(struct ls_ctx *ctx, const struct ls_notify *notify, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);
	if (notify->type == LS_NOTIFY_STORAGE_ERROR) {
		g_storage_result = notify->result;
		atomic_inc(&g_storage_errors);
	}
}

/* The JoinCnt of the join started now, and whether storage errors were notified. */
static uint32_t join_cnt_sent(bool *notified)
{
	static struct ls_notify_listener listener = {.cb = storage_notify_cb};
	uint8_t cnt[LS_JOIN_NONCE_SIZE];

	atomic_clear(&g_storage_errors);
	ls_notify_register(g_ctx, &listener);
	zassert_ok(ls_join_start(g_ctx, node_eui, join_done, NULL));
	k_msleep(10);
	ls_notify_unregister(g_ctx, &listener);
	*notified = atomic_get(&g_storage_errors) > 0;
	sent_join_nonce(cnt);
	return sys_get_le32(cnt);
}

/* JoinCnt damaged: reported, and the join goes above any the coordinator saw. */
ZTEST_EXPECT_FAIL(lora_star_join_node, test_node_join_cnt_damaged);
ZTEST(lora_star_join_node, test_node_join_cnt_damaged)
{
	static const uint16_t bad = 3;
	uint32_t cnt, saved;
	bool notified;

	zassert_ok(settings_save_one("ls/node/join_cnt", &bad, sizeof(bad)));
	cnt = join_cnt_sent(&notified);
	zassert_true(cnt > JOIN_CNT_JUMP, "JoinCnt %u: may be refused as a replay", cnt);
	zassert_true(notified, "not reported");
	zassert_equal(g_storage_result, -EIO);
	zassert_ok(ls_storage_node_load_join_cnt(&saved));
	zassert_equal(saved, cnt, "not saved");
}

/* JoinCnt lost (the node has the network key): above any the coordinator saw. */
ZTEST_EXPECT_FAIL(lora_star_join_node, test_node_join_cnt_lost);
ZTEST(lora_star_join_node, test_node_join_cnt_lost)
{
	uint32_t cnt;
	bool notified;

	zassert_ok(settings_delete("ls/node/join_cnt"));
	cnt = join_cnt_sent(&notified);
	zassert_true(cnt > JOIN_CNT_JUMP, "JoinCnt %u: may be refused as a replay", cnt);
}

ZTEST(lora_star_join_node, test_node_join_cnt_increments)
{
	uint8_t cnt1[LS_JOIN_NONCE_SIZE], cnt2[LS_JOIN_NONCE_SIZE];
	uint32_t saved;

	zassert_ok(ls_join_start(g_ctx, node_eui, join_done, NULL));
	k_msleep(10);
	sent_join_nonce(cnt1);
	zassert_true(sys_get_le32(cnt1) > 0);
	zassert_ok(ls_storage_node_load_join_cnt(&saved));
	zassert_equal(saved, sys_get_le32(cnt1), "not saved");

	/* Its retries, until it times out: the same JoinCnt. */
	ls_fake_radio_reset();
	for (int i = 0; i < 600 && atomic_get(&g_join_calls) == 0; i++) {
		uint8_t again[LS_JOIN_NONCE_SIZE];

		if (ls_fake_radio_get_tx(NULL) != NULL) {
			sent_join_nonce(again);
			zassert_mem_equal(again, cnt1, sizeof(again), "a retry changed JoinCnt");
			ls_fake_radio_reset();
		}
		k_msleep(50);
	}
	zassert_equal(atomic_get(&g_join_calls), 1);
	zassert_equal(g_join_result, -ETIMEDOUT);

	ls_fake_radio_reset();
	zassert_ok(ls_join_start(g_ctx, node_eui, join_done, NULL));
	k_msleep(10);
	sent_join_nonce(cnt2);
	zassert_equal(sys_get_le32(cnt2), sys_get_le32(cnt1) + 1);
}

static void inject_hello(uint32_t boot_cnt)
{
	uint8_t payload[LS_HELLO_PAYLOAD_SIZE];
	struct ls_frame hello;

	sys_put_le32(boot_cnt, payload);
	ls_frame_build(&hello, LS_TYPE_COORD_HELLO, LS_COORD_ADDR, LS_BCAST_ADDR, 0);
	zassert_ok(ls_frame_set_payload(&hello, payload, sizeof(payload)));
	ls_frame_set_netid(&hello, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&hello, test_network_key));
	ls_fake_radio_set_rx(hello.buf, LS_FRAME_SIZE(sizeof(payload)), -40, 5);
	ls_fake_radio_trigger_rx();
}

/* Waits up to the rejoin spread for a JOIN_REQ; then for the join to end. */
static bool join_within_spread(void)
{
	bool sent = false;

	for (int i = 0; i < (CONFIG_LORA_STAR_HELLO_REJOIN_SPREAD_S * 1000 + 200) / 20 && !sent;
	     i++) {
		k_msleep(20);
		sent = join_req_sent();
	}
	for (int i = 0; sent && i < 600; i++) {
		struct ls_status st;

		zassert_ok(ls_get_status(g_ctx, &st));
		if (!st.busy) {
			break;
		}
		k_msleep(50);
	}
	return sent;
}

/*
 * A HELLO of a coordinator boot the node did not see: it joins, within
 * the spread. The same HELLO again (a replay), or one of the boot its
 * JOIN_ACCEPT named: no join.
 */
ZTEST(lora_star_join_node, test_node_hello_boot_cnt)
{
	g_coord_boot_cnt = 7;
	node_session(0x0047);
	zassert_ok(ls_set_rx_always_on(g_ctx, true));

	inject_hello(7);
	zassert_false(join_within_spread(), "joined for the boot its JOIN_ACCEPT named");

	ls_fake_radio_reset();
	inject_hello(8);
	zassert_true(join_within_spread(), "no join for a new coordinator boot");

	ls_fake_radio_reset();
	inject_hello(8);
	zassert_false(join_within_spread(), "joined again for a replayed HELLO");
	g_coord_boot_cnt = 1;
}

/* Fail until the R2 fix: notices name a frame, rejoin after timeouts. */

/* A node always listening says so in its JOIN_REQ. */
ZTEST(lora_star_join_node, test_node_join_req_rx_always)
{
	struct ls_frame frame;
	const uint8_t *sent;

	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	zassert_ok(ls_join_start(g_ctx, node_eui, join_done, NULL));
	k_msleep(10);
	sent = ls_fake_radio_get_tx(NULL);
	zassert_true(join_req_sent(), "no JOIN_REQ");
	ls_frame_init(&frame);
	memcpy(frame.buf, sent, LS_HDR_SIZE);
	zassert_true(ls_frame_get_flags(&frame) & LS_FLAG_RX_ALWAYS, "RX_ALWAYS not said");
}

ZTEST_SUITE(lora_star_join_node, NULL, join_suite_setup, node_join_before, node_join_after, NULL);

#endif /* CONFIG_LORA_STAR_NODE */
