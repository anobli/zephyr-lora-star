/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/byteorder.h>

#include <lora_star/lora_star.h>
#include <lora_star/coord.h>
#include <lora_star/join.h>

#include "coord_internal.h"
#include "crypto.h"
#include "event.h"
#include "join_internal.h"
#include "lora_star_internal.h"
#include "mac.h"

LOG_MODULE_REGISTER(ls_join, CONFIG_LORA_STAR_LOG_LEVEL);

/*
 * Join-specific crypto helpers
 */

/*
 * Derive the 16-byte session key using HKDF-SHA256 (RFC 5869).
 *
 * Both sides already hold the network key, so unlike pairing this needs no
 * ECDH exchange: the network key itself is the HKDF secret. Both nonces
 * (one contributed by each side) go into the salt, so every join derives
 * a different session key even though the underlying network key never
 * changes — that freshness is what makes replaying an old session's traffic
 * fail MIC verification under the new key.
 */
static int ls_join_hkdf_session_key(const uint8_t network_key[LS_NETWORK_KEY_SIZE],
				    const uint8_t dev_eui[LS_DEV_EUI_SIZE],
				    const uint8_t node_nonce[LS_JOIN_NONCE_SIZE],
				    const uint8_t coord_nonce[LS_JOIN_NONCE_SIZE],
				    uint8_t key[LS_NETWORK_KEY_SIZE])
{
	uint8_t salt[LS_DEV_EUI_SIZE + LS_JOIN_NONCE_SIZE + LS_JOIN_NONCE_SIZE];
	const uint8_t info[] = "lora_star_session_v2";

	memcpy(salt, dev_eui, LS_DEV_EUI_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE, node_nonce, LS_JOIN_NONCE_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE + LS_JOIN_NONCE_SIZE, coord_nonce, LS_JOIN_NONCE_SIZE);

	return ls_crypto_hkdf(network_key, LS_NETWORK_KEY_SIZE, salt, sizeof(salt), info,
			      sizeof(info) - 1, key);
}

/*
 * Coordinator side
 */

#ifdef CONFIG_LORA_STAR_COORDINATOR

static int ls_join_req_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	uint8_t *payload;
	size_t payload_len;
	const struct ls_join_req_payload *rq;
	uint8_t coord_nonce[LS_JOIN_NONCE_SIZE];
	uint8_t session_key[LS_NETWORK_KEY_SIZE];
	struct ls_join_accept_payload ra;
	uint16_t short_addr;
	bool is_known;
	int ret;

	ARG_UNUSED(user_data);

	ls_frame_get_payload(frame, &payload, &payload_len);
	if (payload_len != LS_JOIN_REQ_PAYLOAD_SIZE) {
		return -EBADMSG;
	}
	rq = (const struct ls_join_req_payload *)payload;

	/*
	 * Signed with the long-term network key: this confirms the sender
	 * genuinely holds it before we spend a nonce and an HKDF derivation
	 * on it. No RSSI gating here, unlike pairing — trust comes from key
	 * possession, not proximity.
	 */
	ret = ls_frame_check_signature(frame, ctx->network_key);
	if (ret < 0) {
		LOG_WRN("JOIN_REQ MIC mismatch");
		return ret;
	}

	/*
	 * Always resolve by DevEUI: a returning node's address comes from
	 * the node table, not from whatever it happened to put in SRC.
	 */
	ret = ls_coord_add_node_auto(ctx, rq->dev_eui, &is_known);
	if (ret < 0) {
		return ret;
	}
	short_addr = ret;

	ret = sys_csrand_get(coord_nonce, sizeof(coord_nonce));
	if (ret < 0) {
		LOG_ERR("RNG failed");
		return ret;
	}

	ret = ls_join_hkdf_session_key(ctx->network_key, rq->dev_eui, rq->node_nonce, coord_nonce,
				       session_key);
	if (ret < 0) {
		LOG_ERR("Session key derivation failed");
		return ret;
	}

	ls_coord_set_session(short_addr, session_key);

	memcpy(ra.coord_nonce, coord_nonce, LS_JOIN_NONCE_SIZE);
	sys_put_le16(short_addr, ra.short_addr);

	/*
	 * Sign with the freshly derived session key itself — the node
	 * verifying this MIC with its own independently-derived copy of that
	 * key is mutual confirmation, no third message needed.
	 */
	ret = ls_send_async(ctx, &(struct ls_send_req){
					 .type = LS_TYPE_JOIN_ACCEPT,
					 .src = LS_COORD_ADDR,
					 .dst = LS_BCAST_ADDR,
					 .payload = (const uint8_t *)&ra,
					 .payload_len = LS_JOIN_ACCEPT_PAYLOAD_SIZE,
					 .key = session_key,
				 });
	memset(session_key, 0, sizeof(session_key));
	if (ret < 0) {
		LOG_ERR("JOIN_ACCEPT enqueue failed");
		return ret;
	}

	LOG_INF("Node 0x%04x %s", short_addr, is_known ? "joined again" : "registered");

	ls_notify(ctx, &(struct ls_notify){
			       .type = LS_NOTIFY_NODE_JOIN,
			       .addr = short_addr,
			       .dev_eui = rq->dev_eui,
		       });

	return 0;
}

/*
 * Repeats the coordinator's boot HELLO a few times (best-effort — it's a
 * broadcast with no ACK, and only nodes that happen to be listening right
 * now will ever see it). CONFIG_LORA_STAR_COORD_HELLO_COUNT/_INTERVAL_MS
 * control the repeat count and spacing.
 */
struct hello_state {
	struct k_work_delayable work;
	struct ls_ctx *ctx;
	int remaining;
};

static struct hello_state hello_state;

static void ls_join_hello_work_handler(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	struct hello_state *hello = CONTAINER_OF(dwork, struct hello_state, work);

	if (hello->remaining <= 0) {
		return;
	}

	(void)ls_send_async(hello->ctx, &(struct ls_send_req){
						.type = LS_TYPE_COORD_HELLO,
						.src = LS_COORD_ADDR,
						.dst = LS_BCAST_ADDR,
						.key = hello->ctx->network_key,
					});

	hello->remaining--;
	if (hello->remaining > 0) {
		k_work_schedule(&hello->work, K_MSEC(CONFIG_LORA_STAR_COORD_HELLO_INTERVAL_MS));
	}
}

int ls_join_coord_init(struct ls_ctx *ctx)
{
	static const struct ls_frame_filter rq_filter = {
		.type = LS_TYPE_JOIN_REQ,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};

	if (!ls_register_frame_cb(ctx, &rq_filter, ls_join_req_cb, NULL)) {
		return -ENOMEM;
	}

	hello_state.ctx = ctx;
	hello_state.remaining = CONFIG_LORA_STAR_COORD_HELLO_COUNT;
	k_work_init_delayable(&hello_state.work, ls_join_hello_work_handler);
	k_work_schedule(&hello_state.work, K_NO_WAIT);

	return 0;
}

#endif /* CONFIG_LORA_STAR_COORDINATOR */

/*
 * Node side
 */

#ifdef CONFIG_LORA_STAR_NODE

/*
 * Single static instance: only one join handshake can ever be in flight
 * for a device (mirrors ls_coord_get()'s singleton pattern rather than
 * pairing's app-owned context struct — there is nothing for an application
 * to configure here beyond the DevEUI, so no reason to make it own state).
 */
struct join_node_state {
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	uint8_t node_nonce[LS_JOIN_NONCE_SIZE];
	/** A join is in flight: set by ls_join_start(), cleared by ls_join_on_done(). */
	atomic_t busy;
	ls_join_done_cb done_cb;
	void *done_user_data;
	struct ls_ctx *ctx;
};

static struct join_node_state node_state;

/*
 * Response check of the JOIN_REQ (an ls_resp_cb), called by the LoRa Star
 * thread for a JOIN_ACCEPT from the coordinator. Derives the session key
 * first (needs coord_nonce out of the payload), then verifies the frame
 * MIC with it — a mismatch means this wasn't a reply to us (wrong
 * coordinator, stale nonce): keep waiting.
 */
static int ls_join_accept_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	struct join_node_state *st = user_data;
	uint8_t *payload;
	size_t payload_len;
	const struct ls_join_accept_payload *ra;
	uint8_t session_key[LS_NETWORK_KEY_SIZE];
	uint16_t short_addr;
	int ret;

	ls_frame_get_payload(frame, &payload, &payload_len);
	if (payload_len != LS_JOIN_ACCEPT_PAYLOAD_SIZE) {
		return LS_RESP_IGNORE;
	}
	ra = (const struct ls_join_accept_payload *)payload;

	ret = ls_join_hkdf_session_key(ctx->network_key, st->dev_eui, st->node_nonce,
				       ra->coord_nonce, session_key);
	if (ret < 0) {
		LOG_ERR("Session key derivation failed");
		return ret;
	}

	ret = ls_frame_check_signature(frame, session_key);
	if (ret < 0) {
		LOG_WRN("JOIN_ACCEPT MIC mismatch — ignoring frame");
		memset(session_key, 0, sizeof(session_key));
		return LS_RESP_IGNORE;
	}

	short_addr = sys_get_le16(ra->short_addr);

	memcpy(ctx->_session.key, session_key, LS_NETWORK_KEY_SIZE);
	memset(session_key, 0, sizeof(session_key));
	ctx->_session.rx_fcnt = 0;
	ctx->_session.active = true;
	ctx->fcnt = 0;

	/* RAM only: the coordinator assigns it again on every join. */
	ls_set_own_addr(ctx, short_addr);

	LOG_INF("Session established — ShortAddr 0x%04x", short_addr);
	return 0;
}

static void ls_join_on_done(int ret, void *user_data)
{
	struct join_node_state *st = user_data;
	ls_join_done_cb done_cb = st->done_cb;
	void *done_user_data = st->done_user_data;

	/* First: the callbacks may start a new join. */
	atomic_clear(&st->busy);

	if (done_cb) {
		done_cb(st->ctx, ret, done_user_data);
	}

	ls_notify(st->ctx, &(struct ls_notify){
				   .type = LS_NOTIFY_JOIN,
				   .result = ret,
				   .addr = ret == 0 ? st->ctx->own_addr : LS_ADDR_UNASSIGNED,
			   });
}

int ls_join_start(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
		  ls_join_done_cb done_cb, void *user_data)
{
	struct join_node_state *st = &node_state;
	struct ls_join_req_payload rq;
	uint16_t src;
	uint32_t window_ms;
	int ret;

	if (ctx == NULL || dev_eui == NULL) {
		return -EINVAL;
	}
	/* A dual role build has this code: only a node joins. */
	if (ls_is_coordinator(ctx)) {
		return -ENOTSUP;
	}

	/*
	 * A join is already in flight. Without this guard a second trigger —
	 * e.g. SESSION_UNKNOWN arriving while the boot auto-join is still
	 * outstanding — would overwrite node_state out from under the first
	 * attempt.
	 */
	if (!atomic_cas(&st->busy, 0, 1)) {
		return -EBUSY;
	}

	st->ctx = ctx;
	st->done_cb = done_cb;
	st->done_user_data = user_data;
	memcpy(st->dev_eui, dev_eui, LS_DEV_EUI_SIZE);

	ret = sys_csrand_get(st->node_nonce, sizeof(st->node_nonce));
	if (ret < 0) {
		atomic_clear(&st->busy);
		return ret;
	}

	memcpy(rq.dev_eui, dev_eui, LS_DEV_EUI_SIZE);
	memcpy(rq.node_nonce, st->node_nonce, LS_JOIN_NONCE_SIZE);

	/* LS_BCAST_ADDR if we don't have an address yet; the coordinator
	 * resolves us by DevEUI regardless (see ls_join_req_cb()).
	 */
	src = ctx->own_addr; /* LS_ADDR_UNASSIGNED, i.e. broadcast, until assigned */

	window_ms = ls_mac_airtime_ms(ctx, LS_FRAME_SIZE(LS_JOIN_ACCEPT_PAYLOAD_SIZE)) +
		    CONFIG_LORA_STAR_ACK_GUARD_MS;

	ret = ls_send_async(ctx, &(struct ls_send_req){
					 .type = LS_TYPE_JOIN_REQ,
					 .src = src,
					 .dst = LS_BCAST_ADDR,
					 .payload = (const uint8_t *)&rq,
					 .payload_len = LS_JOIN_REQ_PAYLOAD_SIZE,
					 .key = ctx->network_key,
					 .resp_type = LS_TYPE_JOIN_ACCEPT,
					 .resp_src = LS_COORD_ADDR,
					 .timeout_ms = window_ms,
					 .resp_cb = ls_join_accept_cb,
					 .done_cb = ls_join_on_done,
					 .user_data = st,
				 });
	if (ret < 0) {
		atomic_clear(&st->busy);
	}
	return ret;
}

/*
 * Shared reaction for both session-recovery notices: verify the network-key
 * MIC, then kick off a fresh join. SESSION_UNKNOWN also checks DST since
 * it is addressed to a specific node (read live off ctx->own_addr rather
 * than baked into the registered filter, since that address comes from the
 * latest join); COORD_HELLO is a genuine broadcast so any node holding
 * the network key reacts to it.
 */
static int ls_recovery_notice_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	enum ls_frame_type type;
	int ret;

	ARG_UNUSED(user_data);

	/* Registered in a dual role build, coordinator included. */
	if (ls_is_coordinator(ctx)) {
		return 0;
	}

	type = ls_frame_get_type(frame);

	if (ls_frame_get_src(frame) != LS_COORD_ADDR) {
		return 0;
	}
	if (type == LS_TYPE_SESSION_UNKNOWN && ls_frame_get_dst(frame) != ctx->own_addr) {
		return 0;
	}

	ret = ls_frame_check_signature(frame, ctx->network_key);
	if (ret < 0) {
		LOG_WRN("%s MIC mismatch — ignoring",
			type == LS_TYPE_COORD_HELLO ? "COORD_HELLO" : "SESSION_UNKNOWN");
		return ret;
	}

	LOG_INF("%s received — joining",
		type == LS_TYPE_COORD_HELLO ? "COORD_HELLO" : "SESSION_UNKNOWN");

	ls_get_dev_eui(dev_eui);
	ret = ls_join_start(ctx, dev_eui, NULL, NULL);
	if (ret < 0 && ret != -EBUSY) {
		LOG_WRN("Join failed to start: %d", ret);
		return ret;
	}

	return 0;
}

int ls_join_node_init(struct ls_ctx *ctx)
{
	static const struct ls_frame_filter session_unknown_filter = {
		.type = LS_TYPE_SESSION_UNKNOWN,
		.src = LS_COORD_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	static const struct ls_frame_filter coord_hello_filter = {
		.type = LS_TYPE_COORD_HELLO,
		.src = LS_COORD_ADDR,
		.dst = LS_BCAST_ADDR,
	};

	if (!ls_register_frame_cb(ctx, &session_unknown_filter, ls_recovery_notice_cb, NULL)) {
		return -ENOMEM;
	}
	if (!ls_register_frame_cb(ctx, &coord_hello_filter, ls_recovery_notice_cb, NULL)) {
		return -ENOMEM;
	}
	return 0;
}

#endif /* CONFIG_LORA_STAR_NODE */
