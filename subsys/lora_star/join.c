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
#include <lora_star/duty_cycle.h>

#include "coord_internal.h"
#include "crypto.h"
#include "event.h"
#include "join_internal.h"
#include "lora_star_internal.h"
#include "pairing_internal.h"
#include "storage.h"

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
				    const uint8_t join_cnt[LS_JOIN_NONCE_SIZE],
				    const uint8_t coord_nonce[LS_JOIN_NONCE_SIZE],
				    uint8_t key[LS_NETWORK_KEY_SIZE])
{
	uint8_t salt[LS_DEV_EUI_SIZE + LS_JOIN_NONCE_SIZE + LS_JOIN_NONCE_SIZE];
	const uint8_t info[] = "lora_star_session_v2";

	memcpy(salt, dev_eui, LS_DEV_EUI_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE, join_cnt, LS_JOIN_NONCE_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE + LS_JOIN_NONCE_SIZE, coord_nonce, LS_JOIN_NONCE_SIZE);

	return ls_crypto_hkdf(network_key, LS_NETWORK_KEY_SIZE, salt, sizeof(salt), info,
			      sizeof(info) - 1, key);
}

/*
 * Coordinator side
 */

#ifdef CONFIG_LORA_STAR_COORDINATOR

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
	/* This boot's BootCnt, in HELLO and JOIN_ACCEPT. */
	uint32_t boot_cnt;
};

static struct hello_state hello_state;

BUILD_ASSERT(sizeof(((struct coord_node *)0)->accept_nonce) == LS_JOIN_NONCE_SIZE);

static int ls_join_req_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	uint8_t *payload;
	size_t payload_len;
	const struct ls_join_req_payload *rq;
	uint8_t coord_nonce[LS_JOIN_NONCE_SIZE];
	uint8_t session_key[LS_NETWORK_KEY_SIZE];
	struct ls_join_accept_payload ra;
	struct coord_node *node;
	uint16_t short_addr;
	uint32_t join_cnt;
	bool is_known;
	bool again = false;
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

	join_cnt = sys_get_le32(rq->join_cnt);
	node = ls_coord_find_node_by_eui(rq->dev_eui);

	/* A copy of the join it accepted last (a retry): the same answer. */
	if (node != NULL && join_cnt == node->rec.join_cnt && node->accept_cached) {
		short_addr = node->short_addr;
		memcpy(coord_nonce, node->accept_nonce, sizeof(coord_nonce));
		is_known = true;
		again = true;
		ret = ls_join_hkdf_session_key(ctx->network_key, rq->dev_eui, rq->join_cnt,
					       coord_nonce, session_key);
		if (ret < 0) {
			return ret;
		}
		goto accept;
	}

	/*
	 * Replayed, or for a join it can no longer answer (it rebooted). Not
	 * for the node being paired: erased, it starts over.
	 */
	if (join_cnt == 0 ||
	    (!ls_pairing_floor_waived(rq->dev_eui) &&
	     ((node != NULL && join_cnt <= node->rec.join_cnt) ||
	      (node == NULL && join_cnt <= ls_storage_coord_load_tomb(rq->dev_eui))))) {
		LOG_WRN("JOIN_REQ with old JoinCnt %u — ignoring", join_cnt);
		return -EALREADY;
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

	ret = ls_join_hkdf_session_key(ctx->network_key, rq->dev_eui, rq->join_cnt, coord_nonce,
				       session_key);
	if (ret < 0) {
		LOG_ERR("Session key derivation failed");
		return ret;
	}

	/* Saved first: after a reboot, this JOIN_REQ is still a replay. */
	ret = ls_coord_set_join_cnt(short_addr, join_cnt);
	if (ret < 0 && ret != -ENOENT) {
		ls_storage_error(ctx, ret);
	}
	if (ret < 0) {
		LOG_ERR("Cannot save the JoinCnt of 0x%04x: %d", short_addr, ret);
		memset(session_key, 0, sizeof(session_key));
		return ret;
	}

	node = ls_coord_find_node(short_addr);
	memcpy(node->accept_nonce, coord_nonce, sizeof(coord_nonce));
	node->accept_cached = true;
	ls_coord_join_session(short_addr, session_key);

accept:

	memcpy(ra.coord_nonce, coord_nonce, LS_JOIN_NONCE_SIZE);
	sys_put_le16(short_addr, ra.short_addr);
	sys_put_le32(hello_state.boot_cnt, ra.boot_cnt);

	/*
	 * Sign with the freshly derived session key itself — the node
	 * verifying this MIC with its own independently-derived copy of that
	 * key is mutual confirmation, no third message needed.
	 */
	ret = ls_send_async(
		ctx, &(struct ls_send_req){
			     .type = LS_TYPE_JOIN_ACCEPT,
			     .src = LS_COORD_ADDR,
			     .dst = LS_BCAST_ADDR,
			     .payload = (const uint8_t *)&ra,
			     .payload_len = LS_JOIN_ACCEPT_PAYLOAD_SIZE,
			     .key = session_key,
			     /* The node listens at the SF it sent at (the pairing's, after one). */
			     .sf = frame->sf,
		     });
	memset(session_key, 0, sizeof(session_key));
	if (ret < 0) {
		LOG_ERR("JOIN_ACCEPT enqueue failed");
		return ret;
	}

	/*
	 * As this join says (a node may change it between joins). After the
	 * JOIN_ACCEPT is queued: a downlink sent at once follows it.
	 */
	ls_coord_set_rx_always(short_addr, ls_frame_get_flags(frame) & LS_FLAG_RX_ALWAYS);

	if (again) {
		LOG_INF("Node 0x%04x: JOIN_ACCEPT sent again", short_addr);
		return 0;
	}

	LOG_INF("Node 0x%04x %s", short_addr, is_known ? "joined again" : "registered");
	ls_pairing_node_joined(short_addr);

	ls_notify(ctx, &(struct ls_notify){
			       .type = LS_NOTIFY_NODE_JOIN,
			       .addr = short_addr,
			       .dev_eui = rq->dev_eui,
		       });

	return 0;
}

static void ls_join_hello_work_handler(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	struct hello_state *hello = CONTAINER_OF(dwork, struct hello_state, work);
	uint8_t payload[LS_HELLO_PAYLOAD_SIZE];

	if (hello->remaining <= 0) {
		return;
	}

	sys_put_le32(hello->boot_cnt, payload);
	(void)ls_send_async(hello->ctx, &(struct ls_send_req){
						.type = LS_TYPE_COORD_HELLO,
						.src = LS_COORD_ADDR,
						.dst = LS_BCAST_ADDR,
						.payload = payload,
						.payload_len = sizeof(payload),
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
	uint32_t boot_cnt;
	int ret;

	hello_state.ctx = ctx;
	k_work_init_delayable(&hello_state.work, ls_join_hello_work_handler);

	/*
	 * A new BootCnt, saved first: nodes take a HELLO with a BootCnt
	 * they saw for a replay. If it cannot be saved, neither can the
	 * JoinCnt of a node that joins: the coordinator does not start.
	 */
	ret = ls_storage_coord_load_boot_cnt(&boot_cnt);
	if (ret == -ENOENT) {
		/* First boot. */
		ret = 0;
	} else if (ret == -EIO) {
		/* Damaged: above any the nodes may have seen. */
		ls_storage_error(ctx, ret);
		boot_cnt = LS_STORAGE_COUNT_JUMP;
		ret = 0;
	}
	if (ret == 0) {
		boot_cnt++;
		ret = ls_storage_coord_save_boot_cnt(boot_cnt);
	}
	if (ret < 0) {
		LOG_ERR("Cannot save the BootCnt: %d", ret);
		return ret;
	}

	if (!ls_register_frame_cb(ctx, &rq_filter, ls_join_req_cb, NULL)) {
		return -ENOMEM;
	}

	hello_state.boot_cnt = boot_cnt;
	hello_state.remaining = CONFIG_LORA_STAR_COORD_HELLO_COUNT;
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
	/** JoinCnt of the join in flight, little-endian. */
	uint8_t join_cnt[LS_JOIN_NONCE_SIZE];
	/** A join is in flight: set by ls_join_start(), cleared by ls_join_on_done(). */
	atomic_t busy;
	ls_join_done_cb done_cb;
	void *done_user_data;
	struct ls_ctx *ctx;
};

static struct join_node_state node_state;
/* The last JoinCnt sent (RAM): a JoinCnt read back damaged stays above it. */
static uint32_t join_cnt_last;

/*
 * The join after a pairing (LoRa Star thread): waits for the join in flight,
 * if any (it uses the network key of before), then confirms the pairing.
 */
static struct {
	bool pending;
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
} pair_join;

static void ls_join_pair_confirm_send(struct ls_ctx *ctx);

static void ls_join_pair_confirm_call(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	ls_join_pair_confirm_send(ctx);
}

/*
 * Once the duty cycle lets the confirmation go: posted to the LoRa Star
 * thread, never waited for (the system work queue ends its transmissions).
 */
static void ls_join_pair_confirm_work_fn(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);

	if (ls_post_call(node_state.ctx, ls_join_pair_confirm_call, NULL) < 0) {
		/* Event queue full: try again shortly. */
		k_work_reschedule(dwork, K_MSEC(10));
	}
}

static K_WORK_DELAYABLE_DEFINE(pair_confirm_work, ls_join_pair_confirm_work_fn);
static bool pair_confirm_retried;

/* LoRa Star thread. */
static void ls_join_pair_confirm_done(int ret, void *user_data)
{
	uint32_t wait_ms;

	/* Refused by the duty cycle: once more, when it fits. */
	if (ret == -EAGAIN && user_data == NULL) {
		wait_ms = ls_dc_wait_ms(node_state.ctx, 0);
		if (wait_ms == UINT32_MAX) {
			LOG_WRN("Pairing confirmation does not fit the duty cycle");
			return;
		}
		k_work_reschedule(&pair_confirm_work, K_MSEC(wait_ms));
		return;
	}
	if (ret < 0) {
		LOG_WRN("Pairing confirmation not acknowledged: %d", ret);
	}
}

/*
 * The coordinator's pairing ends once the new session is used: an empty
 * uplink, not given to its application.  Refused by the duty cycle, it is
 * sent once more, when it fits (LoRa Star thread).
 */
static void ls_join_pair_confirm_send(struct ls_ctx *ctx)
{
	int ret;

	ret = ls_send_async(ctx,
			    &(struct ls_send_req){
				    .type = LS_TYPE_DATA,
				    .flags = LS_FLAG_ACK_REQ,
				    .src = ctx->own_addr,
				    .dst = LS_COORD_ADDR,
				    .resp_type = LS_TYPE_ACK,
				    .resp_src = LS_COORD_ADDR,
				    /* While the coordinator listens at the pairing SF. */
				    .sf = LS_SF_PAIRING_WINDOW,
				    .done_cb = ls_join_pair_confirm_done,
				    .user_data = pair_confirm_retried ? UINT_TO_POINTER(1) : NULL,
			    });
	pair_confirm_retried = true;
	if (ret < 0) {
		LOG_WRN("Pairing confirmation not sent: %d", ret);
	}
}

static void ls_join_pair_join_done(struct ls_ctx *ctx, int ret, void *user_data)
{
	ARG_UNUSED(user_data);

	if (ret < 0) {
		return;
	}
	pair_confirm_retried = false;
	ls_join_pair_confirm_send(ctx);
}

/* The coordinator's processing of the join after a pairing (see ls_join_start_common()). */
#ifdef CONFIG_LORA_STAR_PAIRING_CRYPTO_GUARD_MS
#define PAIR_JOIN_GUARD_MS CONFIG_LORA_STAR_PAIRING_CRYPTO_GUARD_MS
#else
#define PAIR_JOIN_GUARD_MS 0
#endif

static int ls_join_start_common(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
				uint8_t sf, bool once, ls_join_done_cb done_cb, void *user_data);
static void ls_join_on_done(int ret, void *user_data);

/*
 * Join retries: a node with the network key but no session joins again,
 * one JOIN_REQ at a time, backing off (CONFIG_LORA_STAR_JOIN_RETRY_*).
 * The LoRa Star thread decides when; the work item only posts the join
 * (the system work queue must not wait for the LoRa Star thread).
 */
#ifdef CONFIG_LORA_STAR_JOIN_RETRY
#define RETRY_FIRST_MS       (CONFIG_LORA_STAR_JOIN_RETRY_FIRST_S * 1000U)
#define RETRY_MAX_MS         (CONFIG_LORA_STAR_JOIN_RETRY_MAX_S * 1000U)
#define RETRY_FAST_MS        (CONFIG_LORA_STAR_JOIN_RETRY_FAST_S * 1000LL)
#define RETRY_SLOW_MS        (CONFIG_LORA_STAR_JOIN_RETRY_SLOW_S * 1000U)
#define RETRY_DC_MAX_PERCENT CONFIG_LORA_STAR_JOIN_RETRY_DC_MAX_PERCENT
#else
#define RETRY_FIRST_MS       0U
#define RETRY_MAX_MS         0U
#define RETRY_FAST_MS        0LL
#define RETRY_SLOW_MS        0U
#define RETRY_DC_MAX_PERCENT 100
#endif

static void ls_join_retry_work_fn(struct k_work *work);

struct join_retry {
	/* Posts the next retry. */
	struct k_work_delayable work;
	struct ls_ctx *ctx;
	/* The node is retrying: cleared to stop it. */
	atomic_t armed;
	/* Retries scheduled since it is, and since when. */
	unsigned int count;
	int64_t started;
};

static struct join_retry retry = {
	.work = Z_WORK_DELAYABLE_INITIALIZER(ls_join_retry_work_fn),
};

/* ms, +/-25%: the nodes of one power supply boot together. */
static uint32_t ls_join_retry_jitter(uint32_t ms)
{
	return ms * 3U / 4U + sys_rand32_get() % (ms / 2U + 1U);
}

static bool ls_join_retry_wanted(struct ls_ctx *ctx)
{
	return !ls_is_coordinator(ctx) && ls_is_network_key_set(ctx) && !ls_is_session_active(ctx);
}

/* Schedules the next retry, if the node still needs one. */
static void ls_join_retry_schedule(struct ls_ctx *ctx)
{
	int64_t now = k_uptime_get();
	uint32_t delay;

	if (!IS_ENABLED(CONFIG_LORA_STAR_JOIN_RETRY) || !ls_join_retry_wanted(ctx)) {
		ls_join_retry_stop();
		return;
	}
	if (atomic_cas(&retry.armed, 0, 1)) {
		retry.count = 0;
		retry.started = now;
	}
	if (retry.count == 0) {
		delay = sys_rand32_get() % (RETRY_FIRST_MS + 1U);
	} else if (now - retry.started < RETRY_FAST_MS) {
		uint64_t d = (uint64_t)RETRY_FIRST_MS << MIN(retry.count - 1U, 16U);

		delay = ls_join_retry_jitter((uint32_t)MIN(d, (uint64_t)RETRY_MAX_MS));
	} else if (RETRY_SLOW_MS > 0) {
		delay = ls_join_retry_jitter(RETRY_SLOW_MS);
	} else {
		LOG_WRN("No session: no more join retries");
		ls_join_retry_stop();
		return;
	}
	retry.count++;
	retry.ctx = ctx;
	LOG_INF("No session: joining again in %u ms", delay);
	k_work_reschedule(&retry.work, K_MSEC(delay));
}

static void ls_join_retry_call(struct ls_ctx *ctx, void *arg)
{
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	int ret;

	ARG_UNUSED(arg);

	if (!atomic_get(&retry.armed)) {
		return;
	}
	if (!ls_join_retry_wanted(ctx)) {
		ls_join_retry_stop();
		return;
	}
#ifdef CONFIG_LORA_STAR_DUTY_CYCLE
	{
		struct ls_dc_info info;

		/* The rest is kept for the session to come (ACKs to downlinks). */
		if (ls_dc_get(ctx, &info) == 0 &&
		    (uint64_t)info.used_ms * 100U >
			    (uint64_t)info.limit_ms * RETRY_DC_MAX_PERCENT) {
			LOG_INF("Join retry put off: %u of %u ms of the duty cycle used",
				info.used_ms, info.limit_ms);
			k_work_reschedule(&retry.work, K_MSEC(ls_join_retry_jitter(RETRY_MAX_MS)));
			return;
		}
	}
#endif
	ls_get_dev_eui(dev_eui);
	ret = ls_join_start_common(ctx, dev_eui, 0, true, NULL, NULL);
	/* -EBUSY: a join is in flight, its end decides. */
	if (ret < 0 && ret != -EBUSY) {
		LOG_WRN("Join retry failed to start: %d", ret);
		ls_join_retry_schedule(ctx);
	}
}

static void ls_join_retry_work_fn(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	struct join_retry *r = CONTAINER_OF(dwork, struct join_retry, work);

	if (ls_post_call(r->ctx, ls_join_retry_call, NULL) < 0) {
		/* Event queue full: try again shortly. */
		k_work_reschedule(dwork, K_MSEC(10));
	}
}

void ls_join_retry_start(struct ls_ctx *ctx)
{
	ls_join_retry_stop();
	ls_join_retry_schedule(ctx);
}

void ls_join_retry_stop(void)
{
	atomic_clear(&retry.armed);
	(void)k_work_cancel_delayable(&retry.work);
}

int ls_join_after_pairing(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE])
{
	/* While the coordinator listens at the pairing SF. */
	int ret = ls_join_start_common(ctx, dev_eui, LS_SF_PAIRING_WINDOW, false,
				       ls_join_pair_join_done, NULL);

	if (ret == -EBUSY) {
		/* First: its end (cancelled) starts this join. */
		memcpy(pair_join.dev_eui, dev_eui, LS_DEV_EUI_SIZE);
		pair_join.pending = true;
		/*
		 * The join in flight, or waiting, uses the network key of
		 * before: no use waiting for it. Not found (still in the
		 * event queue): this join follows it.
		 */
		(void)ls_cancel_request(ctx, ls_join_on_done, &node_state);
		return 0;
	}
	return ret;
}

/*
 * BootCnt of the coordinator's last boot the node knows of (JOIN_ACCEPT,
 * COORD_HELLO): a HELLO with this one or an earlier one is a replay. RAM
 * only: after a reboot the node joins anyway. For the network it was
 * learned on only (netid): another coordinator counts its own boots.
 */
static struct {
	uint32_t boot_cnt;
	/* Network it was learned on. */
	uint16_t netid;
} known_boot;

/* The join a HELLO asks for, started after a random delay. */
struct hello_join {
	struct k_work_delayable work;
	struct ls_ctx *ctx;
	/* BootCnt of that HELLO. */
	uint32_t boot_cnt;
};

static struct hello_join hello_join;

static void ls_join_boot_cnt_learn(struct ls_ctx *ctx, uint32_t boot_cnt)
{
	if (known_boot.netid != ls_get_network_id(ctx)) {
		known_boot.netid = ls_get_network_id(ctx);
		known_boot.boot_cnt = 0;
	}
	known_boot.boot_cnt = MAX(known_boot.boot_cnt, boot_cnt);
}

static bool ls_join_boot_cnt_seen(struct ls_ctx *ctx, uint32_t boot_cnt)
{
	return known_boot.netid == ls_get_network_id(ctx) && boot_cnt <= known_boot.boot_cnt;
}

/* The joins started for uplinks without ACK (RAM only: a reboot starts afresh). */
static struct {
	/* Uplinks without ACK in a row. */
	unsigned int timeouts;
	/* A join was started for them, and when. */
	bool rejoined;
	int64_t last_rejoin;
} uplink;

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

	ret = ls_join_hkdf_session_key(ctx->network_key, st->dev_eui, st->join_cnt, ra->coord_nonce,
				       session_key);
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
	/*
	 * The HELLOs of this boot, and earlier ones, are not news: a join
	 * one of them scheduled is not needed any more.
	 */
	ls_join_boot_cnt_learn(ctx, sys_get_le32(ra->boot_cnt));
	if (ls_join_boot_cnt_seen(ctx, hello_join.boot_cnt)) {
		(void)k_work_cancel_delayable(&hello_join.work);
	}

	ls_session_start(&ctx->_session, session_key);
	memset(session_key, 0, sizeof(session_key));
	ctx->fcnt = 0;
	/* Notices about frames of the previous session are not about this one. */
	ls_sent_mics_clear(ctx);
	/* Nor do its uplinks' timeouts count. */
	uplink.timeouts = 0;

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
	int result = ret;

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

	/* A pairing ended while it ran: its own join now. */
	if (pair_join.pending && !atomic_get(&st->busy)) {
		pair_join.pending = false;
		ret = ls_join_after_pairing(st->ctx, pair_join.dev_eui);
		if (ret < 0) {
			LOG_WRN("Join after pairing failed to start: %d", ret);
		}
	}

	/*
	 * Joined: no more retries.  Failed (not cancelled by a pairing,
	 * and no other join started meanwhile): again, later.
	 */
	if (result == 0) {
		ls_join_retry_stop();
	} else if (result != -ECANCELED && !atomic_get(&st->busy)) {
		ls_join_retry_schedule(st->ctx);
	}
}

int ls_join_start(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
		  ls_join_done_cb done_cb, void *user_data)
{
	return ls_join_start_common(ctx, dev_eui, 0, false, done_cb, user_data);
}

static int ls_join_start_common(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
				uint8_t sf, bool once, ls_join_done_cb done_cb, void *user_data)
{
	struct join_node_state *st = &node_state;
	struct ls_join_req_payload rq;
	uint32_t join_cnt;
	uint16_t src;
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

	/*
	 * Saved first: a JoinCnt the node could send again after a reboot
	 * would be refused (a replay).
	 */
	ret = ls_storage_node_load_join_cnt(&join_cnt);
	if (ret < 0) {
		/*
		 * Lost or damaged: above any the coordinator may have seen
		 * (it refuses one not above it), and any sent since boot.
		 */
		if (ret != -ENOENT) {
			ls_storage_error(ctx, ret);
		}
		join_cnt = LS_STORAGE_COUNT_JUMP;
	}
	join_cnt = MAX(join_cnt, join_cnt_last) + 1;
	ret = ls_storage_node_save_join_cnt(join_cnt);
	if (ret < 0) {
		ls_storage_error(ctx, ret);
		LOG_ERR("Cannot save the JoinCnt: %d", ret);
		atomic_clear(&st->busy);
		return ret;
	}
	join_cnt_last = join_cnt;
	sys_put_le32(join_cnt, st->join_cnt);

	memcpy(rq.dev_eui, dev_eui, LS_DEV_EUI_SIZE);
	memcpy(rq.join_cnt, st->join_cnt, LS_JOIN_NONCE_SIZE);

	/* LS_BCAST_ADDR if we don't have an address yet; the coordinator
	 * resolves us by DevEUI regardless (see ls_join_req_cb()).
	 */
	src = ctx->own_addr; /* LS_ADDR_UNASSIGNED, i.e. broadcast, until assigned */

	ret = ls_send_async(ctx,
			    &(struct ls_send_req){
				    .type = LS_TYPE_JOIN_REQ,
				    /* The coordinator may then send it downlinks at any time. */
				    .flags = ctx->always_on_rx ? LS_FLAG_RX_ALWAYS : 0,
				    .src = src,
				    .dst = LS_BCAST_ADDR,
				    .payload = (const uint8_t *)&rq,
				    .payload_len = LS_JOIN_REQ_PAYLOAD_SIZE,
				    .key = ctx->network_key,
				    .resp_type = LS_TYPE_JOIN_ACCEPT,
				    .resp_src = LS_COORD_ADDR,
				    /* Its window: the JOIN_ACCEPT's airtime at the attempt's SF. */
				    .resp_len = LS_JOIN_ACCEPT_PAYLOAD_SIZE,
				    /*
				     * At the pairing SF, the coordinator's processing (key
				     * derivation, flash write) is longer than the JOIN_ACCEPT.
				     */
				    .guard_ms = sf == LS_SF_PAIRING_WINDOW ? PAIR_JOIN_GUARD_MS : 0,
				    .sf = sf,
				    .once = once,
				    .resp_cb = ls_join_accept_cb,
				    .done_cb = ls_join_on_done,
				    .user_data = st,
			    });
	if (ret < 0) {
		atomic_clear(&st->busy);
	}
	return ret;
}

/* A join the duty cycle refused: again once its JOIN_REQ fits. */
static void ls_join_hello_join_done(struct ls_ctx *ctx, int result, void *user_data)
{
	uint32_t wait;

	ARG_UNUSED(user_data);

	if (result != -EAGAIN) {
		return;
	}
	wait = ls_dc_wait_ms(ctx, LS_JOIN_REQ_PAYLOAD_SIZE);
	wait = MIN(wait, 60U * 60U * 1000U);
	LOG_INF("Join after COORD_HELLO in %u ms (duty cycle)", wait);
	k_work_reschedule(&hello_join.work, K_MSEC(wait + 1));
}

/* In the LoRa Star thread, like the other joins. */
static void ls_join_hello_join_call(struct ls_ctx *ctx, void *arg)
{
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	int ret;

	ARG_UNUSED(arg);

	ls_get_dev_eui(dev_eui);
	ret = ls_join_start(ctx, dev_eui, ls_join_hello_join_done, NULL);
	if (ret < 0 && ret != -EBUSY) {
		LOG_WRN("Join failed to start: %d", ret);
	}
}

/*
 * The delay is over. This runs in the system work queue, but the join uses
 * state of the LoRa Star thread (key, address, session): it is only posted
 * here, and ls_join_hello_join_call() starts it in that thread.
 */
static void ls_join_hello_join_handler(struct k_work *work)
{
	struct k_work_delayable *dwork = k_work_delayable_from_work(work);
	struct hello_join *join = CONTAINER_OF(dwork, struct hello_join, work);

	if (ls_post_call(join->ctx, ls_join_hello_join_call, NULL) < 0) {
		/* Event queue full: try again shortly. */
		k_work_reschedule(dwork, K_MSEC(10));
	}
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
	uint8_t *payload;
	size_t len;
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

	ls_frame_get_payload(frame, &payload, &len);

	/* About one of our frames: not a late copy, nor a replay. */
	if (type == LS_TYPE_SESSION_UNKNOWN &&
	    (len != LS_MIC_SIZE || !ls_sent_mic_take(ctx, payload))) {
		LOG_WRN("SESSION_UNKNOWN about another frame — ignoring");
		return -ENOENT;
	}

	/*
	 * A boot of the coordinator the node did not see yet (not a replay):
	 * join. Every node hears this broadcast at the same time: each waits
	 * for a random delay, or their JOIN_REQs would collide on the air.
	 * SESSION_UNKNOWN goes to one node, which joins at once.
	 */
	if (type == LS_TYPE_COORD_HELLO) {
		uint32_t boot_cnt, delay_ms;

		if (len != LS_HELLO_PAYLOAD_SIZE) {
			return -EBADMSG;
		}
		boot_cnt = sys_get_le32(payload);
		if (boot_cnt == 0 || ls_join_boot_cnt_seen(ctx, boot_cnt)) {
			LOG_DBG("COORD_HELLO of boot %u, already seen", boot_cnt);
			return 0;
		}
		ls_join_boot_cnt_learn(ctx, boot_cnt);
		hello_join.boot_cnt = boot_cnt;
		hello_join.ctx = ctx;
		delay_ms = sys_rand32_get() % (CONFIG_LORA_STAR_HELLO_REJOIN_SPREAD_S * 1000U + 1U);
		LOG_INF("COORD_HELLO of boot %u — joining in %u ms", boot_cnt, delay_ms);
		k_work_reschedule(&hello_join.work, K_MSEC(delay_ms));
		return 0;
	}

	LOG_INF("SESSION_UNKNOWN received — joining");

	ls_get_dev_eui(dev_eui);
	ret = ls_join_start(ctx, dev_eui, NULL, NULL);
	if (ret < 0 && ret != -EBUSY) {
		LOG_WRN("Join failed to start: %d", ret);
		return ret;
	}

	return 0;
}

/* The join for timeouts was not sent (e.g. requests queue full): not counted. */
static void ls_join_timeout_rejoin_done(struct ls_ctx *ctx, int result, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);

	if (result != 0 && result != -ETIMEDOUT) {
		uplink.rejoined = false;
	}
}

void ls_join_uplink_result(struct ls_ctx *ctx, int result)
{
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	int64_t now = k_uptime_get();
	int ret;

	if (result != -ETIMEDOUT) {
		/* An ACK: the session works. Other errors tell nothing. */
		if (result == 0) {
			uplink.timeouts = 0;
		}
		return;
	}

	if (++uplink.timeouts < CONFIG_LORA_STAR_REJOIN_AFTER_TIMEOUTS) {
		return;
	}
	if (uplink.rejoined &&
	    now - uplink.last_rejoin < CONFIG_LORA_STAR_REJOIN_MIN_INTERVAL_S * 1000LL) {
		return;
	}

	LOG_WRN("%u uplinks without ACK — joining again", uplink.timeouts);
	ls_get_dev_eui(dev_eui);
	ret = ls_join_start(ctx, dev_eui, ls_join_timeout_rejoin_done, NULL);
	if (ret < 0 && ret != -EBUSY) {
		LOG_WRN("Join failed to start: %d", ret);
		return;
	}
	uplink.timeouts = 0;
	uplink.rejoined = true;
	uplink.last_rejoin = now;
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

	k_work_init_delayable(&hello_join.work, ls_join_hello_join_handler);

	if (!ls_register_frame_cb(ctx, &session_unknown_filter, ls_recovery_notice_cb, NULL)) {
		return -ENOMEM;
	}
	if (!ls_register_frame_cb(ctx, &coord_hello_filter, ls_recovery_notice_cb, NULL)) {
		return -ENOMEM;
	}
	return 0;
}

#endif /* CONFIG_LORA_STAR_NODE */
