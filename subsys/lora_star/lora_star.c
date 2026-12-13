/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <psa/crypto.h>
#include <zephyr/sys/util.h>
#include <zephyr/sys/byteorder.h>
#include <mbedtls/constant_time.h>
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/logging/log.h>

#include <lora_star/lora_star.h>
#include <lora_star/pairing.h>
#include <lora_star/coord.h>
#include <lora_star/join.h>
#include <lora_star/nvm.h>
#ifdef CONFIG_LORA_STAR_NODE
#include <zephyr/drivers/hwinfo.h>
#endif

#include "coord_internal.h"
#include "crypto.h"
#include "duty_cycle_internal.h"
#include "event.h"
#include "frame_internal.h"
#include "join_internal.h"
#include "lora_star_internal.h"
#include "mac.h"
#include "nvm_internal.h"
#include "pairing_internal.h"
#include "radio.h"
#include "storage.h"

LOG_MODULE_REGISTER(lora_star, CONFIG_LORA_STAR_LOG_LEVEL);

#ifdef CONFIG_LORA_STAR_DEFAULT_NETWORK_KEY
static void ls_apply_default_network_key(struct ls_ctx *ctx)
{
	const char *hex = CONFIG_LORA_STAR_DEFAULT_NETWORK_KEY_VALUE;
	size_t n;

	n = hex2bin(hex, strlen(hex), ctx->network_key, LS_NETWORK_KEY_SIZE);
	if (n != LS_NETWORK_KEY_SIZE) {
		LOG_ERR("Default network key must be %d hex chars", 2 * LS_NETWORK_KEY_SIZE);
		memset(ctx->network_key, 0, LS_NETWORK_KEY_SIZE);
	}
}
#endif

static struct ls_ctx ls_ctx_instance;

/* Storage of the event queue, ls_ctx::_msgq. */
static char __aligned(4) ls_msgq_buf[CONFIG_LORA_STAR_MSGQ_DEPTH * sizeof(struct ls_event)];

/* End of a response window, and end of the backoff before a retry. */
static struct k_timer ack_timer;
static struct k_timer backoff_timer;

enum req_state {
	/** No request in flight. */
	REQ_IDLE,
	/** Waiting for the response to the last attempt. */
	REQ_WAIT_RESP,
	/** Between two attempts: the request is sent again when the backoff ends. */
	REQ_BACKOFF,
};

/*
 * The request in flight: a frame sent with a resp_type, waiting for its
 * response.  Only one at a time; the LoRa Star thread owns it.
 */
struct ls_request {
	enum req_state state;
	int retries_left;
	/**
	 * Changes with every attempt and when the request ends: a timer event
	 * queued for an earlier attempt or request is recognised and ignored.
	 */
	uint32_t gen;
	/** The request, as queued: its frame is sent again on each attempt. */
	struct ls_event tx;
	/**
	 * Frame counter of every attempt (0 until the first): the response
	 * names it. Stamped again only if the session changed meanwhile
	 * (@c sess_gen).
	 */
	uint32_t fcnt;
	uint32_t sess_gen;
};

static struct ls_request ls_req;

/*
 * Requests that want a response, waiting for the one in flight to end, in
 * order.  Only one request at a time can listen for its response.
 */
#define LS_DEFERRED_MAX 4
static struct ls_event ls_deferred[LS_DEFERRED_MAX];
static size_t ls_deferred_count;

/* While the event queue is full, how often an expired timer tries again. */
#define REQ_TIMER_REPOST_MS 1

/*
 * The expiry must reach the thread, or the request never ends: while the
 * queue is full (the thread busy, frames arriving), start the timer again
 * shortly, with the same generation. Stopping or restarting the timer for
 * the request (ls_request_finish(), next attempt) ends this. Assumes a single CPU:
 * this callback cannot restart the timer between the thread's set and
 * start of the generation in ls_req_timer_start().
 */
static void ls_req_timer_cb(struct k_timer *timer)
{
	struct ls_event ev = {
		.type = timer == &ack_timer ? LS_EVENT_TIMEOUT : LS_EVENT_RETRY,
		.timer.gen = POINTER_TO_UINT(k_timer_user_data_get(timer)),
	};

	if (k_msgq_put(&ls_ctx_instance._msgq, &ev, K_NO_WAIT) < 0) {
		k_timer_start(timer, K_MSEC(REQ_TIMER_REPOST_MS), K_NO_WAIT);
	}
}

/* Start a timer for the current attempt of rq. */
static void ls_req_timer_start(struct k_timer *timer, const struct ls_request *rq,
			       k_timeout_t duration)
{
	k_timer_user_data_set(timer, UINT_TO_POINTER(rq->gen));
	k_timer_start(timer, duration, K_NO_WAIT);
}

static void ls_thread_fn(void *p1, void *p2, void *p3);

K_THREAD_DEFINE(ls_tid, CONFIG_LORA_STAR_THREAD_STACK_SIZE, ls_thread_fn, &ls_ctx_instance, NULL,
		NULL, CONFIG_LORA_STAR_THREAD_PRIORITY, 0, -1);

/* Role of a device that has none saved. */
#define LS_DEFAULT_ROLE (IS_ENABLED(CONFIG_LORA_STAR_NODE) ? LS_ROLE_NODE : LS_ROLE_COORDINATOR)

/* The firmware is built with the code of this role. */
static bool ls_role_is_supported(enum ls_role role)
{
	return role == LS_ROLE_NODE ? IS_ENABLED(CONFIG_LORA_STAR_NODE)
				    : IS_ENABLED(CONFIG_LORA_STAR_COORDINATOR);
}

/* Take a role, with the address it starts with: a node gets its own when it joins. */
static void ls_set_role(struct ls_ctx *ctx, enum ls_role role)
{
	ctx->role = role;
	ls_set_own_addr(ctx, role == LS_ROLE_NODE ? LS_ADDR_UNASSIGNED : LS_COORD_ADDR);
}

struct ls_ctx *ls_init(const struct device *lora_dev)
{
	struct ls_ctx *ctx = &ls_ctx_instance;
	int ret;

	if (!lora_dev) {
		return NULL;
	}

	k_msgq_init(&ctx->_msgq, ls_msgq_buf, sizeof(struct ls_event), CONFIG_LORA_STAR_MSGQ_DEPTH);
	ctx->radio_dev = lora_dev;
	/* Until the saved role is read. */
	ls_set_role(ctx, LS_DEFAULT_ROLE);
	ctx->fcnt = 0;
	ctx->always_on_rx = false;
	ctx->_rx_on = false;
	ctx->_rx_listen = false;
	ctx->_rx_listen_sf = 0;
	ctx->_rx_sf = 0;
	ctx->_pairing_sf_until = 0;
	ctx->_pairing_sf_send_until = 0;
	memset(ctx->network_key, 0, sizeof(ctx->network_key));
	memset(ctx->_handlers, 0, sizeof(ctx->_handlers));
	ls_dc_init(ctx);

	memset(&ctx->_session, 0, sizeof(ctx->_session));
	k_mutex_init(&ctx->_handlers_lock);
	sys_slist_init(&ctx->_listeners);
	k_mutex_init(&ctx->_listeners_lock);
	ls_reset_stats(ctx);

	ret = ls_mac_init(ctx);
	if (ret) {
		return NULL;
	}

	ret = ls_storage_init();
	if (ret < 0) {
		LOG_WRN("Storage init failed: %d", ret);
		goto done;
	}

	ls_set_role(ctx, ls_get_boot_role(ctx));
	ls_storage_load_network_key(ctx);
	ls_storage_report_load_errors(ctx);

#ifdef CONFIG_LORA_STAR_DEFAULT_NETWORK_KEY
	if (!ctx->network_key_found) {
		ls_apply_default_network_key(ctx);
	}
#endif

#ifdef CONFIG_LORA_STAR_NODE
	ret = ls_join_node_init(ctx);
	if (ret < 0) {
		LOG_WRN("Session-recovery handlers failed to register: %d", ret);
	}

	/* Keyed (paired before, or provisioned): get an address and a session. */
	if (ctx->role == LS_ROLE_NODE && ls_is_network_key_set(ctx)) {
		uint8_t dev_eui[LS_DEV_EUI_SIZE];

		ls_get_dev_eui(dev_eui);
		ret = ls_join_start(ctx, dev_eui, NULL, NULL);
		if (ret < 0) {
			LOG_WRN("Automatic join failed to start: %d", ret);
			/* Its failure would have scheduled the next: now. */
			ls_join_retry_start(ctx);
		}
	}
#endif

done:
	/* The airtime kept across reboots, on the band of the boot role. */
	ls_nvm_boot(ctx);
#ifdef CONFIG_LORA_STAR_SHELL
	ls_shell_init(ctx);
#endif
	/*
	 * Last, once all it uses is ready. The JOIN_REQ of ls_join_start()
	 * waits in the event queue: the thread sends it, then listens for the
	 * JOIN_ACCEPT.
	 */
	k_thread_start(ls_tid);
	return ctx;
}

struct ls_ctx *ls_get_ctx(void)
{
	return &ls_ctx_instance;
}

#ifdef CONFIG_LORA_STAR_NODE
int ls_get_dev_eui(uint8_t dev_eui[LS_DEV_EUI_SIZE])
{
	ssize_t ret;

	if (dev_eui == NULL) {
		return -EINVAL;
	}

	memset(dev_eui, 0, LS_DEV_EUI_SIZE);
	ret = hwinfo_get_device_id(dev_eui, LS_DEV_EUI_SIZE);

	return ret < 0 ? (int)ret : 0;
}
#endif

#ifdef CONFIG_LORA_STAR_COORDINATOR
int ls_init_coord(struct ls_ctx *ctx)
{
	int ret;

	if (ctx == NULL) {
		return -EINVAL;
	}

#ifdef CONFIG_LORA_STAR_DEFAULT_NETWORK_KEY
	if (!ctx->network_key_found) {
		LOG_INF("Using compile-time default network key");
	} else {
		LOG_INF("Restored network key");
	}
#else
	psa_status_t st;

	if (!ctx->network_key_found) {
		st = psa_generate_random(ctx->network_key, sizeof(ctx->network_key));
		if (st != PSA_SUCCESS) {
			return -EIO;
		}
		ret = ls_storage_save_network_key(ctx->network_key);
		if (ret < 0) {
			memset(ctx->network_key, 0, sizeof(ctx->network_key));
			return ret;
		}
		LOG_INF("Generated new network key");
	} else {
		LOG_INF("Restored network key");
	}
#endif

	ls_set_role(ctx, LS_ROLE_COORDINATOR);

	ret = ls_coord_table_init(ctx);
	if (ret < 0) {
		LOG_ERR("ls_coord_table_init failed: %d", ret);
		return ret;
	}

	ret = ls_join_coord_init(ctx);
	if (ret < 0) {
		LOG_ERR("ls_join_coord_init failed: %d", ret);
		return ret;
	}

	return ls_set_rx_always_on(ctx, true);
}
#endif

bool ls_is_network_key_set(const struct ls_ctx *ctx)
{
	static const uint8_t zero[LS_NETWORK_KEY_SIZE] = {0};

	if (ctx == NULL) {
		return false;
	}

	return mbedtls_ct_memcmp(ctx->network_key, zero, LS_NETWORK_KEY_SIZE) != 0;
}

bool ls_is_session_active(const struct ls_ctx *ctx)
{
	if (ctx == NULL) {
		return false;
	}

	return ctx->_session.active;
}

void ls_set_network_key(struct ls_ctx *ctx, const uint8_t key[LS_NETWORK_KEY_SIZE])
{
	memcpy(ctx->network_key, key, LS_NETWORK_KEY_SIZE);
}

void ls_set_own_addr(struct ls_ctx *ctx, uint16_t addr)
{
	ctx->own_addr = addr;
}

void ls_notify_register(struct ls_ctx *ctx, struct ls_notify_listener *listener)
{
	if (ctx == NULL || listener == NULL) {
		return;
	}

	k_mutex_lock(&ctx->_listeners_lock, K_FOREVER);
	sys_slist_append(&ctx->_listeners, &listener->_node);
	k_mutex_unlock(&ctx->_listeners_lock);
}

void ls_notify_unregister(struct ls_ctx *ctx, struct ls_notify_listener *listener)
{
	if (ctx == NULL || listener == NULL) {
		return;
	}

	k_mutex_lock(&ctx->_listeners_lock, K_FOREVER);
	sys_slist_find_and_remove(&ctx->_listeners, &listener->_node);
	k_mutex_unlock(&ctx->_listeners_lock);
}

void ls_notify(struct ls_ctx *ctx, const struct ls_notify *notify)
{
	struct ls_notify_listener *listener, *next;

	/* The mutex is recursive: a callback may (un)register listeners. */
	k_mutex_lock(&ctx->_listeners_lock, K_FOREVER);
	SYS_SLIST_FOR_EACH_CONTAINER_SAFE(&ctx->_listeners, listener, next, _node) {
		listener->cb(ctx, notify, listener->user_data);
	}
	k_mutex_unlock(&ctx->_listeners_lock);
}

struct ls_frame_handler *ls_register_frame_cb(struct ls_ctx *ctx,
					      const struct ls_frame_filter *filter, ls_frame_cb cb,
					      void *user_data)
{
	struct ls_frame_handler *handler = NULL;
	int i;

	if (ctx == NULL || filter == NULL || cb == NULL) {
		return NULL;
	}

	k_mutex_lock(&ctx->_handlers_lock, K_FOREVER);

	for (i = 0; i < CONFIG_LORA_STAR_MAX_FRAME_CBS; i++) {
		if (ctx->_handlers[i].cb == NULL) {
			handler = &ctx->_handlers[i];
			handler->filter = *filter;
			handler->user_data = user_data;
			handler->cb = cb;
			break;
		}
	}

	k_mutex_unlock(&ctx->_handlers_lock);
	return handler;
}

struct ls_frame_handler *ls_register_data_cb(struct ls_ctx *ctx, uint16_t dst, ls_frame_cb cb,
					     void *user_data)
{
	struct ls_frame_filter filter = {
		.type = LS_TYPE_DATA,
		.src = LS_BCAST_ADDR,
		.dst = dst,
	};

	return ls_register_frame_cb(ctx, &filter, cb, user_data);
}

void ls_unregister_frame_cb(struct ls_ctx *ctx, struct ls_frame_handler *handler)
{
	if (ctx == NULL || handler == NULL) {
		return;
	}

	/* Held by the dispatch while it runs the callbacks: wait for it. */
	k_mutex_lock(&ctx->_handlers_lock, K_FOREVER);
	handler->cb = NULL;
	k_mutex_unlock(&ctx->_handlers_lock);
}

/* An ACK carrying a downlink queued with ls_coord_send(). */
static bool ls_frame_is_ack_downlink(struct ls_frame *frame)
{
	return ls_frame_get_type(frame) == LS_TYPE_ACK &&
	       (ls_frame_get_flags(frame) & LS_FLAG_ACK_PENDING) && frame->payload_len > 0;
}

static bool ls_frame_matches_filter(struct ls_frame *frame, const struct ls_frame_filter *filter)
{
	/* DATA handlers also get the downlinks that ride on ACKs. */
	if (filter->type != LS_TYPE_NONE && ls_frame_get_type(frame) != filter->type &&
	    !(filter->type == LS_TYPE_DATA && ls_frame_is_ack_downlink(frame))) {
		return false;
	}
	if (filter->src != LS_BCAST_ADDR && ls_frame_get_src(frame) != filter->src) {
		return false;
	}
	if (filter->dst != LS_BCAST_ADDR && ls_frame_get_dst(frame) != filter->dst) {
		return false;
	}
	return true;
}

/*
 * Gives a frame to the handlers whose filter matches, in the order of the
 * registry. The first one that fails ends it: the next ones do not get the
 * frame. Returns that handler's error, 0 if none failed.
 */
static int ls_dispatch_frame(struct ls_ctx *ctx, struct ls_frame *frame)
{
	int ret = 0;
	int i;

	k_mutex_lock(&ctx->_handlers_lock, K_FOREVER);

	for (i = 0; i < CONFIG_LORA_STAR_MAX_FRAME_CBS; i++) {
		if (ctx->_handlers[i].cb == NULL) {
			continue;
		}
		if (!ls_frame_matches_filter(frame, &ctx->_handlers[i].filter)) {
			continue;
		}
		ret = ctx->_handlers[i].cb(ctx, frame, ctx->_handlers[i].user_data);
		if (ret < 0) {
			break;
		}
	}

	k_mutex_unlock(&ctx->_handlers_lock);
	return ret;
}

/*
 * Thread event handlers
 */

uint32_t ls_resp_window_sf_ms(struct ls_ctx *ctx, uint8_t sf, size_t sent_len, size_t resp_len)
{
	/* The response at the peer's slowest coding rate: it may differ. */
	return ls_mac_airtime_sf_ms(ctx, sf, LS_FRAME_SIZE(sent_len)) +
	       ls_radio_peer_airtime_sf_ms(sf, LS_FRAME_SIZE(resp_len)) +
	       CONFIG_LORA_STAR_ACK_GUARD_MS + LS_DATA_ACK_PROC_GUARD_MS;
}

uint32_t ls_resp_window_ms(struct ls_ctx *ctx, size_t sent_len, size_t resp_len)
{
	return ls_resp_window_sf_ms(ctx, 0, sent_len, resp_len);
}

uint8_t ls_frame_sf(struct ls_ctx *ctx, uint8_t frame_sf, size_t frame_len)
{
	int64_t end;

	if (frame_sf != LS_SF_PAIRING_WINDOW) {
		return ls_radio_sf(frame_sf);
	}
	/* All of it on the air before the coordinator leaves the pairing SF. */
	end = k_uptime_get() + ls_mac_airtime_sf_ms(ctx, LS_PAIRING_SF, frame_len);
	if (end <= ctx->_pairing_sf_send_until) {
		return LS_PAIRING_SF;
	}
	return CONFIG_LORA_STAR_MODEM_SF;
}

static struct ls_session *ls_session_get(struct ls_ctx *ctx, uint16_t peer);

void ls_session_start(struct ls_session *session, const uint8_t key[LS_NETWORK_KEY_SIZE])
{
	static atomic_t last_gen;
	atomic_val_t gen;

	do {
		gen = atomic_inc(&last_gen) + 1;
	} while ((uint32_t)gen == 0);

	memset(session, 0, sizeof(*session));
	memcpy(session->key, key, LS_NETWORK_KEY_SIZE);
	session->gen = (uint32_t)gen;
	session->active = true;
}

/*
 * Send the frame of a TX event at sf (chosen with ls_frame_sf()), signed
 * (and encrypted) with its key: the one given, or, resolved now, its destination's session key.
 *
 * *fcnt: the frame counter to send it with, 0 for a new one; returns the
 * one it was sent with. A frame sent with a session takes the session's
 * next counter, the session recorded in *sess_gen (if not NULL): a request
 * sends its frame again with the same counter, unless the session changed.
 */
static int ls_transmit(struct ls_ctx *ctx, const struct ls_event *ev, uint8_t sf, uint32_t *fcnt,
		       uint32_t *sess_gen)
{
	/* A copy: ls_mac_send() stamps it, and a request is sent again. */
	struct ls_frame frame = ev->tx.frame;
	const uint8_t *key = ev->tx.key;
	int ret;

	frame.sf = sf;

	/* Each attempt: a retry that no longer fits ends the request. */
	if (!ls_dc_fits(ctx, ls_frame_get_type(&frame), sf, LS_FRAME_SIZE(frame.payload_len))) {
		return -EAGAIN;
	}

	if (ev->tx.use_session) {
		struct ls_session *session = ls_session_get(ctx, ls_frame_get_dst(&frame));

		if (!session) {
			return -ENOTCONN;
		}
		key = session->key;
		/*
		 * A node's DATA confirms the last downlink it got in this
		 * session: each attempt echoes its DLSEQ (0: none).
		 */
		if (!ls_is_coordinator(ctx) && ls_frame_get_type(&frame) == LS_TYPE_DATA) {
			ls_frame_set_flags(&frame,
					   (ls_frame_get_flags(&frame) & ~LS_DLSEQ_FLAGS(0x3F)) |
						   LS_DLSEQ_FLAGS(session->dl_seq));
		}
		/* A retry after a rejoin takes a counter of the new session. */
		if (*fcnt == 0 || sess_gen == NULL || *sess_gen != session->gen) {
			*fcnt = ++session->tx_fcnt;
			if (sess_gen != NULL) {
				*sess_gen = session->gen;
			}
		}
	}

	ls_frame_set_fcnt(&frame, *fcnt);
	ret = ls_mac_send(ctx, &frame, key);
	*fcnt = ls_frame_get_fcnt(&frame);

	if (ret == 0 && !ls_is_coordinator(ctx) && ls_frame_get_type(&frame) == LS_TYPE_DATA) {
		memcpy(ctx->_sent_mics[ctx->_sent_mic_next],
		       frame.buf + LS_HDR_SIZE + frame.payload_len, LS_MIC_SIZE);
		ctx->_sent_mic_next = (ctx->_sent_mic_next + 1) % ARRAY_SIZE(ctx->_sent_mics);
	}
	return ret;
}

bool ls_sent_mic_take(struct ls_ctx *ctx, const uint8_t mic[LS_MIC_SIZE])
{
	static const uint8_t none[LS_MIC_SIZE];

	if (memcmp(mic, none, LS_MIC_SIZE) == 0) {
		return false;
	}
	for (size_t i = 0; i < ARRAY_SIZE(ctx->_sent_mics); i++) {
		if (memcmp(ctx->_sent_mics[i], mic, LS_MIC_SIZE) == 0) {
			/* Once: a copy of the notice is not a new one. */
			memset(ctx->_sent_mics[i], 0, LS_MIC_SIZE);
			return true;
		}
	}
	return false;
}

void ls_sent_mics_clear(struct ls_ctx *ctx)
{
	memset(ctx->_sent_mics, 0, sizeof(ctx->_sent_mics));
}

/*
 * Tell a node the coordinator cannot verify its frame (no session, or not
 * this one): SESSION_UNKNOWN, signed with the network key, echoing the
 * frame's MIC so that the node knows it is about its own frame. Only for
 * frames that ask for an ACK (the node is listening), and rate-limited.
 * Not for a node's ACK to a downlink: the node learns it on its next
 * uplink.
 */
static void ls_notify_session_unknown(struct ls_ctx *ctx, struct ls_frame *frame)
{
	uint16_t src = ls_frame_get_src(frame);

	if (!ls_is_coordinator(ctx) || ls_frame_get_type(frame) != LS_TYPE_DATA ||
	    !(ls_frame_get_flags(frame) & LS_FLAG_ACK_REQ) || !ls_coord_notify_allowed(src)) {
		return;
	}

	(void)ls_send_async(ctx, &(struct ls_send_req){
					 .type = LS_TYPE_SESSION_UNKNOWN,
					 .src = LS_COORD_ADDR,
					 .dst = src,
					 .payload = frame->buf + LS_HDR_SIZE + frame->payload_len,
					 .payload_len = LS_MIC_SIZE,
					 .key = ctx->network_key,
					 /* The node listens at the SF it sent at. */
					 .sf = frame->sf,
				 });
}

/* End the request in flight and report ret to its sender. */
static void ls_request_finish(struct ls_ctx *ctx, struct ls_request *rq, int ret)
{
	ls_send_cb done_cb = rq->tx.tx.done_cb;
	void *user_data = rq->tx.tx.user_data;

#ifdef CONFIG_LORA_STAR_NODE
	/* An uplink of the node's session, acknowledged or not. */
	if (!ls_is_coordinator(ctx) && rq->tx.tx.use_session &&
	    ls_frame_get_type(&rq->tx.tx.frame) == LS_TYPE_DATA) {
		/* A retry the duty cycle refused: the attempt before timed out. */
		bool timed_out =
			ret == -EAGAIN && rq->retries_left < CONFIG_LORA_STAR_TX_MAX_RETRIES;

		ls_join_uplink_result(ctx, timed_out ? -ETIMEDOUT : ret);
	}
#endif

	k_timer_stop(&ack_timer);
	k_timer_stop(&backoff_timer);
	rq->state = REQ_IDLE;
	rq->gen++;
	ctx->_rx_listen = false;

	/* Last: the callback may start or cancel requests. */
	if (done_cb) {
		done_cb(ret, user_data);
	}
}

/* Response window of an attempt of rq sent at sf. */
static uint32_t ls_attempt_window_ms(struct ls_ctx *ctx, const struct ls_request *rq, uint8_t sf)
{
	const struct ls_event *ev = &rq->tx;

	if (ev->tx.timeout_ms) {
		return ev->tx.timeout_ms;
	}
	if (ev->tx.resp_len) {
		return ls_radio_peer_airtime_sf_ms(sf, LS_FRAME_SIZE(ev->tx.resp_len)) +
		       CONFIG_LORA_STAR_ACK_GUARD_MS + ev->tx.guard_ms;
	}
	/*
	 * An ACK from the coordinator may carry a downlink (ls_coord_send()),
	 * so a node waits long enough to receive the largest one.
	 */
	return ls_resp_window_sf_ms(ctx, sf, ev->tx.frame.payload_len,
				    ls_is_coordinator(ctx) ? 0 : LS_MAX_PAYLOAD_SIZE);
}

/* Send the request (again) and wait for its response. */
static void ls_request_send_attempt(struct ls_ctx *ctx, struct ls_request *rq)
{
	/* Each attempt: the pairing SF may be over meanwhile. */
	uint8_t sf =
		ls_frame_sf(ctx, rq->tx.tx.frame.sf, LS_FRAME_SIZE(rq->tx.tx.frame.payload_len));
	int ret;

	/* Before: the radio receives again as soon as the frame is sent. */
	ctx->_rx_listen = true;
	ctx->_rx_listen_sf = sf;

	ret = ls_transmit(ctx, &rq->tx, sf, &rq->fcnt, &rq->sess_gen);
	if (ret < 0) {
		ls_request_finish(ctx, rq, ret);
		return;
	}

	rq->state = REQ_WAIT_RESP;
	rq->gen++;
	ls_req_timer_start(&ack_timer, rq, K_MSEC(ls_attempt_window_ms(ctx, rq, sf)));
}

static void ls_request_start(struct ls_ctx *ctx, struct ls_request *rq, const struct ls_event *ev)
{
	rq->tx = *ev;
	rq->retries_left = ev->tx.once ? 0 : CONFIG_LORA_STAR_TX_MAX_RETRIES;
	rq->fcnt = 0;
	ls_request_send_attempt(ctx, rq);
}

static void ls_handle_tx(struct ls_ctx *ctx, struct ls_request *rq, const struct ls_event *ev)
{
	int ret;

	if (ev->tx.resp_type != LS_TYPE_NONE) {
		if (rq->state == REQ_IDLE) {
			ls_request_start(ctx, rq, ev);
		} else if (ls_deferred_count < LS_DEFERRED_MAX) {
			/* Sent by ls_run_deferred() once the request in flight ends. */
			ls_deferred[ls_deferred_count++] = *ev;
		} else if (ev->tx.done_cb) {
			ev->tx.done_cb(-EBUSY, ev->tx.user_data);
		}
		return;
	}

	ret = ls_transmit(
		ctx, ev, ls_frame_sf(ctx, ev->tx.frame.sf, LS_FRAME_SIZE(ev->tx.frame.payload_len)),
		&(uint32_t){0}, NULL);
	if (ev->tx.done_cb) {
		ev->tx.done_cb(ret, ev->tx.user_data);
	}
}

/*
 * The active session with peer, or NULL: on the coordinator, that node's;
 * on a node, its session with the coordinator (the only peer it talks to).
 */
static struct ls_session *ls_session_get(struct ls_ctx *ctx, uint16_t peer)
{
	if (ls_is_coordinator(ctx)) {
		return ls_coord_session(peer);
	}
	return (peer == LS_COORD_ADDR && ls_is_session_active(ctx)) ? &ctx->_session : NULL;
}

enum rx_verdict {
	RX_ACCEPT,    /* new: deliver it */
	RX_DUPLICATE, /* a retransmission of the last DATA acknowledged: ACK it again */
	RX_DROP,
};

/*
 * Replay check of an authenticated frame against its session (see
 * struct ls_session): a counter above the highest moves the window, one
 * up to 31 below is accepted if not seen yet.
 */
static enum rx_verdict ls_rx_replay_check(struct ls_session *session, struct ls_frame *frame)
{
	uint32_t fcnt = ls_frame_get_fcnt(frame);
	uint32_t shift, back;

	if (fcnt == 0) {
		return RX_DROP;
	}

	if (fcnt > session->rx_fcnt) {
		shift = fcnt - session->rx_fcnt;
		session->rx_window = shift >= 32 ? 0 : session->rx_window << shift;
		session->rx_window |= BIT(0);
		session->rx_fcnt = fcnt;
		return RX_ACCEPT;
	}

	back = session->rx_fcnt - fcnt;
	if (back < 32 && !(session->rx_window & BIT(back))) {
		session->rx_window |= BIT(back);
		return RX_ACCEPT;
	}

	/* Its sender did not get the ACK: acknowledge it again, a few times. */
	if (ls_frame_get_type(frame) == LS_TYPE_DATA &&
	    (ls_frame_get_flags(frame) & LS_FLAG_ACK_REQ) && fcnt == session->last_req_fcnt &&
	    session->reacks < LS_MAX_REACKS) {
		session->reacks++;
		return RX_DUPLICATE;
	}

	return RX_DROP;
}

/*
 * Authenticate, decrypt and replay-check a received DATA/ACK frame.  Done
 * here, in the thread that also installs and drops sessions, so a frame is
 * always checked against one consistent session.
 */
static enum rx_verdict ls_rx_accept(struct ls_ctx *ctx, struct ls_frame *frame)
{
	uint16_t src = ls_frame_get_src(frame);
	struct ls_session *session = ls_session_get(ctx, src);
	enum rx_verdict verdict;
	bool mic_ok = session != NULL && ls_frame_check_signature(frame, session->key) == 0;

	/* The node may use the session of its last join: make it its session. */
	if (!mic_ok && ls_is_coordinator(ctx)) {
		struct ls_session *promoted = ls_coord_promote_pending(src, frame);

		if (promoted != NULL) {
			session = promoted;
			mic_ok = true;
		}
	}

	if (!session) {
		LOG_WRN("No active session for 0x%04x, dropping frame", src);
		LS_STAT_INC(ctx, rx_no_session);
		ls_notify_session_unknown(ctx, frame);
		return RX_DROP;
	}

	if (!mic_ok) {
		LOG_WRN("MIC check failed, dropping frame");
		LS_STAT_INC(ctx, rx_mic_errors);
		/* The node may use a session the coordinator lost or replaced. */
		ls_notify_session_unknown(ctx, frame);
		return RX_DROP;
	}

	/* After the MIC check: it moves the peer's counter. */
	verdict = ls_rx_replay_check(session, frame);
	if (verdict == RX_DROP) {
		LOG_WRN("Replayed frame from 0x%04x (fcnt=%u), dropping", src,
			ls_frame_get_fcnt(frame));
		LS_STAT_INC(ctx, rx_replays);
		return RX_DROP;
	}
	if (verdict == RX_DUPLICATE) {
		LS_STAT_INC(ctx, rx_dup_reacked);
		return RX_DUPLICATE;
	}

	if (ls_frame_decrypt(frame, session->key) < 0) {
		LOG_WRN("Decryption failed, dropping frame");
		LS_STAT_INC(ctx, rx_mic_errors);
		return RX_DROP;
	}

	/* Broadcasts are not acknowledged: nor are their copies. */
	if (ls_frame_get_type(frame) == LS_TYPE_DATA &&
	    (ls_frame_get_flags(frame) & LS_FLAG_ACK_REQ) &&
	    ls_frame_get_dst(frame) != LS_BCAST_ADDR) {
		session->last_req_fcnt = ls_frame_get_fcnt(frame);
		session->reacks = 0;
	}

	if (ls_is_coordinator(ctx)) {
		ls_pairing_session_used(src, session);
	}
	return RX_ACCEPT;
}

/* Debug: when set, received DATA is not acknowledged (ls_set_auto_ack()). */
static bool auto_ack_off;

int ls_set_auto_ack(struct ls_ctx *ctx, bool on)
{
	ARG_UNUSED(ctx);
	auto_ack_off = !on;
	return 0;
}

/*
 * Acknowledge the DATA frame of a session (frame received with ACK_REQ):
 * the ACK names its counter, and, from the coordinator, carries the
 * downlink queued for its sender unless it acknowledges a retransmission.
 */
static void ls_send_ack(struct ls_ctx *ctx, struct ls_frame *data, bool again)
{
	uint16_t peer = ls_frame_get_src(data);
	struct ls_session *session = ls_session_get(ctx, peer);
	uint8_t payload[LS_ACK_FCNT_SIZE + LS_MAX_DOWNLINK_SIZE];
	size_t downlink_len = 0;
	bool has_downlink = false;
	uint8_t dlseq = 0;
	struct ls_frame ack;

	if (auto_ack_off || session == NULL) {
		return;
	}

	/* The sender stopped listening: sending would only use airtime. */
	if (data->rx_time != 0 && k_uptime_get() - data->rx_time > LS_ACK_MAX_DELAY_MS) {
		LOG_WRN("ACK to 0x%04x too late, not sent", peer);
		LS_STAT_INC(ctx, tx_ack_late);
		/* Its downlink waits for a later one: the uplink counted. */
		if (ls_is_coordinator(ctx)) {
			(void)ls_coord_dl_for_ack(peer, !again, 0, payload, &downlink_len, &dlseq);
		}
		return;
	}

	/*
	 * The ACK itself first. A downlink that does not fit stays queued,
	 * the uplink counted all the same: it cannot wait forever.
	 */
	/* At the SF of the DATA: its sender listens at it. */
	if (!ls_dc_fits(ctx, LS_TYPE_ACK, data->sf, LS_FRAME_SIZE(LS_ACK_FCNT_SIZE))) {
		if (ls_is_coordinator(ctx)) {
			(void)ls_coord_dl_for_ack(peer, !again, 0, payload, &downlink_len, &dlseq);
		}
		return;
	}

	sys_put_le32(ls_frame_get_fcnt(data), payload);
	if (ls_is_coordinator(ctx)) {
		size_t len = ls_coord_downlink_len(peer);
		size_t max_len = LS_MAX_DOWNLINK_SIZE;

		/* Within the coordinator's reserve, like its own frames. */
		if (IS_ENABLED(CONFIG_LORA_STAR_DUTY_CYCLE)) {
			max_len = 0;
			if (len > 0 &&
			    ls_dc_frame_wait_ms(ctx, LS_TYPE_DATA, data->sf,
						LS_FRAME_SIZE(LS_ACK_FCNT_SIZE + len)) == 0) {
				max_len = len;
			}
		}
		/* Until it is confirmed: a copy's ACK carries it again too. */
		has_downlink = ls_coord_dl_for_ack(
			peer, !again, max_len, payload + LS_ACK_FCNT_SIZE, &downlink_len, &dlseq);
	}

	ls_frame_build(&ack, LS_TYPE_ACK, ctx->own_addr, peer,
		       has_downlink ? (LS_FLAG_ACK_PENDING | LS_DLSEQ_FLAGS(dlseq)) : 0);
	(void)ls_frame_set_payload(&ack, payload, LS_ACK_FCNT_SIZE + downlink_len);
	ls_frame_set_fcnt(&ack, ++session->tx_fcnt);
	ack.sf = data->sf;

	(void)ls_mac_send(ctx, &ack, session->key);
}

/*
 * An ACK's payload starts with the counter it acknowledges: take it out,
 * so that handlers see the downlink only. False if it has none.
 */
static bool ls_ack_take_fcnt(struct ls_frame *frame, uint32_t *acked)
{
	uint8_t *payload;
	size_t len;

	ls_frame_get_payload(frame, &payload, &len);
	if (len < LS_ACK_FCNT_SIZE) {
		return false;
	}
	*acked = sys_get_le32(payload);
	memmove(payload, payload + LS_ACK_FCNT_SIZE, len - LS_ACK_FCNT_SIZE);
	frame->payload_len = len - LS_ACK_FCNT_SIZE;
	return true;
}

/* The NETID is the one a frame of this type must carry. */
static bool ls_netid_is_valid(struct ls_ctx *ctx, enum ls_frame_type type, uint16_t netid)
{
	switch (type) {
	case LS_TYPE_PAIR_REQ:
		/* Its sender is in no network yet. */
		return netid == LS_NETID_NONE;
	case LS_TYPE_PAIR_ACCEPT:
		/* pairing.c checks it against the key the frame brings. */
		return true;
	default:
		return netid == ls_get_network_id(ctx);
	}
}

/* A DATA or ACK frame sent to dst is for this device. */
static bool ls_dst_is_me(struct ls_ctx *ctx, uint16_t dst)
{
	if (ls_is_coordinator(ctx)) {
		return dst == LS_COORD_ADDR;
	}
	return dst == ctx->own_addr || dst == LS_BCAST_ADDR;
}

/*
 * Checks that cost no crypto, before any: the protocol version, the network
 * and, for DATA/ACK, the destination.
 */
static bool ls_rx_filter(struct ls_ctx *ctx, struct ls_frame *frame)
{
	enum ls_frame_type type = ls_frame_get_type(frame);

	if (ls_frame_get_version(frame) != LS_VERSION) {
		LS_STAT_INC(ctx, rx_bad_version);
		return false;
	}

	if (!ls_netid_is_valid(ctx, type, ls_frame_get_netid(frame))) {
		LS_STAT_INC(ctx, rx_foreign_net);
		return false;
	}

	if (type == LS_TYPE_DATA || type == LS_TYPE_ACK) {
		if (!ls_dst_is_me(ctx, ls_frame_get_dst(frame))) {
			LS_STAT_INC(ctx, rx_not_mine);
			return false;
		}
	}

	return true;
}

/*
 * A node: does the frame carry a downlink it already got (its confirmation
 * was lost)? Then an ACK loses it, and a DATA frame is not delivered again
 * (it is still acknowledged). Else *seq is the DLSEQ to record (0: none).
 */
static bool ls_node_downlink_check(struct ls_ctx *ctx, struct ls_frame *frame, uint8_t *seq)
{
	uint8_t flags = ls_frame_get_flags(frame);
	enum ls_frame_type type = ls_frame_get_type(frame);
	uint8_t s = LS_FLAG_DLSEQ(flags);
	bool carries = type == LS_TYPE_ACK ? ls_frame_is_ack_downlink(frame) : s != 0;

	*seq = 0;
	if (!carries || s == 0 || ls_frame_get_src(frame) != LS_COORD_ADDR) {
		return true;
	}
	if (ctx->_session.dl_seq != s) {
		*seq = s;
		return true;
	}

	LOG_DBG("Downlink %u received again, not delivered", s);
	if (type == LS_TYPE_ACK) {
		ls_frame_set_flags(frame, flags & ~LS_FLAG_ACK_PENDING);
		frame->payload_len = 0;
		return true;
	}
	return false;
}

static void ls_handle_rx(struct ls_ctx *ctx, struct ls_request *rq, struct ls_event *ev)
{
	struct ls_frame *frame = &ev->rx;
	enum ls_frame_type frame_type = ls_frame_get_type(frame);
	bool session_frame = frame_type == LS_TYPE_DATA || frame_type == LS_TYPE_ACK;
	uint32_t acked = 0;
	enum rx_verdict verdict = RX_ACCEPT;
	bool deliver = true;
	uint8_t dlseq = 0;
	int64_t start;
	int ret;

	if (!ls_rx_filter(ctx, frame)) {
		return;
	}

	if (session_frame) {
		verdict = ls_rx_accept(ctx, frame);
		if (verdict == RX_DROP) {
			return;
		}
	}

	/* A node's uplink may confirm its downlink: before its ACK. */
	if (ls_is_coordinator(ctx) && frame_type == LS_TYPE_DATA) {
		ls_coord_dl_uplink(ls_frame_get_src(frame),
				   LS_FLAG_DLSEQ(ls_frame_get_flags(frame)));
	}

	/* Already delivered: its sender only missed the ACK. */
	if (verdict == RX_DUPLICATE) {
		ls_send_ack(ctx, frame, true);
		return;
	}

	if (frame_type == LS_TYPE_ACK && !ls_ack_take_fcnt(frame, &acked)) {
		LS_STAT_INC(ctx, rx_bad_payload);
		return;
	}

	if (!ls_is_coordinator(ctx) && session_frame) {
		deliver = ls_node_downlink_check(ctx, frame, &dlseq);
	}

	/* An empty uplink only confirms a pairing: not for the application. */
	if (ls_is_coordinator(ctx) && frame_type == LS_TYPE_DATA && frame->payload_len == 0) {
		deliver = false;
	}

	/* Handlers see every frame, the response to a request included. */
	start = k_uptime_get();
	if (deliver) {
		ret = ls_dispatch_frame(ctx, frame);
		if (ret < 0) {
			LS_STAT_INC(ctx, rx_handler_errors);
			LOG_WRN("Handler of frame type %u from 0x%04x failed: %d",
				ls_frame_get_type(frame), ls_frame_get_src(frame), ret);
		}
	}
	/* After the handlers: the next uplinks confirm it. */
	if (dlseq != 0) {
		ctx->_session.dl_seq = dlseq;
	}
	if (k_uptime_get() - start > LS_ACK_MAX_DELAY_MS / 2) {
		LOG_WRN("Frame handlers took %lld ms: ACKs may be late", k_uptime_get() - start);
	}

	/* After the handlers: a downlink they queue rides on the ACK. */
	if (frame_type == LS_TYPE_DATA && (ls_frame_get_flags(frame) & LS_FLAG_ACK_REQ) &&
	    ls_frame_get_dst(frame) != LS_BCAST_ADDR) {
		ls_send_ack(ctx, frame, false);
	}

	/*
	 * Checked after the dispatch: a handler may have ended the request.
	 * A frame that is not the response does not touch the timer, so
	 * however many come, the window ends on time. An ACK that names the
	 * request's frame also ends it during the backoff (a late ACK heard
	 * with the radio always on): no need to send it again.
	 */
	if (!(rq->state == REQ_WAIT_RESP ||
	      (rq->state == REQ_BACKOFF && frame_type == LS_TYPE_ACK)) ||
	    frame_type != rq->tx.tx.resp_type ||
	    (rq->tx.tx.resp_src != LS_BCAST_ADDR &&
	     ls_frame_get_src(frame) != rq->tx.tx.resp_src)) {
		return;
	}

	/* An ACK answers the frame it names only: not an earlier request. */
	if (frame_type == LS_TYPE_ACK && acked != rq->fcnt) {
		LOG_DBG("ACK for fcnt %u, waiting for %u", acked, rq->fcnt);
		return;
	}

	ret = rq->tx.tx.resp_cb ? rq->tx.tx.resp_cb(ctx, frame, rq->tx.tx.user_data) : 0;
	if (ret != LS_RESP_IGNORE) {
		ls_request_finish(ctx, rq, ret);
	}
}

static void ls_handle_timeout(struct ls_ctx *ctx, struct ls_request *rq, uint32_t gen)
{
	uint32_t jitter;

	/* For an earlier attempt, or a request that ended meanwhile. */
	if (rq->state != REQ_WAIT_RESP || gen != rq->gen) {
		return;
	}

	if (rq->retries_left == 0) {
		LS_STAT_INC(ctx, tx_timeouts);
		ls_request_finish(ctx, rq, -ETIMEDOUT);
		return;
	}

	rq->retries_left--;
	rq->state = REQ_BACKOFF;
	LS_STAT_INC(ctx, tx_retries);
	ctx->_rx_listen = false;

	sys_rand_get(&jitter, sizeof(jitter));
	ls_req_timer_start(&backoff_timer, rq,
			   K_MSEC(CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS +
				  (jitter % CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS)));
}

static void ls_handle_retry(struct ls_ctx *ctx, struct ls_request *rq, uint32_t gen)
{
	/* Cancelled during the backoff (ls_cancel_request()). */
	if (rq->state != REQ_BACKOFF || gen != rq->gen) {
		return;
	}

	ls_request_send_attempt(ctx, rq);
}

/* Send the requests that waited, once nothing is in flight. */
static void ls_run_deferred(struct ls_ctx *ctx, struct ls_request *rq)
{
	struct ls_event ev;

	while (rq->state == REQ_IDLE && ls_deferred_count > 0) {
		ev = ls_deferred[0];
		ls_deferred_count--;
		memmove(&ls_deferred[0], &ls_deferred[1],
			ls_deferred_count * sizeof(ls_deferred[0]));
		ls_request_start(ctx, rq, &ev);
	}
}

static void ls_thread_fn(void *p1, void *p2, void *p3)
{
	struct ls_ctx *ctx = p1;
	struct ls_request *rq = &ls_req;
	struct ls_event ev;

	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	k_timer_init(&ack_timer, ls_req_timer_cb, NULL);
	k_timer_init(&backoff_timer, ls_req_timer_cb, NULL);

	LOG_INF("LoRa Star thread started");

	while (true) {
		k_msgq_get(&ctx->_msgq, &ev, K_FOREVER);

		switch (ev.type) {
		case LS_EVENT_TX:
			ls_handle_tx(ctx, rq, &ev);
			break;
		case LS_EVENT_RX:
			ls_handle_rx(ctx, rq, &ev);
			break;
		case LS_EVENT_TIMEOUT:
			ls_handle_timeout(ctx, rq, ev.timer.gen);
			break;
		case LS_EVENT_RETRY:
			ls_handle_retry(ctx, rq, ev.timer.gen);
			break;
		case LS_EVENT_CALL:
			ev.call.fn(ctx, ev.call.arg);
			break;
		}

		ls_run_deferred(ctx, rq);

		/* One place decides whether the radio receives. */
		(void)ls_mac_rx_update(ctx);

		ls_dc_level_update(ctx, NULL);
	}
}

int ls_cancel_request(struct ls_ctx *ctx, ls_send_cb done_cb, void *user_data)
{
	struct ls_request *rq = &ls_req;

	/* Not sent yet? */
	for (size_t i = 0; i < ls_deferred_count; i++) {
		if (ls_deferred[i].tx.done_cb != done_cb ||
		    ls_deferred[i].tx.user_data != user_data) {
			continue;
		}
		ls_deferred_count--;
		memmove(&ls_deferred[i], &ls_deferred[i + 1],
			(ls_deferred_count - i) * sizeof(ls_deferred[0]));
		if (done_cb) {
			done_cb(-ECANCELED, user_data);
		}
		return 0;
	}

	if (rq->state == REQ_IDLE || rq->tx.tx.done_cb != done_cb ||
	    rq->tx.tx.user_data != user_data) {
		return -ENOENT;
	}

	ls_request_finish(ctx, rq, -ECANCELED);
	return 0;
}

int ls_post_call(struct ls_ctx *ctx, ls_call_fn fn, void *arg)
{
	struct ls_event ev = {
		.type = LS_EVENT_CALL,
		.call = {.fn = fn, .arg = arg},
	};

	return k_msgq_put(&ctx->_msgq, &ev, K_NO_WAIT);
}

/*
 * Status and statistics
 */

/* Runs in the LoRa Star thread. */
static void ls_status_fill(struct ls_ctx *ctx, struct ls_status *status)
{
	memset(status, 0, sizeof(*status));
	status->role = ctx->role;
	status->addr = ctx->own_addr;
	status->network_key_set = ls_is_network_key_set(ctx);
	status->session_active = ls_is_session_active(ctx);
	/* A node's frames to the coordinator; else frames outside sessions. */
	status->fcnt = ls_is_session_active(ctx) ? ctx->_session.tx_fcnt : ctx->fcnt;
	status->busy = ls_req.state != REQ_IDLE || ls_deferred_count > 0;

#ifdef CONFIG_LORA_STAR_COORDINATOR
	if (ls_is_coordinator(ctx)) {
		struct ls_coord_ctx *coord = ls_coord_get();

		for (int i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
			if (!coord->nodes[i].active) {
				continue;
			}
			status->nodes++;
			if (coord->nodes[i].session.active) {
				status->sessions++;
			}
		}
	}
#endif
}

struct sync_call {
	ls_sync_fn fn;
	void *arg;
	int ret;
	struct k_sem done;
};

static void ls_sync_call_fn(struct ls_ctx *ctx, void *arg)
{
	struct sync_call *call = arg;

	call->ret = call->fn(ctx, call->arg);
	k_sem_give(&call->done);
}

void ls_storage_error(struct ls_ctx *ctx, int err)
{
	LS_STAT_INC(ctx, storage_errors);
	LOG_ERR("Storage error: %d", err);
	ls_notify(ctx, &(struct ls_notify){
			       .type = LS_NOTIFY_STORAGE_ERROR,
			       .result = err,
			       .addr = LS_ADDR_UNASSIGNED,
		       });
}

bool ls_on_sys_workq(void)
{
	return k_current_get() == k_work_queue_thread_get(&k_sys_work_q);
}

int ls_call_sync(struct ls_ctx *ctx, ls_sync_fn fn, void *arg)
{
	struct sync_call call = {.fn = fn, .arg = arg};
	struct ls_event ev = {
		.type = LS_EVENT_CALL,
		.call = {.fn = ls_sync_call_fn, .arg = &call},
	};

	if (ctx == NULL || ctx->radio_dev == NULL) {
		return -ENODEV;
	}
	if (k_is_in_isr()) {
		return -EWOULDBLOCK;
	}
	if (k_current_get() == ls_tid) {
		return fn(ctx, arg);
	}
	/*
	 * The radio driver ends a transmission from the system work queue:
	 * waiting there for the LoRa Star thread may block both.
	 */
	if (ls_on_sys_workq()) {
		LOG_ERR("Waiting for the LoRa Star thread from the system work queue: refused");
		return -EDEADLK;
	}

	k_sem_init(&call.done, 0, 1);
	/* Wait for room: the call must run before call leaves this stack. */
	(void)k_msgq_put(&ctx->_msgq, &ev, K_FOREVER);
	k_sem_take(&call.done, K_FOREVER);
	return call.ret;
}

static int ls_status_sync_fn(struct ls_ctx *ctx, void *arg)
{
	ls_status_fill(ctx, arg);
	return 0;
}

int ls_get_status(struct ls_ctx *ctx, struct ls_status *status)
{
	if (status == NULL) {
		return -EINVAL;
	}

	return ls_call_sync(ctx, ls_status_sync_fn, status);
}

/*
 * Network key, sessions and role
 */

static const uint8_t kcv_input[] = "lora_star kcv";

uint16_t ls_get_network_id(struct ls_ctx *ctx)
{
	/* Derived again only when the key changed. */
	if (!ctx->_netid_valid ||
	    memcmp(ctx->_netid_key, ctx->network_key, LS_NETWORK_KEY_SIZE) != 0) {
		memcpy(ctx->_netid_key, ctx->network_key, LS_NETWORK_KEY_SIZE);
		if (ls_crypto_netid(ctx->network_key, &ctx->_netid) < 0) {
			ctx->_netid_valid = false;
			return LS_NETID_RESERVED;
		}
		ctx->_netid_valid = true;
	}
	return ctx->_netid;
}

/* Runs in the LoRa Star thread: sessions are derived from the network key. */
static void ls_drop_sessions(struct ls_ctx *ctx, bool forget_addr)
{
	if (ls_is_coordinator(ctx)) {
		ls_coord_clear_sessions();
		return;
	}

	memset(&ctx->_session, 0, sizeof(ctx->_session));
	if (forget_addr) {
		ls_set_own_addr(ctx, LS_ADDR_UNASSIGNED);
	}
#ifdef CONFIG_LORA_STAR_NODE
	/* Cleared on purpose: no join until asked (a new key: see below). */
	ls_join_retry_stop();
#endif
}

static int ls_kcv_sync_fn(struct ls_ctx *ctx, void *arg)
{
	if (!ls_is_network_key_set(ctx)) {
		return -ENOENT;
	}

	return ls_crypto_mic(kcv_input, sizeof(kcv_input) - 1, ctx->network_key, arg);
}

int ls_network_key_kcv(struct ls_ctx *ctx, uint8_t kcv[LS_KCV_SIZE])
{
	if (kcv == NULL) {
		return -EINVAL;
	}

	BUILD_ASSERT(LS_KCV_SIZE == LS_MIC_SIZE);

	return ls_call_sync(ctx, ls_kcv_sync_fn, kcv);
}

static int ls_key_update_sync_fn(struct ls_ctx *ctx, void *arg)
{
	int ret;

	ret = ls_storage_save_network_key(arg);
	if (ret == 0) {
		memcpy(ctx->network_key, arg, LS_NETWORK_KEY_SIZE);
		ls_drop_sessions(ctx, true);
		/* Another network: its nodes are not the ones they were for. */
		if (ls_is_coordinator(ctx)) {
			ls_coord_cancel_all();
		}
#ifdef CONFIG_LORA_STAR_NODE
		/* A node joins the new network on its own (retry schedule). */
		if (!ls_is_coordinator(ctx)) {
			ls_join_retry_start(ctx);
		}
#endif
	}
	return ret;
}

int ls_network_key_update(struct ls_ctx *ctx, const uint8_t key[LS_NETWORK_KEY_SIZE])
{
	static const uint8_t zero[LS_NETWORK_KEY_SIZE];

	if (key == NULL || mbedtls_ct_memcmp(key, zero, LS_NETWORK_KEY_SIZE) == 0) {
		return -EINVAL;
	}

	return ls_call_sync(ctx, ls_key_update_sync_fn, (void *)key);
}

int ls_network_key_generate(struct ls_ctx *ctx)
{
	uint8_t key[LS_NETWORK_KEY_SIZE];
	int ret;

	do {
		if (psa_generate_random(key, sizeof(key)) != PSA_SUCCESS) {
			return -EIO;
		}
	} while (key[0] == 0 && memcmp(key, key + 1, sizeof(key) - 1) == 0);

	ret = ls_network_key_update(ctx, key);
	memset(key, 0, sizeof(key));
	return ret;
}

static int ls_key_clear_sync_fn(struct ls_ctx *ctx, void *arg)
{
	int ret;

	ARG_UNUSED(arg);

	ret = ls_storage_delete_network_key();
	if (ret < 0) {
		return ret;
	}

	memset(ctx->network_key, 0, sizeof(ctx->network_key));
	ctx->network_key_found = false;
	ls_drop_sessions(ctx, true);
	if (ls_is_coordinator(ctx)) {
		ls_coord_cancel_all();
	}
	return 0;
}

int ls_network_key_clear(struct ls_ctx *ctx)
{
	return ls_call_sync(ctx, ls_key_clear_sync_fn, NULL);
}

static int ls_session_clear_sync_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);

	ls_drop_sessions(ctx, false);
	return 0;
}

int ls_session_clear(struct ls_ctx *ctx)
{
	return ls_call_sync(ctx, ls_session_clear_sync_fn, NULL);
}

static int ls_rx_always_on_sync_fn(struct ls_ctx *ctx, void *arg)
{
	bool on = arg != NULL;

	if (!on && ls_is_coordinator(ctx)) {
		return -ENOTSUP;
	}

	ctx->always_on_rx = on;
	/* A request waiting for its response still listens. */
	return ls_mac_rx_update(ctx);
}

int ls_set_rx_always_on(struct ls_ctx *ctx, bool on)
{
	return ls_call_sync(ctx, ls_rx_always_on_sync_fn, on ? (void *)1 : NULL);
}

enum ls_role ls_get_boot_role(const struct ls_ctx *ctx)
{
	/* Stays so if none is saved. */
	uint8_t role = LS_DEFAULT_ROLE;

	ARG_UNUSED(ctx);

	if (ls_storage_load_role(&role) < 0 || !ls_role_is_supported(role)) {
		return LS_DEFAULT_ROLE;
	}

	return role;
}

int ls_set_boot_role(struct ls_ctx *ctx, enum ls_role role)
{
	if (ctx == NULL) {
		return -EINVAL;
	}

	if (!ls_role_is_supported(role)) {
		return -ENOTSUP;
	}

	return ls_storage_save_role(role);
}

void ls_get_stats(struct ls_ctx *ctx, struct ls_stats *stats)
{
	uint32_t *out = (uint32_t *)stats;

	if (ctx == NULL || stats == NULL) {
		return;
	}

	for (size_t i = 0; i < LS_STATS_COUNT; i++) {
		out[i] = (uint32_t)atomic_get(&ctx->_stats[i]);
	}
}

void ls_reset_stats(struct ls_ctx *ctx)
{
	if (ctx == NULL) {
		return;
	}

	for (size_t i = 0; i < LS_STATS_COUNT; i++) {
		atomic_clear(&ctx->_stats[i]);
	}
}

BUILD_ASSERT(sizeof(struct ls_stats) == LS_STATS_COUNT * sizeof(uint32_t),
	     "struct ls_stats must hold uint32_t counters only");

/*
 * Public send API
 */

/* Synchronous-wait helper used by the blocking send variants. */
struct ls_sync_wait {
	struct k_sem sem;
	int ret;
};

static void ls_sync_done_cb(int ret, void *user_data)
{
	struct ls_sync_wait *w = user_data;

	w->ret = ret;
	k_sem_give(&w->sem);
}

static int ls_sync_send(int enqueue_ret, struct ls_sync_wait *w)
{
	if (enqueue_ret < 0) {
		return enqueue_ret;
	}
	k_sem_take(&w->sem, K_FOREVER);
	return w->ret;
}

/*
 * Whether this context may wait for a send: checked before anything is
 * queued, whose completion would write to the caller's stack.
 */
static int ls_sync_send_check(void)
{
	if (k_is_in_isr()) {
		return -EWOULDBLOCK;
	}
	/* The frame is sent by the thread that would wait for it. */
	if (k_current_get() == ls_tid) {
		return -EDEADLK;
	}
	/* Its transmission ends from the system work queue. */
	if (ls_on_sys_workq()) {
		LOG_ERR("Blocking send from the system work queue: refused");
		return -EDEADLK;
	}
	return 0;
}

int ls_send_data(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len)
{
	struct ls_sync_wait w;
	int ret = ls_sync_send_check();

	if (ret < 0) {
		return ret;
	}
	k_sem_init(&w.sem, 0, 1);
	return ls_sync_send(ls_send_data_async(ctx, dst, data, len, ls_sync_done_cb, &w), &w);
}

int ls_send_data_ack(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len)
{
	struct ls_sync_wait w;
	int ret = ls_sync_send_check();

	if (ret < 0) {
		return ret;
	}
	k_sem_init(&w.sem, 0, 1);
	return ls_sync_send(ls_send_data_ack_async(ctx, dst, data, len, ls_sync_done_cb, &w), &w);
}

int ls_send_async(struct ls_ctx *ctx, const struct ls_send_req *req)
{
	struct ls_event ev;
	int ret;

	if (!ctx || !req || req->payload_len > LS_MAX_PAYLOAD_SIZE ||
	    (req->payload_len > 0 && !req->payload) ||
	    (req->sf != 0 && req->sf != LS_SF_PAIRING_WINDOW && (req->sf < 7 || req->sf > 12))) {
		return -EINVAL;
	}

	/*
	 * Without a key, the frame is sent with dst's session key, looked up
	 * when it is sent (it may change meanwhile, with a join); refused
	 * here already if there is no session now.
	 */
	if (!req->key && !ls_session_get(ctx, req->dst)) {
		return -ENOTCONN;
	}

	ev.type = LS_EVENT_TX;
	ls_frame_build(&ev.tx.frame, req->type, req->src, req->dst, req->flags);
	if (req->payload_len > 0) {
		ret = ls_frame_set_payload(&ev.tx.frame, req->payload, req->payload_len);
		if (ret < 0) {
			return ret;
		}
	}
	/* After the build, which clears it. */
	ev.tx.frame.sf = req->sf;
	ev.tx.use_session = req->key == NULL;
	if (req->key) {
		memcpy(ev.tx.key, req->key, LS_NETWORK_KEY_SIZE);
	}
	ev.tx.resp_type = req->resp_type;
	ev.tx.resp_src = req->resp_src;
	ev.tx.timeout_ms = req->timeout_ms;
	ev.tx.resp_len = req->resp_len;
	ev.tx.guard_ms = req->guard_ms;
	ev.tx.once = req->once;
	ev.tx.resp_cb = req->resp_cb;
	ev.tx.done_cb = req->done_cb;
	ev.tx.user_data = req->user_data;

	return k_msgq_put(&ctx->_msgq, &ev, K_NO_WAIT);
}

int ls_send_data_async(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len,
		       ls_send_cb done_cb, void *user_data)
{
	if (ctx == NULL) {
		return -EINVAL;
	}

	return ls_send_async(ctx, &(struct ls_send_req){
					  .type = LS_TYPE_DATA,
					  .src = ctx->own_addr,
					  .dst = dst,
					  .payload = data,
					  .payload_len = len,
					  .done_cb = done_cb,
					  .user_data = user_data,
				  });
}

int ls_send_data_ack_async(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len,
			   ls_send_cb done_cb, void *user_data)
{
	if (ctx == NULL) {
		return -EINVAL;
	}

	return ls_send_async(ctx, &(struct ls_send_req){
					  .type = LS_TYPE_DATA,
					  .flags = LS_FLAG_ACK_REQ,
					  .src = ctx->own_addr,
					  .dst = dst,
					  .payload = data,
					  .payload_len = len,
					  .resp_type = LS_TYPE_ACK,
					  .resp_src = dst,
					  .done_cb = done_cb,
					  .user_data = user_data,
				  });
}
