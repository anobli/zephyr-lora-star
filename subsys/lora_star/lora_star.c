/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <psa/crypto.h>
#include <zephyr/sys/util.h>
#include <mbedtls/constant_time.h>
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/logging/log.h>

#include <lora_star/lora_star.h>
#include <lora_star/mac.h>
#include <lora_star/coord.h>
#include <lora_star/join.h>
#ifdef CONFIG_LORA_STAR_NODE
#include <zephyr/drivers/hwinfo.h>
#endif

#include "coord_internal.h"
#include "crypto.h"
#include "event.h"
#include "frame_internal.h"
#include "join_internal.h"
#include "lora_star_internal.h"
#include "mac.h"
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

static struct k_timer ack_timer;
static struct k_timer backoff_timer;

static void ls_ack_timer_cb(struct k_timer *timer)
{
	struct ls_event ev = {.type = LS_EVENT_TIMEOUT};

	ARG_UNUSED(timer);
	k_msgq_put(&ls_ctx_instance._msgq, &ev, K_NO_WAIT);
}

static void ls_backoff_timer_cb(struct k_timer *timer)
{
	struct ls_event ev = {.type = LS_EVENT_RETRY};

	ARG_UNUSED(timer);
	k_msgq_put(&ls_ctx_instance._msgq, &ev, K_NO_WAIT);
}

/*
 * In-thread state tracking one in-flight TX that is waiting for a response.
 * Only one such TX can be pending at a time; the thread serialises all sends.
 */
struct ls_pending {
	/** Waiting for the response to saved_tx. */
	bool active;
	/** Between two attempts: saved_tx is sent again when the backoff ends. */
	bool retry_pending;
	enum ls_frame_type resp_type;
	uint16_t resp_src;
	int retries;
	uint32_t timeout_ms;
	/** End of the current response window (k_uptime_get()). */
	int64_t deadline;
	struct ls_event saved_tx;
};

/* The in-flight request, owned by the LoRa Star thread. */
static struct ls_pending ls_pending_state;

/*
 * Requests that want a response, waiting for the one in flight to end, in
 * order.  Only one request at a time can listen for its response.
 */
#define LS_DEFERRED_MAX 4
static struct ls_event ls_deferred[LS_DEFERRED_MAX];
static size_t ls_deferred_count;

static bool ls_request_in_progress(const struct ls_pending *ps)
{
	return ps->active || ps->retry_pending;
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
	memset(ctx->network_key, 0, sizeof(ctx->network_key));
	memset(ctx->_handlers, 0, sizeof(ctx->_handlers));

	ctx->_session_rx_fcnt = 0;
	ctx->_session_active = false;
	memset(ctx->_session_key, 0, sizeof(ctx->_session_key));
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
		}
	}
#endif

done:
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
		ret = ls_storage_save_network_key(ctx);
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
	ctx->always_on_rx = true;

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

	ls_mac_recv(ctx);

	return 0;
}
#endif

#ifdef CONFIG_LORA_STAR_NODE
static bool ls_node_replay_check(struct ls_ctx *ctx, uint16_t src, uint32_t fcnt)
{
	if (!ls_is_session_active(ctx) || src != LS_COORD_ADDR || fcnt <= ctx->_session_rx_fcnt) {
		return false;
	}

	ctx->_session_rx_fcnt = fcnt;
	return true;
}
#else /* !CONFIG_LORA_STAR_NODE */
/* Node role not built — never called by ls_replay_check(), but keeps that
 * dispatch free of #ifdef.
 */
static bool ls_node_replay_check(struct ls_ctx *ctx, uint16_t src, uint32_t fcnt)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(src);
	ARG_UNUSED(fcnt);
	return true;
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

	return ctx->_session_active;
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
	ARG_UNUSED(ctx);

	if (handler) {
		handler->cb = NULL;
	}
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
 * Dispatch a frame to all matching registered handlers.
 * Returns true if any handler returned a negative value (i.e., consumed the frame).
 */
static bool ls_dispatch_frame(struct ls_ctx *ctx, struct ls_frame *frame)
{
	bool consumed = false;
	int i;

	k_mutex_lock(&ctx->_handlers_lock, K_FOREVER);

	for (i = 0; i < CONFIG_LORA_STAR_MAX_FRAME_CBS; i++) {
		if (ctx->_handlers[i].cb == NULL) {
			continue;
		}
		if (!ls_frame_matches_filter(frame, &ctx->_handlers[i].filter)) {
			continue;
		}
		if (ctx->_handlers[i].cb(ctx, frame, ctx->_handlers[i].user_data) < 0) {
			consumed = true;
			break;
		}
	}

	k_mutex_unlock(&ctx->_handlers_lock);
	return consumed;
}

/*
 * Thread event handlers
 */

static void ls_arm_timer(struct ls_pending *ps)
{
	ps->deadline = k_uptime_get() + ps->timeout_ms;
	k_timer_start(&ack_timer, K_MSEC(ps->timeout_ms), K_NO_WAIT);
}

/*
 * Wait for the rest of the response window, after a frame that looked like
 * the response turned out not to be (stopping the timer to check it).
 * Never longer: frames that are not the response, however many, must not
 * delay the timeout.  If the window ended meanwhile, its timeout is already
 * queued.
 */
static void ls_resume_timer(struct ls_pending *ps)
{
	int64_t left = ps->deadline - k_uptime_get();

	if (k_timer_status_get(&ack_timer) > 0) {
		return;
	}

	k_timer_start(&ack_timer, K_MSEC(MAX(left, 0)), K_NO_WAIT);
}

static void ls_pending_clear(struct ls_ctx *ctx, struct ls_pending *ps, int ret)
{
	ls_send_cb done_cb;
	void *user_data;

	done_cb = ps->saved_tx.tx.done_cb;
	user_data = ps->saved_tx.tx.user_data;
	ps->active = false;

	if (!ctx->always_on_rx) {
		ls_mac_rx_stop(ctx);
	}

	if (done_cb) {
		done_cb(ret, user_data);
	}
}

static void ls_handle_tx(struct ls_ctx *ctx, struct ls_pending *ps, const struct ls_event *ev)
{
	/* Copy so ls_mac_send() can modify in place without corrupting saved_tx for retries. */
	struct ls_frame frame = ev->tx.frame;
	int ret;

	if (ev->tx.want_resp && ls_request_in_progress(ps)) {
		/* Sent by ls_run_deferred() once the request in flight ends. */
		if (ls_deferred_count < LS_DEFERRED_MAX) {
			ls_deferred[ls_deferred_count++] = *ev;
		} else if (ev->tx.done_cb) {
			ev->tx.done_cb(-EBUSY, ev->tx.user_data);
		}
		return;
	}

	if (!ctx->always_on_rx) {
		ls_mac_rx_stop(ctx);
	}

	ret = ls_mac_send(ctx, &frame, ev->tx.key);

	if (ret < 0 || !ev->tx.want_resp) {
		/* Sent during a response window: keep listening for the response. */
		if (ps->active && !ctx->always_on_rx) {
			ls_mac_recv(ctx);
		}
		if (ev->tx.done_cb) {
			ev->tx.done_cb(ret, ev->tx.user_data);
		}
		return;
	}

	if (!ctx->always_on_rx) {
		ls_mac_recv(ctx);
	}

	ps->active = true;
	ps->resp_type = ev->tx.resp_type;
	ps->resp_src = ev->tx.resp_src;
	ps->retries = CONFIG_LORA_STAR_TX_MAX_RETRIES;
	/*
	 * An ACK from the coordinator may carry a downlink (ls_coord_send()),
	 * so a node waits long enough to receive the largest one.
	 */
	ps->timeout_ms =
		ev->tx.timeout_ms
			? ev->tx.timeout_ms
			: (ls_mac_airtime_ms(ctx, LS_FRAME_SIZE(ev->tx.frame.payload_len)) +
			   ls_mac_airtime_ms(ctx, LS_FRAME_SIZE(ls_is_coordinator(ctx)
									? 0
									: LS_MAX_PAYLOAD_SIZE)) +
			   CONFIG_LORA_STAR_ACK_GUARD_MS + LS_DATA_ACK_PROC_GUARD_MS);
	ps->saved_tx = *ev;

	ls_arm_timer(ps);
}

/*
 * Dispatches to the role-specific anti-replay check.  Assumes at least one of
 * CONFIG_LORA_STAR_COORDINATOR / CONFIG_LORA_STAR_NODE is enabled; unenforced,
 * but a build with neither has no role to run anyway.
 */
static bool ls_replay_check(struct ls_ctx *ctx, uint16_t src, uint32_t fcnt)
{
	if (ls_is_coordinator(ctx)) {
		return ls_coord_replay_check(ctx, src, fcnt);
	}
	return ls_node_replay_check(ctx, src, fcnt);
}

static const uint8_t *ls_resolve_rx_key(struct ls_ctx *ctx, uint16_t src);

/*
 * Authenticate, decrypt and replay-check a received DATA/ACK frame.  Done
 * here, in the thread that also installs and drops sessions, so a frame is
 * always checked against one consistent session.
 */
static bool ls_rx_accept(struct ls_ctx *ctx, struct ls_frame *frame)
{
	uint16_t src = ls_frame_get_src(frame);
	const uint8_t *key = ls_resolve_rx_key(ctx, src);

	if (!key) {
		LOG_WRN("No active session for 0x%04x, dropping frame", src);
		LS_STAT_INC(ctx, rx_no_session);
		/*
		 * Only the coordinator replies, and only for a node it
		 * already knows about (ls_coord_notify_allowed() also
		 * rate-limits) — an unrecognised address gets nothing,
		 * so this can't be used to make the coordinator chatter
		 * back to arbitrary spoofed addresses.
		 */
		if (ls_is_coordinator(ctx) && ls_coord_notify_allowed(src)) {
			(void)ls_send_async(ctx, LS_TYPE_SESSION_UNKNOWN, LS_COORD_ADDR, src, 0,
					    NULL, 0, ctx->network_key, false, 0, 0, 0, NULL, NULL);
		}
		return false;
	}

	if (ls_frame_check_signature(frame, key) < 0) {
		LOG_WRN("MIC check failed, dropping frame");
		LS_STAT_INC(ctx, rx_mic_errors);
		return false;
	}
	if (ls_frame_decrypt(frame, key) < 0) {
		LOG_WRN("Decryption failed, dropping frame");
		LS_STAT_INC(ctx, rx_mic_errors);
		return false;
	}

	/* After the MIC check: it advances the peer's counter. */
	if (!ls_replay_check(ctx, src, ls_frame_get_fcnt(frame))) {
		LOG_WRN("Replayed frame from 0x%04x (fcnt=%u), dropping", src,
			ls_frame_get_fcnt(frame));
		LS_STAT_INC(ctx, rx_replays);
		return false;
	}

	return true;
}

static void ls_handle_rx(struct ls_ctx *ctx, struct ls_pending *ps, struct ls_event *ev)
{
	struct ls_frame *frame = &ev->rx;
	enum ls_frame_type frame_type = ls_frame_get_type(frame);
	uint16_t frame_src = ls_frame_get_src(frame);
	uint8_t saved_frame_type = ls_frame_get_type(&ps->saved_tx.tx.frame);
	bool matched = false;
	bool consumed;

	if ((frame_type == LS_TYPE_DATA || frame_type == LS_TYPE_ACK) &&
	    !ls_rx_accept(ctx, frame)) {
		return;
	}

	if (ps->active && frame_type == ps->resp_type &&
	    (ps->resp_src == LS_BCAST_ADDR || frame_src == ps->resp_src)) {
		k_timer_stop(&ack_timer);
		matched = true;
	}

	consumed = ls_dispatch_frame(ctx, frame);

	if (!matched) {
		return;
	}

	/*
	 * For DATA/ACK responses ls_rx_accept() already verified the MIC, so a match
	 * is always valid.  For PAIR_REQ responses (PAIR_ACCEPT), the dispatch
	 * handler verifies the pairing MIC; if it returns 0 (not consumed) the
	 * frame was rejected and we keep waiting.
	 */
	if (saved_frame_type == LS_TYPE_DATA || saved_frame_type == LS_TYPE_ACK || consumed) {
		ls_pending_clear(ctx, ps, 0);
	} else {
		/* Not consumed — MIC mismatch or wrong network; keep waiting. */
		ls_resume_timer(ps);
	}
}

static void ls_handle_timeout(struct ls_ctx *ctx, struct ls_pending *ps)
{
	uint32_t jitter;

	if (!ps->active) {
		return;
	}

	if (ps->retries > 0) {
		ps->retries--;
		ps->active = false;
		LS_STAT_INC(ctx, tx_retries);

		if (!ctx->always_on_rx) {
			ls_mac_rx_stop(ctx);
		}

		sys_rand_get(&jitter, sizeof(jitter));
		ps->retry_pending = true;
		k_timer_start(&backoff_timer,
			      K_MSEC(CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS +
				     (jitter % CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS)),
			      K_NO_WAIT);
		return;
	}

	LS_STAT_INC(ctx, tx_timeouts);
	ls_pending_clear(ctx, ps, -ETIMEDOUT);
}

static void ls_handle_retry(struct ls_ctx *ctx, struct ls_pending *ps)
{
	int remaining = ps->retries;

	/* Cancelled during the backoff (ls_cancel_request()). */
	if (!ps->retry_pending) {
		return;
	}
	ps->retry_pending = false;

	ls_handle_tx(ctx, ps, &ps->saved_tx);
	if (ps->active) {
		ps->retries = remaining;
	}
}

/* Send the requests that waited, once nothing is in flight. */
static void ls_run_deferred(struct ls_ctx *ctx, struct ls_pending *ps)
{
	struct ls_event ev;

	while (!ls_request_in_progress(ps) && ls_deferred_count > 0) {
		ev = ls_deferred[0];
		ls_deferred_count--;
		memmove(&ls_deferred[0], &ls_deferred[1],
			ls_deferred_count * sizeof(ls_deferred[0]));
		ls_handle_tx(ctx, ps, &ev);
	}
}

static void ls_thread_fn(void *p1, void *p2, void *p3)
{
	struct ls_ctx *ctx = p1;
	struct ls_pending *pending = &ls_pending_state;
	struct ls_event ev;

	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	k_timer_init(&ack_timer, ls_ack_timer_cb, NULL);
	k_timer_init(&backoff_timer, ls_backoff_timer_cb, NULL);

	LOG_INF("LoRa Star thread started");

	while (true) {
		k_msgq_get(&ctx->_msgq, &ev, K_FOREVER);

		switch (ev.type) {
		case LS_EVENT_TX:
			ls_handle_tx(ctx, pending, &ev);
			break;
		case LS_EVENT_RX:
			ls_handle_rx(ctx, pending, &ev);
			break;
		case LS_EVENT_TIMEOUT:
			ls_handle_timeout(ctx, pending);
			break;
		case LS_EVENT_RETRY:
			ls_handle_retry(ctx, pending);
			break;
		case LS_EVENT_CALL:
			ev.call.fn(ctx, ev.call.arg);
			break;
		}

		ls_run_deferred(ctx, pending);
	}
}

int ls_cancel_request(struct ls_ctx *ctx, ls_send_cb done_cb, void *user_data)
{
	struct ls_pending *ps = &ls_pending_state;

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

	if (!ls_request_in_progress(ps) || ps->saved_tx.tx.done_cb != done_cb ||
	    ps->saved_tx.tx.user_data != user_data) {
		return -ENOENT;
	}

	k_timer_stop(&ack_timer);
	k_timer_stop(&backoff_timer);
	ps->retry_pending = false;
	ls_pending_clear(ctx, ps, -ECANCELED);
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
	status->fcnt = ctx->fcnt;
	status->busy = ls_request_in_progress(&ls_pending_state) || ls_deferred_count > 0;

#ifdef CONFIG_LORA_STAR_COORDINATOR
	if (ls_is_coordinator(ctx)) {
		struct ls_coord_ctx *coord = ls_coord_get();

		for (int i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
			if (!coord->nodes[i].active) {
				continue;
			}
			status->nodes++;
			if (coord->nodes[i].session_active) {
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

/* Runs in the LoRa Star thread: sessions are derived from the network key. */
static void ls_drop_sessions(struct ls_ctx *ctx, bool forget_addr)
{
	if (ls_is_coordinator(ctx)) {
		ls_coord_clear_sessions();
		return;
	}

	ctx->_session_active = false;
	ctx->_session_rx_fcnt = 0;
	memset(ctx->_session_key, 0, sizeof(ctx->_session_key));
	if (forget_addr) {
		ls_set_own_addr(ctx, LS_ADDR_UNASSIGNED);
	}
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
	uint8_t old[LS_NETWORK_KEY_SIZE];
	int ret;

	memcpy(old, ctx->network_key, sizeof(old));
	memcpy(ctx->network_key, arg, LS_NETWORK_KEY_SIZE);

	ret = ls_storage_save_network_key(ctx);
	if (ret < 0) {
		memcpy(ctx->network_key, old, sizeof(old));
	} else {
		ls_drop_sessions(ctx, true);
	}

	memset(old, 0, sizeof(old));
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
	if (on) {
		return ls_mac_recv(ctx);
	}

	/* A request waiting for its response still needs to listen. */
	if (!ls_pending_state.active) {
		return ls_mac_rx_stop(ctx);
	}
	return 0;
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

/*
 * Resolves the key to use for an outgoing DATA/ACK frame addressed to dst:
 * the node's own session key when sending to the coordinator, or that
 * node's session key when the coordinator is sending. NULL if dst has no
 * active session yet. Mirrors ls_replay_check()'s role-based dispatch.
 */
static const uint8_t *ls_resolve_tx_key(struct ls_ctx *ctx, uint16_t dst)
{
	if (ls_is_coordinator(ctx)) {
		return ls_coord_get_session_key(dst);
	}
	return ls_is_session_active(ctx) ? ctx->_session_key : NULL;
}

/*
 * Resolves the key to use for verifying/decrypting a received DATA/ACK
 * frame claiming to be from src: the node's own session key when src is
 * the coordinator, or that node's session key when this is the coordinator
 * receiving from src. NULL if src has no active session — replay-proofing
 * a stale or forged session comes from there being no valid key to
 * authenticate against, not from a saved counter.
 */
static const uint8_t *ls_resolve_rx_key(struct ls_ctx *ctx, uint16_t src)
{
	if (ls_is_coordinator(ctx)) {
		return ls_coord_get_session_key(src);
	}
	return (src == LS_COORD_ADDR && ls_is_session_active(ctx)) ? ctx->_session_key : NULL;
}

int ls_send_ack(struct ls_ctx *ctx, uint16_t dst)
{
	uint8_t downlink[LS_MAX_PAYLOAD_SIZE];
	size_t downlink_len = 0;
	ls_send_cb downlink_cb = NULL;
	void *downlink_cb_ud = NULL;
	bool has_downlink = false;
	struct ls_frame frame;
	const uint8_t *key;
	int ret;

	key = ls_resolve_tx_key(ctx, dst);
	if (!key) {
		return -ENOTCONN;
	}

	/* Piggyback the downlink queued with ls_coord_send(), if any. */
	if (ls_is_coordinator(ctx)) {
		has_downlink = ls_coord_take_downlink(dst, downlink, &downlink_len, &downlink_cb,
						      &downlink_cb_ud);
	}

	ls_frame_build(&frame, LS_TYPE_ACK, ctx->own_addr, dst,
		       has_downlink ? LS_FLAG_ACK_PENDING : 0);
	if (has_downlink) {
		(void)ls_frame_set_payload(&frame, downlink, downlink_len);
	}

	ret = ls_mac_send(ctx, &frame, key);

	if (has_downlink && downlink_cb) {
		downlink_cb(ret, downlink_cb_ud);
	}

	return ret;
}

/*
 * Synchronous-wait helper used by the blocking send variants.
 * Must NOT be called from the LoRa Star thread itself.
 */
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

int ls_send_data(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len)
{
	struct ls_sync_wait w;

	k_sem_init(&w.sem, 0, 1);
	return ls_sync_send(ls_send_data_async(ctx, dst, data, len, ls_sync_done_cb, &w), &w);
}

int ls_send_data_ack(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len)
{
	struct ls_sync_wait w;

	k_sem_init(&w.sem, 0, 1);
	return ls_sync_send(ls_send_data_ack_async(ctx, dst, data, len, ls_sync_done_cb, &w), &w);
}

int ls_send_async(struct ls_ctx *ctx, enum ls_frame_type type, uint16_t src, uint16_t dst,
		  uint8_t flags, const uint8_t *payload, size_t payload_len, const uint8_t *key,
		  bool want_resp, enum ls_frame_type resp_type, uint16_t resp_src,
		  uint32_t timeout_ms, ls_send_cb done_cb, void *user_data)
{
	struct ls_event ev;
	int ret;

	if (!ctx || payload_len > LS_MAX_PAYLOAD_SIZE || (payload_len > 0 && !payload)) {
		return -EINVAL;
	}

	if (!key) {
		key = ls_resolve_tx_key(ctx, dst);
		if (!key) {
			return -ENOTCONN;
		}
	}

	ev.type = LS_EVENT_TX;
	ls_frame_build(&ev.tx.frame, type, src, dst, flags);
	if (payload_len > 0) {
		ret = ls_frame_set_payload(&ev.tx.frame, payload, payload_len);
		if (ret < 0) {
			return ret;
		}
	}
	memcpy(ev.tx.key, key, LS_NETWORK_KEY_SIZE);
	ev.tx.want_resp = want_resp;
	ev.tx.resp_type = resp_type;
	ev.tx.resp_src = resp_src;
	ev.tx.timeout_ms = timeout_ms;
	ev.tx.done_cb = done_cb;
	ev.tx.user_data = user_data;

	return k_msgq_put(&ctx->_msgq, &ev, K_NO_WAIT);
}

int ls_send_data_async(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len,
		       ls_send_cb done_cb, void *user_data)
{
	if (ctx == NULL) {
		return -EINVAL;
	}

	return ls_send_async(ctx, LS_TYPE_DATA, ctx->own_addr, dst, 0, data, len, NULL, false, 0,
			     LS_BCAST_ADDR, 0, done_cb, user_data);
}

int ls_send_data_ack_async(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len,
			   ls_send_cb done_cb, void *user_data)
{
	if (ctx == NULL) {
		return -EINVAL;
	}

	return ls_send_async(ctx, LS_TYPE_DATA, ctx->own_addr, dst, LS_FLAG_ACK_REQ, data, len,
			     NULL, true, LS_TYPE_ACK, dst, 0, done_cb, user_data);
}
