/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Events of the LoRa Star thread.
 */

#ifndef LORA_STAR_EVENT_H
#define LORA_STAR_EVENT_H

#include <stddef.h>
#include <lora_star/lora_star.h>
#include <lora_star/frame.h>
#include "lora_star_internal.h"

/**
 * @brief Function run in the LoRa Star thread by an @ref LS_EVENT_CALL event.
 *
 * @param ctx  LoRa Star context.
 * @param arg  As given to @ref ls_post_call().
 */
typedef void (*ls_call_fn)(struct ls_ctx *ctx, void *arg);

/**
 * @brief Kinds of events the LoRa Star thread handles.
 *
 * They all go through one queue (@c ls_ctx::_msgq), and the thread handles
 * them one at a time.
 */
enum ls_event_type {
	/** Frame received from the radio; DATA/ACK not verified yet. */
	LS_EVENT_RX,
	/** Frame to send, from @ref ls_send_async(). */
	LS_EVENT_TX,
	/** The response window of the request in flight ended: retry, or fail. */
	LS_EVENT_TIMEOUT,
	/** The backoff before a retry ended: send the request again. */
	LS_EVENT_RETRY,
	/** Function to run in the thread, from @ref ls_post_call(). */
	LS_EVENT_CALL,
};

/**
 * @brief An event for the LoRa Star thread.
 */
struct ls_event {
	/** Kind of event: tells which member of the union is set. */
	enum ls_event_type type;
	union {
		/** LS_EVENT_RX: received frame. */
		struct ls_frame rx;

		/** LS_EVENT_TX: transmit a frame. */
		struct {
			/** The frame; NETID, FCNT and MIC are set when it is sent. */
			struct ls_frame frame;
			/** Signing/encryption key, unless @c use_session. */
			uint8_t key[LS_NETWORK_KEY_SIZE];
			/**
			 * Use the destination's session key, looked up when
			 * the frame is sent (each attempt of a request).
			 */
			bool use_session;
			/**
			 * Frame type of the expected response (LS_TYPE_*), or
			 * LS_TYPE_NONE when no response is wanted.
			 */
			enum ls_frame_type resp_type;
			/**
			 * Source address of the expected response.
			 * Use LS_BCAST_ADDR to match any source.
			 */
			uint16_t resp_src;
			/**
			 * Response window in milliseconds; 0 to compute it (see
			 * @c ls_send_req::timeout_ms).
			 */
			uint32_t timeout_ms;
			/** Payload length of the response (see @ref ls_send_req). */
			size_t resp_len;
			/** Added to the window computed from @c resp_len, in ms. */
			uint32_t guard_ms;
			/** A single attempt: no retry. */
			bool once;
			/** Checks a frame that may be the response; may be NULL. */
			ls_resp_cb resp_cb;
			/** Called once the send ended; may be NULL. */
			ls_send_cb done_cb;
			/** Forwarded to @c resp_cb and @c done_cb. */
			void *user_data;
		} tx;

		/** LS_EVENT_TIMEOUT, LS_EVENT_RETRY: a timer ended. */
		struct {
			/** Attempt the timer was started for (@c ls_request::gen). */
			uint32_t gen;
		} timer;

		/** LS_EVENT_CALL: function to run, and its argument. */
		struct {
			/** The function. */
			ls_call_fn fn;
			/** Its argument. */
			void *arg;
		} call;
	};
};

/**
 * @brief Run @p fn(ctx, @p arg) in the LoRa Star thread.
 *
 * For state that frame handlers also touch (e.g. the coordinator node
 * table, which has no lock of its own): running there serialises it with
 * frame handling.  Returns at once: @p fn runs later.  Safe from any thread
 * or ISR.
 *
 * @param ctx  LoRa Star context.
 * @param fn   Function to run.
 * @param arg  Forwarded to @p fn; must be valid when it runs.
 * @return 0 when queued, -ENOMSG when the event queue is full.
 */
int ls_post_call(struct ls_ctx *ctx, ls_call_fn fn, void *arg);

/**
 * @brief Function run in the LoRa Star thread by @ref ls_call_sync().
 *
 * @param ctx  LoRa Star context.
 * @param arg  As given to @ref ls_call_sync().
 * @return What @ref ls_call_sync() returns.
 */
typedef int (*ls_sync_fn)(struct ls_ctx *ctx, void *arg);

/**
 * @brief Run @p fn(ctx, @p arg) in the LoRa Star thread and wait for it.
 *
 * Runs @p fn directly when called from the LoRa Star thread.  Refused
 * from the system work queue: the radio driver ends a transmission from
 * it, which the LoRa Star thread may be waiting for.
 *
 * @param ctx  LoRa Star context.
 * @param fn   Function to run.
 * @param arg  Forwarded to @p fn.
 * @return What @p fn returned, -ENODEV if @ref ls_init() was not called,
 *         -EWOULDBLOCK from an ISR, -EDEADLK from the system work queue.
 */
int ls_call_sync(struct ls_ctx *ctx, ls_sync_fn fn, void *arg);

/**
 * @brief Check whether the caller runs on the system work queue.
 *
 * Such a caller must not wait for the LoRa Star thread (see
 * @ref ls_call_sync()).
 *
 * @return true on the system work queue.
 */
bool ls_on_sys_workq(void);

#endif /* LORA_STAR_EVENT_H */
