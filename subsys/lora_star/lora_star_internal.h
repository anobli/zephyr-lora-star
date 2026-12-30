/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Stack core, internal API.
 */

#ifndef LS_LORA_STAR_INTERNAL_H
#define LS_LORA_STAR_INTERNAL_H

#include <lora_star/lora_star.h>

/**
 * @brief Start a session: counters at 0, a new @c gen, active.
 *
 * @param session  Session to start; its previous content is lost.
 * @param key      Its key.
 */
void ls_session_start(struct ls_session *session, const uint8_t key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Set the network key.
 *
 * In RAM only: a node that pairs saves the key it received first, then sets
 * it here and joins with it (see lora_star/join.h).
 *
 * @param ctx  LoRa Star context.
 * @param key  16-byte network key.
 */
void ls_set_network_key(struct ls_ctx *ctx, const uint8_t key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Set the device's own short address.
 *
 * A node takes the address its JOIN_ACCEPT gives; the coordinator takes
 * @ref LS_COORD_ADDR.  The frames sent after that have it as their source.
 *
 * @param ctx   LoRa Star context.
 * @param addr  Short address.
 */
void ls_set_own_addr(struct ls_ctx *ctx, uint16_t addr);

/**
 * @brief Network ID of this device's network (derived from its network
 *        key, see ls_crypto_netid()).
 *
 * Call from the LoRa Star thread (frame callbacks) or while nothing
 * changes the network key.
 *
 * @param ctx LoRa Star context.
 * @return The network ID (that of an all-zero key if no key is set), or
 *         @ref LS_NETID_RESERVED if it could not be computed.
 */
uint16_t ls_get_network_id(struct ls_ctx *ctx);

/** Returned by an @c ls_resp_cb: the frame is not the response, keep waiting. */
#define LS_RESP_IGNORE 1

/**
 * @brief Check a frame that may be the response to a request.
 *
 * Called from the LoRa Star thread for each frame of the expected type and
 * source received while the request waits for its response, after the
 * frame was dispatched to the registered frame handlers.  Not called for
 * a frame received between two attempts.
 *
 * @param ctx        LoRa Star context.
 * @param frame      The received frame (DATA/ACK already verified and decrypted).
 * @param user_data  The request's @c user_data.
 * @return 0 if it is the response: the request ends with 0;
 *         @ref LS_RESP_IGNORE if not (wrong MIC, not for us): keep waiting,
 *         the window is not extended;
 *         a negative errno to end the request with that error.
 */
typedef int (*ls_resp_cb)(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data);

/**
 * @brief Value of @c ls_send_req::sf for the join and the confirmation that
 *        follow a pairing.
 *
 * Each attempt is sent at LS_PAIRING_SF while the coordinator listens at it
 * (its PAIR_ACCEPT says until when), at CONFIG_LORA_STAR_MODEM_SF after.
 */
#define LS_SF_PAIRING_WINDOW 0xFF

/**
 * @brief A frame to send, for @ref ls_send_async().
 *
 * Unset fields are 0 / NULL: build it with designated initialisers.
 */
struct ls_send_req {
	/** Frame type (LS_TYPE_*). */
	enum ls_frame_type type;
	/** Frame flags (combination of LS_FLAG_* constants). */
	uint8_t flags;
	/** Source address; @c ctx->own_addr for DATA and ACK frames. */
	uint16_t src;
	/** Destination address. */
	uint16_t dst;
	/** Payload, copied; NULL when @c payload_len is 0. */
	const uint8_t *payload;
	/** Payload length (0 to @ref LS_MAX_PAYLOAD_SIZE). */
	size_t payload_len;
	/**
	 * Signing (and, for DATA/ACK, encryption) key, copied.  NULL, for
	 * DATA and ACK only, uses @c dst's session key, looked up when the
	 * frame is sent: for a request, at each attempt, so one queued
	 * before a join is sent with the new session.
	 */
	const uint8_t *key;
	/**
	 * Type of the expected response, making this a request: it waits for
	 * the response, and is sent again (up to @c
	 * CONFIG_LORA_STAR_TX_MAX_RETRIES times) when none comes.  @ref
	 * LS_TYPE_NONE for a frame that wants no response.  One request is in
	 * flight at a time: one started meanwhile waits for it to end (up to 4
	 * wait, after which @c done_cb gets -EBUSY).
	 */
	enum ls_frame_type resp_type;
	/** Source of the expected response; @ref LS_BCAST_ADDR matches any. */
	uint16_t resp_src;
	/**
	 * Response window of each attempt (ms); 0 computes it from airtime,
	 * at the SF of the attempt: see @c resp_len and @c guard_ms.
	 */
	uint32_t timeout_ms;
	/**
	 * For a computed window (@c timeout_ms 0): payload length of the
	 * response, the window then being its time on air plus
	 * CONFIG_LORA_STAR_ACK_GUARD_MS plus @c guard_ms.  0 for an ACK,
	 * which may carry a downlink to a node.
	 */
	size_t resp_len;
	/** Added to a window computed from @c resp_len (ms). */
	uint32_t guard_ms;
	/** A single attempt: no retry (CONFIG_LORA_STAR_TX_MAX_RETRIES ignored). */
	bool once;
	/**
	 * Spreading factor: 0 for CONFIG_LORA_STAR_MODEM_SF, 7 to 12, or
	 * @ref LS_SF_PAIRING_WINDOW.
	 */
	uint8_t sf;
	/**
	 * Checks a frame that may be the response; NULL accepts the first
	 * frame of type @c resp_type from @c resp_src.  Only DATA and ACK
	 * frames are authenticated before this: any other response type
	 * needs a @c resp_cb that checks its MIC.
	 */
	ls_resp_cb resp_cb;
	/**
	 * Called once the frame was sent (no response wanted), or the request
	 * ended: 0 on success, what @c resp_cb returned, -ETIMEDOUT when all
	 * attempts got no response, -EAGAIN when an attempt did not fit in
	 * the duty cycle, -EBUSY when too many requests wait,
	 * -ECANCELED when the request is cancelled, -ENOTCONN when @c key is
	 * NULL and the session was dropped meanwhile, negative errno on other
	 * failures.  May be NULL.
	 */
	ls_send_cb done_cb;
	/** Forwarded to @c resp_cb and @c done_cb. */
	void *user_data;
};

/**
 * @brief Low-level async frame send.
 *
 * Builds a frame from @p req, enqueues it for the LoRa Star thread, and
 * invokes @c req->done_cb when the send has completed (or failed).
 * Safe to call from any context including ISRs and the system workqueue.
 *
 * What is done to the frame when it is sent depends on its type:
 *
 * - DATA / ACK, usually with @c key NULL: takes the next counter of the
 *   session with @c dst (a retry keeps its counter), then is encrypted and
 *   signed with the key of that session.
 *
 * - PAIR_ACCEPT / JOIN_ACCEPT: takes the next value of @c ctx->fcnt, then is
 *   signed with @c key.
 *
 * - PAIR_REQ / JOIN_REQ / SESSION_UNKNOWN / COORD_HELLO: has the counter 0,
 *   and is signed with @c key.
 *
 * @param ctx  LoRa Star context.
 * @param req  The frame; copied, may be released on return.
 * @return 0 if the event was enqueued, -ENOMSG if the queue is full,
 *         -ENOTCONN if @c key is NULL and @c dst has no active session,
 *         -EINVAL on invalid arguments.  @c req->done_cb is called only when
 *         0 is returned.
 */
int ls_send_async(struct ls_ctx *ctx, const struct ls_send_req *req);

/** Time left to the peer to process a frame before it answers, in ms. */
#define LS_DATA_ACK_PROC_GUARD_MS 1000U

/** Time for the radio to go from receiving to sending, in ms. */
#define LS_FREQ_SWITCH_MS 50U

/**
 * Latest an ACK may start after its frame was received, in ms, to end within
 * the sender's window.  The frame handlers run before the ACK is sent: they
 * must return well before this.
 */
#define LS_ACK_MAX_DELAY_MS                                                                        \
	(LS_DATA_ACK_PROC_GUARD_MS + CONFIG_LORA_STAR_ACK_GUARD_MS - LS_FREQ_SWITCH_MS)

/**
 * @brief Response window of a request (one attempt).
 *
 * Airtime of the request and of its response, plus guards for the peer's
 * turnaround and processing.
 *
 * @param ctx       LoRa Star context.
 * @param sent_len  Payload length of the request.
 * @param resp_len  Payload length of the response, at most.
 * @return Window, in milliseconds.
 */
uint32_t ls_resp_window_ms(struct ls_ctx *ctx, size_t sent_len, size_t resp_len);

/**
 * @brief ls_resp_window_ms() at a given spreading factor.
 *
 * @param ctx       LoRa Star context.
 * @param sf        Spreading factor of both frames (see ls_radio_sf()).
 * @param sent_len  Payload length of the request.
 * @param resp_len  Payload length of the response, at most.
 * @return Window, in milliseconds.
 */
uint32_t ls_resp_window_sf_ms(struct ls_ctx *ctx, uint8_t sf, size_t sent_len, size_t resp_len);

/**
 * @brief Spreading factor to send a frame at now.
 *
 * For @c LS_SF_PAIRING_WINDOW: LS_PAIRING_SF if the whole frame can be sent
 * while the coordinator still listens at it, else CONFIG_LORA_STAR_MODEM_SF.
 *
 * @param ctx        LoRa Star context.
 * @param frame_sf   7 to 12, 0 for the network's, or
 *                   @ref LS_SF_PAIRING_WINDOW.
 * @param frame_len  Total frame length in bytes.
 * @return The spreading factor, 7 to 12.
 */
uint8_t ls_frame_sf(struct ls_ctx *ctx, uint8_t frame_sf, size_t frame_len);

/**
 * @brief Turn the ACKs of received DATA on or off, to test a sender's
 *        timeouts.  Call from the LoRa Star thread.
 *
 * @param ctx  LoRa Star context.
 * @param on   true to acknowledge (the default).
 * @return 0.
 */
int ls_set_auto_ack(struct ls_ctx *ctx, bool on);

/**
 * @brief Check that a SESSION_UNKNOWN is about a frame of this session.
 *
 * The notice holds the MIC of the frame it answers: it is looked for among
 * those of the last DATA frames this node sent in its session, and forgotten
 * once found, so that a copy of the notice has no effect.  Call from the LoRa
 * Star thread.
 *
 * @param ctx  LoRa Star context.
 * @param mic  MIC the notice holds.
 * @return true if it was found.
 */
bool ls_sent_mic_take(struct ls_ctx *ctx, const uint8_t mic[LS_MIC_SIZE]);

/**
 * @brief Forget the MICs of the frames sent: a new session starts.
 *
 * @param ctx  LoRa Star context.
 */
void ls_sent_mics_clear(struct ls_ctx *ctx);

/**
 * @brief Hook the shell up to a freshly initialised stack.
 *
 * Registers the callbacks that print asynchronous events (received frames,
 * joins).  Called by @ref ls_init().
 *
 * @param ctx  LoRa Star context.
 */
void ls_shell_init(struct ls_ctx *ctx);

/**
 * @brief Count one occurrence in a @ref ls_stats counter.
 *
 * @param ctx    LoRa Star context.
 * @param field  Name of the @ref ls_stats field.
 */
#define LS_STAT_INC(ctx, field)                                                                    \
	atomic_inc(&(ctx)->_stats[offsetof(struct ls_stats, field) / sizeof(uint32_t)])

/**
 * @brief Deliver a stack notification to every registered listener.
 *
 * Call from the LoRa Star thread.
 *
 * @param ctx     LoRa Star context.
 * @param notify  Notification to deliver.
 */
void ls_notify(struct ls_ctx *ctx, const struct ls_notify *notify);

/**
 * @brief Report a Settings write that failed, or a value read back damaged.
 *
 * Counts it (@c ls_stats::storage_errors), logs it and notifies the listeners
 * (@ref LS_NOTIFY_STORAGE_ERROR).  Call from the LoRa Star thread, or from
 * ls_init().
 *
 * @param ctx  LoRa Star context.
 * @param err  The error, a negative errno.
 */
void ls_storage_error(struct ls_ctx *ctx, int err);

/**
 * @brief Cancel a request, in flight or waiting for its turn.
 *
 * Identifies the request (sent with @ref ls_send_async(), @c resp_type set)
 * by its completion callback and user data.  Its callback is called with
 * -ECANCELED.  Call from the LoRa Star thread.
 *
 * @param ctx        LoRa Star context.
 * @param done_cb    @c done_cb of the request.
 * @param user_data  @c user_data of the request.
 * @return 0 when cancelled, -ENOENT if there is no such request.
 */
int ls_cancel_request(struct ls_ctx *ctx, ls_send_cb done_cb, void *user_data);

#endif /* LS_LORA_STAR_INTERNAL_H */
