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
 * @brief Set the network key.
 *
 * Called by the pairing application after the network key has been received
 * and decrypted from the PAIR_ACCEPT. The key is subsequently used to
 * bootstrap the join handshake (see lora_star/join.h) — not for DATA/ACK
 * traffic directly, which uses a session key derived during that handshake.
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
 * @brief Low-level async frame send.
 *
 * Builds a frame with the given parameters, enqueues it for the LoRa Star
 * thread, and invokes @p done_cb when the send has completed (or failed).
 * Safe to call from any context including ISRs and the system workqueue.
 *
 * Frame type determines MAC behaviour:
 *
 * - DATA / ACK: stamps FCNT from @p ctx->fcnt (pre-increment, so the first
 *   value sent is 1), AES-128-CTR encrypts the payload, then AES-CMAC signs
 *   the frame.  Pass NULL for @p key to sign/encrypt with @p dst's session
 *   key (the node's session with the coordinator, or the coordinator's
 *   session with the addressed node), looked up when the frame is sent:
 *   for a request, at each attempt, so one queued before a join is sent
 *   with the new session.  Fails with -ENOTCONN if there is no session
 *   when called, or (through @p done_cb) when the frame is sent.
 *
 * - PAIR_ACCEPT / JOIN_ACCEPT: stamps FCNT from @p ctx->fcnt
 *   (pre-increment), then AES-CMAC signs the frame with @p key, which must
 *   be supplied explicitly (there is no destination session to resolve yet
 *   — that is what these frames are establishing).  No encryption.
 *
 * - PAIR_REQ / JOIN_REQ: leaves FCNT at 0 (caller convention), then
 *   AES-CMAC signs the frame with @p key (also required explicitly).  No
 *   encryption.
 *
 * @p src, @p dst, and @p flags are written into the frame header verbatim.
 * Pass @p ctx->own_addr as @p src for DATA and ACK frames.
 *
 * @param ctx         LoRa Star context.
 * @param type        Frame type (LS_TYPE_DATA, LS_TYPE_ACK, etc.).
 * @param src         Source address to write into the frame header.
 * @param dst         Destination address.
 * @param flags       Frame flags byte (combination of LS_FLAG_* constants).
 * @param payload     Payload buffer, or NULL when @p payload_len is 0.
 * @param payload_len Payload length in bytes (0 to @ref LS_MAX_PAYLOAD_SIZE).
 * @param key         Signing/encryption key.  NULL uses @p dst's session
 *                    key, looked up when sent (valid only for DATA and ACK); must
 *                    be non-NULL for PAIR/JOIN frames.
 * @param want_resp   When true, arm the retry timer and wait for a response.
 *                    One such request is in flight at a time: one started
 *                    meanwhile waits for it to end (up to 4 wait, after
 *                    which @p done_cb gets -EBUSY).
 * @param resp_type   Expected response frame type; ignored when !want_resp.
 * @param resp_src    Expected response source address (@ref LS_BCAST_ADDR matches any).
 * @param timeout_ms  Response window in ms; 0 auto-computes from airtime.
 * @param done_cb     Invoked on completion: 0 on success, -ETIMEDOUT when all
 *                    retries are exhausted, -EBUSY when too many requests
 *                    wait, -ENOTCONN when @p key is NULL and the session
 *                    was dropped meanwhile, negative errno on hard failure.
 *                    May be NULL.
 * @param user_data   Forwarded to @p done_cb.
 * @return 0 if the event was enqueued, -ENOMEM if the TX queue is full,
 *         -ENOTCONN if @p key is NULL and @p dst has no active session,
 *         -EINVAL on invalid arguments.
 */
int ls_send_async(struct ls_ctx *ctx, enum ls_frame_type type, uint16_t src, uint16_t dst,
		  uint8_t flags, const uint8_t *payload, size_t payload_len, const uint8_t *key,
		  bool want_resp, enum ls_frame_type resp_type, uint16_t resp_src,
		  uint32_t timeout_ms, ls_send_cb done_cb, void *user_data);

/** Time left to the peer to process a frame before it answers, in ms. */
#define LS_DATA_ACK_PROC_GUARD_MS 1000U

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
 * @brief Cancel a request, in flight or waiting for its turn.
 *
 * Identifies the request (sent with @ref ls_send_async(), @c want_resp set)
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
