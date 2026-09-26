/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief MAC layer: finish and send frames, start and stop receiving.
 */

#ifndef LS_MAC_H
#define LS_MAC_H

#include <lora_star/mac.h>

/**
 * @brief Initialise the MAC layer.
 *
 * Initialises the radio (ls_radio_init()).  Called once by @ref ls_init(),
 * before any send or receive operation.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno on failure.
 */
int ls_mac_init(struct ls_ctx *ctx);

/**
 * @brief Transmit a frame.
 *
 * @p key is always required — there is no implicit fallback key. Callers
 * that don't already have one in hand (e.g. @ref ls_send_async() with
 * @c key=NULL) resolve the destination's current session key first and fail
 * with -ENOTCONN if it has none.
 *
 * Behaviour depends on frame type:
 *
 * - DATA / ACK: stamps FCNT from @p ctx->fcnt (pre-increment, so the first
 *   value sent is 1), encrypts the payload with AES-128-CTR, then
 *   authenticates the frame with AES-CMAC, both using @p key.
 *
 * - JOIN_ACCEPT / REJOIN_ACCEPT: stamps FCNT from @p ctx->fcnt
 *   (pre-increment), then signs the frame with AES-CMAC using @p key. No
 *   payload encryption.
 *
 * - JOIN_REQ / REJOIN_REQ: leaves FCNT unchanged (caller sets it to 0), then
 *   signs the frame with AES-CMAC using @p key. No payload encryption.
 *
 * The SRC field is never modified; the caller must set it before this call.
 * When @p ctx->always_on_rx is true, async RX is stopped before transmission
 * and resumed immediately after.
 *
 * @param ctx   LoRa Star context.
 * @param frame Frame to transmit.  Modified in place (FCNT, crypto).
 * @param key   Signing/encryption key; required, may not be NULL.
 * @return 0 on success, -EINVAL if @p key is NULL, negative errno on other failure.
 */
int ls_mac_send(struct ls_ctx *ctx, struct ls_frame *frame, const uint8_t *key);

/**
 * @brief Stop asynchronous frame reception.
 *
 * Cancels any pending async RX.  Safe to call when RX is not running.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno on failure.
 */
int ls_mac_rx_stop(struct ls_ctx *ctx);

/**
 * @brief Compute on-air time for a frame of the given length.
 *
 * @param ctx        LoRa Star context.
 * @param frame_len  Total frame length in bytes.
 * @return Time on air in milliseconds, rounded up.
 */
uint32_t ls_mac_airtime_ms(struct ls_ctx *ctx, size_t frame_len);

#endif /* LS_MAC_H */
