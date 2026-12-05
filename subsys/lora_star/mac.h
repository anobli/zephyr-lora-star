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

#include <lora_star/lora_star.h>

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
 * - PAIR_ACCEPT / JOIN_ACCEPT: stamps FCNT from @p ctx->fcnt
 *   (pre-increment), then signs the frame with AES-CMAC using @p key. No
 *   payload encryption.
 *
 * - PAIR_REQ / JOIN_REQ: leaves FCNT unchanged (caller sets it to 0), then
 *   signs the frame with AES-CMAC using @p key. No payload encryption.
 *
 * The SRC field is never modified; the caller must set it before this call.
 * Receiving is stopped for the transmission, and resumed after it if
 * wanted (see @ref ls_mac_rx_update()).  Call from the LoRa Star thread.
 *
 * @param ctx   LoRa Star context.
 * @param frame Frame to transmit.  Modified in place (FCNT, crypto).
 * @param key   Signing/encryption key; required, may not be NULL.
 * @return 0 on success, -EINVAL if @p key is NULL, negative errno on other failure.
 */
int ls_mac_send(struct ls_ctx *ctx, struct ls_frame *frame, const uint8_t *key);

/**
 * @brief Receive, or not, as the stack wants it now.
 *
 * Receives while @p ctx->always_on_rx is set or a request waits for its
 * response.  Does nothing if the radio already does what is wanted.  Call
 * from the LoRa Star thread, which does it after every event.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno from the radio.
 */
int ls_mac_rx_update(struct ls_ctx *ctx);

/**
 * @brief Start asynchronous frame reception.
 *
 * Configures the radio for async RX.  Each received frame of a valid size is
 * pushed as-is into @p ctx->_msgq.  The LoRa Star thread then authenticates,
 * decrypts and replay-checks DATA and ACK frames against the sender's
 * session.  A frame with no session is dropped; if this is the coordinator
 * and the sender is a known node, a rate-limited SESSION_UNKNOWN notice is
 * sent back (see lora_star/join.h).  PAIR/JOIN/SESSION_UNKNOWN/
 * COORD_HELLO frames are left to their handlers, which verify their own MIC.
 *
 * Does nothing if already receiving.  Low level: the LoRa Star thread
 * stops receiving again after its next event unless it wants to receive
 * (see @ref ls_mac_rx_update()).  Applications use
 * @ref ls_set_rx_always_on() instead.  Call from the LoRa Star thread.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno on failure.
 */
int ls_mac_recv(struct ls_ctx *ctx);

/**
 * @brief Stop asynchronous frame reception.
 *
 * Does nothing if not receiving.  As for @ref ls_mac_recv(), the LoRa Star
 * thread decides again after its next event.  Call from the LoRa Star thread.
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

/**
 * @brief Transmit bytes as they are, for testing.
 *
 * @p data goes on the air unchanged: it is a whole frame, header and MIC
 * included.  Receiving is stopped for the
 * transmission and resumed after it if wanted (see @ref ls_mac_rx_update()).
 * Call from the LoRa Star thread.  While a request waits for its response,
 * the radio misses what arrives during the transmission.
 *
 * @param ctx   LoRa Star context.
 * @param data  Bytes to send.
 * @param len   Number of bytes, 1 to 255.
 * @return 0 on success, -ENODEV if @p ctx is NULL or has no radio, -EINVAL if
 *         @p data is NULL or @p len is 0, -EMSGSIZE above 255 bytes, or the
 *         radio's negative errno.
 */
int ls_mac_send_raw(struct ls_ctx *ctx, const uint8_t *data, size_t len);

/**
 * @brief Called with every frame the radio receives, for testing.
 *
 * Called from the radio's receive callback, before any check: the frame may
 * be malformed, unauthenticated or not addressed to this device.  It only
 * sees what arrives while the radio is listening (always on a coordinator,
 * on a node only during response windows or with @ref ls_set_rx_always_on()).
 * Must not block.  @p data is valid only during the call.
 *
 * @param ctx        LoRa Star context.
 * @param data       Frame bytes as received.
 * @param len        Number of bytes.
 * @param rssi       Received signal strength, dBm.
 * @param snr        Signal-to-noise ratio, dB.
 * @param user_data  As given to @ref ls_mac_monitor_start().
 */
typedef void (*ls_mac_monitor_cb)(struct ls_ctx *ctx, const uint8_t *data, size_t len, int16_t rssi,
				  int8_t snr, void *user_data);

/**
 * @brief Start passing every received frame to @p cb.
 *
 * Received frames are still processed as usual.
 *
 * @param ctx        LoRa Star context.
 * @param cb         Called for each frame until @ref ls_mac_monitor_stop().
 * @param user_data  Passed to @p cb.
 * @return 0 on success, -EINVAL if @p cb is NULL, -EALREADY if a monitor
 *         is already running.
 */
int ls_mac_monitor_start(struct ls_ctx *ctx, ls_mac_monitor_cb cb, void *user_data);

/**
 * @brief Stop the monitor started with @ref ls_mac_monitor_start().
 *
 * The callback may still be running on return, if a frame arrived just before.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, -EALREADY if no monitor was running.
 */
int ls_mac_monitor_stop(struct ls_ctx *ctx);

#endif /* LS_MAC_H */
