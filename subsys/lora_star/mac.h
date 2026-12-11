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
 * Completes the frame, then sends it at the spreading factor @c frame->sf:
 *
 * - NETID: that of this device's network; @ref LS_NETID_NONE in a PAIR_REQ.
 * - FCNT: the one the caller set.  If it is 0 in a DATA, ACK, PAIR_ACCEPT or
 *   JOIN_ACCEPT frame, the next value of @c ctx->fcnt (the first is 1).
 * - Payload: encrypted with AES-128-CTR in DATA and ACK frames.
 * - MIC: AES-CMAC of the header and payload, in all frames.
 *
 * The caller sets the other fields.  The time on air is counted in the duty
 * cycle; whether the frame fits in it is for the caller to check.
 *
 * Receiving is stopped for the transmission, and resumed after it if
 * wanted (see @ref ls_mac_rx_update()).  Call from the LoRa Star thread.
 *
 * @param ctx   LoRa Star context.
 * @param frame Frame to transmit.  Modified in place (NETID, FCNT, payload,
 *              MIC).
 * @param key   Key to encrypt and sign with.
 * @return 0 on success, -ENODEV if @p ctx is NULL or has no radio, -EINVAL if
 *         @p frame or @p key is NULL or the spreading factor is not valid,
 *         -EIO if the crypto or the radio fails.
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
 * Each received frame of a valid size is pushed as-is into @c ctx->_msgq.
 * The LoRa Star thread then handles it: it verifies, decrypts and
 * replay-checks DATA and ACK frames with the sender's session.  On the
 * coordinator, a DATA frame asking for an ACK that cannot be verified gets a
 * SESSION_UNKNOWN notice back (see ls_coord_notify_allowed()).  The other
 * frame types are verified by their handlers.
 *
 * Does nothing if already receiving.  The LoRa Star thread stops receiving
 * again after its next event unless it wants to receive: to keep receiving,
 * use @ref ls_set_rx_always_on().  Call from the LoRa Star thread.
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
 * @brief Time on air of a frame this device sends, at the network's SF.
 *
 * @param ctx        LoRa Star context.
 * @param frame_len  Total frame length in bytes.
 * @return Time on air in milliseconds, rounded up.
 */
uint32_t ls_mac_airtime_ms(struct ls_ctx *ctx, size_t frame_len);

/**
 * @brief ls_mac_airtime_ms() at a given spreading factor.
 *
 * @param ctx        LoRa Star context.
 * @param sf         Spreading factor (see ls_radio_sf()).
 * @param frame_len  Total frame length in bytes.
 * @return Time on air in milliseconds, rounded up.
 */
uint32_t ls_mac_airtime_sf_ms(struct ls_ctx *ctx, uint8_t sf, size_t frame_len);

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
