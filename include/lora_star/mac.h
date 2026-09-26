/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef LORA_STAR_MAC_H
#define LORA_STAR_MAC_H

#include <lora_star/lora_star.h>

/**
 * @brief Start asynchronous frame reception.
 *
 * Configures the radio for async RX.  Each received frame is validated: DATA
 * and ACK frames are matched to the sender's current session key, have their
 * MIC verified (frames with an invalid MIC are silently dropped) and their
 * payload decrypted before being pushed into @p ctx->_msgq.  A DATA/ACK
 * frame with no matching session is dropped; if this is the coordinator and
 * the sender is a known node, a SESSION_UNKNOWN notice is sent back (see
 * lora_star/rejoin.h) instead of decrypting.  JOIN/REJOIN/SESSION_UNKNOWN/
 * COORD_HELLO frames are pushed as-is, unauthenticated at this layer — each
 * handler verifies its own MIC.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno on failure.
 */
int ls_mac_recv(struct ls_ctx *ctx);

#endif /* LORA_STAR_MAC_H */
