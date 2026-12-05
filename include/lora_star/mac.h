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
 * Configures the radio for async RX.  Each received frame of a valid size is
 * pushed as-is into @p ctx->_msgq.  The LoRa Star thread then authenticates,
 * decrypts and replay-checks DATA and ACK frames against the sender's
 * session.  A frame with no session is dropped; if this is the coordinator
 * and the sender is a known node, a rate-limited SESSION_UNKNOWN notice is
 * sent back (see lora_star/join.h).  PAIR/JOIN/SESSION_UNKNOWN/
 * COORD_HELLO frames are left to their handlers, which verify their own MIC.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno on failure.
 */
int ls_mac_recv(struct ls_ctx *ctx);

#endif /* LORA_STAR_MAC_H */
