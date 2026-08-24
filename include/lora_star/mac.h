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
 * and ACK frames have their MIC verified (frames with an invalid MIC are
 * silently dropped) and their payload decrypted before being pushed into
 * @p ctx->_msgq.  JOIN_REQ and JOIN_ACCEPT frames are pushed as-is.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno on failure.
 */
int ls_mac_recv(struct ls_ctx *ctx);

#endif /* LORA_STAR_MAC_H */
