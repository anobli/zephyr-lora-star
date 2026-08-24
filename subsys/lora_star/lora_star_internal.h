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
 * Called by the pairing application after the network key has been received and
 * decrypted from the JOIN_ACCEPT.  The key is subsequently used by the MAC layer
 * to encrypt and sign DATA and ACK frames.
 *
 * @param ctx  LoRa Star context.
 * @param key  16-byte network key.
 */
void ls_set_network_key(struct ls_ctx *ctx, const uint8_t key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Set the device's own short address.
 *
 * Called by the pairing application on the node side after a successful
 * JOIN_ACCEPT.  The address is stamped as SRC on all subsequent transmitted
 * frames.
 *
 * @param ctx   LoRa Star context.
 * @param addr  Short address to assign (use @ref LS_COORD_ADDR for coordinator).
 */
void ls_set_own_addr(struct ls_ctx *ctx, uint16_t addr);

#endif /* LS_LORA_STAR_INTERNAL_H */
