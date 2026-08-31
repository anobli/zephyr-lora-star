/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Pairing API: give a node the network key, at close range.
 */

#ifndef LORA_STAR_PAIRING_H
#define LORA_STAR_PAIRING_H

#include <stdint.h>
#include <zephyr/kernel.h>
#include <lora_star/lora_star.h>
#include <lora_star/frame.h>
#include <lora_star/coord.h>

/*
 * Coordinator side
 */

#ifdef CONFIG_LORA_STAR_COORDINATOR

/**
 * @brief Callback invoked when a node successfully completes pairing.
 *
 * Called from the LoRa Star thread after JOIN_ACCEPT has been transmitted and
 * the node record has been persisted to storage.
 *
 * @param ctx        LoRa Star context.
 * @param short_addr ShortAddr assigned to the new (or re-paired) node.
 * @param dev_eui    Node DevEUI (8 bytes).  Valid only for the duration of the call.
 * @param user_data  Opaque pointer supplied at ls_pairing_coord_init() time.
 */
typedef void (*ls_pairing_join_cb)(struct ls_ctx *ctx, uint16_t short_addr,
				   const uint8_t dev_eui[LS_DEV_EUI_SIZE], void *user_data);

#endif /* CONFIG_LORA_STAR_COORDINATOR */

/*
 * Node side
 */

#ifdef CONFIG_LORA_STAR_NODE

/**
 * @brief Callback invoked when node pairing completes (success or failure).
 *
 * Called from the internal pairing thread, not from the LoRa Star protocol
 * thread.  The result is 0 on success, -ETIMEDOUT if all retries were
 * exhausted, or another negative errno on hard failure.
 *
 * @param ctx       LoRa Star context.
 * @param result    0 on success, negative errno on failure.
 * @param user_data Opaque pointer supplied in ls_node_pairing_ctx.
 */
typedef void (*ls_pairing_node_done_cb)(struct ls_ctx *ctx, int result, void *user_data);

#endif /* CONFIG_LORA_STAR_NODE */

#endif /* LORA_STAR_PAIRING_H */
