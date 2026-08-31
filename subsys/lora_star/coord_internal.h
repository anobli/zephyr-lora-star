/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Coordinator, internal API.
 */

#ifndef LS_COORD_INTERNAL_H
#define LS_COORD_INTERNAL_H

#include <lora_star/coord.h>

#ifdef CONFIG_LORA_STAR_COORDINATOR

/**
 * @brief Add a node to the coordinator's table, with a given address.
 *
 * Registers a node provisioned out of band, with no pairing required. A node
 * already in the table keeps its address: @p short_addr is ignored.
 *
 * The record is persisted to Settings before returning.
 *
 * @param ctx         LoRa Star context.
 * @param dev_eui     Node DevEUI.
 * @param short_addr  Address to assign, @ref LS_ADDR_MIN to @ref
 *                    LS_ADDR_MAX.
 * @param is_repair   Optional output: true if the node was in the table
 *                    already. May be NULL.
 * @return The node's short address, -EINVAL on a bad argument, -ENOSPC if
 *         the table is full.
 */
int ls_coord_add_node(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
		      uint16_t short_addr, bool *is_repair);

/**
 * @brief Add a node to the coordinator's table, with the next free address.
 *
 * For a node that joins: one already in the table gets its address back.
 *
 * The record is persisted to Settings before returning.
 *
 * @param ctx         LoRa Star context.
 * @param dev_eui     Node DevEUI.
 * @param is_repair   Optional output: true if the node was in the table
 *                    already. May be NULL.
 * @return The node's short address, -EINVAL on a bad argument, -ENOSPC if
 *         the table is full or no address is left.
 */
int ls_coord_add_node_auto(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			   bool *is_repair);

/**
 * @brief Initialise the coordinator's node table.
 *
 * Restores the nodes and the next address to give from Settings.  Called by
 * @ref ls_init_coord().
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno on storage failure.
 */
int ls_coord_table_init(struct ls_ctx *ctx);

/**
 * @brief Anti-replay check for a coordinator uplink (DATA/ACK from a node).
 *
 * Looks up @p src's persisted @c fcnt_last, rejects unknown senders (no
 * entry in the node table — see @ref ls_coord_add_node()) and non-increasing
 * frame counters, and persists the new checkpoint on acceptance.  Called
 * from the shared RX path in @c lora_star.c for every accepted DATA/ACK
 * frame when @c CONFIG_LORA_STAR_COORDINATOR is enabled.
 *
 * @param ctx   LoRa Star context.
 * @param src   Source address the frame claims to be from.
 * @param fcnt  Frame counter carried by the frame.
 * @return true to accept the frame, false to drop it as a replay.
 */
bool ls_coord_replay_check(struct ls_ctx *ctx, uint16_t src, uint32_t fcnt);

#else /* !CONFIG_LORA_STAR_COORDINATOR */

/* Coordinator role not built — never called by ls_replay_check(), but keeps
 * that dispatch free of #ifdef.
 */
static inline bool ls_coord_replay_check(struct ls_ctx *ctx, uint16_t src, uint32_t fcnt)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(src);
	ARG_UNUSED(fcnt);
	return true;
}

#endif /* CONFIG_LORA_STAR_COORDINATOR */

#endif /* LS_COORD_INTERNAL_H */
