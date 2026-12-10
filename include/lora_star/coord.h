/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Coordinator API.
 */

#ifndef LORA_STAR_COORD_H
#define LORA_STAR_COORD_H

#include <lora_star/lora_star.h>

#ifdef CONFIG_LORA_STAR_COORDINATOR

/**
 * @brief Coordinator node table and per-node anti-replay state.
 *
 * Tracks every node this coordinator knows about — its short address,
 * DevEUI, and last-accepted frame counter (@ref ls_node_record) — regardless
 * of how the node was provisioned: via pairing
 * or when it joins with the network key it already has.
 * A single static instance is owned by
 * @c coord.c and initialised by @ref ls_init_coord(); obtain a pointer to it
 * via @ref ls_coord_get().
 *
 * The @c nodes array may be read directly by the coordinator application for
 * data-path lookups.
 */
struct ls_coord_ctx {
	/** The nodes; an entry is used if its @c active is set. */
	struct coord_node nodes[CONFIG_LORA_STAR_MAX_NODES];
	/** Address the next new node gets; starts at @ref LS_ADDR_MIN. */
	uint16_t next_addr;
};

/**
 * @brief Get the coordinator's node table.
 *
 * @return Pointer to the static @ref ls_coord_ctx instance, initialised by
 *         @ref ls_init_coord().
 */
struct ls_coord_ctx *ls_coord_get(void);

/**
 * @brief Look up a node by short address.
 *
 * @param short_addr  Address to search for.
 * @return Pointer to the node entry, or NULL if not found.
 */
struct coord_node *ls_coord_find_node(uint16_t short_addr);

/**
 * @brief Look up a node by DevEUI.
 *
 * @param dev_eui  DevEUI to search for.
 * @return Pointer to the node entry, or NULL if not found or @p dev_eui is
 *         NULL.
 */
struct coord_node *ls_coord_find_node_by_eui(const uint8_t dev_eui[LS_DEV_EUI_SIZE]);

/**
 * @brief Queue a downlink for a node, to piggyback on the next ACK.
 *
 * The payload is sent in the next ACK the coordinator sends to the node
 * (sent by the stack), with @ref LS_FLAG_ACK_PENDING set; the node delivers
 * it to its DATA callbacks.  Use it for nodes that only listen right after
 * their own uplinks; a node that keeps its radio in RX can be sent a DATA
 * frame directly with @ref ls_send_data_async() instead.
 *
 * At most one downlink is queued per node.  Delivery is at most once: the
 * ACK carrying it is not acknowledged, so if it is lost, so is the downlink.
 *
 * @param ctx        LoRa Star context.
 * @param short_addr Destination node.
 * @param data       Payload, copied.
 * @param len        Payload length, 1 to @ref LS_MAX_DOWNLINK_SIZE bytes.
 * @param done_cb    Called once the ACK carrying the downlink was sent, with
 *                   that send's result; may be NULL.  Runs in the LoRa Star
 *                   thread, like the stack's ACKs.  0 means sent, not
 *                   received: the ACK may be lost, and its copies (for the
 *                   node's retries) do not carry the downlink again.  On a
 *                   failed send the downlink is dropped.
 * @param user_data  Forwarded to @p done_cb.
 * @return 0 if queued, -EINVAL on a bad argument, -EWOULDBLOCK from an
 *         ISR, -ENOENT if @p short_addr is not in the node table, -EBUSY if a
 *         downlink is already queued for it.  @p done_cb is called only
 *         when 0 is returned.
 */
int ls_coord_send(struct ls_ctx *ctx, uint16_t short_addr, const uint8_t *data, size_t len,
		  ls_send_cb done_cb, void *user_data);

#endif /* CONFIG_LORA_STAR_COORDINATOR */

#endif /* LORA_STAR_COORD_H */
