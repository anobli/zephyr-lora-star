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
 * @brief The coordinator's node table.
 *
 * Holds every node this coordinator knows: its address, DevEUI and JoinCnt,
 * and its session (@ref coord_node).  A node is added the first time it
 * joins, whether it got the network key by pairing or already had it.
 * There is one instance, see @ref ls_coord_get(), filled by
 * @ref ls_init_coord().
 *
 * The LoRa Star thread changes the table as nodes join: the application
 * should read it from that thread (a frame or notification callback).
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
 * @brief Queue a confirmed downlink for a node.
 *
 * The payload rides on the ACKs the coordinator sends to the node (with
 * @ref LS_FLAG_ACK_PENDING and its DLSEQ in the flags), until the node
 * confirms it: its next uplinks echo the DLSEQ of the last downlink it got.
 * So the confirmation takes one more uplink from the node.  A node always
 * listening (RX_ALWAYS in its JOIN_REQ, taken at each join) is sent it at
 * once in a DATA frame, which its ACK confirms; if that fails, the ACKs
 * carry it.  Within the duty cycle: an ACK that has no room for it leaves
 * it queued.
 *
 * At most one downlink is queued per node.  It survives a new join of the
 * node.  Delivery is at least once: a node that joins again between
 * receiving it and confirming it gets it again.
 *
 * @param ctx        LoRa Star context.
 * @param short_addr Destination node.
 * @param data       Payload, copied.
 * @param len        Payload length, 1 to @ref LS_MAX_DOWNLINK_SIZE bytes.
 * @param done_cb    Called once, in the LoRa Star thread (it may queue the
 *                   next downlink): 0 when the node confirmed it,
 *                   -ETIMEDOUT when @c CONFIG_LORA_STAR_DOWNLINK_MAX_ATTEMPTS
 *                   uplinks of the node did not lead to a confirmation (the
 *                   node may still have it), -ECANCELED when cancelled
 *                   (ls_coord_cancel(), the node removed, the network key
 *                   changed).  May be NULL.
 * @param user_data  Forwarded to @p done_cb.
 * @return 0 if queued, -EINVAL on a bad argument, -EWOULDBLOCK from an
 *         ISR, -ENOENT if @p short_addr is not in the node table, -EBUSY if a
 *         downlink is already queued for it.  @p done_cb is called only
 *         when 0 is returned.
 */
int ls_coord_send(struct ls_ctx *ctx, uint16_t short_addr, const uint8_t *data, size_t len,
		  ls_send_cb done_cb, void *user_data);

/**
 * @brief Cancel the downlink queued for a node: its callback gets
 *        -ECANCELED.  Any thread, not an ISR.
 *
 * @param ctx         LoRa Star context.
 * @param short_addr  Node whose downlink to cancel.
 * @return 0, -EWOULDBLOCK from an ISR, -ENOENT if @p short_addr is not in the
 *         node table, -EALREADY if no downlink is queued for it.
 */
int ls_coord_cancel(struct ls_ctx *ctx, uint16_t short_addr);

#endif /* CONFIG_LORA_STAR_COORDINATOR */

#endif /* LORA_STAR_COORD_H */
