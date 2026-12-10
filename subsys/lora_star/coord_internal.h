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
 * For a node that already has the network key (provisioned).
 * Automatic addresses then continue after the highest address given. A node
 * already in the table keeps its address: @p short_addr is ignored.
 *
 * The record is saved to Settings first: if it cannot be, the node is not
 * added.
 *
 * @param ctx         LoRa Star context.
 * @param dev_eui     Node DevEUI.
 * @param short_addr  Address to assign, @ref LS_ADDR_MIN to @ref
 *                    LS_ADDR_MAX.
 * @param is_known    Optional output: true if the node was in the table
 *                    already. May be NULL.
 * @return The node's short address, -EINVAL on a bad argument, -EEXIST if
 *         another node has @p short_addr, -ENOSPC if the table is full, or
 *         the Settings error if it cannot be saved.
 */
int ls_coord_add_node(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
		      uint16_t short_addr, bool *is_known);

/**
 * @brief Add a node to the coordinator's table, with the next free address.
 *
 * For a node that joins: one already in the table gets its address back.
 *
 * The record is saved to Settings first: if it cannot be, the node is not
 * added.
 *
 * @param ctx         LoRa Star context.
 * @param dev_eui     Node DevEUI.
 * @param is_known    Optional output: true if the node was in the table
 *                    already. May be NULL.
 * @return The node's short address, -EINVAL on a bad argument, -ENOSPC if
 *         the table is full or no address is left, or the Settings error if
 *         it cannot be saved.
 */
int ls_coord_add_node_auto(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			   bool *is_known);

/**
 * @brief Remove a node from the coordinator's table and from Settings.
 *
 * Its session ends, and a downlink queued for it with @ref ls_coord_send()
 * completes with -ECANCELED.  The node can join again only after it is
 * added back, by pairing or @ref ls_coord_add_node().  Call from the LoRa
 * Star thread.
 *
 * @param ctx         LoRa Star context.
 * @param short_addr  Address of the node to remove.
 * @return 0 on success, -ENOENT if no node has that address, or the
 *         Settings error if its record cannot be erased (the node stays).
 */
int ls_coord_remove_node(struct ls_ctx *ctx, uint16_t short_addr);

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
 * @brief Look up a node's session.
 *
 * Call from the LoRa Star thread.
 *
 * @param short_addr  Node short address.
 * @return The node's session, or NULL if the address is unknown or has no
 *         active session (see @ref ls_coord_set_session()).
 */
struct ls_session *ls_coord_session(uint16_t short_addr);

/**
 * @brief Install a freshly established session for a node.
 *
 * Called by the join handshake once a node has proven it holds the
 * network key. Records @p session_key, resets the node's anti-replay
 * checkpoint to 0, and marks the session active. Never persisted — the
 * whole point of a session key is that it is fresh RAM-only state that
 * disappears on either side's reboot.
 *
 * @param short_addr   Node short address; does nothing if it is not in the
 *                     table.
 * @param session_key  Freshly derived session key, @ref LS_NETWORK_KEY_SIZE bytes.
 */
void ls_coord_set_session(uint16_t short_addr, const uint8_t session_key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Drop the session of every node.
 *
 * Nodes stay in the table with their addresses; their frames are refused
 * until they join again.  Call from the LoRa Star thread.
 */
void ls_coord_clear_sessions(void);

/**
 * @brief Rate-gate a SESSION_UNKNOWN notice for a node.
 *
 * Called from the LoRa Star thread's RX path (ls_rx_accept() in lora_star.c)
 * when a DATA/ACK frame claiming to be from @p short_addr cannot be
 * verified (no active session).  Returns true at most once per
 * @c CONFIG_LORA_STAR_SESSION_UNKNOWN_COOLDOWN_MS for a given, already-known
 * node, and updates that node's timestamp as a side effect when it does. Always false for an
 * address with no table entry, so this can't be used to make the coordinator respond to arbitrary
 * spoofed addresses.
 *
 * @param short_addr  Address the unverifiable frame claims to be from.
 * @return true if a SESSION_UNKNOWN notice should be sent now, false otherwise.
 */
bool ls_coord_notify_allowed(uint16_t short_addr);

/**
 * @brief Take the downlink queued for a node (used to acknowledge its uplink).
 *
 * @param short_addr Node the ACK goes to.
 * @param buf        Receives the payload; @ref LS_MAX_DOWNLINK_SIZE bytes.
 * @param len        Receives the payload length.
 * @param done_cb    Receives the completion callback.
 * @param user_data  Receives its argument.
 * @return true if a downlink was queued; it is no longer queued after.
 */
bool ls_coord_take_downlink(uint16_t short_addr, uint8_t *buf, size_t *len, ls_send_cb *done_cb,
			    void **user_data);

#else /* !CONFIG_LORA_STAR_COORDINATOR */

/* Coordinator role not built — never called by the session lookup, but
 * keeps it free of #ifdef.
 */
static inline struct ls_session *ls_coord_session(uint16_t short_addr)
{
	ARG_UNUSED(short_addr);
	return NULL;
}

/* Coordinator role not built: there are no node sessions to drop. */
static inline void ls_coord_clear_sessions(void)
{
}

/* Coordinator role not built — never called by the RX path, but keeps
 * that dispatch free of #ifdef.
 */
static inline bool ls_coord_notify_allowed(uint16_t short_addr)
{
	ARG_UNUSED(short_addr);
	return false;
}

/* Coordinator role not built — never called by the ACK path, but keeps it
 * free of #ifdef.
 */
static inline bool ls_coord_take_downlink(uint16_t short_addr, uint8_t *buf, size_t *len,
					  ls_send_cb *done_cb, void **user_data)
{
	ARG_UNUSED(short_addr);
	ARG_UNUSED(buf);
	ARG_UNUSED(len);
	ARG_UNUSED(done_cb);
	ARG_UNUSED(user_data);
	return false;
}

#endif /* CONFIG_LORA_STAR_COORDINATOR */

#endif /* LS_COORD_INTERNAL_H */
