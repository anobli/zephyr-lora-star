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
 * completes with -ECANCELED.  The node still holds the network key: its next
 * join adds it back, with a new address.  The JOIN_REQs it sent before,
 * replayed, are refused (see ls_storage_coord_save_tomb()).  To keep a node
 * out, change the network key.  Call from the LoRa Star thread.
 *
 * @param ctx         LoRa Star context.
 * @param short_addr  Address of the node to remove.
 * @return 0 on success, -ENOENT if no node has that address, or the
 *         Settings error if its JoinCnt cannot be saved or its record cannot
 *         be erased (the node stays).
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
 * @brief Start a session with a node, at once.
 *
 * The session starts with its counters at 0, replaces the node's current one,
 * and drops its pending one.  It is kept in RAM only.  A join uses
 * @ref ls_coord_join_session(), which keeps the current session until the
 * node uses the new one.
 *
 * @param short_addr   Node short address; does nothing if it is not in the
 *                     table.
 * @param session_key  Freshly derived session key, @ref LS_NETWORK_KEY_SIZE bytes.
 */
void ls_coord_set_session(uint16_t short_addr, const uint8_t session_key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Install the session of a join: active if the node has none, else
 *        pending, until one of the node's frames verifies with it (see
 *        @ref ls_coord_promote_pending()): the node may not have received
 *        its JOIN_ACCEPT, and still use its current session.
 *
 * @param short_addr  Node short address.
 * @param session_key Session key derived by the join, @ref LS_NETWORK_KEY_SIZE
 *                    bytes.
 */
void ls_coord_join_session(uint16_t short_addr, const uint8_t session_key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief A node's frame verifies with its pending session: make that its
 *        session.  Call from the LoRa Star thread.
 *
 * @param short_addr  Node short address.
 * @param frame       Frame received from the node.
 * @return The node's session, now the former pending one, or NULL if the
 *         node has no pending session or @p frame does not verify with it.
 */
struct ls_session *ls_coord_promote_pending(uint16_t short_addr, struct ls_frame *frame);

/**
 * @brief Record the JoinCnt of a join accepted.
 *
 * Saved first, then kept in the node's record.  If it cannot be saved, the
 * record is unchanged and the join must fail: after a reboot, its JOIN_REQ
 * could be replayed.
 *
 * @param short_addr  Node short address.
 * @param join_cnt    JoinCnt of the JOIN_REQ accepted.
 * @return 0, -ENOENT if no node has that address, or the Settings error.
 */
int ls_coord_set_join_cnt(uint16_t short_addr, uint32_t join_cnt);

/**
 * @brief Drop the session of every node.
 *
 * Their pending sessions too.  Nodes stay in the table with their addresses;
 * their frames are refused until they join again.  Call from the LoRa Star
 * thread.
 */
void ls_coord_clear_sessions(void);

/**
 * @brief Check whether a SESSION_UNKNOWN notice may be sent to a node now.
 *
 * For a DATA frame asking for an ACK that cannot be verified (no session, or
 * its MIC fails).  At least @c CONFIG_LORA_STAR_SESSION_UNKNOWN_COOLDOWN_MS
 * pass between two notices to a node of the table, and between two notices to
 * any address that is not in it: forged frames cannot use up the airtime.
 * When this returns true, the notice counts as sent.  Call from the LoRa Star
 * thread.
 *
 * @param short_addr  Address the frame claims to be from.
 * @return true if the notice may be sent; false if it is too soon, or if
 *         @p short_addr is not a node address.
 */
bool ls_coord_notify_allowed(uint16_t short_addr);

/**
 * @brief Length of the downlink queued for a node.
 *
 * @param short_addr  Node short address.
 * @return The length in bytes, 0 if there is none.
 */
size_t ls_coord_downlink_len(uint16_t short_addr);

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

/*
 * Coordinator role not built.  These let the code common to both roles call
 * the functions above without #ifdef: there are no nodes.
 */

/** @brief No node has a session. */
static inline struct ls_session *ls_coord_session(uint16_t short_addr)
{
	ARG_UNUSED(short_addr);
	return NULL;
}

/** @brief No node has a pending session. */
static inline struct ls_session *ls_coord_promote_pending(uint16_t short_addr,
							  struct ls_frame *frame)
{
	ARG_UNUSED(short_addr);
	ARG_UNUSED(frame);
	return NULL;
}

/** @brief There are no sessions to drop. */
static inline void ls_coord_clear_sessions(void)
{
}

/** @brief No notice is sent. */
static inline bool ls_coord_notify_allowed(uint16_t short_addr)
{
	ARG_UNUSED(short_addr);
	return false;
}

/** @brief No downlink is queued. */
static inline size_t ls_coord_downlink_len(uint16_t short_addr)
{
	ARG_UNUSED(short_addr);
	return 0;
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
