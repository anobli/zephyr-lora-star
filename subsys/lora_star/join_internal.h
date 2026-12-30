/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Join handshake, internal API.
 */

#ifndef LS_JOIN_INTERNAL_H
#define LS_JOIN_INTERNAL_H

#include <lora_star/join.h>

/** Length of each side's part in the session key: JoinCnt, CoordNonce. */
#define LS_JOIN_NONCE_SIZE 4U

/** JOIN_REQ payload: DevEUI(8) + JoinCnt(4) = 12 bytes */
#define LS_JOIN_REQ_PAYLOAD_SIZE (LS_DEV_EUI_SIZE + LS_JOIN_NONCE_SIZE)

/**
 * @brief Wire format of the JOIN_REQ payload.
 *
 * Sent by a node that already holds the network key to announce itself and
 * request a fresh session. Signed with the long-term network key — no
 * encryption, nothing here is secret.
 */
struct ls_join_req_payload {
	/** Device EUI — identifies the node to the coordinator's node table. */
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	/**
	 * JoinCnt, little-endian: the number of joins the node started, ever
	 * (persisted, above 0). The coordinator refuses one not above the
	 * last it accepted from the node (a replay), and answers the same
	 * one again with the same JOIN_ACCEPT (a retry). Contributes to the
	 * session's key derivation.
	 */
	uint8_t join_cnt[LS_JOIN_NONCE_SIZE];
} __packed;

/** Coordinator boot counter size in bytes. */
#define LS_BOOT_CNT_SIZE 4U

/** JOIN_ACCEPT payload: CoordNonce(4) + ShortAddr(2) + BootCnt(4) = 10 bytes */
#define LS_JOIN_ACCEPT_PAYLOAD_SIZE (LS_JOIN_NONCE_SIZE + sizeof(uint16_t) + LS_BOOT_CNT_SIZE)

/** COORD_HELLO payload: BootCnt(4) */
#define LS_HELLO_PAYLOAD_SIZE LS_BOOT_CNT_SIZE

/**
 * @brief Wire format of the JOIN_ACCEPT payload.
 *
 * Sent by the coordinator in response to a valid JOIN_REQ. Signed with the
 * freshly derived session key itself: the node derives the same key from the
 * network key, its DevEUI, its JoinCnt and @c coord_nonce, so a
 * successful MIC check on this frame *is* mutual confirmation that both
 * sides agree on the new session key — no further round trip needed, same
 * trick @ref ls_pair_accept_payload uses for pairing.
 */
struct ls_join_accept_payload {
	/** Coordinator's contribution to the session key derivation. */
	uint8_t coord_nonce[LS_JOIN_NONCE_SIZE];
	/** Assigned short address, little-endian on the wire. */
	uint8_t short_addr[sizeof(uint16_t)];
	/**
	 * The coordinator's BootCnt, little-endian: the node then ignores
	 * COORD_HELLOs of this boot or earlier ones (replays).
	 */
	uint8_t boot_cnt[LS_BOOT_CNT_SIZE];
} __packed;

#ifdef CONFIG_LORA_STAR_COORDINATOR

/**
 * @brief Register the always-on join handshake handler.
 *
 * Any device that sends a valid JOIN_REQ, signed with the network key and
 * with a new JoinCnt, gets a session, at any time, paired or not; a node that
 * is not in the table is added to it.  Also broadcasts the COORD_HELLOs of
 * this boot.  Called once, by @ref ls_init_coord().
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, -ENOMEM if the frame callback registry is full.
 */
int ls_join_coord_init(struct ls_ctx *ctx);

#endif /* CONFIG_LORA_STAR_COORDINATOR */

#ifdef CONFIG_LORA_STAR_NODE

/**
 * @brief Register the node's session-recovery handlers.
 *
 * The coordinator loses the sessions when it reboots.  Two notices tell the
 * node, and make it join again:
 *
 *  - LS_TYPE_SESSION_UNKNOWN: sent by the coordinator, addressed to this
 *    node, when it cannot verify a DATA frame of this node asking for an ACK.
 *    It holds the MIC of that frame: the node ignores one about a frame it
 *    did not send in this session (see ls_sent_mic_take()).
 *  - LS_TYPE_COORD_HELLO: broadcast by the coordinator a few times right
 *    after it boots, with its BootCnt (the number of times it booted,
 *    persisted): a node ignores one it has seen (from a JOIN_ACCEPT or an
 *    earlier HELLO), and otherwise joins after a random delay of up to
 *    @c CONFIG_LORA_STAR_HELLO_REJOIN_SPREAD_S, so that nodes do not all
 *    join at once. Only reaches us if we happen to be listening at that
 *    moment (e.g. @c ctx->always_on_rx or an open RX window).
 *
 * Both are signed with the network key, and verified before the node joins.
 * Called once, by @ref ls_init().
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, -ENOMEM if the frame callback registry is full.
 */
int ls_join_node_init(struct ls_ctx *ctx);

/**
 * @brief Take note of how an uplink asking for an ACK ended.
 *
 * After @c CONFIG_LORA_STAR_REJOIN_AFTER_TIMEOUTS timeouts in a row, the node
 * joins again (at most once per @c CONFIG_LORA_STAR_REJOIN_MIN_INTERVAL_S).
 * Call from the LoRa Star thread.
 *
 * @param ctx     LoRa Star context.
 * @param result  0 if it was acknowledged, -ETIMEDOUT, or another negative
 *                errno, which is ignored.
 */
void ls_join_uplink_result(struct ls_ctx *ctx, int result);

/**
 * @brief Start the join retries, from the shortest delay.
 *
 * Joins later if the node has the network key but no session, and again after
 * each failure, less and less often (see @c CONFIG_LORA_STAR_JOIN_RETRY).
 * Call from the LoRa Star thread, or before it starts (ls_init()).
 *
 * @param ctx  LoRa Star context.
 */
void ls_join_retry_start(struct ls_ctx *ctx);

/**
 * @brief Stop the join retries: the node joined, pairs, or its session or key
 *        was cleared.  Any thread.
 */
void ls_join_retry_stop(void);

/**
 * @brief Join with the network key a pairing gave.
 *
 * A join in flight, with the previous key, is cancelled first.  Once joined,
 * the node sends an empty uplink: it confirms the pairing to the coordinator,
 * which closes its pairing window.  Call from the LoRa Star thread.
 *
 * @param ctx      LoRa Star context.
 * @param dev_eui  This device's DevEUI.
 * @return 0, or an error of ls_join_start().
 */
int ls_join_after_pairing(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE]);

#endif /* CONFIG_LORA_STAR_NODE */

#endif /* LS_JOIN_INTERNAL_H */
