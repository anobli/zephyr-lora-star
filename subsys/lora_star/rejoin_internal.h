/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef LS_REJOIN_INTERNAL_H
#define LS_REJOIN_INTERNAL_H

#include <lora_star/rejoin.h>

/** Rejoin nonce length in bytes. */
#define LS_REJOIN_NONCE_SIZE 4U

/** REJOIN_REQ payload: DevEUI(8) + NodeNonce(4) = 12 bytes */
#define LS_REJOIN_REQ_PAYLOAD_SIZE (LS_DEV_EUI_SIZE + LS_REJOIN_NONCE_SIZE)

/**
 * @brief Wire format of the REJOIN_REQ payload.
 *
 * Sent by a node that already holds the network key to announce itself and
 * request a fresh session. Signed with the long-term network key — no
 * encryption, nothing here is secret.
 */
struct ls_rejoin_req_payload {
	/** Device EUI — identifies the node to the coordinator's node table. */
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	/** Fresh random nonce — contributes to this session's key derivation. */
	uint8_t node_nonce[LS_REJOIN_NONCE_SIZE];
} __packed;

/** REJOIN_ACCEPT payload: CoordNonce(4) + ShortAddr(2) = 6 bytes */
#define LS_REJOIN_ACCEPT_PAYLOAD_SIZE (LS_REJOIN_NONCE_SIZE + sizeof(uint16_t))

/**
 * @brief Wire format of the REJOIN_ACCEPT payload.
 *
 * Sent by the coordinator in response to a valid REJOIN_REQ. Signed with the
 * freshly derived session key itself: the node derives the same key
 * independently from @c coord_nonce plus its own @c node_nonce, so a
 * successful MIC check on this frame *is* mutual confirmation that both
 * sides agree on the new session key — no further round trip needed, same
 * trick @ref ls_join_accept_payload uses for pairing.
 */
struct ls_rejoin_accept_payload {
	/** Coordinator's contribution to the session key derivation. */
	uint8_t coord_nonce[LS_REJOIN_NONCE_SIZE];
	/** Assigned short address, little-endian on the wire. */
	uint8_t short_addr[sizeof(uint16_t)];
} __packed;

#ifdef CONFIG_LORA_STAR_COORDINATOR

/**
 * @brief Register the always-on rejoin handshake handler.
 *
 * Unlike pairing, there is no window to open: any device presenting a valid
 * REJOIN_REQ signed with the network key can establish a session at any
 * time. This is what lets a node provisioned with a fixed key — one that
 * never goes through ECDH pairing at all — become known to the coordinator
 * and get anti-replay protection, purely by holding the network key.
 * Call once, from @ref ls_init_coord().
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, -ENOMEM if the frame callback registry is full.
 */
int ls_rejoin_coord_init(struct ls_ctx *ctx);

#endif /* CONFIG_LORA_STAR_COORDINATOR */

#ifdef CONFIG_LORA_STAR_NODE

/**
 * @brief Register the node's session-recovery handlers.
 *
 * A node has no way to notice on its own that the coordinator rebooted and
 * dropped its session — nothing changes locally. This registers two
 * always-on handlers that react by re-running @ref ls_rejoin_start():
 *
 *  - LS_TYPE_SESSION_UNKNOWN: sent by the coordinator, addressed to this
 *    node specifically, when it rejects one of our DATA/ACK frames for lack
 *    of an active session. Only reaches us the next time we transmit.
 *  - LS_TYPE_COORD_HELLO: broadcast by the coordinator a few times right
 *    after it boots. Only reaches us if we happen to be listening at that
 *    moment (e.g. @c ctx->always_on_rx or an open RX window).
 *
 * Both are signed with the long-term network key (never with a session key,
 * since establishing a session is exactly what they trigger) and verified
 * here before @ref ls_rejoin_start() is called. Call once, from @ref
 * ls_init(); no application code is required.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, -ENOMEM if the frame callback registry is full.
 */
int ls_rejoin_node_init(struct ls_ctx *ctx);

#endif /* CONFIG_LORA_STAR_NODE */

#endif /* LS_REJOIN_INTERNAL_H */
