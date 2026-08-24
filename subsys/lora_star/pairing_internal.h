/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Pairing handshake, internal API.
 */

#ifndef LS_PAIRING_INTERNAL_H
#define LS_PAIRING_INTERNAL_H

#include <lora_star/pairing.h>

/** JOIN_REQ payload: DevEUI(8) + NodePubKey(32) + Nonce(4) = 44 bytes */
#define LS_JOIN_REQ_PAYLOAD_SIZE (LS_DEV_EUI_SIZE + LS_PUBKEY_SIZE + LS_NONCE_SIZE)

/**
 * @brief Wire format of the JOIN_REQ payload.
 *
 * Broadcast by the node during pairing.  Contains everything the coordinator
 * needs to derive the session key and assign a short address.
 */
struct ls_join_req_payload {
	/** Device EUI — uniquely identifies the node across pairing sessions. */
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	/** Ephemeral Curve25519 public key for ECDH key exchange. */
	uint8_t node_pub_key[LS_PUBKEY_SIZE];
	/** Random nonce — binds the pairing key to this specific pairing attempt. */
	uint8_t nonce[LS_NONCE_SIZE];
} __packed;

/**
 * @brief Wire format of the JOIN_ACCEPT payload.
 *
 * Sent by the coordinator after a valid JOIN_REQ.  Contains the coordinator's
 * ECDH public key (needed by the node to derive the shared secret) and an
 * encrypted blob holding the assigned short address and the network key.
 * Only the node that sent the JOIN_REQ can decrypt the blob, because the
 * pairing key is derived from the ECDH shared secret and the node's nonce.
 */
struct ls_join_accept_payload {
	/** Ephemeral Curve25519 public key for ECDH key exchange. */
	uint8_t coord_pub_key[LS_PUBKEY_SIZE];
	/**
	 * AES-128-CTR(pairing_key, Nonce||0x00…, short_addr_LE(2) || network_key(16)).
	 * Decrypted by the node to recover its assigned address and the shared network key.
	 */
	uint8_t enc_payload[sizeof(uint16_t) + LS_NETWORK_KEY_SIZE];
} __packed;

/** Total size of the JOIN_ACCEPT payload on the wire (32 + 2 + 16 = 50 bytes). */
#define LS_JOIN_ACCEPT_PAYLOAD_SIZE (LS_PUBKEY_SIZE + sizeof(uint16_t) + LS_NETWORK_KEY_SIZE)

#endif /* LS_PAIRING_INTERNAL_H */
