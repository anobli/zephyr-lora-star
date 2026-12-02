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

/* Pairing field sizes */
#define LS_PUBKEY_SIZE 32U /**< Curve25519 public/private key length in bytes */
#define LS_NONCE_SIZE  4U  /**< Pairing nonce length in bytes */

/** PAIR_REQ payload: DevEUI(8) + NodePubKey(32) + Nonce(4) = 44 bytes */
#define LS_PAIR_REQ_PAYLOAD_SIZE (LS_DEV_EUI_SIZE + LS_PUBKEY_SIZE + LS_NONCE_SIZE)

/**
 * @brief Wire format of the PAIR_REQ payload.
 *
 * Broadcast by the node during pairing.  Contains everything the coordinator
 * needs to derive the session key and assign a short address.
 */
struct ls_pair_req_payload {
	/** Device EUI — uniquely identifies the node across pairing sessions. */
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	/** Ephemeral Curve25519 public key for ECDH key exchange. */
	uint8_t node_pub_key[LS_PUBKEY_SIZE];
	/** Random nonce — binds the pairing key to this specific pairing attempt. */
	uint8_t nonce[LS_NONCE_SIZE];
} __packed;

/**
 * @brief Wire format of the PAIR_ACCEPT payload.
 *
 * Sent by the coordinator after a valid PAIR_REQ.  Contains the coordinator's
 * ECDH public key (needed by the node to derive the shared secret) and an
 * encrypted blob holding the assigned short address and the network key.
 * Only the node that sent the PAIR_REQ can decrypt the blob, because the
 * pairing key is derived from the ECDH shared secret and the node's nonce.
 */
struct ls_pair_accept_payload {
	/** Ephemeral Curve25519 public key for ECDH key exchange. */
	uint8_t coord_pub_key[LS_PUBKEY_SIZE];
	/**
	 * AES-128-CTR(pairing_key, Nonce||0x00…, short_addr_LE(2) || network_key(16)).
	 * Decrypted by the node to recover its assigned address and the shared network key.
	 */
	uint8_t enc_payload[sizeof(uint16_t) + LS_NETWORK_KEY_SIZE];
} __packed;

/** Total size of the PAIR_ACCEPT payload on the wire (32 + 2 + 16 = 50 bytes). */
#define LS_PAIR_ACCEPT_PAYLOAD_SIZE (LS_PUBKEY_SIZE + sizeof(uint16_t) + LS_NETWORK_KEY_SIZE)

/*
 * Coordinator side
 */

#ifdef CONFIG_LORA_STAR_COORDINATOR

/**
 * @brief Coordinator-side pairing context.
 *
 * Owns the ephemeral ECDH state and window bookkeeping for the current
 * pairing window.  Node identity and addressing live in @ref ls_coord_ctx
 * (see lora_star/coord.h) instead — pairing is just one way to populate that
 * table; a fixed-key deployment can populate it directly with
 * @c ls_coord_add_node() without ever using pairing.  Allocated and held by
 * the coordinator application; pass it to @ref ls_pairing_coord_init() then
 * @ref ls_pairing_coord_start().
 */
struct ls_coord_pairing_ctx {
	/** @cond INTERNAL */
	/** The window is open. */
	bool _pairing_open;
	/** Ephemeral private key of the window. */
	uint8_t _priv_key[LS_PUBKEY_SIZE];
	/** Its public key, sent in the PAIR_ACCEPT. */
	uint8_t _pub_key[LS_PUBKEY_SIZE];
	/** Ends the window. */
	struct k_work_delayable _close_work;
	/** Handler of the PAIR_REQs, while the window is open. */
	struct ls_frame_handler *_pair_req_hdl;
	/** Called when the window ends; may be NULL. */
	ls_pairing_cb _cb;
	/** Forwarded to @c _cb. */
	void *_cb_ud;
	/** LoRa Star context. */
	struct ls_ctx *_ctx;
	/** @endcond */
};

/**
 * @brief Initialize coordinator pairing context.
 *
 * The coordinator's node table must already be initialised (via
 * @ref ls_init_coord()) — pairing only registers new nodes into that
 * existing table, it does not own or load it.
 *
 * @param ctx        LoRa Star context.
 * @param pair_ctx   Pairing context to initialize; zeroed and populated.
 * @return 0 on success, negative errno on failure.
 */
int ls_pairing_coord_init(struct ls_ctx *ctx, struct ls_coord_pairing_ctx *pair_ctx);

/**
 * @brief Open the pairing window.
 *
 * Generates an ephemeral ECDH keypair, registers a PAIR_REQ frame handler,
 * and schedules the @c CONFIG_LORA_STAR_PAIRING_WINDOW_S auto-close timer.
 * The window closes after the first successful join or when the timer
 * fires; @p cb is then called, from the LoRa Star thread, with
 * the outcome.  Call @ref ls_pairing_coord_start() again to re-open.
 *
 * @param pair_ctx  Coordinator pairing context (must have been initialized
 *                  with @ref ls_pairing_coord_init()).
 * @param cb        Called once when the window closes; may be NULL.
 * @param user_data Forwarded to @p cb.
 * @return 0 on success, -EALREADY if the pairing window is already open,
 *         -ENOMEM if the frame callback registry is full,
 *         negative errno on ECDH failure.  @p cb is called only on success.
 */
int ls_pairing_coord_start(struct ls_coord_pairing_ctx *pair_ctx, ls_pairing_cb cb,
			   void *user_data);

#endif /* CONFIG_LORA_STAR_COORDINATOR */

/*
 * Node side
 */

#ifdef CONFIG_LORA_STAR_NODE

/**
 * @brief Node-side pairing context.
 *
 * The caller must populate @c dev_eui (e.g. via @ref ls_get_dev_eui())
 * before calling @ref ls_pairing_node_start(), which sets the other fields.
 */
struct ls_node_pairing_ctx {
	/** Device EUI — caller fills this in before ls_pairing_node_start(). */
	uint8_t dev_eui[LS_DEV_EUI_SIZE];

	/** @cond INTERNAL */
	/** Called when the attempt ends; may be NULL. */
	ls_pairing_cb _cb;
	/** Forwarded to @c _cb. */
	void *_cb_ud;
	/** LoRa Star context. */
	struct ls_ctx *_ctx;
	/** Ephemeral private key of the attempt. */
	uint8_t _priv_key[LS_PUBKEY_SIZE];
	/** Its public key, sent in the PAIR_REQ. */
	uint8_t _pub_key[LS_PUBKEY_SIZE];
	/** Nonce of the PAIR_REQ. */
	uint8_t _nonce[LS_NONCE_SIZE];
	int _result;
	struct ls_frame_handler *_pair_accept_hdl;
	/** @endcond */
};

/**
 * @brief Start node pairing asynchronously.
 *
 * Submits the pairing sequence to the internal TX thread and returns
 * immediately.  The sequence generates an ephemeral ECDH keypair, broadcasts
 * a PAIR_REQ, and waits for a valid PAIR_ACCEPT.  On success it calls
 * @ref ls_set_network_key() and @ref ls_set_own_addr() on @p ctx and persists
 * the session to Settings.  Retries up to @c CONFIG_LORA_STAR_TX_MAX_RETRIES
 * times with backoff.
 *
 * The result is delivered via @p cb (if non-NULL) from the LoRa Star thread.
 *
 * @pre @c pair_ctx->dev_eui must be filled in by the caller.
 * @pre @ref ls_init() must have been called first.
 *
 * @param ctx       LoRa Star context.
 * @param pair_ctx  Node pairing context.
 * @param cb        Called once when pairing ends; may be NULL.
 * @param user_data Forwarded to @p cb.
 * @return 0 if the attempt was started, -EINVAL if @p ctx or @p pair_ctx is
 *         NULL, -EALREADY if a previous attempt on @p pair_ctx has not
 *         finished yet, -ENOMSG if the event queue is full, another negative
 *         errno if the keys cannot be generated.  @p cb is called only when 0
 *         is returned.
 */
int ls_pairing_node_start(struct ls_ctx *ctx, struct ls_node_pairing_ctx *pair_ctx,
			  ls_pairing_cb cb, void *user_data);

#endif /* CONFIG_LORA_STAR_NODE */

#endif /* LS_PAIRING_INTERNAL_H */
