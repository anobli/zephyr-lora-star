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
 * needs to derive the pairing key that protects the network key in transit.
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
 * ECDH public key (needed by the node to derive the shared secret) and the
 * encrypted network key.  Only the node that sent the PAIR_REQ can decrypt
 * it, because the pairing key is derived from the ECDH shared secret and the
 * node's nonce.  Pairing hands out the key only: the node gets its address
 * from the join handshake that follows (see lora_star/join.h).
 */
struct ls_pair_accept_payload {
	/** Ephemeral Curve25519 public key for ECDH key exchange. */
	uint8_t coord_pub_key[LS_PUBKEY_SIZE];
	/** AES-128-CTR(pairing_key, Nonce||0x00…, network_key(16)). */
	uint8_t enc_payload[LS_NETWORK_KEY_SIZE];
	/**
	 * How long the coordinator still listens at @ref LS_PAIRING_SF, in
	 * ms from the end of this frame, little-endian: the node joins at
	 * that SF until then, at the network's after.
	 */
	uint8_t sf_left_ms[sizeof(uint16_t)];
} __packed;

/** Total size of the PAIR_ACCEPT payload on the wire (32 + 16 + 2 = 50 bytes). */
#define LS_PAIR_ACCEPT_PAYLOAD_SIZE (LS_PUBKEY_SIZE + LS_NETWORK_KEY_SIZE + sizeof(uint16_t))

/**
 * Spreading factor of pairing, and of the join that follows it: the
 * pairing node is close by, and the coordinator listens at this SF while
 * its window is open.
 */
#define LS_PAIRING_SF 7

/**
 * @brief How long the coordinator listens at @ref LS_PAIRING_SF after its
 *        window, for the node being paired.
 *
 * Enough for the node to join (with the coordinator's processing,
 * CONFIG_LORA_STAR_PAIRING_CRYPTO_GUARD_MS) and to send its confirmation
 * uplink, each retried once.
 *
 * @return The time, in ms.
 */
uint32_t ls_pairing_sf_margin_ms(void);

/*
 * Coordinator side
 */

#ifdef CONFIG_LORA_STAR_COORDINATOR

/**
 * @brief Coordinator-side pairing context.
 *
 * Owns the ephemeral ECDH state and window bookkeeping for the current
 * pairing window.  Node identity and addressing live in @ref ls_coord_ctx
 * (see lora_star/coord.h) instead, populated by the join handshake: pairing
 * only gives a node the network key it needs to join.  Initialise it with
 * @ref ls_pairing_coord_init(), then pass it to @ref ls_pairing_coord_start();
 * @ref ls_pairing_trigger() has its own.
 */
struct ls_coord_pairing_ctx {
	/** @cond INTERNAL */
	/** The window is open. */
	bool _pairing_open;
	/** Ephemeral private key of the window. */
	uint8_t _priv_key[LS_PUBKEY_SIZE];
	/** Its public key, sent in the PAIR_ACCEPT. */
	uint8_t _pub_key[LS_PUBKEY_SIZE];
	/**
	 * Uptime until which the coordinator listens at LS_PAIRING_SF, once a
	 * node was sent the key: the end of the window plus
	 * ls_pairing_sf_margin_ms().  The window then stays open for the node
	 * to join, CONFIG_LORA_STAR_PAIRING_WINDOW_S longer, at the network's
	 * spreading factor.
	 */
	int64_t _sf_end;
	/** Hands @c _sf_end to the LoRa Star thread. */
	struct k_work_delayable _sf_work;
	/** Number of windows opened. */
	uint32_t _gen;
	/** Value of @c _gen for the window a posted stop is to close. */
	uint32_t _stop_gen;
	/** Spreading factor of the PAIR_REQ, used for the PAIR_ACCEPT too. */
	uint8_t _req_sf;
	/** A node was sent the key: the window waits for it to join. */
	bool _pending;
	/** DevEUI of that node. */
	uint8_t _dev_eui[LS_DEV_EUI_SIZE];
	/** Public key of its PAIR_REQ: the same in a retry. */
	uint8_t _req_pub[LS_PUBKEY_SIZE];
	/** Nonce of its PAIR_REQ: the same in a retry. */
	uint8_t _req_nonce[LS_NONCE_SIZE];
	/** The answer, sent again for each retry. */
	struct ls_pair_accept_payload _accept;
	/** Pairing key the answer is signed with. */
	uint8_t _accept_key[LS_NETWORK_KEY_SIZE];
	/** Number of times the answer was sent again. */
	uint8_t _resends;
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
 * The network key must already be set (via @ref ls_init_coord()).
 *
 * @param ctx        LoRa Star context.
 * @param pair_ctx   Pairing context to initialize; must not have a window open.
 * @return 0.
 */
int ls_pairing_coord_init(struct ls_ctx *ctx, struct ls_coord_pairing_ctx *pair_ctx);

/**
 * @brief Open the pairing window.
 *
 * Generates an ephemeral ECDH keypair, registers a PAIR_REQ frame handler,
 * and schedules the @c CONFIG_LORA_STAR_PAIRING_WINDOW_S auto-close timer.
 * One node is paired per window: once it was sent the network key, the
 * window answers only its PAIR_REQs (again, for its retries) and waits for
 * it to join: at @ref LS_PAIRING_SF until the window and
 * ls_pairing_sf_margin_ms() are over, then at the network's SF for one
 * more window.  Until the window closes, a JoinCnt lower than its last one is
 * accepted from it (see ls_pairing_floor_waived()).  The coordinator listens at @ref LS_PAIRING_SF
 * only while the window is open: it does not hear the network's other
 * nodes meanwhile.
 * The window closes once it joined and used its new session, when the
 * timer fires, or on @ref ls_pairing_coord_stop(); @p cb is then called,
 * from the LoRa Star thread, with the outcome.  Call
 * @ref ls_pairing_coord_start() again to re-open.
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

/**
 * @brief Close the pairing window now.
 *
 * The callback given at start is called with -ECANCELED.  Not from an ISR.
 * From the system work queue, which must not wait for the LoRa Star
 * thread, the stop is posted: the callback follows the return, and
 * ls_pairing_in_progress() is true until then.  A window opened again
 * meanwhile is not stopped.
 *
 * @param pair_ctx  Coordinator pairing context.
 * @return 0 when closed (or, from the system work queue, about to be),
 *         -EALREADY if the window was not open, -EBUSY if the LoRa Star
 *         event queue is full (system work queue only: try again).
 */
int ls_pairing_coord_stop(struct ls_coord_pairing_ctx *pair_ctx);

#endif /* CONFIG_LORA_STAR_COORDINATOR */

#if defined(CONFIG_LORA_STAR_COORDINATOR) && defined(CONFIG_LORA_STAR_PAIRING)

/**
 * @brief Check whether a node may join with a JoinCnt lower than its last one.
 *
 * True for the node an open pairing window sent the key to: if its flash was
 * erased, it lost its JoinCnt and counts again from a lower one.  Its join
 * then stores the new JoinCnt, as any join does.  Call from the LoRa Star
 * thread.
 *
 * @param dev_eui  DevEUI of the node.
 * @return true if any JoinCnt is accepted from it.
 */
bool ls_pairing_floor_waived(const uint8_t dev_eui[LS_DEV_EUI_SIZE]);

/**
 * @brief Tell the pairing window that a join of a node was accepted.
 *
 * If it is the node the window waits for, the window closes once the node uses
 * its new session (@ref ls_pairing_session_used()).  Call from the LoRa Star
 * thread.
 *
 * @param short_addr  Node short address.
 */
void ls_pairing_node_joined(uint16_t short_addr);

/**
 * @brief Tell the pairing window that a frame of a node was verified.
 *
 * Closes the window with success if it waits for that node, and the session is
 * that of a join made since the node was sent the key.  Call from the LoRa
 * Star thread.
 *
 * @param short_addr  Node short address.
 * @param session     Session the frame was verified with.
 */
void ls_pairing_session_used(uint16_t short_addr, const struct ls_session *session);

#else

/* No pairing window in this build. */

/** @brief No node is being paired. */
static inline bool ls_pairing_floor_waived(const uint8_t dev_eui[LS_DEV_EUI_SIZE])
{
	ARG_UNUSED(dev_eui);
	return false;
}

/** @brief No window waits for the node. */
static inline void ls_pairing_node_joined(uint16_t short_addr)
{
	ARG_UNUSED(short_addr);
}

/** @brief No window waits for the node. */
static inline void ls_pairing_session_used(uint16_t short_addr, const struct ls_session *session)
{
	ARG_UNUSED(short_addr);
	ARG_UNUSED(session);
}

#endif /* CONFIG_LORA_STAR_COORDINATOR && CONFIG_LORA_STAR_PAIRING */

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
	/** An attempt is running: from ls_pairing_node_start() until it ends. */
	atomic_t _busy;
	/** Number of attempts started. */
	uint32_t _gen;
	/** Value of @c _gen for the attempt a posted cancel is to end. */
	uint32_t _stop_gen;
	/** @endcond */
};

/**
 * @brief Start node pairing asynchronously.
 *
 * Generates an ephemeral ECDH keypair and a nonce, queues a PAIR_REQ and
 * returns.  The LoRa Star thread broadcasts it, up to
 * @c CONFIG_LORA_STAR_TX_MAX_RETRIES times more, until a valid PAIR_ACCEPT
 * comes.  It then saves the network key to Settings, uses it, and joins (see
 * lora_star/join.h).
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

/**
 * @brief Abandon a pairing attempt.
 *
 * The callback given at start is called with -ECANCELED.  Not from an ISR.
 * From the system work queue, which must not wait for the LoRa Star
 * thread, the cancel is posted: the callback follows the return.  An
 * attempt started again meanwhile is not cancelled.  @p pair_ctx must then
 * stay valid until the LoRa Star thread ran the cancel, even if the
 * attempt ended first.
 *
 * @param pair_ctx  Node pairing context.
 * @return 0 when abandoned (or, from the system work queue, about to be),
 *         -EALREADY if no attempt was running, -EBUSY if the LoRa Star
 *         event queue is full (system work queue only: try again).
 */
int ls_pairing_node_cancel(struct ls_node_pairing_ctx *pair_ctx);

#endif /* CONFIG_LORA_STAR_NODE */

#endif /* LS_PAIRING_INTERNAL_H */
