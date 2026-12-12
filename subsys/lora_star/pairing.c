/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <errno.h>

#include <psa/crypto.h>
#include <mbedtls/constant_time.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/byteorder.h>

#include <lora_star/lora_star.h>
#include <lora_star/join.h>
#include <lora_star/pairing.h>

#include "airtime.h"
#include "crypto.h"
#include "event.h"
#include "join_internal.h"
#include "lora_star_internal.h"
#include "mac.h"
#include "pairing_internal.h"
#include "radio.h"
#include "storage.h"

LOG_MODULE_REGISTER(ls_pairing, CONFIG_LORA_STAR_LOG_LEVEL);

/*
 * Pairing-specific crypto helpers
 */

/*
 * Derive the MIC key for a PAIR_REQ frame.
 *
 * No shared secret exists yet at PAIR_REQ time, so we cannot use a proper
 * network key.  The DevEUI is used as a public device identifier: it is
 * zero-padded to 16 bytes and fed into AES-CMAC as a key.  This gives
 * integrity (the coordinator can verify the frame was built by a device
 * claiming that DevEUI) without requiring any prior setup.  It does NOT
 * provide confidentiality — PAIR_REQ is intentionally sent in the clear.
 */
static void ls_pairing_pair_req_mic_key(const uint8_t dev_eui[LS_DEV_EUI_SIZE],
					uint8_t key[LS_NETWORK_KEY_SIZE])
{
	memset(key, 0, LS_NETWORK_KEY_SIZE);
	memcpy(key, dev_eui, LS_DEV_EUI_SIZE);
}

/*
 * Generate an ephemeral Curve25519 (X25519) keypair.
 *
 * X25519 is a Diffie-Hellman function: each side generates a random 32-byte
 * private key and derives a 32-byte public key from it.  The public key can
 * be transmitted openly — it reveals nothing about the private key.
 *
 * Using ephemeral keys (freshly generated per pairing attempt) provides
 * forward secrecy: a future compromise of a session key cannot be used to
 * decrypt past sessions, because each session's shared secret was computed
 * from a different private key that has since been erased.
 */
static int ls_pairing_ecdh_gen_keypair(uint8_t pub[LS_PUBKEY_SIZE], uint8_t priv[LS_PUBKEY_SIZE])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id = PSA_KEY_ID_NULL;
	size_t olen;
	psa_status_t st;

	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
	psa_set_key_bits(&attr, 255);
	/*
	 * DERIVE: needed to compute the shared secret later via
	 *         psa_raw_key_agreement().
	 * EXPORT: needed to extract the private scalar so it can be stored in
	 *         the pairing context for use when the peer's response arrives.
	 */
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDH);

	st = psa_generate_key(&attr, &key_id);
	if (st != PSA_SUCCESS) {
		return -EIO;
	}

	st = psa_export_key(key_id, priv, LS_PUBKEY_SIZE, &olen);
	if (st != PSA_SUCCESS) {
		goto out;
	}

	/*
	 * For Curve25519, PSA exports the public key as a raw 32-byte
	 * x-coordinate with no encoding prefix (unlike other curves).
	 */
	st = psa_export_public_key(key_id, pub, LS_PUBKEY_SIZE, &olen);

out:
	psa_destroy_key(key_id);
	return (st == PSA_SUCCESS) ? 0 : -EIO;
}

/*
 * Compute the X25519 shared secret.
 *
 * Both sides compute shared = X25519(own_private, peer_public).  The
 * Diffie-Hellman property guarantees both sides arrive at the same 32-byte
 * value without ever transmitting their private keys.
 *
 * The raw shared secret is NOT used directly as a key because X25519 outputs
 * have low-entropy structure (small subgroup contributions, etc.).  It must
 * pass through HKDF first.
 */
static int ls_pairing_ecdh_shared(const uint8_t priv[LS_PUBKEY_SIZE],
				  const uint8_t peer_pub[LS_PUBKEY_SIZE],
				  uint8_t shared[LS_PUBKEY_SIZE])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id = PSA_KEY_ID_NULL;
	size_t olen;
	psa_status_t st;

	/*
	 * Re-import the stored private scalar.  DERIVE is the required usage
	 * flag for psa_raw_key_agreement().
	 */
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
	psa_set_key_bits(&attr, 255);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDH);

	st = psa_import_key(&attr, priv, LS_PUBKEY_SIZE, &key_id);
	if (st != PSA_SUCCESS) {
		return -EIO;
	}

	st = psa_raw_key_agreement(PSA_ALG_ECDH, key_id, peer_pub, LS_PUBKEY_SIZE, shared,
				   LS_PUBKEY_SIZE, &olen);
	psa_destroy_key(key_id);
	return (st == PSA_SUCCESS) ? 0 : -EIO;
}

/*
 * Derive the 16-byte ephemeral pairing key using HKDF-SHA256 (RFC 5869).
 *
 * This key is used exclusively for the PAIR_ACCEPT exchange: it encrypts the
 * network key via AES-CTR, and authenticates the frame via
 * AES-CMAC.  It is discarded after pairing; the network key recovered from
 * the PAIR_ACCEPT only bootstraps the join handshake (see
 * lora_star/join.h), which is what actually derives the session key used
 * for DATA/ACK frames.
 *
 * HKDF construction:
 *   Extract: PRK = HMAC-SHA256(salt=DevEUI||Nonce, IKM=shared_secret)
 *     Ties PRK to this specific device and pairing attempt.
 *   Expand: PairingKey = first 16 bytes of HMAC-SHA256(PRK, "lora_star_v1")
 *     Protocol-version domain separator prevents key reuse with other uses.
 *
 * Both sides perform this derivation independently and arrive at the same
 * value, because all inputs (shared secret, DevEUI, Nonce, info string) are
 * identical on both sides.
 */
static int ls_pairing_hkdf_pairing_key(const uint8_t shared[LS_PUBKEY_SIZE],
				       const uint8_t dev_eui[LS_DEV_EUI_SIZE],
				       const uint8_t nonce[LS_NONCE_SIZE],
				       uint8_t key[LS_NETWORK_KEY_SIZE])
{
	uint8_t salt[LS_DEV_EUI_SIZE + LS_NONCE_SIZE];
	const uint8_t info[] = "lora_star_v1";

	memcpy(salt, dev_eui, LS_DEV_EUI_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE, nonce, LS_NONCE_SIZE);

	return ls_crypto_hkdf(shared, LS_PUBKEY_SIZE, salt, sizeof(salt), info, sizeof(info) - 1,
			      key);
}

/*
 * Coordinator side
 */

/* A frame of len payload bytes at the pairing SF; at the peer's coding rate if peer. */
static uint32_t ls_pairing_sf_airtime_ms(size_t len, bool peer)
{
	return ls_airtime_ms(LS_FRAME_SIZE(len), LS_PAIRING_SF, 125,
			     peer ? LS_PEER_CODING_RATE : LS_CODING_RATE, LS_PREAMBLE_LEN);
}

uint32_t ls_pairing_sf_margin_ms(void)
{
	/* Each attempt: its frame, its response window, the longest backoff. */
	uint32_t backoff = 2U * CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS;
	uint32_t join = ls_pairing_sf_airtime_ms(LS_JOIN_REQ_PAYLOAD_SIZE, false) +
			ls_pairing_sf_airtime_ms(LS_JOIN_ACCEPT_PAYLOAD_SIZE, true) +
			CONFIG_LORA_STAR_ACK_GUARD_MS + CONFIG_LORA_STAR_PAIRING_CRYPTO_GUARD_MS +
			backoff;
	uint32_t confirm = ls_pairing_sf_airtime_ms(0, false) +
			   ls_pairing_sf_airtime_ms(LS_MAX_PAYLOAD_SIZE, true) +
			   CONFIG_LORA_STAR_ACK_GUARD_MS + LS_DATA_ACK_PROC_GUARD_MS + backoff;

	return 2U * (join + confirm);
}

#ifdef CONFIG_LORA_STAR_COORDINATOR

/*
 * The window waiting for the node it paired (LoRa Star thread only): the
 * node's JoinCnt floor is waived until the window closes; its first verified
 * frame in a session of a join made meanwhile closes it. Any of its
 * joins will do: an old JOIN_REQ, replayed, may come before the real one.
 */
static struct {
	/* NULL when no node is waited for. */
	struct ls_coord_pairing_ctx *pair_ctx;
	bool joined;
	uint16_t addr;
	uint32_t gen;
} pair_watch;

/* PAIR_ACCEPTs sent again for the retries of the node being paired. */
#define PAIRING_MAX_RESENDS 8

/* The pairing SF is over: receive at the network's SF. */
static void ls_pairing_sf_end_call(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(arg);
	(void)ls_mac_rx_update(ctx);
}

/* The radio is restarted from the LoRa Star thread, which owns it. */
static void ls_pairing_sf_timer_cb(struct k_timer *timer)
{
	struct ls_ctx *ctx = k_timer_user_data_get(timer);

	if (ls_post_call(ctx, ls_pairing_sf_end_call, NULL) < 0) {
		/* Event queue full: try again shortly. */
		k_timer_start(timer, K_MSEC(1), K_NO_WAIT);
	}
}

static K_TIMER_DEFINE(pairing_sf_timer, ls_pairing_sf_timer_cb, NULL);

/*
 * The coordinator listens at the pairing SF until this uptime (ms), e.g.
 * the end of the window; 0 or a time in the past ends it now.
 */
static void ls_pairing_sf_until_set(struct ls_ctx *ctx, int64_t until)
{
	int64_t left = until - k_uptime_get();

	ctx->_pairing_sf_until = until;
	if (left > 0) {
		k_timer_user_data_set(&pairing_sf_timer, ctx);
		k_timer_start(&pairing_sf_timer, K_MSEC(left), K_NO_WAIT);
	} else {
		k_timer_stop(&pairing_sf_timer);
	}
}

/*
 * Close the window and report its outcome, with the DevEUI of the node the
 * network key was sent to, if any.  The callback is detached before it
 * runs, so it may open a new window.
 */
static void ls_pairing_close_window(struct ls_coord_pairing_ctx *pair_ctx, int result)
{
	ls_pairing_cb cb = pair_ctx->_cb;
	void *cb_ud = pair_ctx->_cb_ud;
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	bool pending = pair_ctx->_pending;

	memcpy(dev_eui, pair_ctx->_dev_eui, sizeof(dev_eui));
	ls_unregister_frame_cb(pair_ctx->_ctx, pair_ctx->_pair_req_hdl);
	memset(&pair_watch, 0, sizeof(pair_watch));
	/* The network's SF again, at once. */
	ls_pairing_sf_until_set(pair_ctx->_ctx, 0);
	pair_ctx->_pair_req_hdl = NULL;
	pair_ctx->_pairing_open = false;
	pair_ctx->_pending = false;
	k_work_cancel_delayable(&pair_ctx->_close_work);
	pair_ctx->_cb = NULL;
	pair_ctx->_cb_ud = NULL;
	memset(pair_ctx->_priv_key, 0, sizeof(pair_ctx->_priv_key));
	memset(pair_ctx->_pub_key, 0, sizeof(pair_ctx->_pub_key));
	memset(pair_ctx->_accept_key, 0, sizeof(pair_ctx->_accept_key));
	memset(&pair_ctx->_accept, 0, sizeof(pair_ctx->_accept));

	LOG_INF("Pairing window closed");

	if (cb) {
		cb(pair_ctx->_ctx, result, pending ? dev_eui : NULL, cb_ud);
	}
}

bool ls_pairing_floor_waived(const uint8_t dev_eui[LS_DEV_EUI_SIZE])
{
	return pair_watch.pair_ctx != NULL &&
	       memcmp(pair_watch.pair_ctx->_dev_eui, dev_eui, LS_DEV_EUI_SIZE) == 0;
}

void ls_pairing_node_joined(uint16_t short_addr)
{
	struct coord_node *node = ls_coord_find_node(short_addr);

	if (node == NULL || pair_watch.joined || !ls_pairing_floor_waived(node->rec.dev_eui)) {
		return;
	}
	/*
	 * Sessions only get newer: this one (pending while its old one works)
	 * and those of its later joins.
	 */
	pair_watch.joined = true;
	pair_watch.addr = short_addr;
	pair_watch.gen = node->pending.active ? node->pending.gen : node->session.gen;
}

void ls_pairing_session_used(uint16_t short_addr, const struct ls_session *session)
{
	if (pair_watch.joined && pair_watch.addr == short_addr && session->gen >= pair_watch.gen) {
		LOG_INF("Paired node joined");
		ls_pairing_close_window(pair_watch.pair_ctx, 0);
	}
}

/* Send the PAIR_ACCEPT the window holds for the node being paired. */
static int ls_pairing_send_accept(struct ls_ctx *ctx, struct ls_coord_pairing_ctx *pair_ctx)
{
	/* From the end of the frame: the node counts from its reception. */
	int64_t left = pair_ctx->_sf_end - k_uptime_get() -
		       ls_mac_airtime_sf_ms(ctx, pair_ctx->_req_sf,
					    LS_FRAME_SIZE(LS_PAIR_ACCEPT_PAYLOAD_SIZE));

	/* Less, rather than more: the node leaves the pairing SF early. */
	sys_put_le16((uint16_t)CLAMP(left, 0, UINT16_MAX), pair_ctx->_accept.sf_left_ms);

	/*
	 * Signed with the ephemeral pairing key.  The node verifies this MIC
	 * using the same derived key, which authenticates the coordinator and
	 * binds the PAIR_ACCEPT to the specific ECDH exchange.
	 */
	return ls_send_async(ctx, &(struct ls_send_req){
					  .type = LS_TYPE_PAIR_ACCEPT,
					  .src = LS_COORD_ADDR,
					  .dst = LS_BCAST_ADDR,
					  .payload = (const uint8_t *)&pair_ctx->_accept,
					  .payload_len = LS_PAIR_ACCEPT_PAYLOAD_SIZE,
					  .key = pair_ctx->_accept_key,
					  /* The node listens at the SF it sent at. */
					  .sf = pair_ctx->_req_sf,
				  });
}

/* Runs in the LoRa Star thread, like everything else that closes a window. */
static void ls_pairing_timeout_call(struct ls_ctx *ctx, void *arg)
{
	struct ls_coord_pairing_ctx *pair_ctx = arg;

	ARG_UNUSED(ctx);

	int64_t late_end;

	/* Closed meanwhile, or closed and opened again (its timer runs). */
	if (!pair_ctx->_pairing_open ||
	    k_work_delayable_remaining_get(&pair_ctx->_close_work) != 0) {
		return;
	}

	/*
	 * The node sent the key may still join: at the pairing SF until its
	 * end, then at the network's for one more window.
	 */
	late_end = pair_ctx->_sf_end + MSEC_PER_SEC * CONFIG_LORA_STAR_PAIRING_WINDOW_S;
	if (pair_ctx->_pending && k_uptime_get() < late_end) {
		k_work_reschedule(&pair_ctx->_close_work, K_MSEC(late_end - k_uptime_get()));
		return;
	}

	ls_pairing_close_window(pair_ctx, -ETIMEDOUT);
}

static void ls_pairing_close_work_handler(struct k_work *work)
{
	struct ls_coord_pairing_ctx *pair_ctx =
		CONTAINER_OF(work, struct ls_coord_pairing_ctx, _close_work.work);

	if (ls_post_call(pair_ctx->_ctx, ls_pairing_timeout_call, pair_ctx) < 0) {
		/* Event queue full: try again shortly. */
		k_work_schedule(&pair_ctx->_close_work, K_MSEC(10));
	}
}

static int ls_pairing_pair_req_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	struct ls_coord_pairing_ctx *pair_ctx = user_data;
	uint8_t *payload;
	size_t payload_len;
	const struct ls_pair_req_payload *jr;
	uint8_t jr_key[LS_NETWORK_KEY_SIZE];
	uint8_t shared[LS_PUBKEY_SIZE];
	uint8_t pairing_key[LS_NETWORK_KEY_SIZE];
	uint8_t enc_buf[LS_NETWORK_KEY_SIZE];
	uint8_t ctr_nonce[LS_CTR_NONCE_SIZE];
	int ret;

	if (!pair_ctx->_pairing_open) {
		return 0;
	}

	if (frame->rssi < CONFIG_LORA_STAR_PAIRING_RSSI_THRESHOLD_DBM) {
		LOG_DBG("PAIR_REQ rejected: RSSI %d dBm < threshold %d dBm", frame->rssi,
			CONFIG_LORA_STAR_PAIRING_RSSI_THRESHOLD_DBM);
		return 0;
	}

	ls_frame_get_payload(frame, &payload, &payload_len);

	if (payload_len != LS_PAIR_REQ_PAYLOAD_SIZE) {
		return -EBADMSG;
	}

	jr = (const struct ls_pair_req_payload *)payload;

	/*
	 * Verify the PAIR_REQ MIC with the DevEUI-derived key.  Because the
	 * key is derived from a public identifier (DevEUI), this check provides
	 * integrity only — it confirms the frame was assembled by a device that
	 * knows its own DevEUI, which defends against trivially spoofed frames.
	 */
	ls_pairing_pair_req_mic_key(jr->dev_eui, jr_key);
	ret = ls_frame_check_signature(frame, jr_key);
	memset(jr_key, 0, sizeof(jr_key));
	if (ret < 0) {
		LOG_WRN("PAIR_REQ MIC mismatch");
		return ret;
	}

	if (pair_ctx->_pending) {
		/* One node per window: the one sent the key. */
		if (memcmp(jr->dev_eui, pair_ctx->_dev_eui, LS_DEV_EUI_SIZE) != 0) {
			LOG_WRN("PAIR_REQ from another node while one pairs — ignoring");
			return -EBUSY;
		}
		/* Its retry (it missed our answer): the same answer. */
		if (memcmp(jr->node_pub_key, pair_ctx->_req_pub, LS_PUBKEY_SIZE) == 0 &&
		    memcmp(jr->nonce, pair_ctx->_req_nonce, LS_NONCE_SIZE) == 0) {
			if (pair_ctx->_resends >= PAIRING_MAX_RESENDS) {
				return 0;
			}
			pair_ctx->_resends++;
			pair_ctx->_req_sf = frame->sf;
			ret = ls_pairing_send_accept(ctx, pair_ctx);
			if (ret < 0) {
				LOG_ERR("PAIR_ACCEPT enqueue failed");
			}
			return ret;
		}
		/* Else it started over: answer that request instead. */
	}

	/*
	 * Compute the X25519 shared secret from our ephemeral private key and
	 * the node's ephemeral public key.  Both sides compute the same value.
	 */
	ret = ls_pairing_ecdh_shared(pair_ctx->_priv_key, jr->node_pub_key, shared);
	if (ret < 0) {
		LOG_ERR("ECDH failed");
		return ret;
	}

	/*
	 * Derive the ephemeral pairing key via HKDF.  This key is used only
	 * for the PAIR_ACCEPT: to encrypt the payload and sign the frame.
	 * It is discarded when the window closes; the network key inside the
	 * payload is what the node joins with.
	 */
	ret = ls_pairing_hkdf_pairing_key(shared, jr->dev_eui, jr->nonce, pairing_key);
	memset(shared, 0, sizeof(shared));
	if (ret < 0) {
		LOG_ERR("Key derivation failed");
		return ret;
	}

	/*
	 * Encrypt the network key in-place with AES-CTR.  The node decrypts it
	 * and then joins to get its address (see lora_star/join.h).
	 */
	memcpy(enc_buf, ctx->network_key, LS_NETWORK_KEY_SIZE);
	memset(ctr_nonce, 0, sizeof(ctr_nonce));
	memcpy(ctr_nonce, jr->nonce, LS_NONCE_SIZE);
	ret = ls_crypto_ctr(enc_buf, sizeof(enc_buf), pairing_key, ctr_nonce, true);
	if (ret < 0) {
		LOG_ERR("Payload encryption failed");
		memset(enc_buf, 0, sizeof(enc_buf));
		memset(pairing_key, 0, sizeof(pairing_key));
		return ret;
	}

	memcpy(pair_ctx->_accept.coord_pub_key, pair_ctx->_pub_key, LS_PUBKEY_SIZE);
	memcpy(pair_ctx->_accept.enc_payload, enc_buf, sizeof(enc_buf));
	memset(enc_buf, 0, sizeof(enc_buf));
	memcpy(pair_ctx->_accept_key, pairing_key, sizeof(pairing_key));
	memset(pairing_key, 0, sizeof(pairing_key));
	memcpy(pair_ctx->_req_pub, jr->node_pub_key, LS_PUBKEY_SIZE);
	memcpy(pair_ctx->_req_nonce, jr->nonce, LS_NONCE_SIZE);
	pair_ctx->_resends = 0;
	pair_ctx->_req_sf = frame->sf;

	ret = ls_pairing_send_accept(ctx, pair_ctx);
	if (ret < 0) {
		/* Its retry gets the answer. */
		LOG_ERR("PAIR_ACCEPT enqueue failed");
	}

	/* The window then waits for it to join (ls_pairing_timeout_call()). */
	if (!pair_ctx->_pending) {
		pair_ctx->_pending = true;
		memcpy(pair_ctx->_dev_eui, jr->dev_eui, LS_DEV_EUI_SIZE);
		memset(&pair_watch, 0, sizeof(pair_watch));
		pair_watch.pair_ctx = pair_ctx;
	}
	if (ret < 0) {
		return ret;
	}

	LOG_INF("Network key sent to %02x%02x%02x%02x%02x%02x%02x%02x", jr->dev_eui[0],
		jr->dev_eui[1], jr->dev_eui[2], jr->dev_eui[3], jr->dev_eui[4], jr->dev_eui[5],
		jr->dev_eui[6], jr->dev_eui[7]);

	return 0;
}

/* The coordinator listens at the pairing SF until the window's end (LoRa Star thread). */
static void ls_pairing_sf_start_call(struct ls_ctx *ctx, void *arg)
{
	struct ls_coord_pairing_ctx *pair_ctx = arg;

	/* Closed meanwhile (from its callback, say): not any more. */
	if (pair_ctx->_pairing_open) {
		ls_pairing_sf_until_set(ctx, pair_ctx->_sf_end);
	}
}

/*
 * Posted, not waited for: the start may come from the system work queue
 * (pairing button), which the radio driver needs while the LoRa Star
 * thread transmits.
 */
static void ls_pairing_sf_work_handler(struct k_work *work)
{
	struct ls_coord_pairing_ctx *pair_ctx =
		CONTAINER_OF(work, struct ls_coord_pairing_ctx, _sf_work.work);

	if (ls_post_call(pair_ctx->_ctx, ls_pairing_sf_start_call, pair_ctx) < 0) {
		/* Event queue full: try again shortly. */
		k_work_schedule(&pair_ctx->_sf_work, K_MSEC(10));
	}
}

int ls_pairing_coord_init(struct ls_ctx *ctx, struct ls_coord_pairing_ctx *pair_ctx)
{
	memset(pair_ctx, 0, sizeof(*pair_ctx));
	pair_ctx->_ctx = ctx;

	k_work_init_delayable(&pair_ctx->_close_work, ls_pairing_close_work_handler);
	k_work_init_delayable(&pair_ctx->_sf_work, ls_pairing_sf_work_handler);

	return 0;
}

int ls_pairing_coord_start(struct ls_coord_pairing_ctx *pair_ctx, ls_pairing_cb cb, void *user_data)
{
	static const struct ls_frame_filter jr_filter = {
		.type = LS_TYPE_PAIR_REQ,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	int ret;

	if (pair_ctx->_pairing_open) {
		return -EALREADY;
	}

	ret = ls_pairing_ecdh_gen_keypair(pair_ctx->_pub_key, pair_ctx->_priv_key);
	if (ret < 0) {
		LOG_ERR("ECDH keygen failed");
		return ret;
	}

	pair_ctx->_pair_req_hdl =
		ls_register_frame_cb(pair_ctx->_ctx, &jr_filter, ls_pairing_pair_req_cb, pair_ctx);
	if (!pair_ctx->_pair_req_hdl) {
		memset(pair_ctx->_priv_key, 0, sizeof(pair_ctx->_priv_key));
		memset(pair_ctx->_pub_key, 0, sizeof(pair_ctx->_pub_key));
		return -ENOMEM;
	}

	pair_ctx->_cb = cb;
	pair_ctx->_cb_ud = user_data;
	pair_ctx->_pending = false;
	pair_ctx->_sf_end = k_uptime_get() + MSEC_PER_SEC * CONFIG_LORA_STAR_PAIRING_WINDOW_S +
			    ls_pairing_sf_margin_ms();
	pair_ctx->_gen++;
	pair_ctx->_pairing_open = true;
	k_work_schedule(&pair_ctx->_close_work, K_SECONDS(CONFIG_LORA_STAR_PAIRING_WINDOW_S));

	/* Last: listening at the pairing SF is undone only by a close. */
	k_work_reschedule(&pair_ctx->_sf_work, K_NO_WAIT);

	LOG_INF("Pairing window open (%d s)", CONFIG_LORA_STAR_PAIRING_WINDOW_S);
	return 0;
}

static int ls_pairing_coord_stop_sync(struct ls_ctx *ctx, void *arg)
{
	struct ls_coord_pairing_ctx *pair_ctx = arg;

	ARG_UNUSED(ctx);

	if (!pair_ctx->_pairing_open) {
		return -EALREADY;
	}

	ls_pairing_close_window(pair_ctx, -ECANCELED);
	return 0;
}

/* A stop posted from the system work queue, for the window it saw open. */
static void ls_pairing_coord_stop_call(struct ls_ctx *ctx, void *arg)
{
	struct ls_coord_pairing_ctx *pair_ctx = arg;

	if (pair_ctx->_gen == pair_ctx->_stop_gen) {
		(void)ls_pairing_coord_stop_sync(ctx, pair_ctx);
	}
}

int ls_pairing_coord_stop(struct ls_coord_pairing_ctx *pair_ctx)
{
	if (pair_ctx->_ctx == NULL) {
		return -EALREADY;
	}

	/*
	 * Posted, not waited for: the system work queue (pairing button)
	 * ends the transmissions the LoRa Star thread waits for.
	 */
	if (ls_on_sys_workq()) {
		if (!pair_ctx->_pairing_open) {
			return -EALREADY;
		}
		pair_ctx->_stop_gen = pair_ctx->_gen;
		if (ls_post_call(pair_ctx->_ctx, ls_pairing_coord_stop_call, pair_ctx) < 0) {
			return -EBUSY;
		}
		return 0;
	}

	return ls_call_sync(pair_ctx->_ctx, ls_pairing_coord_stop_sync, pair_ctx);
}

#endif /* CONFIG_LORA_STAR_COORDINATOR */

/*
 * Node side
 */

#ifdef CONFIG_LORA_STAR_NODE

/*
 * Response check of the PAIR_REQ (an ls_resp_cb), called by the LoRa Star
 * thread for a PAIR_ACCEPT from the coordinator.  Verifies the pairing MIC,
 * recovers and saves the network key.  Returns 0 on success, a negative
 * errno on a crypto error (pairing fails), or LS_RESP_IGNORE if the MIC
 * does not match (e.g. a PAIR_ACCEPT from a different coordinator or
 * network): keep waiting.
 */
static int ls_pairing_pair_accept_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	struct ls_node_pairing_ctx *pair_ctx = user_data;
	uint8_t *payload;
	size_t payload_len;
	const struct ls_pair_accept_payload *ja;
	uint8_t shared[LS_PUBKEY_SIZE];
	uint8_t pairing_key[LS_NETWORK_KEY_SIZE];
	uint8_t network_key[LS_NETWORK_KEY_SIZE];
	uint8_t ctr_nonce[LS_CTR_NONCE_SIZE];
	uint16_t netid;
	int ret;

	ls_frame_get_payload(frame, &payload, &payload_len);

	if (payload_len != LS_PAIR_ACCEPT_PAYLOAD_SIZE) {
		return LS_RESP_IGNORE;
	}

	ja = (const struct ls_pair_accept_payload *)payload;

	ret = ls_pairing_ecdh_shared(pair_ctx->_priv_key, ja->coord_pub_key, shared);
	if (ret < 0) {
		LOG_ERR("ECDH failed");
		goto fail;
	}

	ret = ls_pairing_hkdf_pairing_key(shared, pair_ctx->dev_eui, pair_ctx->_nonce, pairing_key);
	memset(shared, 0, sizeof(shared));
	if (ret < 0) {
		LOG_ERR("Key derivation failed");
		goto fail;
	}

	/*
	 * Verify the PAIR_ACCEPT MIC using the freshly derived pairing key.
	 * On mismatch keep waiting — this PAIR_ACCEPT was not for us.
	 */
	ret = ls_frame_check_signature(frame, pairing_key);
	if (ret < 0) {
		LOG_WRN("PAIR_ACCEPT MIC mismatch — ignoring frame");
		memset(pairing_key, 0, sizeof(pairing_key));
		return LS_RESP_IGNORE;
	}

	memcpy(network_key, ja->enc_payload, sizeof(network_key));
	memset(ctr_nonce, 0, sizeof(ctr_nonce));
	memcpy(ctr_nonce, pair_ctx->_nonce, LS_NONCE_SIZE);
	ret = ls_crypto_ctr(network_key, sizeof(network_key), pairing_key, ctr_nonce, true);
	memset(pairing_key, 0, sizeof(pairing_key));
	if (ret < 0) {
		LOG_ERR("Payload decryption failed");
		memset(network_key, 0, sizeof(network_key));
		goto fail;
	}

	/* The header names the network whose key this is: they must agree. */
	ret = ls_crypto_netid(network_key, &netid);
	if (ret < 0 || netid != ls_frame_get_netid(frame)) {
		LOG_WRN("PAIR_ACCEPT network ID does not match its key — ignoring frame");
		memset(network_key, 0, sizeof(network_key));
		return LS_RESP_IGNORE;
	}

	memset(pair_ctx->_priv_key, 0, sizeof(pair_ctx->_priv_key));
	memset(pair_ctx->_pub_key, 0, sizeof(pair_ctx->_pub_key));

	/*
	 * Saved first: a key that would be gone after a reboot is not used.
	 * The pairing fails; the node stays as it was.
	 */
	ret = ls_storage_save_network_key(network_key);
	if (ret < 0) {
		LOG_ERR("Failed to save the network key: %d", ret);
		memset(network_key, 0, sizeof(network_key));
		goto fail;
	}

	ls_set_network_key(ctx, network_key);
	memset(network_key, 0, sizeof(network_key));

	/* Its join, and confirmation, at the pairing SF until then. */
	ctx->_pairing_sf_send_until = (frame->rx_time != 0 ? frame->rx_time : k_uptime_get()) +
				      sys_get_le16(ja->sf_left_ms);

	LOG_INF("Paired — network key received");
	return 0;

fail:
	return (ret < 0) ? ret : -EIO;
}

/*
 * Called by the LoRa Star thread when the PAIR_REQ request ends: with what
 * ls_pairing_pair_accept_cb() returned for the PAIR_ACCEPT (0 on success),
 * -ETIMEDOUT after all retries, -ECANCELED, or a send failure.  On success, immediately starts the
 * join handshake to turn the freshly received network key into a working
 * session (see lora_star/join.h) — pairing alone only gets the node the
 * long-term key, not a session DATA/ACK traffic can use.  Delivers the final
 * pairing result to the application via the callback given at start.
 */
static void ls_pairing_node_on_done(int ret, void *user_data)
{
	struct ls_node_pairing_ctx *pair_ctx = user_data;
	int result = ret;
	ls_pairing_cb cb = pair_ctx->_cb;
	void *cb_ud = pair_ctx->_cb_ud;

	pair_ctx->_cb = NULL;
	pair_ctx->_cb_ud = NULL;
	/* Before releasing the context: a new attempt generates its own keys. */
	memset(pair_ctx->_priv_key, 0, sizeof(pair_ctx->_priv_key));
	memset(pair_ctx->_pub_key, 0, sizeof(pair_ctx->_pub_key));
	atomic_clear(&pair_ctx->_busy);

	if (result == 0) {
		int join_ret = ls_join_after_pairing(pair_ctx->_ctx, pair_ctx->dev_eui);

		if (join_ret < 0) {
			LOG_WRN("Automatic join failed to start: %d", join_ret);
		}
	} else {
		/* Still keyed (network of before) without a session: join it. */
		ls_join_retry_start(pair_ctx->_ctx);
	}

	/* The attempt is over: a new one may be started from cb. */
	if (cb) {
		cb(pair_ctx->_ctx, result, result == 0 ? pair_ctx->dev_eui : NULL, cb_ud);
	}
}

/**
 * @brief Start node pairing asynchronously.
 *
 * Generates a fresh ECDH keypair and nonce, builds a PAIR_REQ payload
 * (all crypto in the caller's context), then enqueues an @ref ls_send_async()
 * request.  The LoRa Star thread handles signing, transmission, response
 * waiting, and retries transparently.  The result is delivered via cb from
 * the LoRa Star thread context.
 */
int ls_pairing_node_start(struct ls_ctx *ctx, struct ls_node_pairing_ctx *pair_ctx,
			  ls_pairing_cb cb, void *user_data)
{
	struct ls_pair_req_payload jr;
	uint8_t jr_key[LS_NETWORK_KEY_SIZE];
	int ret;

	if (ctx == NULL || pair_ctx == NULL) {
		return -EINVAL;
	}

	/* A previous attempt is still waiting for its PAIR_ACCEPT. */
	if (!atomic_cas(&pair_ctx->_busy, 0, 1)) {
		return -EALREADY;
	}

	pair_ctx->_ctx = ctx;

	ret = sys_csrand_get(pair_ctx->_nonce, sizeof(pair_ctx->_nonce));
	if (ret < 0) {
		atomic_clear(&pair_ctx->_busy);
		return ret;
	}

	ret = ls_pairing_ecdh_gen_keypair(pair_ctx->_pub_key, pair_ctx->_priv_key);
	if (ret < 0) {
		atomic_clear(&pair_ctx->_busy);
		return ret;
	}

	/* Bound to this attempt: a new start returns -EALREADY until it ends. */
	pair_ctx->_gen++;
	pair_ctx->_cb = cb;
	pair_ctx->_cb_ud = user_data;

	memcpy(jr.dev_eui, pair_ctx->dev_eui, LS_DEV_EUI_SIZE);
	memcpy(jr.node_pub_key, pair_ctx->_pub_key, LS_PUBKEY_SIZE);
	memcpy(jr.nonce, pair_ctx->_nonce, LS_NONCE_SIZE);

	ls_pairing_pair_req_mic_key(pair_ctx->dev_eui, jr_key);

	/*
	 * RX window, of each attempt (retried up to
	 * CONFIG_LORA_STAR_TX_MAX_RETRIES times): PAIR_ACCEPT airtime at the
	 * pairing SF + guard + coordinator ECDH processing.
	 *
	 * Sign with the DevEUI-based MIC key.  Both sides derive the same key
	 * from the public DevEUI; this provides frame integrity without a
	 * pre-shared secret.
	 */
	ret = ls_send_async(ctx, &(struct ls_send_req){
					 .type = LS_TYPE_PAIR_REQ,
					 .src = LS_BCAST_ADDR,
					 .dst = LS_BCAST_ADDR,
					 .payload = (const uint8_t *)&jr,
					 .payload_len = LS_PAIR_REQ_PAYLOAD_SIZE,
					 .key = jr_key,
					 .resp_type = LS_TYPE_PAIR_ACCEPT,
					 .resp_src = LS_COORD_ADDR,
					 .resp_len = LS_PAIR_ACCEPT_PAYLOAD_SIZE,
					 .guard_ms = CONFIG_LORA_STAR_PAIRING_CRYPTO_GUARD_MS,
					 /* Close by: the coordinator listens at the pairing SF. */
					 .sf = LS_PAIRING_SF,
					 .resp_cb = ls_pairing_pair_accept_cb,
					 .done_cb = ls_pairing_node_on_done,
					 .user_data = pair_ctx,
				 });
	memset(jr_key, 0, sizeof(jr_key));
	if (ret == 0) {
		/* Its join follows: none of the network of before meanwhile. */
		ls_join_retry_stop();
		return 0;
	}

	pair_ctx->_cb = NULL;
	pair_ctx->_cb_ud = NULL;
	memset(pair_ctx->_priv_key, 0, sizeof(pair_ctx->_priv_key));
	memset(pair_ctx->_pub_key, 0, sizeof(pair_ctx->_pub_key));
	atomic_clear(&pair_ctx->_busy);
	return ret;
}

static int ls_pairing_node_cancel_sync(struct ls_ctx *ctx, void *arg)
{
	struct ls_node_pairing_ctx *pair_ctx = arg;

	/*
	 * Its completion (ls_pairing_node_on_done()) zeroes the keys and
	 * reports -ECANCELED.
	 */
	if (ls_cancel_request(ctx, ls_pairing_node_on_done, pair_ctx) < 0) {
		return -EALREADY;
	}

	return 0;
}

/* A cancel posted from the system work queue, for the attempt it saw. */
static void ls_pairing_node_cancel_call(struct ls_ctx *ctx, void *arg)
{
	struct ls_node_pairing_ctx *pair_ctx = arg;

	if (pair_ctx->_gen == pair_ctx->_stop_gen) {
		(void)ls_pairing_node_cancel_sync(ctx, pair_ctx);
	}
}

int ls_pairing_node_cancel(struct ls_node_pairing_ctx *pair_ctx)
{
	if (pair_ctx->_ctx == NULL) {
		return -EALREADY;
	}

	/* Posted, not waited for: see ls_pairing_coord_stop(). */
	if (ls_on_sys_workq()) {
		if (!atomic_get(&pair_ctx->_busy)) {
			return -EALREADY;
		}
		pair_ctx->_stop_gen = pair_ctx->_gen;
		if (ls_post_call(pair_ctx->_ctx, ls_pairing_node_cancel_call, pair_ctx) < 0) {
			return -EBUSY;
		}
		return 0;
	}

	return ls_call_sync(pair_ctx->_ctx, ls_pairing_node_cancel_sync, pair_ctx);
}

#endif /* CONFIG_LORA_STAR_NODE */

/*
 * Role-aware entry point (pairing button, shell, application)
 */

/* Serialises triggers coming from different threads (workqueue, shell, app). */
static K_MUTEX_DEFINE(trigger_lock);

#ifdef CONFIG_LORA_STAR_COORDINATOR

static struct ls_coord_pairing_ctx trigger_coord_ctx;
static bool trigger_coord_ready;

static int ls_pairing_trigger_coord(struct ls_ctx *ctx, ls_pairing_cb cb, void *user_data)
{
	int ret;

	if (!trigger_coord_ready) {
		ret = ls_pairing_coord_init(ctx, &trigger_coord_ctx);
		if (ret < 0) {
			LOG_ERR("ls_pairing_coord_init failed: %d", ret);
			return ret;
		}
		trigger_coord_ready = true;
	}

	return ls_pairing_coord_start(&trigger_coord_ctx, cb, user_data);
}

#endif /* CONFIG_LORA_STAR_COORDINATOR */

#ifdef CONFIG_LORA_STAR_NODE

static struct ls_node_pairing_ctx trigger_node_ctx;

static int ls_pairing_trigger_node(struct ls_ctx *ctx, ls_pairing_cb cb, void *user_data)
{
	/* Not while an attempt runs: it reads dev_eui from the LoRa Star thread. */
	if (atomic_get(&trigger_node_ctx._busy)) {
		return -EALREADY;
	}

	ls_get_dev_eui(trigger_node_ctx.dev_eui);

	LOG_INF("Starting pairing");
	return ls_pairing_node_start(ctx, &trigger_node_ctx, cb, user_data);
}

#endif /* CONFIG_LORA_STAR_NODE */

static int ls_pairing_trigger_role(struct ls_ctx *ctx, ls_pairing_cb cb, void *user_data)
{
#ifdef CONFIG_LORA_STAR_COORDINATOR
	if (ls_is_coordinator(ctx)) {
		return ls_pairing_trigger_coord(ctx, cb, user_data);
	}
#endif
#ifdef CONFIG_LORA_STAR_NODE
	if (!ls_is_coordinator(ctx)) {
		return ls_pairing_trigger_node(ctx, cb, user_data);
	}
#endif
	return -ENOTSUP;
}

int ls_pairing_trigger(ls_pairing_cb cb, void *user_data)
{
	int ret;

	k_mutex_lock(&trigger_lock, K_FOREVER);
	ret = ls_pairing_trigger_role(ls_get_ctx(), cb, user_data);
	k_mutex_unlock(&trigger_lock);

	if (ret < 0 && ret != -EALREADY) {
		LOG_WRN("Failed to start pairing: %d", ret);
	}

	return ret;
}

int ls_pairing_cancel(void)
{
	struct ls_ctx *ctx = ls_get_ctx();

	/*
	 * Not under trigger_lock: the pairing callback runs before this
	 * returns (after it, from the system work queue), and may start a
	 * new pairing.
	 */
#ifdef CONFIG_LORA_STAR_COORDINATOR
	if (ls_is_coordinator(ctx)) {
		return trigger_coord_ready ? ls_pairing_coord_stop(&trigger_coord_ctx) : -EALREADY;
	}
#endif
#ifdef CONFIG_LORA_STAR_NODE
	if (!ls_is_coordinator(ctx)) {
		return ls_pairing_node_cancel(&trigger_node_ctx);
	}
#endif
	return -EALREADY;
}

bool ls_pairing_in_progress(void)
{
	struct ls_ctx *ctx = ls_get_ctx();

#ifdef CONFIG_LORA_STAR_COORDINATOR
	if (ls_is_coordinator(ctx)) {
		return trigger_coord_ctx._pairing_open;
	}
#endif
#ifdef CONFIG_LORA_STAR_NODE
	if (!ls_is_coordinator(ctx)) {
		return atomic_get(&trigger_node_ctx._busy) != 0;
	}
#endif
	return false;
}
