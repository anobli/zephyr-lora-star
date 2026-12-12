/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <errno.h>

#include <psa/crypto.h>

#include <zephyr/ztest.h>
#include <zephyr/drivers/lora.h>
#include <zephyr/drivers/flash/flash_simulator.h>
#include "ls_fake_radio.h"
#include "ls_test_frames.h"

#include <lora_star/lora_star.h>
#include <lora_star/frame.h>
#include <lora_star/coord.h>
#include <lora_star/pairing.h>
#include <lora_star/join.h>

#include "airtime.h"
#include "coord_internal.h"
#include "crypto.h"
#include "event.h"
#include "frame_internal.h"
#include "join_internal.h"
#include "lora_star_internal.h"
#include "mac.h"
#include "pairing_internal.h"
#include "radio.h"

/*
 * Shared test vectors
 */

static const uint8_t test_dev_eui[LS_DEV_EUI_SIZE] = {0x01, 0x02, 0x03, 0x04,
						      0x05, 0x06, 0x07, 0x08};

/*
 * Helpers
 */

/*
 * Generate an ephemeral X25519 keypair via PSA.
 * Keeps the test independent of the ls_crypto layer.
 */
static int test_ecdh_gen_keypair(uint8_t pub[LS_PUBKEY_SIZE], uint8_t priv[LS_PUBKEY_SIZE])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id = PSA_KEY_ID_NULL;
	size_t olen;
	psa_status_t st;

	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
	psa_set_key_bits(&attr, 255);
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

	st = psa_export_public_key(key_id, pub, LS_PUBKEY_SIZE, &olen);

out:
	psa_destroy_key(key_id);
	return (st == PSA_SUCCESS) ? 0 : -EIO;
}

/*
 * Derive the PAIR_REQ MIC key from the DevEUI.
 * Mirrors ls_pairing_pair_req_mic_key() in pairing.c.
 */
static void test_pair_req_mic_key(const uint8_t dev_eui[LS_DEV_EUI_SIZE],
				  uint8_t key[LS_NETWORK_KEY_SIZE])
{
	memset(key, 0, LS_NETWORK_KEY_SIZE);
	memcpy(key, dev_eui, LS_DEV_EUI_SIZE);
}

/*
 * Recover the network key from the PAIR_ACCEPT the coordinator sent in reply
 * to a PAIR_REQ built with node_priv and nonce, as the node would.
 */
static void decrypt_pair_accept(const uint8_t node_priv[LS_PUBKEY_SIZE],
				const uint8_t dev_eui[LS_DEV_EUI_SIZE],
				const uint8_t nonce[LS_NONCE_SIZE],
				uint8_t network_key[LS_NETWORK_KEY_SIZE])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id = PSA_KEY_ID_NULL;
	const struct ls_pair_accept_payload *ja;
	uint8_t salt[LS_DEV_EUI_SIZE + LS_NONCE_SIZE];
	uint8_t ctr_nonce[LS_CTR_NONCE_SIZE] = {0};
	uint8_t shared[LS_PUBKEY_SIZE];
	uint8_t pairing_key[LS_NETWORK_KEY_SIZE];
	const uint8_t *sent = NULL;
	uint32_t sent_len = 0;
	size_t olen;
	psa_status_t st;
	int i, ret;

	/* PAIR_ACCEPT goes out from the LoRa Star thread, after the callback. */
	for (i = 0; i < 100 && !sent; i++) {
		sent = ls_fake_radio_get_tx(&sent_len);
		if (!sent) {
			k_msleep(10);
		}
	}
	zassert_not_null(sent, "no PAIR_ACCEPT sent");
	zassert_equal(sent_len, LS_FRAME_SIZE(LS_PAIR_ACCEPT_PAYLOAD_SIZE),
		      "PAIR_ACCEPT size: got %u", sent_len);
	zassert_equal(sent[0], LS_VT(LS_TYPE_PAIR_ACCEPT));
	ja = (const struct ls_pair_accept_payload *)(sent + LS_HDR_SIZE);

	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
	psa_set_key_bits(&attr, 255);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
	st = psa_import_key(&attr, node_priv, LS_PUBKEY_SIZE, &key_id);
	zassert_equal(st, PSA_SUCCESS);
	st = psa_raw_key_agreement(PSA_ALG_ECDH, key_id, ja->coord_pub_key, LS_PUBKEY_SIZE, shared,
				   sizeof(shared), &olen);
	psa_destroy_key(key_id);
	zassert_equal(st, PSA_SUCCESS);

	memcpy(salt, dev_eui, LS_DEV_EUI_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE, nonce, LS_NONCE_SIZE);
	ret = ls_crypto_hkdf(shared, sizeof(shared), salt, sizeof(salt),
			     (const uint8_t *)"lora_star_v1", 12, pairing_key);
	zassert_equal(ret, 0);

	memcpy(network_key, ja->enc_payload, LS_NETWORK_KEY_SIZE);
	memcpy(ctr_nonce, nonce, LS_NONCE_SIZE);
	ret = ls_crypto_ctr(network_key, LS_NETWORK_KEY_SIZE, pairing_key, ctr_nonce, true);
	zassert_equal(ret, 0);
}

/*
 * Encode a complete, MIC-signed PAIR_REQ frame into buf[].
 */
static void build_pair_req(uint8_t *buf, size_t buf_size, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			   const uint8_t node_pub[LS_PUBKEY_SIZE],
			   const uint8_t nonce[LS_NONCE_SIZE])
{
	struct ls_pair_req_payload jr;
	struct ls_frame frame;
	uint8_t jr_key[LS_NETWORK_KEY_SIZE];
	int ret;

	zassert_true(buf_size >= LS_FRAME_SIZE(LS_PAIR_REQ_PAYLOAD_SIZE),
		     "output buffer too small");

	memcpy(jr.dev_eui, dev_eui, LS_DEV_EUI_SIZE);
	memcpy(jr.node_pub_key, node_pub, LS_PUBKEY_SIZE);
	memcpy(jr.nonce, nonce, LS_NONCE_SIZE);

	ls_frame_init(&frame);
	ls_frame_set_type(&frame, LS_TYPE_PAIR_REQ);
	ls_frame_set_src(&frame, LS_COORD_ADDR);
	ls_frame_set_dst(&frame, LS_BCAST_ADDR);
	ls_frame_set_fcnt(&frame, 0);
	ls_frame_set_flags(&frame, 0);
	ls_frame_set_payload(&frame, (const uint8_t *)&jr, LS_PAIR_REQ_PAYLOAD_SIZE);

	test_pair_req_mic_key(dev_eui, jr_key);
	ret = ls_frame_sign(&frame, jr_key);
	zassert_equal(ret, 0, "ls_frame_sign failed: %d", ret);
	memset(jr_key, 0, sizeof(jr_key));

	memcpy(buf, frame.buf, LS_FRAME_SIZE(LS_PAIR_REQ_PAYLOAD_SIZE));
}

/*
 * Suite 1: Wire format / struct layout
 */

ZTEST(lora_star_pairing_format, test_pair_req_payload_size)
{
	zassert_equal(sizeof(struct ls_pair_req_payload), LS_PAIR_REQ_PAYLOAD_SIZE,
		      "struct size %zu != macro %d", sizeof(struct ls_pair_req_payload),
		      LS_PAIR_REQ_PAYLOAD_SIZE);
}

ZTEST(lora_star_pairing_format, test_pair_accept_payload_size)
{
	zassert_equal(sizeof(struct ls_pair_accept_payload), LS_PAIR_ACCEPT_PAYLOAD_SIZE,
		      "struct size %zu != macro %d", sizeof(struct ls_pair_accept_payload),
		      LS_PAIR_ACCEPT_PAYLOAD_SIZE);
}

ZTEST(lora_star_pairing_format, test_pair_req_frame_total_size)
{
	zassert_equal(LS_FRAME_SIZE(LS_PAIR_REQ_PAYLOAD_SIZE),
		      LS_OVERHEAD_SIZE + LS_PAIR_REQ_PAYLOAD_SIZE);
}

ZTEST(lora_star_pairing_format, test_pair_accept_frame_total_size)
{
	zassert_equal(LS_FRAME_SIZE(LS_PAIR_ACCEPT_PAYLOAD_SIZE),
		      LS_OVERHEAD_SIZE + LS_PAIR_ACCEPT_PAYLOAD_SIZE);
}

ZTEST(lora_star_pairing_format, test_pair_req_payload_field_offsets)
{
	struct ls_pair_req_payload jr;

	/* dev_eui at offset 0 */
	zassert_equal(offsetof(struct ls_pair_req_payload, dev_eui), 0);
	/* node_pub_key immediately after dev_eui */
	zassert_equal(offsetof(struct ls_pair_req_payload, node_pub_key), LS_DEV_EUI_SIZE);
	/* nonce immediately after node_pub_key */
	zassert_equal(offsetof(struct ls_pair_req_payload, nonce),
		      LS_DEV_EUI_SIZE + LS_PUBKEY_SIZE);
	/* total struct size matches sum of fields */
	zassert_equal(sizeof(jr), LS_DEV_EUI_SIZE + LS_PUBKEY_SIZE + LS_NONCE_SIZE);
}

ZTEST(lora_star_pairing_format, test_pair_accept_payload_field_offsets)
{
	struct ls_pair_accept_payload ja;
	size_t enc_size = LS_NETWORK_KEY_SIZE;

	/* coord_pub_key at offset 0 */
	zassert_equal(offsetof(struct ls_pair_accept_payload, coord_pub_key), 0);
	/* enc_payload immediately after coord_pub_key */
	zassert_equal(offsetof(struct ls_pair_accept_payload, enc_payload), LS_PUBKEY_SIZE);
	/* sf_left_ms last */
	zassert_equal(offsetof(struct ls_pair_accept_payload, sf_left_ms),
		      LS_PUBKEY_SIZE + enc_size);
	/* total struct size matches sum of fields */
	zassert_equal(sizeof(ja), LS_PUBKEY_SIZE + enc_size + sizeof(uint16_t));
}

ZTEST_SUITE(lora_star_pairing_format, NULL, NULL, NULL, NULL, NULL);

/*
 * Suite 2: Coordinator pairing integration
 */

static struct ls_ctx *g_ctx;
static struct ls_coord_pairing_ctx g_pair_ctx;
static struct k_sem g_join_sem;
static uint8_t g_paired_eui[LS_DEV_EUI_SIZE];

static int g_pair_result;
static int g_pair_calls;
static bool g_paired_eui_null;
static uint16_t g_next_addr_at_init;

static void test_pairing_cb(struct ls_ctx *ctx, int result, const uint8_t *dev_eui, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);

	g_pair_result = result;
	g_pair_calls++;
	g_paired_eui_null = dev_eui == NULL;
	if (dev_eui != NULL) {
		memcpy(g_paired_eui, dev_eui, LS_DEV_EUI_SIZE);
	}
	if (result == 0) {
		k_sem_give(&g_join_sem);
	}
}

static void *pairing_suite_setup(void)
{
	int ret;

	/* Hooks first: the stack may arm RX right away. */
	ls_fake_radio_reset();
	g_ctx = ls_init(ls_fake_radio_dev());
	zassert_not_null(g_ctx, "ls_init failed");
	ret = ls_init_coord(g_ctx);
	zassert_equal(ret, 0, "ls_init_coord failed: %d", ret);

	ret = ls_pairing_coord_init(g_ctx, &g_pair_ctx);
	zassert_equal(ret, 0, "ls_pairing_coord_init failed: %d", ret);
	g_next_addr_at_init = ls_coord_get()->next_addr;

	return NULL;
}

static void coord_before(void *fixture)
{
	int ret;

	ARG_UNUSED(fixture);

	k_sem_init(&g_join_sem, 0, 1);
	memset(g_paired_eui, 0, sizeof(g_paired_eui));
	g_pair_result = 1;
	g_pair_calls = 0;
	g_ctx->role = LS_ROLE_COORDINATOR;

	ls_fake_radio_reset();
	zassert_ok(ls_set_rx_always_on(g_ctx, true));

	ret = ls_pairing_coord_start(&g_pair_ctx, test_pairing_cb, NULL);
	zassert_equal(ret, 0, "ls_pairing_coord_start failed: %d", ret);
}

static void coord_after(void *fixture)
{
	ARG_UNUSED(fixture);

	/*
	 * A PAIR_ACCEPT goes out from the LoRa Star thread after the callback:
	 * let it leave now, or the next test captures it as its own.
	 */
	k_msleep(100);

	/* Whatever state the window is in (-EALREADY: closed already). */
	(void)ls_pairing_coord_stop(&g_pair_ctx);
}

ZTEST(lora_star_pairing_coord, test_coord_init_next_addr)
{
	zassert_equal(g_next_addr_at_init, LS_ADDR_MIN,
		      "next_addr should be LS_ADDR_MIN after init, got 0x%04x",
		      g_next_addr_at_init);
}

ZTEST(lora_star_pairing_coord, test_coord_init_network_key_nonzero)
{
	static const uint8_t zeros[LS_NETWORK_KEY_SIZE] = {0};

	zassert_false(memcmp(g_ctx->network_key, zeros, LS_NETWORK_KEY_SIZE) == 0,
		      "coordinator network key must not be all zeros after init");
}

ZTEST(lora_star_pairing_coord, test_coord_start_pairing_open)
{
	zassert_true(g_pair_ctx._pairing_open,
		     "pairing window should be open after ls_pairing_coord_start");
	zassert_not_null(g_pair_ctx._pair_req_hdl, "PAIR_REQ frame handler should be registered");
}

ZTEST(lora_star_pairing_coord, test_coord_join_rssi_rejected)
{
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];
	uint8_t nonce[LS_NONCE_SIZE] = {0x11, 0x22, 0x33, 0x44};
	uint8_t jr_buf[LS_FRAME_SIZE(LS_PAIR_REQ_PAYLOAD_SIZE)] = {0};
	int ret;

	ret = test_ecdh_gen_keypair(node_pub, node_priv);
	zassert_equal(ret, 0, "ECDH keygen failed: %d", ret);

	build_pair_req(jr_buf, sizeof(jr_buf), test_dev_eui, node_pub, nonce);

	/* rssi = -80 dBm, below the -60 dBm default threshold */
	ls_fake_radio_set_rx(jr_buf, sizeof(jr_buf), -80, 5);
	ls_fake_radio_trigger_rx();

	ret = k_sem_take(&g_join_sem, K_MSEC(200));
	zassert_equal(ret, -EAGAIN,
		      "PAIR_REQ below RSSI threshold must be rejected (semaphore should not fire)");
}

/*
 * A radio reports weak signals below -128 dBm: the RSSI must not wrap
 * around into a strong one on its way to the pairing gate.
 */
ZTEST(lora_star_pairing_coord, test_coord_join_very_weak_rssi_rejected)
{
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];
	uint8_t nonce[LS_NONCE_SIZE] = {0x12, 0x34, 0x56, 0x78};
	uint8_t jr_buf[LS_FRAME_SIZE(LS_PAIR_REQ_PAYLOAD_SIZE)] = {0};
	int ret;

	ret = test_ecdh_gen_keypair(node_pub, node_priv);
	zassert_equal(ret, 0, "ECDH keygen failed: %d", ret);

	build_pair_req(jr_buf, sizeof(jr_buf), test_dev_eui, node_pub, nonce);

	/* -130 dBm: as an int8_t, it would read +126 dBm. */
	ls_fake_radio_set_rx(jr_buf, sizeof(jr_buf), -130, 5);
	ls_fake_radio_trigger_rx();

	ret = k_sem_take(&g_join_sem, K_MSEC(200));
	zassert_equal(ret, -EAGAIN, "PAIR_REQ at -130 dBm must be rejected");
}

ZTEST(lora_star_pairing_coord, test_coord_join_bad_mic)
{
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];
	uint8_t nonce[LS_NONCE_SIZE] = {0x55, 0x66, 0x77, 0x88};
	uint8_t jr_buf[LS_FRAME_SIZE(LS_PAIR_REQ_PAYLOAD_SIZE)] = {0};
	int ret;

	ret = test_ecdh_gen_keypair(node_pub, node_priv);
	zassert_equal(ret, 0, "ECDH keygen failed: %d", ret);

	build_pair_req(jr_buf, sizeof(jr_buf), test_dev_eui, node_pub, nonce);

	/* Flip the last byte of the MIC to invalidate the integrity check */
	jr_buf[sizeof(jr_buf) - 1] ^= 0xFF;

	ls_fake_radio_set_rx(jr_buf, sizeof(jr_buf), -40, 5);
	ls_fake_radio_trigger_rx();

	ret = k_sem_take(&g_join_sem, K_MSEC(200));
	zassert_equal(ret, -EAGAIN, "PAIR_REQ with corrupted MIC must be rejected");
}

static bool sent_within(uint8_t type, int ms);

ZTEST(lora_star_pairing_coord, test_coord_pair_valid_req)
{
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];
	uint8_t nonce[LS_NONCE_SIZE] = {0xAA, 0xBB, 0xCC, 0xDD};
	uint8_t jr_buf[LS_FRAME_SIZE(LS_PAIR_REQ_PAYLOAD_SIZE)] = {0};
	uint8_t network_key[LS_NETWORK_KEY_SIZE];
	int ret;

	ret = test_ecdh_gen_keypair(node_pub, node_priv);
	zassert_equal(ret, 0, "ECDH keygen failed: %d", ret);

	build_pair_req(jr_buf, sizeof(jr_buf), test_dev_eui, node_pub, nonce);

	/* rssi = -40 dBm, above the -60 dBm threshold */
	ls_fake_radio_set_rx(jr_buf, sizeof(jr_buf), -40, 5);
	ls_fake_radio_trigger_rx();

	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "no PAIR_ACCEPT");

	/* Open until the node joins. */
	zassert_true(g_pair_ctx._pairing_open);
	zassert_equal(g_pair_calls, 0);

	decrypt_pair_accept(node_priv, test_dev_eui, nonce, network_key);
	zassert_mem_equal(network_key, g_ctx->network_key, LS_NETWORK_KEY_SIZE,
			  "PAIR_ACCEPT must carry the network key");
}

ZTEST(lora_star_pairing_coord, test_coord_pair_adds_no_node)
{
	/*
	 * Pairing only hands out the network key: the node gets an address
	 * when it joins, so pairing (even twice) must leave the table alone.
	 */
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];
	uint8_t nonce[LS_NONCE_SIZE] = {0xAA, 0xBB, 0xCC, 0xDD};
	uint8_t nonce2[LS_NONCE_SIZE] = {0x12, 0x34, 0x56, 0x78};
	uint8_t jr_buf[LS_FRAME_SIZE(LS_PAIR_REQ_PAYLOAD_SIZE)] = {0};
	struct ls_coord_ctx *coord = ls_coord_get();
	uint16_t next_addr_before = coord->next_addr;
	int i, ret;

	ret = test_ecdh_gen_keypair(node_pub, node_priv);
	zassert_equal(ret, 0);
	build_pair_req(jr_buf, sizeof(jr_buf), test_dev_eui, node_pub, nonce);
	ls_fake_radio_set_rx(jr_buf, sizeof(jr_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "first pairing did not answer");

	zassert_ok(ls_pairing_coord_stop(&g_pair_ctx));
	ret = ls_pairing_coord_start(&g_pair_ctx, test_pairing_cb, NULL);
	zassert_equal(ret, 0, "re-open pairing failed: %d", ret);

	ret = test_ecdh_gen_keypair(node_pub, node_priv);
	zassert_equal(ret, 0);
	memset(jr_buf, 0, sizeof(jr_buf));
	build_pair_req(jr_buf, sizeof(jr_buf), test_dev_eui, node_pub, nonce2);
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(jr_buf, sizeof(jr_buf), -40, 5);
	ls_fake_radio_trigger_rx();
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "second pairing did not answer");

	zassert_equal(coord->next_addr, next_addr_before, "pairing must not allocate an address");
	for (i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
		zassert_false(coord->nodes[i].active && memcmp(coord->nodes[i].rec.dev_eui,
							       test_dev_eui, LS_DEV_EUI_SIZE) == 0,
			      "pairing must not add the node to the table");
	}
}

ZTEST(lora_star_pairing_coord, test_coord_stop)
{
	zassert_ok(ls_pairing_coord_stop(&g_pair_ctx));

	zassert_false(g_pair_ctx._pairing_open, "the window must be closed");
	zassert_is_null(g_pair_ctx._pair_req_hdl);
	zassert_equal(g_pair_calls, 1, "the callback must be called once");
	zassert_equal(g_pair_result, -ECANCELED);

	zassert_equal(ls_pairing_coord_stop(&g_pair_ctx), -EALREADY);
	zassert_equal(g_pair_calls, 1);
}

ZTEST(lora_star_pairing_coord, test_trigger_cancel)
{
	/* The trigger has a window of its own: close the one coord_before opened. */
	zassert_ok(ls_pairing_coord_stop(&g_pair_ctx));
	g_pair_calls = 0;

	zassert_false(ls_pairing_in_progress());
	zassert_ok(ls_pairing_trigger(test_pairing_cb, NULL));
	zassert_true(ls_pairing_in_progress());
	zassert_equal(ls_pairing_trigger(test_pairing_cb, NULL), -EALREADY);

	zassert_ok(ls_pairing_cancel());
	zassert_false(ls_pairing_in_progress());
	zassert_equal(g_pair_calls, 1);
	zassert_equal(g_pair_result, -ECANCELED);

	zassert_equal(ls_pairing_cancel(), -EALREADY);
}

/*
 * Pairing window: one node at a time, done once it joined
 */

/* A PAIR_REQ from dev_eui, at a strong RSSI. */
static void inject_pair_req(const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			    const uint8_t node_pub[LS_PUBKEY_SIZE],
			    const uint8_t nonce[LS_NONCE_SIZE])
{
	static uint8_t buf[LS_FRAME_SIZE(LS_PAIR_REQ_PAYLOAD_SIZE)];

	build_pair_req(buf, sizeof(buf), dev_eui, node_pub, nonce);
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(buf, sizeof(buf), -40, 5);
	ls_fake_radio_trigger_rx();
}

/* Did the coordinator send a frame of this type within ms? */
static bool sent_within(uint8_t type, int ms)
{
	for (int t = 0; t < ms; t += 10) {
		uint32_t len;
		const uint8_t *tx = ls_fake_radio_get_tx(&len);

		if (tx != NULL && tx[0] == LS_VT(type)) {
			return true;
		}
		k_msleep(10);
	}
	return false;
}

/*
 * A node joins with join_cnt: true if a JOIN_ACCEPT came back; then *addr
 * and key are its address and session key.
 */
static bool node_joins(const uint8_t dev_eui[LS_DEV_EUI_SIZE], uint32_t join_cnt, uint16_t *addr,
		       uint8_t key[LS_NETWORK_KEY_SIZE])
{
	static uint8_t buf[LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE)];
	const struct ls_join_accept_payload *ra;
	const uint8_t *tx;
	uint32_t len;

	ls_test_join_req(buf, sizeof(buf), dev_eui, join_cnt, g_ctx->network_key,
			 ls_get_network_id(g_ctx), 0);
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(buf, sizeof(buf), -40, 5);
	ls_fake_radio_trigger_rx();
	if (!sent_within(LS_TYPE_JOIN_ACCEPT, 500)) {
		return false;
	}
	tx = ls_fake_radio_get_tx(&len);
	ra = (const struct ls_join_accept_payload *)(tx + LS_HDR_SIZE);
	*addr = sys_get_le16(ra->short_addr);
	ls_test_session_key(g_ctx->network_key, dev_eui, join_cnt, ra->coord_nonce, key);
	return true;
}

/* The node uses its session: an uplink, with ACK_REQ. */
static void node_uplink(uint16_t addr, uint32_t fcnt, const uint8_t key[LS_NETWORK_KEY_SIZE])
{
	struct ls_frame frame;

	ls_test_uplink(&frame, addr, fcnt, LS_FLAG_ACK_REQ, key, ls_get_network_id(g_ctx));
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(1), -40, 5);
	ls_fake_radio_trigger_rx();
	k_msleep(100);
}

/* The node pairs (PAIR_ACCEPT sent to it). */
static void node_pairs(const uint8_t dev_eui[LS_DEV_EUI_SIZE], const uint8_t nonce[LS_NONCE_SIZE])
{
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];

	zassert_ok(test_ecdh_gen_keypair(node_pub, node_priv));
	inject_pair_req(dev_eui, node_pub, nonce);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "no PAIR_ACCEPT");
}

static int remove_node_fn(struct ls_ctx *ctx, void *arg)
{
	return ls_coord_remove_node(ctx, (uint16_t)POINTER_TO_UINT(arg));
}

/* The node missed the PAIR_ACCEPT and sends its PAIR_REQ again: answered. */
ZTEST(lora_star_pairing_coord, test_coord_retry_answered)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x01};
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];
	uint8_t nonce[LS_NONCE_SIZE] = {0x21, 0x22, 0x23, 0x24};

	zassert_ok(test_ecdh_gen_keypair(node_pub, node_priv));
	inject_pair_req(eui, node_pub, nonce);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "no PAIR_ACCEPT");

	inject_pair_req(eui, node_pub, nonce);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "the retry was not answered");
	zassert_equal(g_pair_calls, 0, "done before the node joined");
}

/* Success only once the node joined and used its session. */
ZTEST(lora_star_pairing_coord, test_coord_reports_after_join)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x02};
	uint8_t nonce[LS_NONCE_SIZE] = {0x31, 0x32, 0x33, 0x34};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	node_pairs(eui, nonce);
	zassert_equal(k_sem_take(&g_join_sem, K_MSEC(300)), -EAGAIN, "done before the node joined");
	zassert_true(ls_pairing_in_progress() || g_pair_calls == 0);

	zassert_true(node_joins(eui, 1, &addr, key), "the paired node could not join");
	node_uplink(addr, 1, key);
	zassert_ok(k_sem_take(&g_join_sem, K_MSEC(1000)), "not done once the node joined");
	zassert_equal(g_pair_calls, 1);
	zassert_ok(g_pair_result);
	zassert_mem_equal(g_paired_eui, eui, LS_DEV_EUI_SIZE);
}

/*
 * The node restarted its pairing (new keys, new nonce): the coordinator
 * answers that one, with its own key exchange.
 */
ZTEST(lora_star_pairing_coord, test_coord_new_nonce_answered)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x07};
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];
	uint8_t nonce2[LS_NONCE_SIZE] = {0x81, 0x82, 0x83, 0x84};
	uint8_t nonce1[LS_NONCE_SIZE] = {0x91, 0x92, 0x93, 0x94};
	uint8_t network_key[LS_NETWORK_KEY_SIZE];

	node_pairs(eui, nonce1);

	zassert_ok(test_ecdh_gen_keypair(node_pub, node_priv));
	inject_pair_req(eui, node_pub, nonce2);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "the new request was not answered");
	decrypt_pair_accept(node_priv, eui, nonce2, network_key);
	zassert_mem_equal(network_key, g_ctx->network_key, LS_NETWORK_KEY_SIZE);
}

/* While one node pairs, another is not answered; the first one still is. */
ZTEST(lora_star_pairing_coord, test_coord_other_eui_refused)
{
	static const uint8_t eui1[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x03};
	static const uint8_t eui2[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x04};
	uint8_t pub1[LS_PUBKEY_SIZE], priv1[LS_PUBKEY_SIZE];
	uint8_t pub2[LS_PUBKEY_SIZE], priv2[LS_PUBKEY_SIZE];
	uint8_t nonce1[LS_NONCE_SIZE] = {0x41, 0x42, 0x43, 0x44};
	uint8_t nonce2[LS_NONCE_SIZE] = {0x51, 0x52, 0x53, 0x54};

	zassert_ok(test_ecdh_gen_keypair(pub1, priv1));
	zassert_ok(test_ecdh_gen_keypair(pub2, priv2));
	inject_pair_req(eui1, pub1, nonce1);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "no PAIR_ACCEPT");

	inject_pair_req(eui2, pub2, nonce2);
	zassert_false(sent_within(LS_TYPE_PAIR_ACCEPT, 500), "another node paired meanwhile");

	inject_pair_req(eui1, pub1, nonce1);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000),
		     "the first node is no longer answered");
}

/*
 * An erased node pairs again: its JoinCnt starts over at 1, below the one
 * the coordinator knows. The pairing resets that floor.
 */
ZTEST(lora_star_pairing_coord, test_pair_resets_floor_record)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x05};
	uint8_t nonce[LS_NONCE_SIZE] = {0x61, 0x62, 0x63, 0x64};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	zassert_true(node_joins(eui, 5, &addr, key));
	node_pairs(eui, nonce);
	zassert_true(node_joins(eui, 1, &addr, key), "the floor was not reset");
}

/* The same for a node that was removed (its JoinCnt kept as a tombstone). */
ZTEST(lora_star_pairing_coord, test_pair_resets_floor_tomb)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x06};
	uint8_t nonce[LS_NONCE_SIZE] = {0x71, 0x72, 0x73, 0x74};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	zassert_true(node_joins(eui, 5, &addr, key));
	zassert_ok(ls_call_sync(g_ctx, remove_node_fn, UINT_TO_POINTER(addr)));
	zassert_false(node_joins(eui, 5, &addr, key), "a removed node joined with its old JoinCnt");
	node_pairs(eui, nonce);
	zassert_true(node_joins(eui, 1, &addr, key), "the floor was not reset");
}

/* A pairing cancelled before the node joined leaves its floor as it was. */
ZTEST(lora_star_pairing_coord, test_cancelled_pairing_keeps_floor)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x08};
	uint8_t nonce[LS_NONCE_SIZE] = {0xA1, 0xA2, 0xA3, 0xA4};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	zassert_true(node_joins(eui, 5, &addr, key));
	node_pairs(eui, nonce);
	zassert_ok(ls_pairing_coord_stop(&g_pair_ctx));
	zassert_equal(g_pair_result, -ECANCELED);
	zassert_false(node_joins(eui, 1, &addr, key), "the floor was reset by a cancelled pairing");
}

/* The node joined, but uses its old session: not done yet. */
ZTEST(lora_star_pairing_coord, test_old_session_not_done)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x09};
	uint8_t nonce[LS_NONCE_SIZE] = {0xB1, 0xB2, 0xB3, 0xB4};
	uint8_t old_key[LS_NETWORK_KEY_SIZE], key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	zassert_true(node_joins(eui, 5, &addr, old_key));
	node_uplink(addr, 1, old_key);
	node_pairs(eui, nonce);
	zassert_true(node_joins(eui, 6, &addr, key));
	node_uplink(addr, 2, old_key);
	zassert_equal(g_pair_calls, 0, "done on the old session");
	node_uplink(addr, 1, key);
	zassert_equal(g_pair_calls, 1);
	zassert_ok(g_pair_result);
}

/*
 * An old JOIN_REQ of the node, replayed while it pairs, is accepted (its
 * floor is waived): the node's real join still is, and completes it.
 */
ZTEST(lora_star_pairing_coord, test_replayed_join_does_not_lock_out)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x0B};
	uint8_t nonce[LS_NONCE_SIZE] = {0xD1, 0xD2, 0xD3, 0xD4};
	uint8_t key[LS_NETWORK_KEY_SIZE], replay_key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	zassert_true(node_joins(eui, 5, &addr, key));
	node_pairs(eui, nonce);
	zassert_true(node_joins(eui, 3, &addr, replay_key), "replay of JoinCnt 3");
	zassert_true(node_joins(eui, 1, &addr, key), "the real node was locked out");
	node_uplink(addr, 1, key);
	zassert_equal(g_pair_calls, 1);
	zassert_ok(g_pair_result);
}

static atomic_t g_app_data;

static int app_data_cb(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(frame);
	ARG_UNUSED(user_data);
	atomic_inc(&g_app_data);
	return 0;
}

/*
 * The node's empty uplink confirms its pairing: acknowledged, not given to
 * the application.
 */
ZTEST(lora_star_pairing_coord, test_empty_uplink_confirms)
{
	static const struct ls_frame_filter filter = {
		.type = LS_TYPE_DATA,
		.src = LS_BCAST_ADDR,
		.dst = LS_BCAST_ADDR,
	};
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x0C};
	uint8_t nonce[LS_NONCE_SIZE] = {0xE1, 0xE2, 0xE3, 0xE4};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	struct ls_frame_handler *hdl;
	struct ls_frame frame;
	uint16_t addr;

	node_pairs(eui, nonce);
	zassert_true(node_joins(eui, 1, &addr, key));

	hdl = ls_register_frame_cb(g_ctx, &filter, app_data_cb, NULL);
	zassert_not_null(hdl);
	atomic_clear(&g_app_data);

	ls_frame_build(&frame, LS_TYPE_DATA, addr, LS_COORD_ADDR, LS_FLAG_ACK_REQ);
	ls_frame_set_fcnt(&frame, 1);
	zassert_ok(ls_frame_encrypt(&frame, key));
	ls_frame_set_netid(&frame, ls_get_network_id(g_ctx));
	zassert_ok(ls_frame_sign(&frame, key));
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(0), -40, 5);
	ls_fake_radio_trigger_rx();

	zassert_true(sent_within(LS_TYPE_ACK, 500), "not acknowledged");
	ls_unregister_frame_cb(g_ctx, hdl);
	zassert_equal(atomic_get(&g_app_data), 0, "given to the application");
	zassert_equal(g_pair_calls, 1);
	zassert_ok(g_pair_result);
}

/* This suite needs a long window; the timeout suite a short one. */
#define SHORT_WINDOW (CONFIG_LORA_STAR_PAIRING_WINDOW_S <= 5)

static void coord_long_before(void *fixture)
{
	if (SHORT_WINDOW) {
		ztest_test_skip();
	}
	coord_before(fixture);
}

ZTEST_SUITE(lora_star_pairing_coord, NULL, pairing_suite_setup, coord_long_before, coord_after,
	    NULL);

#if CONFIG_LORA_STAR_MODEM_SF != LS_PAIRING_SF

/*
 * Pairing at LS_PAIRING_SF, the rest at the network's SF
 */

/* Does the radio receive at sf within ms? */
static bool rx_sf_within(uint8_t sf, int ms)
{
	for (int t = 0; t < ms; t += 10) {
		if (ls_fake_radio_rx_armed() && ls_fake_radio_last_config(false).datarate == sf) {
			return true;
		}
		k_msleep(10);
	}
	return false;
}

ZTEST(lora_star_pairing_sf, test_sf_window_listens_at_pairing_sf)
{
	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "receiving at SF%d",
		     ls_fake_radio_last_config(false).datarate);
}

ZTEST(lora_star_pairing_sf, test_sf_pair_accept_at_pairing_sf)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xB1, 0, 0, 0, 0, 0, 0, 0x01};
	uint8_t nonce[LS_NONCE_SIZE] = {0x01, 0x02, 0x03, 0x04};

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");

	node_pairs(eui, nonce);
	zassert_equal(ls_fake_radio_tx_datarate(), LS_PAIRING_SF);
}

/* It tells the node how long it listens at the pairing SF. */
ZTEST(lora_star_pairing_sf, test_sf_pair_accept_tells_sf_left)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xB1, 0, 0, 0, 0, 0, 0, 0x02};
	uint8_t nonce[LS_NONCE_SIZE] = {0x11, 0x12, 0x13, 0x14};
	const struct ls_pair_accept_payload *acc;
	const uint8_t *tx;
	uint32_t len;

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");

	node_pairs(eui, nonce);
	tx = ls_fake_radio_get_tx(&len);
	acc = (const struct ls_pair_accept_payload *)(tx + LS_HDR_SIZE);
	/* Just opened: at least the margin (in 16 bits). */
	zassert_true(sys_get_le16(acc->sf_left_ms) >= MIN(ls_pairing_sf_margin_ms(), UINT16_MAX),
		     "%u ms left", sys_get_le16(acc->sf_left_ms));
}

ZTEST(lora_star_pairing_sf, test_sf_pair_accept_resent_at_pairing_sf)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xB1, 0, 0, 0, 0, 0, 0, 0x03};
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];
	uint8_t nonce[LS_NONCE_SIZE] = {0x21, 0x22, 0x23, 0x24};

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");

	zassert_ok(test_ecdh_gen_keypair(node_pub, node_priv));
	inject_pair_req(eui, node_pub, nonce);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "no PAIR_ACCEPT");
	inject_pair_req(eui, node_pub, nonce);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "the retry was not answered");
	zassert_equal(ls_fake_radio_tx_datarate(), LS_PAIRING_SF);
}

ZTEST(lora_star_pairing_sf, test_sf_join_accept_at_pairing_sf)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xB1, 0, 0, 0, 0, 0, 0, 0x04};
	uint8_t nonce[LS_NONCE_SIZE] = {0x31, 0x32, 0x33, 0x34};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");

	node_pairs(eui, nonce);
	zassert_true(node_joins(eui, 1, &addr, key));
	zassert_equal(ls_fake_radio_tx_datarate(), LS_PAIRING_SF);
}

/* The same JOIN_ACCEPT again, for a retry. */
ZTEST(lora_star_pairing_sf, test_sf_join_accept_again_at_pairing_sf)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xB1, 0, 0, 0, 0, 0, 0, 0x05};
	uint8_t nonce[LS_NONCE_SIZE] = {0x41, 0x42, 0x43, 0x44};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");

	node_pairs(eui, nonce);
	zassert_true(node_joins(eui, 1, &addr, key));
	zassert_true(node_joins(eui, 1, &addr, key), "the retry was not answered");
	zassert_equal(ls_fake_radio_tx_datarate(), LS_PAIRING_SF);
}

/* The ACK to the pairing confirmation; then the network's SF again. */
ZTEST(lora_star_pairing_sf, test_sf_confirm_ack_at_pairing_sf)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xB1, 0, 0, 0, 0, 0, 0, 0x06};
	uint8_t nonce[LS_NONCE_SIZE] = {0x51, 0x52, 0x53, 0x54};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");
	node_pairs(eui, nonce);
	zassert_true(node_joins(eui, 1, &addr, key));
	node_uplink(addr, 1, key);
	zassert_true(sent_within(LS_TYPE_ACK, 500), "not acknowledged");
	zassert_equal(ls_fake_radio_tx_datarate(), LS_PAIRING_SF);
	zassert_ok(k_sem_take(&g_join_sem, K_MSEC(1000)), "not done once the node joined");
	zassert_true(rx_sf_within(CONFIG_LORA_STAR_MODEM_SF, 500),
		     "still at the pairing SF once paired");
}

ZTEST(lora_star_pairing_sf, test_sf_stop_back_to_modem_sf)
{
	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");
	zassert_ok(ls_pairing_coord_stop(&g_pair_ctx));
	zassert_true(rx_sf_within(CONFIG_LORA_STAR_MODEM_SF, 200),
		     "still at the pairing SF once stopped");
}

/* The duty cycle counts the airtime at the SF used. */
ZTEST(lora_star_pairing_sf, test_sf_dc_counts_pairing_sf_airtime)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xB1, 0, 0, 0, 0, 0, 0, 0x07};
	uint8_t nonce[LS_NONCE_SIZE] = {0x61, 0x62, 0x63, 0x64};
	struct ls_dc_info before, after;

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");

	zassert_ok(ls_dc_get(g_ctx, &before));
	node_pairs(eui, nonce);
	k_msleep(50);
	zassert_ok(ls_dc_get(g_ctx, &after));
	zassert_equal(after.used_ms - before.used_ms,
		      ls_airtime_ms(LS_FRAME_SIZE(LS_PAIR_ACCEPT_PAYLOAD_SIZE), LS_PAIRING_SF, 125,
				    LS_CODING_RATE, LS_PREAMBLE_LEN));
}

/* A notice answers at the SF of the frame it is about. */
ZTEST(lora_star_pairing_sf, test_sf_session_unknown_at_request_sf)
{
	static const uint8_t other_key[LS_NETWORK_KEY_SIZE] = {0x77};
	struct ls_frame frame;

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");
	ls_test_uplink(&frame, 0x0777, 1, LS_FLAG_ACK_REQ, other_key, ls_get_network_id(g_ctx));
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(1), -40, 5);
	ls_fake_radio_trigger_rx();
	zassert_true(sent_within(LS_TYPE_SESSION_UNKNOWN, 500), "no SESSION_UNKNOWN");
	zassert_equal(ls_fake_radio_tx_datarate(), LS_PAIRING_SF);
}

/* Outside a pairing window, the network's SF. */
ZTEST(lora_star_pairing_sf, test_sf_outside_window_at_modem_sf)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xB1, 0, 0, 0, 0, 0, 0, 0x08};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	zassert_ok(ls_pairing_coord_stop(&g_pair_ctx));
	zassert_true(rx_sf_within(CONFIG_LORA_STAR_MODEM_SF, 200), "not at the network's SF");
	zassert_true(node_joins(eui, 1, &addr, key));
	zassert_equal(ls_fake_radio_tx_datarate(), CONFIG_LORA_STAR_MODEM_SF);
	node_uplink(addr, 1, key);
	zassert_true(sent_within(LS_TYPE_ACK, 500), "not acknowledged");
	zassert_equal(ls_fake_radio_tx_datarate(), CONFIG_LORA_STAR_MODEM_SF);
}

static int raw_fn(struct ls_ctx *ctx, void *arg)
{
	static const uint8_t raw[LS_OVERHEAD_SIZE] = {0xFF};

	ARG_UNUSED(arg);
	return ls_mac_send_raw(ctx, raw, sizeof(raw));
}

/* A raw frame: at the network's SF, whatever was sent before. */
ZTEST(lora_star_pairing_sf, test_sf_raw_at_modem_sf)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xB1, 0, 0, 0, 0, 0, 0, 0x09};
	uint8_t nonce[LS_NONCE_SIZE] = {0x71, 0x72, 0x73, 0x74};

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");
	node_pairs(eui, nonce);
	k_msleep(50);
	/* In the LoRa Star thread, like every send. */
	zassert_ok(ls_call_sync(g_ctx, raw_fn, NULL));
	zassert_equal(ls_fake_radio_tx_datarate(), CONFIG_LORA_STAR_MODEM_SF);
}

static void *sf_setup(void)
{
	return g_ctx != NULL ? NULL : pairing_suite_setup();
}

ZTEST_SUITE(lora_star_pairing_sf, NULL, sf_setup, coord_long_before, coord_after, NULL);

#endif /* CONFIG_LORA_STAR_MODEM_SF != LS_PAIRING_SF */

/* The paired node never joins: -ETIMEDOUT, with its DevEUI, after one more window. */
ZTEST(lora_star_pairing_timeout, test_timeout_names_the_node)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x0A};
	uint8_t nonce[LS_NONCE_SIZE] = {0xC1, 0xC2, 0xC3, 0xC4};
	int64_t start;

	k_msleep(MSEC_PER_SEC * CONFIG_LORA_STAR_PAIRING_WINDOW_S / 2);
	start = k_uptime_get();
	node_pairs(eui, nonce);
	k_msleep(MSEC_PER_SEC * CONFIG_LORA_STAR_PAIRING_WINDOW_S * 3 / 4);
	zassert_equal(g_pair_calls, 0, "closed before its join could come");

	for (int i = 0; i < 200 && g_pair_calls == 0; i++) {
		k_msleep(100);
	}
	zassert_equal(g_pair_calls, 1);
	zassert_equal(g_pair_result, -ETIMEDOUT);
	zassert_mem_equal(g_paired_eui, eui, LS_DEV_EUI_SIZE);
	/* The window, the margin at the pairing SF, then one more window. */
	zassert_true(k_uptime_get() - start <=
			     2 * MSEC_PER_SEC * CONFIG_LORA_STAR_PAIRING_WINDOW_S +
				     ls_pairing_sf_margin_ms(),
		     "open too long");
}

/*
 * The paired node joins after the coordinator left the pairing SF, within
 * one more window: paired all the same.
 */
ZTEST(lora_star_pairing_timeout, test_late_join_succeeds)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x0D};
	uint8_t nonce[LS_NONCE_SIZE] = {0xD1, 0xD2, 0xD3, 0xD4};
	uint8_t key[LS_NETWORK_KEY_SIZE];
	uint16_t addr;

	node_pairs(eui, nonce);
	k_msleep(MSEC_PER_SEC * CONFIG_LORA_STAR_PAIRING_WINDOW_S + ls_pairing_sf_margin_ms() +
		 MSEC_PER_SEC * CONFIG_LORA_STAR_PAIRING_WINDOW_S / 4);
	zassert_equal(g_pair_calls, 0, "given up before one more window");

	zassert_true(node_joins(eui, 1, &addr, key), "the paired node could not join");
	node_uplink(addr, 1, key);
	zassert_ok(k_sem_take(&g_join_sem, K_MSEC(1000)), "not done once the node joined");
	zassert_equal(g_pair_calls, 1);
	zassert_ok(g_pair_result);
}

#if CONFIG_LORA_STAR_MODEM_SF != LS_PAIRING_SF

/*
 * At the pairing SF until the window, and the time the node being paired
 * needs, are over; then at the network's.
 */
ZTEST(lora_star_pairing_timeout, test_sf_end_time)
{
	static const uint8_t eui[LS_DEV_EUI_SIZE] = {0xA1, 0, 0, 0, 0, 0, 0, 0x0E};
	uint8_t node_pub[LS_PUBKEY_SIZE], node_priv[LS_PUBKEY_SIZE];
	uint8_t nonce[LS_NONCE_SIZE] = {0xF1, 0xF2, 0xF3, 0xF4};
	int64_t opened = k_uptime_get();
	int64_t end = opened + MSEC_PER_SEC * CONFIG_LORA_STAR_PAIRING_WINDOW_S +
		      ls_pairing_sf_margin_ms();

	zassert_true(rx_sf_within(LS_PAIRING_SF, 200), "not at the pairing SF");
	zassert_ok(test_ecdh_gen_keypair(node_pub, node_priv));
	inject_pair_req(eui, node_pub, nonce);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "no PAIR_ACCEPT");

	/* Past the window: its retry still answered, at the pairing SF. */
	k_msleep(MSEC_PER_SEC * CONFIG_LORA_STAR_PAIRING_WINDOW_S + 300);
	zassert_true(rx_sf_within(LS_PAIRING_SF, 100), "left the pairing SF with the window");
	inject_pair_req(eui, node_pub, nonce);
	zassert_true(sent_within(LS_TYPE_PAIR_ACCEPT, 1000), "the retry was not answered");
	zassert_equal(ls_fake_radio_tx_datarate(), LS_PAIRING_SF);

	/* Past the end: the network's SF. */
	k_msleep(MAX(end - k_uptime_get(), 0) + 300);
	zassert_true(rx_sf_within(CONFIG_LORA_STAR_MODEM_SF, 200), "still at the pairing SF");
}

#endif /* CONFIG_LORA_STAR_MODEM_SF != LS_PAIRING_SF */

/* No node asked: -ETIMEDOUT, no DevEUI. */
ZTEST(lora_star_pairing_timeout, test_timeout_no_request)
{
	for (int i = 0; i < 100 && g_pair_calls == 0; i++) {
		k_msleep(100);
	}
	zassert_equal(g_pair_calls, 1);
	zassert_equal(g_pair_result, -ETIMEDOUT);
	zassert_true(g_paired_eui_null);
}

static void *timeout_setup(void)
{
	return g_ctx != NULL ? NULL : pairing_suite_setup();
}

static void coord_short_before(void *fixture)
{
	if (!SHORT_WINDOW) {
		ztest_test_skip();
	}
	coord_before(fixture);
}

ZTEST_SUITE(lora_star_pairing_timeout, NULL, timeout_setup, coord_short_before, coord_after, NULL);

/*
 * Calls from the system work queue, which the radio driver needs while the
 * LoRa Star thread transmits
 */

static struct k_work g_victim;
static int (*g_victim_fn)(void);
static int g_victim_ret;
static atomic_t g_victim_done;

static void victim_handler(struct k_work *work)
{
	ARG_UNUSED(work);
	g_victim_ret = ls_fake_radio_wait_send(K_MSEC(1000)) == 0 ? g_victim_fn() : -ETIME;
	atomic_set(&g_victim_done, 1);
}

static int raw_tx_fn(struct ls_ctx *ctx, void *arg)
{
	static const uint8_t raw[LS_OVERHEAD_SIZE] = {0xFF};

	ARG_UNUSED(arg);
	return ls_mac_send_raw(ctx, raw, sizeof(raw));
}

/*
 * fn() runs on the system work queue while the LoRa Star thread transmits;
 * its result in g_victim_ret.  The transmission must not have waited for it.
 */
static void call_during_tx(int (*fn)(void))
{
	g_victim_fn = fn;
	atomic_clear(&g_victim_done);
	ls_fake_radio_dio1_on_sysworkq(true);
	k_work_init(&g_victim, victim_handler);
	k_work_submit(&g_victim);
	zassert_ok(ls_call_sync(g_ctx, raw_tx_fn, NULL));
	for (int i = 0; i < 300 && !atomic_get(&g_victim_done); i++) {
		k_msleep(10);
	}
	ls_fake_radio_dio1_on_sysworkq(false);
	zassert_true(atomic_get(&g_victim_done), "the call did not return");
	zassert_true(ls_fake_radio_last_send_wait_ms() < 500,
		     "the transmission waited %u ms for the work queue",
		     ls_fake_radio_last_send_wait_ms());
}

/* The pairing callback ran within ms. */
static bool pair_cb_within(int ms)
{
	for (int t = 0; t < ms && g_pair_calls == 0; t += 10) {
		k_msleep(10);
	}
	return g_pair_calls > 0;
}

static int coord_stop_fn(void)
{
	return ls_pairing_coord_stop(&g_pair_ctx);
}

/* Stopped from a work item (a button): the stop is posted, not waited for. */
#if !SHORT_WINDOW
ZTEST_EXPECT_FAIL(lora_star_pairing_sysworkq, test_coord_stop_from_sysworkq);
#endif
ZTEST(lora_star_pairing_sysworkq, test_coord_stop_from_sysworkq)
{
	call_during_tx(coord_stop_fn);
	zassert_ok(g_victim_ret);
	zassert_true(pair_cb_within(1000), "not stopped");
	zassert_equal(g_pair_result, -ECANCELED);
}

static int status_fn(void)
{
	struct ls_status st;

	return ls_get_status(g_ctx, &st);
}

/* A call that waits for the LoRa Star thread: refused, not hung. */
#if !SHORT_WINDOW
ZTEST_EXPECT_FAIL(lora_star_pairing_sysworkq, test_sync_call_from_sysworkq_refused);
#endif
ZTEST(lora_star_pairing_sysworkq, test_sync_call_from_sysworkq_refused)
{
	call_during_tx(status_fn);
	zassert_equal(g_victim_ret, -EDEADLK);
}

static int send_fn(void)
{
	static const uint8_t data[] = {0x01};

	return ls_send_data(g_ctx, 0x0001, data, sizeof(data));
}

/* A send that waits for its end: refused, not hung. */
#if !SHORT_WINDOW
ZTEST_EXPECT_FAIL(lora_star_pairing_sysworkq, test_sync_send_from_sysworkq_refused);
#endif
ZTEST(lora_star_pairing_sysworkq, test_sync_send_from_sysworkq_refused)
{
	call_during_tx(send_fn);
	zassert_equal(g_victim_ret, -EDEADLK);
}

ZTEST_SUITE(lora_star_pairing_sysworkq, NULL, timeout_setup, coord_long_before, coord_after, NULL);

#ifdef CONFIG_LORA_STAR_NODE

/*
 * Suite 3: Node pairing cancel (dual-role build)
 */

static struct ls_node_pairing_ctx g_node_pair_ctx;

static void *node_setup(void)
{
	/* ls_init() and ls_init_coord() only once per image. */
	if (!g_ctx) {
		return pairing_suite_setup();
	}
	return NULL;
}

/* The (coordinator's) network key, put back after each test. */
static uint8_t g_saved_key[LS_NETWORK_KEY_SIZE];
static uint16_t g_saved_addr;

static void node_before(void *fixture)
{
	ARG_UNUSED(fixture);

	/* Given by test_pairing_cb(): the coordinator suites may not have run. */
	k_sem_init(&g_join_sem, 0, 1);
	g_pair_result = 1;
	g_pair_calls = 0;
	g_ctx->role = LS_ROLE_NODE;
	g_ctx->always_on_rx = false;
	ls_fake_radio_reset();
	memcpy(g_node_pair_ctx.dev_eui, test_dev_eui, LS_DEV_EUI_SIZE);
	memcpy(g_saved_key, g_ctx->network_key, sizeof(g_saved_key));
	g_saved_addr = g_ctx->own_addr;
}

static void node_after(void *fixture)
{
	ARG_UNUSED(fixture);
	struct ls_status st;

	/* A join a test started (pairing done): let it end. */
	for (int i = 0; i < 300; i++) {
		zassert_ok(ls_get_status(g_ctx, &st));
		if (!st.busy) {
			break;
		}
		k_msleep(100);
	}
	ls_set_network_key(g_ctx, g_saved_key);
	/* A node session a test joined: not the coordinator's. */
	zassert_ok(ls_session_clear(g_ctx));
	ls_set_own_addr(g_ctx, g_saved_addr);
	g_ctx->role = LS_ROLE_COORDINATOR;
	/*
	 * Receiving again now, while the fake radio has its hooks: a skipped
	 * test does not install them again (ls_fake_radio_reset()).
	 */
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
}

ZTEST(lora_star_pairing_node, test_node_cancel)
{
	const uint8_t *sent;
	uint32_t len;

	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	k_msleep(20);
	sent = ls_fake_radio_get_tx(&len);
	zassert_not_null(sent, "PAIR_REQ not sent");
	zassert_equal(sent[0], LS_VT(LS_TYPE_PAIR_REQ));

	zassert_ok(ls_pairing_node_cancel(&g_node_pair_ctx));
	zassert_equal(g_pair_calls, 1, "the callback must be called once");
	zassert_equal(g_pair_result, -ECANCELED);
	zassert_false(atomic_get(&g_node_pair_ctx._busy), "the attempt must be over");

	zassert_equal(ls_pairing_node_cancel(&g_node_pair_ctx), -EALREADY);

	/* No retransmission after a cancel. */
	ls_fake_radio_reset();
	k_msleep(3 * CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS + 500);
	zassert_is_null(ls_fake_radio_get_tx(&len), "PAIR_REQ sent again after cancel");
	zassert_equal(g_pair_calls, 1);
}

ZTEST(lora_star_pairing_node, test_trigger_cancel_node)
{
	zassert_false(ls_pairing_in_progress());
	zassert_ok(ls_pairing_trigger(test_pairing_cb, NULL));
	zassert_true(ls_pairing_in_progress());

	zassert_ok(ls_pairing_cancel());
	zassert_false(ls_pairing_in_progress());
	zassert_equal(g_pair_result, -ECANCELED);
}

/*
 * The coordinator's PAIR_ACCEPT for the PAIR_REQ the node sent: with
 * network_key, encrypted and signed with the pairing key they share.
 */
static void inject_pair_accept(const uint8_t network_key[LS_NETWORK_KEY_SIZE], uint16_t sf_left_ms)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_id = PSA_KEY_ID_NULL;
	const struct ls_pair_req_payload *req;
	struct ls_pair_accept_payload acc;
	uint8_t coord_pub[LS_PUBKEY_SIZE], coord_priv[LS_PUBKEY_SIZE];
	uint8_t salt[LS_DEV_EUI_SIZE + LS_NONCE_SIZE];
	uint8_t ctr_nonce[LS_CTR_NONCE_SIZE] = {0};
	uint8_t shared[LS_PUBKEY_SIZE];
	uint8_t pairing_key[LS_NETWORK_KEY_SIZE];
	struct ls_frame frame;
	const uint8_t *sent;
	uint32_t sent_len;
	uint16_t netid;
	size_t olen;

	sent = ls_fake_radio_get_tx(&sent_len);
	zassert_not_null(sent, "PAIR_REQ not sent");
	zassert_equal(sent[0], LS_VT(LS_TYPE_PAIR_REQ));
	req = (const struct ls_pair_req_payload *)(sent + LS_HDR_SIZE);

	zassert_ok(test_ecdh_gen_keypair(coord_pub, coord_priv));
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
	psa_set_key_bits(&attr, 255);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
	zassert_equal(psa_import_key(&attr, coord_priv, LS_PUBKEY_SIZE, &key_id), PSA_SUCCESS);
	zassert_equal(psa_raw_key_agreement(PSA_ALG_ECDH, key_id, req->node_pub_key, LS_PUBKEY_SIZE,
					    shared, sizeof(shared), &olen),
		      PSA_SUCCESS);
	psa_destroy_key(key_id);

	memcpy(salt, req->dev_eui, LS_DEV_EUI_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE, req->nonce, LS_NONCE_SIZE);
	zassert_ok(ls_crypto_hkdf(shared, sizeof(shared), salt, sizeof(salt),
				  (const uint8_t *)"lora_star_v1", 12, pairing_key));

	memcpy(acc.coord_pub_key, coord_pub, LS_PUBKEY_SIZE);
	memcpy(acc.enc_payload, network_key, LS_NETWORK_KEY_SIZE);
	memcpy(ctr_nonce, req->nonce, LS_NONCE_SIZE);
	zassert_ok(
		ls_crypto_ctr(acc.enc_payload, LS_NETWORK_KEY_SIZE, pairing_key, ctr_nonce, true));
	sys_put_le16(sf_left_ms, acc.sf_left_ms);

	ls_frame_build(&frame, LS_TYPE_PAIR_ACCEPT, LS_COORD_ADDR, LS_BCAST_ADDR, 0);
	ls_frame_set_fcnt(&frame, 1);
	zassert_ok(ls_frame_set_payload(&frame, (const uint8_t *)&acc, sizeof(acc)));
	zassert_ok(ls_crypto_netid(network_key, &netid));
	ls_frame_set_netid(&frame, netid);
	zassert_ok(ls_frame_sign(&frame, pairing_key));

	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(sizeof(acc)), -40, 5);
	ls_fake_radio_trigger_rx();
}

static int fail_write(const struct device *dev, off_t offset, uint8_t data)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(offset);
	ARG_UNUSED(data);
	return -EIO;
}

static const struct flash_simulator_cb failing_flash = {
	.write_byte = fail_write,
};

static const struct device *const flash = DEVICE_DT_GET(DT_CHOSEN(zephyr_flash_controller));

/*
 * A3: the network key received cannot be saved: the pairing fails and the
 * node stays as it was (unprovisioned), not paired until its next reboot.
 */
ZTEST(lora_star_pairing_node, test_node_pairing_flash_failure)
{
	static const uint8_t new_key[LS_NETWORK_KEY_SIZE] = {0x6E, 0x65, 0x77, 0x20, 0x6B, 0x65,
							     0x79, 0x00, 0x01, 0x02, 0x03, 0x04,
							     0x05, 0x06, 0x07, 0x08};
	uint8_t old_key[LS_NETWORK_KEY_SIZE];
	struct ls_status st;

	memcpy(old_key, g_ctx->network_key, sizeof(old_key));
	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	k_msleep(20);

	flash_simulator_set_callbacks(flash, &failing_flash);
	inject_pair_accept(new_key, 0);
	k_msleep(50);
	flash_simulator_set_callbacks(flash, NULL);

	zassert_mem_equal(g_ctx->network_key, old_key, sizeof(old_key),
			  "network key used without being saved");
	zassert_equal(g_pair_calls, 1, "pairing not ended");
	zassert_true(g_pair_result < 0, "pairing reported %d", g_pair_result);

	/* No join with a key that would be gone after a reboot. */
	zassert_ok(ls_get_status(g_ctx, &st));
	zassert_false(st.busy, "a join started");
}

#if CONFIG_LORA_STAR_MODEM_SF != LS_PAIRING_SF

/* SF of the next frame of this type the node sends within ms, -1 if none. */
static int tx_sf_within(uint8_t type, int ms)
{
	for (int t = 0; t < ms; t += 5) {
		uint32_t len;
		const uint8_t *tx = ls_fake_radio_get_tx(&len);

		if (tx != NULL && tx[0] == LS_VT(type)) {
			return ls_fake_radio_tx_datarate();
		}
		k_msleep(5);
	}
	return -1;
}

ZTEST(lora_star_pairing_node, test_sf_node_pair_req_at_pairing_sf)
{
	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	zassert_equal(tx_sf_within(LS_TYPE_PAIR_REQ, 500), LS_PAIRING_SF);
	zassert_true(rx_sf_within(LS_PAIRING_SF, 100), "PAIR_ACCEPT awaited at another SF");
	zassert_ok(ls_pairing_node_cancel(&g_node_pair_ctx));
}

ZTEST(lora_star_pairing_node, test_sf_node_pair_req_retry_at_pairing_sf)
{
	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	zassert_true(tx_sf_within(LS_TYPE_PAIR_REQ, 500) > 0, "no PAIR_REQ");
	ls_fake_radio_reset();
	zassert_equal(tx_sf_within(LS_TYPE_PAIR_REQ, 5000), LS_PAIRING_SF);
	zassert_ok(ls_pairing_node_cancel(&g_node_pair_ctx));
}

/* Paired: it joins at the pairing SF. */
ZTEST(lora_star_pairing_node, test_sf_node_joins_at_pairing_sf)
{
	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	zassert_true(tx_sf_within(LS_TYPE_PAIR_REQ, 500) > 0, "no PAIR_REQ");
	inject_pair_accept(g_saved_key, 5000);
	zassert_equal(tx_sf_within(LS_TYPE_JOIN_REQ, 1000), LS_PAIRING_SF);
	zassert_true(rx_sf_within(LS_PAIRING_SF, 100), "JOIN_ACCEPT awaited at another SF");
}

/* Its retries once the coordinator left the pairing SF: the network's SF. */
ZTEST(lora_star_pairing_node, test_sf_node_join_retry_after_sf_left)
{
	bool retried = false;

	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	zassert_true(tx_sf_within(LS_TYPE_PAIR_REQ, 500) > 0, "no PAIR_REQ");
	inject_pair_accept(g_saved_key, 600);
	zassert_equal(tx_sf_within(LS_TYPE_JOIN_REQ, 1000), LS_PAIRING_SF);

	/* Not answered: retried, at the network's SF once the time is over. */
	for (int t = 0; t < 10000 && !retried; t += 5) {
		uint32_t len;
		const uint8_t *tx = ls_fake_radio_get_tx(&len);

		retried = tx != NULL && tx[0] == LS_VT(LS_TYPE_JOIN_REQ) &&
			  ls_fake_radio_tx_datarate() == CONFIG_LORA_STAR_MODEM_SF;
		k_msleep(5);
	}
	zassert_true(retried, "no retry at the network's SF");
}

/* Joined: it confirms its pairing at the pairing SF. */
ZTEST(lora_star_pairing_node, test_sf_node_confirms_at_pairing_sf)
{
	struct ls_join_req_payload rq;
	uint8_t key[LS_NETWORK_KEY_SIZE];
	struct ls_frame frame;
	const uint8_t *tx;
	uint32_t len;
	uint16_t netid;
	int sf;

	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	zassert_true(tx_sf_within(LS_TYPE_PAIR_REQ, 500) > 0, "no PAIR_REQ");
	inject_pair_accept(g_saved_key, 5000);
	zassert_true(tx_sf_within(LS_TYPE_JOIN_REQ, 1000) > 0, "no JOIN_REQ");
	tx = ls_fake_radio_get_tx(&len);
	memcpy(&rq, tx + LS_HDR_SIZE, sizeof(rq));

	zassert_ok(ls_crypto_netid(g_saved_key, &netid));
	ls_test_join_accept(&frame, g_saved_key, rq.dev_eui, sys_get_le32(rq.join_cnt), 0x0042, 1,
			    netid, key);
	zassert_true(rx_sf_within(LS_PAIRING_SF, 100), "JOIN_ACCEPT awaited at another SF");
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(LS_JOIN_ACCEPT_PAYLOAD_SIZE), -40, 5);
	ls_fake_radio_trigger_rx();
	sf = tx_sf_within(LS_TYPE_DATA, 1000);
	zassert_true(sf > 0, "no confirmation");
	zassert_equal(sf, LS_PAIRING_SF);
}

/*
 * A join of before (old network key) waits: cancelled, the join of the
 * pairing goes first, at the pairing SF.
 */
ZTEST(lora_star_pairing_node, test_sf_node_stale_join_cancelled)
{
	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	zassert_true(tx_sf_within(LS_TYPE_PAIR_REQ, 500) > 0, "no PAIR_REQ");
	zassert_ok(ls_join_start(g_ctx, test_dev_eui, NULL, NULL));
	inject_pair_accept(g_saved_key, 5000);
	zassert_equal(tx_sf_within(LS_TYPE_JOIN_REQ, 1000), LS_PAIRING_SF);
}

/* Paired with no time left at the pairing SF: it joins at the network's. */
ZTEST(lora_star_pairing_node, test_sf_node_no_sf_left)
{
	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	zassert_true(tx_sf_within(LS_TYPE_PAIR_REQ, 500) > 0, "no PAIR_REQ");
	inject_pair_accept(g_saved_key, 0);
	zassert_equal(tx_sf_within(LS_TYPE_JOIN_REQ, 1000), CONFIG_LORA_STAR_MODEM_SF);
}

/*
 * Answer the JOIN_REQ the node just sent, once it listens at sf; its
 * session key in key.
 */
static void answer_join(uint8_t sf, uint8_t key[LS_NETWORK_KEY_SIZE])
{
	struct ls_join_req_payload rq;
	struct ls_frame frame;
	const uint8_t *tx;
	uint32_t len;
	uint16_t netid;

	tx = ls_fake_radio_get_tx(&len);
	memcpy(&rq, tx + LS_HDR_SIZE, sizeof(rq));
	zassert_ok(ls_crypto_netid(g_saved_key, &netid));
	ls_test_join_accept(&frame, g_saved_key, rq.dev_eui, sys_get_le32(rq.join_cnt), 0x0042, 1,
			    netid, key);
	zassert_true(rx_sf_within(sf, 100), "JOIN_ACCEPT awaited at another SF");
	ls_fake_radio_reset();
	ls_fake_radio_set_rx(frame.buf, LS_FRAME_SIZE(LS_JOIN_ACCEPT_PAYLOAD_SIZE), -40, 5);
	ls_fake_radio_trigger_rx();
}

/* Joined after the time at the pairing SF: it confirms at the network's. */
ZTEST(lora_star_pairing_node, test_sf_node_late_confirm_at_modem_sf)
{
	uint8_t key[LS_NETWORK_KEY_SIZE];
	bool retried = false;

	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	zassert_true(tx_sf_within(LS_TYPE_PAIR_REQ, 500) > 0, "no PAIR_REQ");
	inject_pair_accept(g_saved_key, 600);

	/* Its JOIN_REQ at the network's SF (a retry), answered. */
	for (int t = 0; t < 10000 && !retried; t += 5) {
		uint32_t len;
		const uint8_t *tx = ls_fake_radio_get_tx(&len);

		retried = tx != NULL && tx[0] == LS_VT(LS_TYPE_JOIN_REQ) &&
			  ls_fake_radio_tx_datarate() == CONFIG_LORA_STAR_MODEM_SF;
		if (!retried) {
			k_msleep(5);
		}
	}
	zassert_true(retried, "no JOIN_REQ at the network's SF");
	answer_join(CONFIG_LORA_STAR_MODEM_SF, key);
	zassert_equal(tx_sf_within(LS_TYPE_DATA, 1000), CONFIG_LORA_STAR_MODEM_SF);
}

/* Its pairing requests over, a node always receiving listens at the network's SF. */
ZTEST(lora_star_pairing_node, test_sf_node_listens_back_at_modem_sf)
{
	uint8_t key[LS_NETWORK_KEY_SIZE];

	struct ls_status st;

	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	zassert_true(tx_sf_within(LS_TYPE_PAIR_REQ, 500) > 0, "no PAIR_REQ");
	/* All its attempts at the pairing SF. */
	inject_pair_accept(g_saved_key, 60000);
	zassert_true(tx_sf_within(LS_TYPE_JOIN_REQ, 1000) > 0, "no JOIN_REQ");
	answer_join(LS_PAIRING_SF, key);
	zassert_true(tx_sf_within(LS_TYPE_DATA, 1000) > 0, "no confirmation");
	zassert_true(rx_sf_within(LS_PAIRING_SF, 100), "ACK awaited at another SF");

	/* Not acknowledged: given up after its retries. */
	for (int t = 0; t < 15000; t += 10) {
		zassert_ok(ls_get_status(g_ctx, &st));
		if (!st.busy) {
			break;
		}
		k_msleep(10);
	}
	zassert_false(st.busy, "the confirmation did not end");
	zassert_true(rx_sf_within(CONFIG_LORA_STAR_MODEM_SF, 100), "not back at the network's SF");
}

#endif /* CONFIG_LORA_STAR_MODEM_SF != LS_PAIRING_SF */

static int node_cancel_fn(void)
{
	return ls_pairing_node_cancel(&g_node_pair_ctx);
}

/* Cancelled from a work item (a button): posted, not waited for. */
ZTEST_EXPECT_FAIL(lora_star_pairing_node, test_node_cancel_from_sysworkq);
ZTEST(lora_star_pairing_node, test_node_cancel_from_sysworkq)
{
	const uint8_t *sent;

	zassert_ok(ls_pairing_node_start(g_ctx, &g_node_pair_ctx, test_pairing_cb, NULL));
	for (int i = 0; i < 50 && (sent = ls_fake_radio_get_tx(NULL)) == NULL; i++) {
		k_msleep(10);
	}
	zassert_not_null(sent, "PAIR_REQ not sent");
	call_during_tx(node_cancel_fn);
	zassert_ok(g_victim_ret);
	zassert_true(pair_cb_within(1000), "not cancelled");
	zassert_equal(g_pair_result, -ECANCELED);
}

ZTEST_SUITE(lora_star_pairing_node, NULL, node_setup, node_before, node_after, NULL);

#endif /* CONFIG_LORA_STAR_NODE */
