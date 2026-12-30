/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file ls_test_frames.h
 * @brief Frames as a peer sends them, for tests to inject.
 */

#pragma once

#include <string.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/ztest.h>

#include <lora_star/frame.h>
#include <lora_star/join.h>
#include "crypto.h"
#include "frame_internal.h"
#include "join_internal.h"

/**
 * @brief Set the payload of an ACK.
 *
 * @param ack     The ACK.
 * @param acked   FCNT it acknowledges.
 * @param dl      Downlink it carries.
 * @param dl_len  Length of the downlink, 0 if it carries none.
 */
static inline void ls_test_ack_payload(struct ls_frame *ack, uint32_t acked, const uint8_t *dl,
				       size_t dl_len)
{
	uint8_t payload[LS_MAX_PAYLOAD_SIZE];

	zassert_true(dl_len <= LS_MAX_DOWNLINK_SIZE);
	sys_put_le32(acked, payload);
	if (dl_len > 0) {
		memcpy(payload + LS_ACK_FCNT_SIZE, dl, dl_len);
	}
	zassert_ok(ls_frame_set_payload(ack, payload, LS_ACK_FCNT_SIZE + dl_len));
}

/**
 * @brief A JOIN_REQ as a node builds it, signed with the network key.
 *
 * @param buf          Receives LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE) bytes.
 * @param buf_size     Size of @p buf.
 * @param dev_eui      DevEUI of the node.
 * @param join_cnt     Its JoinCnt.
 * @param network_key  Network key.
 * @param netid        Network ID.
 * @param flags        FLAGS of the frame.
 */
static inline void ls_test_join_req(uint8_t *buf, size_t buf_size,
				    const uint8_t dev_eui[LS_DEV_EUI_SIZE], uint32_t join_cnt,
				    const uint8_t network_key[LS_NETWORK_KEY_SIZE], uint16_t netid,
				    uint8_t flags)
{
	struct ls_join_req_payload rq;
	struct ls_frame frame;

	zassert_true(buf_size >= LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE));
	memcpy(rq.dev_eui, dev_eui, LS_DEV_EUI_SIZE);
	sys_put_le32(join_cnt, rq.join_cnt);

	ls_frame_init(&frame);
	ls_frame_set_type(&frame, LS_TYPE_JOIN_REQ);
	ls_frame_set_src(&frame, LS_BCAST_ADDR);
	ls_frame_set_dst(&frame, LS_BCAST_ADDR);
	ls_frame_set_fcnt(&frame, 0);
	ls_frame_set_flags(&frame, flags);
	zassert_ok(ls_frame_set_payload(&frame, (const uint8_t *)&rq, LS_JOIN_REQ_PAYLOAD_SIZE));
	ls_frame_set_netid(&frame, netid);
	zassert_ok(ls_frame_sign(&frame, network_key));
	memcpy(buf, frame.buf, LS_FRAME_SIZE(LS_JOIN_REQ_PAYLOAD_SIZE));
}

/**
 * @brief The session key a node derives from a JOIN_ACCEPT.
 *
 * Written apart from join.c, so that the tests check its derivation.
 *
 * @param network_key  Network key.
 * @param dev_eui      DevEUI of the node.
 * @param join_cnt     JoinCnt of its JOIN_REQ.
 * @param coord_nonce  Nonce of the JOIN_ACCEPT.
 * @param key          Receives the session key.
 */
static inline void ls_test_session_key(const uint8_t network_key[LS_NETWORK_KEY_SIZE],
				       const uint8_t dev_eui[LS_DEV_EUI_SIZE], uint32_t join_cnt,
				       const uint8_t coord_nonce[LS_JOIN_NONCE_SIZE],
				       uint8_t key[LS_NETWORK_KEY_SIZE])
{
	uint8_t salt[LS_DEV_EUI_SIZE + 2 * LS_JOIN_NONCE_SIZE];
	static const uint8_t info[] = "lora_star_session_v2";

	memcpy(salt, dev_eui, LS_DEV_EUI_SIZE);
	sys_put_le32(join_cnt, salt + LS_DEV_EUI_SIZE);
	memcpy(salt + LS_DEV_EUI_SIZE + LS_JOIN_NONCE_SIZE, coord_nonce, LS_JOIN_NONCE_SIZE);
	zassert_ok(ls_crypto_hkdf(network_key, LS_NETWORK_KEY_SIZE, salt, sizeof(salt), info,
				  sizeof(info) - 1, key));
}

/**
 * @brief A node's DATA (1 byte) to the coordinator, in its session.
 *
 * @param frame  Receives the frame, encrypted and signed.
 * @param src    Address of the node.
 * @param fcnt   Frame counter.
 * @param flags  FLAGS of the frame.
 * @param key    Session key.
 * @param netid  Network ID.
 */
static inline void ls_test_uplink(struct ls_frame *frame, uint16_t src, uint32_t fcnt,
				  uint8_t flags, const uint8_t key[LS_NETWORK_KEY_SIZE],
				  uint16_t netid)
{
	static const uint8_t data[] = {0x7E};

	ls_frame_build(frame, LS_TYPE_DATA, src, LS_COORD_ADDR, flags);
	ls_frame_set_fcnt(frame, fcnt);
	zassert_ok(ls_frame_set_payload(frame, data, sizeof(data)));
	zassert_ok(ls_frame_encrypt(frame, key));
	ls_frame_set_netid(frame, netid);
	zassert_ok(ls_frame_sign(frame, key));
}

/**
 * @brief The coordinator's JOIN_ACCEPT to a node's JOIN_REQ.
 *
 * @param frame        Receives the frame, signed with the session key.
 * @param network_key  Network key.
 * @param dev_eui      DevEUI in the JOIN_REQ.
 * @param join_cnt     JoinCnt in the JOIN_REQ.
 * @param addr         Address the node gets.
 * @param boot_cnt     BootCnt of the coordinator.
 * @param netid        Network ID.
 * @param key          Receives the session key.
 */
static inline void ls_test_join_accept(struct ls_frame *frame,
				       const uint8_t network_key[LS_NETWORK_KEY_SIZE],
				       const uint8_t dev_eui[LS_DEV_EUI_SIZE], uint32_t join_cnt,
				       uint16_t addr, uint32_t boot_cnt, uint16_t netid,
				       uint8_t key[LS_NETWORK_KEY_SIZE])
{
	static const uint8_t coord_nonce[LS_JOIN_NONCE_SIZE] = {0x5A, 0x5B, 0x5C, 0x5D};
	struct ls_join_accept_payload ra;

	memcpy(ra.coord_nonce, coord_nonce, LS_JOIN_NONCE_SIZE);
	sys_put_le16(addr, ra.short_addr);
	sys_put_le32(boot_cnt, ra.boot_cnt);
	ls_test_session_key(network_key, dev_eui, join_cnt, coord_nonce, key);

	ls_frame_build(frame, LS_TYPE_JOIN_ACCEPT, LS_COORD_ADDR, LS_BCAST_ADDR, 0);
	ls_frame_set_fcnt(frame, 1);
	zassert_ok(ls_frame_set_payload(frame, (const uint8_t *)&ra, LS_JOIN_ACCEPT_PAYLOAD_SIZE));
	ls_frame_set_netid(frame, netid);
	zassert_ok(ls_frame_sign(frame, key));
}
