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
#include "frame_internal.h"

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
