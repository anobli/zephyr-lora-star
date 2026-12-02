/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/logging/log.h>

#include <lora_star/lora_star.h>
#include <lora_star/mac.h>
#include <lora_star/coord.h>
#include <lora_star/pairing.h>
#include <lora_star/pairing_button.h>

LOG_MODULE_REGISTER(coord_sample, LOG_LEVEL_INF);

static struct ls_ctx *ctx;

/*
 * Application callbacks
 */

static __maybe_unused void on_pairing_done(struct ls_ctx *ls, int result, const uint8_t *dev_eui,
					   void *user_data)
{
	ARG_UNUSED(ls);
	ARG_UNUSED(user_data);

	if (result < 0) {
		LOG_INF("Pairing window closed: %d", result);
		return;
	}

	LOG_INF("Paired: EUI=%02x%02x%02x%02x%02x%02x%02x%02x", dev_eui[0], dev_eui[1], dev_eui[2],
		dev_eui[3], dev_eui[4], dev_eui[5], dev_eui[6], dev_eui[7]);
}

/* A node, paired now or before, joined: it has an address and a session. */
static void on_notify(struct ls_ctx *ls, const struct ls_notify *notify, void *user_data)
{
	const uint8_t *dev_eui = notify->dev_eui;

	ARG_UNUSED(ls);
	ARG_UNUSED(user_data);

	if (notify->type != LS_NOTIFY_NODE_JOIN) {
		return;
	}

	LOG_INF("Node joined: addr=0x%04x EUI=%02x%02x%02x%02x%02x%02x%02x%02x", notify->addr,
		dev_eui[0], dev_eui[1], dev_eui[2], dev_eui[3], dev_eui[4], dev_eui[5], dev_eui[6],
		dev_eui[7]);
}

static struct ls_notify_listener notify_listener = {
	.cb = on_notify,
};

static int on_data(struct ls_ctx *ls, struct ls_frame *frame, void *user_data)
{
	uint8_t *payload;
	size_t payload_len;
	uint16_t src;

	ARG_UNUSED(user_data);

	ls_frame_get_payload(frame, &payload, &payload_len);
	src = ls_frame_get_src(frame);

	LOG_INF("Uplink from 0x%04x (%zu bytes): %.*s", src, payload_len, (int)payload_len,
		payload);

	if (ls_frame_get_flags(frame) & LS_FLAG_ACK_REQ) {
		ls_send_ack(ls, src);
	}

	return 0;
}

/*
 * Main
 */

int main(void)
{
	const struct device *lora_dev = DEVICE_DT_GET(DT_ALIAS(lora0));
	int ret;

	ctx = ls_init(lora_dev);
	if (!ctx) {
		LOG_ERR("ls_init failed");
		return -EIO;
	}

	ls_notify_register(ctx, &notify_listener);

	ret = ls_init_coord(ctx);
	if (ret < 0) {
		LOG_ERR("ls_init_coord failed: %d", ret);
		return ret;
	}

#ifdef CONFIG_LORA_STAR_PAIRING_BUTTON
	ls_pairing_button_set_cb(on_pairing_done, NULL);
#endif

	ls_register_data_cb(ctx, LS_BCAST_ADDR, on_data, NULL);

	/* Start listening for uplinks. */
	ls_mac_recv(ctx);

	LOG_INF("Coordinator ready");
	return 0;
}
