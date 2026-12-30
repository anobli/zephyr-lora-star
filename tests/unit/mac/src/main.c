/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>
#include <string.h>
#include <zephyr/drivers/lora.h>
#include "ls_fake_radio.h"

#include "event.h"
#include "mac.h"
#include "radio.h"

static uint8_t test_buf[64] = {
	0x12,
	0x45,
	0x11,
	0x74,
};

static struct ls_ctx ctx;
static struct ls_event test_msgq_buf[CONFIG_LORA_STAR_MSGQ_DEPTH];

static void mac_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
	memset(&ctx, 0, sizeof(ctx));
	k_msgq_init(&ctx._msgq, (char *)test_msgq_buf, sizeof(struct ls_event),
		    CONFIG_LORA_STAR_MSGQ_DEPTH);
	ctx.radio_dev = ls_fake_radio_dev();
	k_mutex_init(&ctx._handlers_lock);
}

/*
 * ls_mac_init
 */

ZTEST(lora_star_mac, test_ls_mac_init)
{
	int ret;

	ret = ls_mac_init(&ctx);

	zassert_equal(ret, 0);
	zassert_equal(fake_lora_config_fake.call_count, 1);
}

/*
 * ls_mac_send
 */

ZTEST(lora_star_mac, test_ls_mac_send)
{
	static const uint8_t key[LS_NETWORK_KEY_SIZE] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
	};
	struct ls_frame frame = {
		.payload_len = 0,
	};
	const uint8_t *sent_data;
	uint32_t sent_data_len;
	int ret;

	ret = ls_mac_send(&ctx, &frame, key);
	sent_data = ls_fake_radio_get_tx(&sent_data_len);

	zassert_equal(ret, 0);
	zassert_equal(sent_data_len, LS_FRAME_SIZE(frame.payload_len));
	zassert_mem_equal(sent_data, frame.buf, sent_data_len);
}

ZTEST(lora_star_mac, test_ls_mac_send_null_key)
{
	struct ls_frame frame = {
		.payload_len = 0,
	};
	int ret;

	ret = ls_mac_send(&ctx, &frame, NULL);

	zassert_equal(ret, -EINVAL);
}

ZTEST(lora_star_mac, test_ls_mac_send_null_ctx)
{
	int ret;

	ret = ls_mac_send(NULL, NULL, NULL);

	zassert_equal(ret, -ENODEV);
}

ZTEST(lora_star_mac, test_ls_mac_send_null_device)
{
	struct ls_ctx no_dev_ctx = {.radio_dev = NULL};
	int ret;

	ret = ls_mac_send(&no_dev_ctx, NULL, NULL);

	zassert_equal(ret, -ENODEV);
}

ZTEST(lora_star_mac, test_ls_mac_send_null_frame)
{
	int ret;

	ret = ls_mac_send(&ctx, NULL, NULL);

	zassert_equal(ret, -EINVAL);
}

/*
 * ls_mac_recv / ls_mac_rx_stop
 */

ZTEST(lora_star_mac, test_ls_mac_recv_null_ctx)
{
	int ret;

	ret = ls_mac_recv(NULL);

	zassert_equal(ret, -ENODEV);
}

ZTEST(lora_star_mac, test_ls_mac_recv_null_device)
{
	struct ls_ctx no_dev_ctx = {.radio_dev = NULL};
	int ret;

	ret = ls_mac_recv(&no_dev_ctx);

	zassert_equal(ret, -ENODEV);
}

ZTEST(lora_star_mac, test_ls_mac_recv)
{
	struct ls_event ev;
	int ret;

	ret = ls_mac_recv(&ctx);
	zassert_equal(ret, 0);
	ls_fake_radio_set_rx(test_buf, sizeof(test_buf), -70, 5);
	ls_fake_radio_trigger_rx();
	ret = k_msgq_get(&ctx._msgq, &ev, K_NO_WAIT);

	zassert_equal(ret, 0);
	zassert_equal(ev.type, LS_EVENT_RX);
	zassert_equal(LS_FRAME_SIZE(ev.rx.payload_len), sizeof(test_buf));
	zassert_mem_equal(ev.rx.buf, test_buf, sizeof(test_buf));
}

/* DATA/ACK are verified by the LoRa Star thread: the MAC passes them on as-is. */
ZTEST(lora_star_mac, test_ls_mac_recv_data_unverified)
{
	static const uint8_t data[LS_FRAME_SIZE(2)] = {
		LS_TYPE_DATA, 0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00,         0x00, 0xAA, 0xBB, 0xDE, 0xAD, 0xBE, 0xEF,
	};
	struct ls_event ev;

	zassert_ok(ls_mac_recv(&ctx));
	ls_fake_radio_set_rx(data, sizeof(data), -70, 5);
	ls_fake_radio_trigger_rx();

	zassert_ok(k_msgq_get(&ctx._msgq, &ev, K_NO_WAIT), "frame not passed on");
	zassert_equal(ev.type, LS_EVENT_RX);
	zassert_mem_equal(ev.rx.buf, data, sizeof(data), "frame modified");
	zassert_equal(ev.rx.rssi, -70);
}

ZTEST(lora_star_mac, test_ls_mac_rx_stop_null_ctx)
{
	int ret;

	ret = ls_mac_rx_stop(NULL);

	zassert_equal(ret, -ENODEV);
}

ZTEST(lora_star_mac, test_ls_mac_rx_stop_null_device)
{
	struct ls_ctx no_dev_ctx = {.radio_dev = NULL};
	int ret;

	ret = ls_mac_rx_stop(&no_dev_ctx);

	zassert_equal(ret, -ENODEV);
}

ZTEST(lora_star_mac, test_ls_mac_rx_stop)
{
	struct ls_event ev;
	int ret;

	ls_mac_recv(&ctx);
	ls_mac_rx_stop(&ctx);
	k_msgq_purge(&ctx._msgq);
	ls_fake_radio_set_rx(test_buf, sizeof(test_buf), -70, 5);
	ls_fake_radio_trigger_rx();
	ret = k_msgq_get(&ctx._msgq, &ev, K_NO_WAIT);

	zassert_equal(ret, -ENOMSG);
}

/*
 * ls_mac_airtime_ms
 */

/*
 * Frequencies by role: a node sends on the uplink frequency and listens on
 * the downlink one, a coordinator the other way round.
 */
static void check_frequencies(enum ls_role role, uint32_t tx, uint32_t rx)
{
	static const uint8_t key[LS_NETWORK_KEY_SIZE] = {0x01};
	struct ls_frame frame = {.payload_len = 0};

	ctx.role = role;
	zassert_ok(ls_mac_send(&ctx, &frame, key));
	zassert_equal(ls_fake_radio_tx_frequency(), tx, "sent on %u", ls_fake_radio_tx_frequency());

	ctx.always_on_rx = true;
	zassert_ok(ls_mac_rx_update(&ctx));
	zassert_true(ls_fake_radio_rx_armed());
	zassert_equal(ls_fake_radio_last_config(false).frequency, rx, "received on %u",
		      ls_fake_radio_last_config(false).frequency);
}

ZTEST(lora_star_mac, test_node_frequencies)
{
	check_frequencies(LS_ROLE_NODE, CONFIG_LORA_STAR_UPLINK_FREQUENCY,
			  CONFIG_LORA_STAR_DOWNLINK_FREQUENCY);
}

ZTEST(lora_star_mac, test_coordinator_frequencies)
{
	check_frequencies(LS_ROLE_COORDINATOR, CONFIG_LORA_STAR_DOWNLINK_FREQUENCY,
			  CONFIG_LORA_STAR_UPLINK_FREQUENCY);
}

/* Receiving as a node, then a coordinator (dual role): RX starts again on its frequency. */
ZTEST(lora_star_mac, test_role_change_restarts_rx)
{
	uint32_t starts;

	ctx.role = LS_ROLE_NODE;
	ctx.always_on_rx = true;
	zassert_ok(ls_mac_rx_update(&ctx));
	starts = fake_lora_recv_async_fake.call_count;
	zassert_ok(ls_mac_rx_update(&ctx));
	zassert_equal(fake_lora_recv_async_fake.call_count, starts, "restarted for nothing");

	ctx.role = LS_ROLE_COORDINATOR;
	zassert_ok(ls_mac_rx_update(&ctx));
	zassert_true(ls_fake_radio_rx_armed());
	zassert_equal(ls_fake_radio_last_config(false).frequency,
		      CONFIG_LORA_STAR_UPLINK_FREQUENCY);
}

ZTEST(lora_star_mac, test_ls_mac_airtime_ms)
{
	zassert_equal(ls_mac_airtime_ms(&ctx, 64), ls_radio_airtime_ms(ctx.radio_dev, 64));
	zassert_true(ls_mac_airtime_ms(&ctx, 64) > 0);
}

ZTEST_SUITE(lora_star_mac, NULL, NULL, mac_before, NULL, NULL);
