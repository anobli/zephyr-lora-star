/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include "airtime.h"
#include "radio.h"

#include <zephyr/logging/log.h>
#include <zephyr/toolchain.h>
LOG_MODULE_REGISTER(ls_radio, CONFIG_LORA_STAR_LOG_LEVEL);

/* EU868 sub-bands limited to 0.1 %: 863-865 MHz and 868.7-869.2 MHz. */
#define LS_IN_0_1_PERCENT_BAND(hz)                                                                 \
	(((hz) >= 863000000 && (hz) < 865000000) || ((hz) >= 868700000 && (hz) <= 869200000))

BUILD_ASSERT(!LS_IN_0_1_PERCENT_BAND(CONFIG_LORA_STAR_UPLINK_FREQUENCY),
	     "Uplink frequency in a 0.1 % sub-band: not supported");
BUILD_ASSERT(!LS_IN_0_1_PERCENT_BAND(CONFIG_LORA_STAR_DOWNLINK_FREQUENCY),
	     "Downlink frequency in a 0.1 % sub-band: not supported");

static struct lora_modem_config radio_rx_cfg = {
	.frequency = CONFIG_LORA_STAR_DOWNLINK_FREQUENCY,
	.bandwidth = BW_125_KHZ,
	.datarate = CONFIG_LORA_STAR_MODEM_SF,
	.coding_rate = LS_CODING_RATE - 4,
	.preamble_len = LS_PREAMBLE_LEN,
	.tx_power = CONFIG_LORA_STAR_TX_POWER_DBM,
	.tx = false,
};

static struct lora_modem_config radio_tx_cfg = {
	.frequency = CONFIG_LORA_STAR_UPLINK_FREQUENCY,
	.bandwidth = BW_125_KHZ,
	.datarate = CONFIG_LORA_STAR_MODEM_SF,
	.coding_rate = LS_CODING_RATE - 4,
	.preamble_len = LS_PREAMBLE_LEN,
	.tx_power = CONFIG_LORA_STAR_TX_POWER_DBM,
	.tx = true,
};

/*
 * By role: a node sends on the uplink frequency and listens on the
 * downlink one; a coordinator the other way round. A node by default.
 */
void ls_radio_set_coordinator(bool coordinator)
{
	radio_tx_cfg.frequency = coordinator ? CONFIG_LORA_STAR_DOWNLINK_FREQUENCY
					     : CONFIG_LORA_STAR_UPLINK_FREQUENCY;
	radio_rx_cfg.frequency = coordinator ? CONFIG_LORA_STAR_UPLINK_FREQUENCY
					     : CONFIG_LORA_STAR_DOWNLINK_FREQUENCY;
}

int ls_radio_init(const struct device *lora_dev)
{
	int ret;

	ret = lora_config(lora_dev, &radio_tx_cfg);
	if (ret) {
		LOG_ERR("Failed to config radio: %d", ret);
		return -EIO;
	}

	return 0;
}

uint32_t ls_radio_tx_frequency(bool coordinator)
{
	return coordinator ? CONFIG_LORA_STAR_DOWNLINK_FREQUENCY
			   : CONFIG_LORA_STAR_UPLINK_FREQUENCY;
}

int ls_radio_tx(const struct device *lora_dev, uint8_t *data, size_t len, uint8_t sf, bool *on_air)
{
	int ret;

	if (on_air != NULL) {
		*on_air = false;
	}

	radio_tx_cfg.datarate = ls_radio_sf(sf);
	ret = lora_config(lora_dev, &radio_tx_cfg);
	if (ret) {
		LOG_ERR("TX config failed: %d", ret);
		return -EIO;
	}

	if (on_air != NULL) {
		*on_air = true;
	}
	ret = lora_send(lora_dev, data, len);
	if (ret != 0) {
		LOG_ERR("lora_send failed: %d", ret);
		return -EIO;
	}

	return 0;
}

int ls_radio_rx_start(const struct device *lora_dev, uint8_t sf, lora_recv_cb rx_cb,
		      void *user_data)
{
	int ret;

	if (rx_cb == NULL) {
		return -EINVAL;
	}

	radio_rx_cfg.datarate = ls_radio_sf(sf);
	ret = lora_config(lora_dev, &radio_rx_cfg);
	if (ret) {
		LOG_ERR("RX config failed: %d", ret);
		return -EIO;
	}

	return lora_recv_async(lora_dev, rx_cb, user_data);
}

int ls_radio_rx_stop(const struct device *lora_dev)
{
	return lora_recv_async(lora_dev, NULL, NULL);
}

uint32_t ls_radio_airtime_sf_ms(uint8_t sf, size_t frame_len)
{
	return ls_airtime_ms(frame_len, ls_radio_sf(sf), 125, LS_CODING_RATE, LS_PREAMBLE_LEN);
}

uint32_t ls_radio_peer_airtime_sf_ms(uint8_t sf, size_t frame_len)
{
	return ls_airtime_ms(frame_len, ls_radio_sf(sf), 125, LS_PEER_CODING_RATE, LS_PREAMBLE_LEN);
}

uint32_t ls_radio_airtime_ms(const struct device *lora_dev, size_t frame_len)
{
	ARG_UNUSED(lora_dev);
	return ls_radio_airtime_sf_ms(0, frame_len);
}

uint32_t ls_radio_peer_airtime_ms(size_t frame_len)
{
	return ls_radio_peer_airtime_sf_ms(0, frame_len);
}
