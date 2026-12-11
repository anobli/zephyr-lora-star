/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/ztest.h>
#include <zephyr/drivers/lora.h>
#include "ls_fake_radio.h"
#include "airtime.h"
#include "radio.h"

static void radio_before(void *fixture)
{
	ARG_UNUSED(fixture);
	ls_fake_radio_reset();
}

/*
 * ls_radio_init
 */

ZTEST(lora_star_radio, test_ls_radio_init)
{
	const struct device *dev;
	int ret;

	dev = ls_fake_radio_dev();
	ret = ls_radio_init(dev);

	zassert_equal(ret, 0);
	zassert_equal(fake_lora_config_fake.call_count, 1);
	zassert_true(fake_lora_config_fake.arg1_val->tx);
}

ZTEST(lora_star_radio, test_ls_radio_init_propagates_error)
{
	const struct device *dev;
	int ret;

	dev = ls_fake_radio_dev();
	fake_lora_config_fake.return_val = -EIO;
	ret = ls_radio_init(dev);

	zassert_equal(ret, -EIO);
}

/*
 * ls_radio_tx
 */

ZTEST(lora_star_radio, test_ls_radio_tx)
{
	const struct device *dev;
	uint8_t data[] = {0x33, 0x45, 0x56, 0x32};
	const uint8_t *sent_data;
	uint32_t sent_data_len;
	int ret;

	dev = ls_fake_radio_dev();
	ret = ls_radio_tx(dev, data, sizeof(data), 0, NULL);
	sent_data = ls_fake_radio_get_tx(&sent_data_len);

	zassert_equal(ret, 0);
	zassert_equal(sent_data_len, sizeof(data));
	zassert_mem_equal(sent_data, data, sizeof(data));
}

ZTEST(lora_star_radio, test_ls_radio_tx_configures_tx_mode)
{
	const struct device *dev;
	uint8_t data[] = {0x01};

	dev = ls_fake_radio_dev();
	ls_radio_tx(dev, data, sizeof(data), 0, NULL);

	zassert_true(fake_lora_config_fake.arg1_val->tx);
}

/* The modem settings of LoRa Star, the spreading factor as configured. */
ZTEST(lora_star_radio, test_ls_radio_modem_settings)
{
	const struct device *dev = ls_fake_radio_dev();
	uint8_t data[] = {0x01};
	const struct lora_modem_config *cfg;

	zassert_ok(ls_radio_tx(dev, data, sizeof(data), 0, NULL));
	cfg = fake_lora_config_fake.arg1_val;
	zassert_equal(cfg->datarate, CONFIG_LORA_STAR_MODEM_SF);
	zassert_equal(cfg->bandwidth, BW_125_KHZ);
	zassert_equal(cfg->coding_rate, LS_CODING_RATE == 8 ? CR_4_8 : CR_4_5);
	zassert_equal(cfg->preamble_len, LS_PREAMBLE_LEN);
}

ZTEST(lora_star_radio, test_ls_radio_role_frequencies)
{
	const struct device *dev = ls_fake_radio_dev();
	uint8_t data[] = {0x01};

	ls_radio_set_coordinator(true);
	zassert_ok(ls_radio_tx(dev, data, sizeof(data), 0, NULL));
	zassert_equal(ls_fake_radio_tx_frequency(), CONFIG_LORA_STAR_DOWNLINK_FREQUENCY);

	ls_radio_set_coordinator(false);
	zassert_ok(ls_radio_tx(dev, data, sizeof(data), 0, NULL));
	zassert_equal(ls_fake_radio_tx_frequency(), CONFIG_LORA_STAR_UPLINK_FREQUENCY);
}

ZTEST(lora_star_radio, test_ls_radio_tx_propagates_config_error)
{
	const struct device *dev;
	uint8_t data[] = {0x01};
	bool on_air = true;
	int ret;

	dev = ls_fake_radio_dev();
	fake_lora_config_fake.return_val = -EIO;
	ret = ls_radio_tx(dev, data, sizeof(data), 0, &on_air);

	zassert_equal(ret, -EIO);
	zassert_false(on_air, "nothing went on air");
}

ZTEST(lora_star_radio, test_ls_radio_tx_propagates_send_error)
{
	const struct device *dev;
	uint8_t data[] = {0x01};
	bool on_air = false;
	int ret;

	dev = ls_fake_radio_dev();
	fake_lora_send_fake.custom_fake = NULL;
	fake_lora_send_fake.return_val = -EIO;
	ret = ls_radio_tx(dev, data, sizeof(data), 0, &on_air);

	zassert_equal(ret, -EIO);
	zassert_true(on_air, "the radio may have sent it");
}

/*
 * ls_radio_rx_start / ls_radio_rx_stop
 */

static void rx_cb(const struct device *dev, uint8_t *data, uint16_t size, int16_t rssi, int8_t snr,
		  void *user_data)
{
	int *count = user_data;

	ARG_UNUSED(dev);
	ARG_UNUSED(data);
	ARG_UNUSED(size);
	ARG_UNUSED(rssi);
	ARG_UNUSED(snr);
	*count += 1;
}

ZTEST(lora_star_radio, test_ls_radio_rx_null_callback)
{
	const struct device *dev;
	int ret;

	dev = ls_fake_radio_dev();
	ret = ls_radio_rx_start(dev, 0, NULL, NULL);

	zassert_equal(ret, -EINVAL);
}

ZTEST(lora_star_radio, test_ls_radio_rx_start)
{
	const struct device *dev;
	int count = 0;
	int ret;

	dev = ls_fake_radio_dev();
	ret = ls_radio_rx_start(dev, 0, rx_cb, &count);

	zassert_equal(ret, 0);
	zassert_equal(fake_lora_recv_async_fake.call_count, 1);
	zassert_false(fake_lora_config_fake.arg1_val->tx);
}

ZTEST(lora_star_radio, test_ls_radio_rx_start_propagates_config_error)
{
	const struct device *dev;
	int count = 0;
	int ret;

	dev = ls_fake_radio_dev();
	fake_lora_config_fake.return_val = -EIO;
	ret = ls_radio_rx_start(dev, 0, rx_cb, &count);

	zassert_equal(ret, -EIO);
}

ZTEST(lora_star_radio, test_ls_radio_rx_callback_invoked)
{
	const struct device *dev;
	uint8_t data[] = {0x33, 0x45, 0x56, 0x32};
	int count = 0;

	dev = ls_fake_radio_dev();
	ls_radio_rx_start(dev, 0, rx_cb, &count);
	ls_fake_radio_set_rx(data, sizeof(data), -70, 5);
	ls_fake_radio_trigger_rx();

	zassert_equal(count, 1);
}

ZTEST(lora_star_radio, test_ls_radio_rx_stop)
{
	const struct device *dev;
	uint8_t data[] = {0x33, 0x45, 0x56, 0x32};
	int count = 0;

	dev = ls_fake_radio_dev();
	ls_radio_rx_start(dev, 0, rx_cb, &count);
	ls_radio_rx_stop(dev);
	ls_fake_radio_set_rx(data, sizeof(data), -70, 5);
	ls_fake_radio_trigger_rx();

	zassert_equal(count, 0);
}

/*
 * ls_radio_airtime_ms
 */

/* Computed from the modem settings: the driver is not asked. */
ZTEST(lora_star_radio, test_ls_radio_airtime_ms)
{
	const struct device *dev = ls_fake_radio_dev();

	fake_lora_airtime_fake.return_val = 42;
	zassert_equal(ls_radio_airtime_ms(dev, 128),
		      ls_airtime_ms(128, CONFIG_LORA_STAR_MODEM_SF, 125, LS_CODING_RATE,
				    LS_PREAMBLE_LEN));
	zassert_equal(fake_lora_airtime_fake.call_count, 0);
}

ZTEST_SUITE(lora_star_radio, NULL, NULL, radio_before, NULL, NULL);
