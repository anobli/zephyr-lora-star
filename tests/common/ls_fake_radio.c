/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include "ls_fake_radio.h"

#include <string.h>
#include <zephyr/devicetree.h>
#include <zephyr/fff.h>
#include <zephyr/sys/util.h>

DEFINE_FFF_GLOBALS;

#define FAKE_LORA_NODE DT_COMPAT_GET_ANY_STATUS_OKAY(zephyr_fake_lora)

BUILD_ASSERT(DT_NODE_EXISTS(FAKE_LORA_NODE),
	     "ls_fake_radio requires an enabled \"zephyr,fake-lora\" DT node");

#define BUF_SIZE 255

static struct {
	uint8_t data[BUF_SIZE];
	uint8_t len;
	int16_t rssi;
	int8_t snr;
} staged_rx;

static struct {
	uint8_t data[BUF_SIZE];
	uint32_t len;
	bool valid;
} captured_tx;

static struct {
	lora_recv_cb cb;
	void *user_data;
} armed_rx;

static struct lora_modem_config last_cfg[2]; /* [tx] */
static uint32_t tx_frequency;
static uint8_t tx_datarate;

/* Every frame sent since the last reset: type byte and uptime. */
#define TX_LOG_SIZE 64
static struct ls_fake_tx_entry tx_log[TX_LOG_SIZE];
static atomic_t tx_log_len;

/*
 * As the SX126x driver: the end of a transmission is handled by a work item
 * on the system work queue, which lora_send() waits for (bounded here).
 */
#define DIO1_WAIT_MAX_MS 2000
static bool dio1_sysworkq;
static uint32_t last_send_wait_ms;
static K_SEM_DEFINE(send_entered, 0, 1);
static K_SEM_DEFINE(dio1_done, 0, 1);

static void dio1_fn(struct k_work *work)
{
	ARG_UNUSED(work);
	k_sem_give(&dio1_done);
}

static K_WORK_DEFINE(dio1_work, dio1_fn);

/* Records the configuration; returns what a test set as return_val. */
static int config_capture(const struct device *dev, const struct lora_modem_config *config)
{
	ARG_UNUSED(dev);
	if (config != NULL) {
		last_cfg[config->tx ? 1 : 0] = *config;
	}
	return fake_lora_config_fake.return_val;
}

static int send_capture(const struct device *dev, uint8_t *data, uint32_t len)
{
	uint32_t n = MIN(len, BUF_SIZE);

	ARG_UNUSED(dev);
	tx_frequency = last_cfg[1].frequency;
	tx_datarate = last_cfg[1].datarate;
	memcpy(captured_tx.data, data, n);
	captured_tx.len = n;
	captured_tx.valid = true;

	{
		atomic_val_t i = atomic_inc(&tx_log_len);

		if (i < TX_LOG_SIZE) {
			tx_log[i].type = n > 0 ? data[0] : 0;
			tx_log[i].len = n;
			memcpy(tx_log[i].data, data, MIN(n, sizeof(tx_log[i].data)));
			tx_log[i].at_ms = k_uptime_get();
		} else {
			atomic_set(&tx_log_len, TX_LOG_SIZE);
		}
	}

	if (dio1_sysworkq) {
		int64_t start = k_uptime_get();

		k_sem_reset(&dio1_done);
		k_sem_give(&send_entered);
		k_work_submit(&dio1_work);
		(void)k_sem_take(&dio1_done, K_MSEC(DIO1_WAIT_MAX_MS));
		last_send_wait_ms = (uint32_t)(k_uptime_get() - start);
	}
	return 0;
}

void ls_fake_radio_dio1_on_sysworkq(bool on)
{
	if (on) {
		k_sem_reset(&send_entered);
		last_send_wait_ms = 0;
	}
	dio1_sysworkq = on;
}

int ls_fake_radio_wait_send(k_timeout_t timeout)
{
	return k_sem_take(&send_entered, timeout);
}

size_t ls_fake_radio_tx_log(const struct ls_fake_tx_entry **log)
{
	*log = tx_log;
	return MIN((size_t)atomic_get(&tx_log_len), TX_LOG_SIZE);
}

uint32_t ls_fake_radio_last_send_wait_ms(void)
{
	return last_send_wait_ms;
}

static int recv_async_capture(const struct device *dev, lora_recv_cb cb, void *user_data)
{
	ARG_UNUSED(dev);
	armed_rx.cb = cb;
	armed_rx.user_data = user_data;
	return 0;
}

static int recv_staged(const struct device *dev, uint8_t *data, uint8_t size, k_timeout_t timeout,
		       int16_t *rssi, int8_t *snr)
{
	uint8_t n = MIN(staged_rx.len, size);

	ARG_UNUSED(dev);
	ARG_UNUSED(timeout);
	memcpy(data, staged_rx.data, n);
	if (rssi) {
		*rssi = staged_rx.rssi;
	}
	if (snr) {
		*snr = staged_rx.snr;
	}
	return n;
}

const struct device *ls_fake_radio_dev(void)
{
	return DEVICE_DT_GET(FAKE_LORA_NODE);
}

void ls_fake_radio_reset(void)
{
	memset(&staged_rx, 0, sizeof(staged_rx));
	memset(&captured_tx, 0, sizeof(captured_tx));
	/*
	 * armed_rx is kept: the stack knows whether it receives, and does not
	 * arm the radio again when it believes it already does.
	 */

	memset(last_cfg, 0, sizeof(last_cfg));
	tx_frequency = 0;
	tx_datarate = 0;
	/* A test that stopped early does not slow the next ones down. */
	dio1_sysworkq = false;
	atomic_clear(&tx_log_len);

	fake_lora_config_fake.custom_fake = config_capture;
	fake_lora_send_fake.custom_fake = send_capture;
	fake_lora_recv_async_fake.custom_fake = recv_async_capture;
}

struct lora_modem_config ls_fake_radio_last_config(bool tx)
{
	return last_cfg[tx ? 1 : 0];
}

uint32_t ls_fake_radio_tx_frequency(void)
{
	return tx_frequency;
}

uint8_t ls_fake_radio_tx_datarate(void)
{
	return tx_datarate;
}

void ls_fake_radio_set_rx(const uint8_t *data, uint8_t len, int16_t rssi, int8_t snr)
{
	uint8_t n = MIN(len, BUF_SIZE);

	memcpy(staged_rx.data, data, n);
	staged_rx.len = n;
	staged_rx.rssi = rssi;
	staged_rx.snr = snr;

	fake_lora_recv_fake.custom_fake = recv_staged;
}

void ls_fake_radio_trigger_rx(void)
{
	if (!armed_rx.cb) {
		return;
	}

	armed_rx.cb(ls_fake_radio_dev(), staged_rx.data, staged_rx.len, staged_rx.rssi,
		    staged_rx.snr, armed_rx.user_data);
}

const uint8_t *ls_fake_radio_get_tx(uint32_t *len_out)
{
	if (len_out) {
		*len_out = captured_tx.valid ? captured_tx.len : 0;
	}
	return captured_tx.valid ? captured_tx.data : NULL;
}

bool ls_fake_radio_rx_armed(void)
{
	return armed_rx.cb != NULL;
}
