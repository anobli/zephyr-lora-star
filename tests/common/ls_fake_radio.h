/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file ls_fake_radio.h
 * @brief Test helpers on top of Zephyr's upstream FFF LoRa fake.
 *
 * The upstream fake (compatible "zephyr,fake-lora",
 * <zephyr/drivers/lora/lora_fake.h>) only provides bare FFF stubs, reset
 * automatically before every test by a ZTEST rule. This module adds what the
 * LoRa Star unit tests need on top of it:
 *  - capture of the last frame passed to lora_send(),
 *  - capture of the callback registered with lora_recv_async(), so a test can
 *    inject a received frame.
 *
 * The capture is done by installing custom_fake hooks, which the upstream
 * ZTEST rule removes before each test. Call ls_fake_radio_reset() from the
 * suite's before hook (suite hooks run after ZTEST rules) to install them.
 *
 * This file also provides DEFINE_FFF_GLOBALS for the test image.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/drivers/lora.h>
#include <zephyr/drivers/lora/lora_fake.h>

/**
 * @brief Get the fake LoRa device (first "zephyr,fake-lora" DT node).
 *
 * @return The device.
 */
const struct device *ls_fake_radio_dev(void);

/**
 * @brief Install the capture hooks and clear all captured / staged state.
 *
 * Drops the sent-frame capture and the staged RX frame.  Keeps the
 * lora_recv_async() callback: the stack tracks whether the radio receives,
 * and would not arm it again.  Does not reset the FFF call counters; the
 * upstream ZTEST rule does that before every test.
 */
void ls_fake_radio_reset(void);

/**
 * @brief Stage a frame to be delivered by ls_fake_radio_trigger_rx() or
 *        returned by the next lora_recv() call.
 *
 * @param data  The frame, copied.
 * @param len   Its length in bytes.
 * @param rssi  RSSI it is received with, in dBm.
 * @param snr   SNR it is received with, in dB.
 */
void ls_fake_radio_set_rx(const uint8_t *data, uint8_t len, int16_t rssi, int8_t snr);

/**
 * @brief Deliver the staged frame to the callback registered with
 *        lora_recv_async(). No-op if RX is not armed.
 */
void ls_fake_radio_trigger_rx(void);

/**
 * @brief Get a copy of the last buffer passed to lora_send().
 *
 * @param len_out Output: number of bytes in the returned buffer.
 * @return Pointer to the copy, or NULL if nothing was sent since the last
 *         ls_fake_radio_reset().
 */
const uint8_t *ls_fake_radio_get_tx(uint32_t *len_out);

/**
 * @brief Check whether the radio receives.
 *
 * @return true if a lora_recv_async() callback is set.
 */
bool ls_fake_radio_rx_armed(void);

/**
 * @brief Get the last configuration given to lora_config().
 *
 * @param tx  true for the last one for sending, false for receiving.
 * @return A copy; all zero if none since ls_fake_radio_reset().
 */
struct lora_modem_config ls_fake_radio_last_config(bool tx);

/**
 * @brief Get the frequency of the last frame sent.
 *
 * @return The frequency in Hz, 0 if none since ls_fake_radio_reset().
 */
uint32_t ls_fake_radio_tx_frequency(void);

/**
 * @brief Get the spreading factor of the last frame sent.
 *
 * @return The spreading factor, 0 if none since ls_fake_radio_reset().
 */
uint8_t ls_fake_radio_tx_datarate(void);

/**
 * @brief Make lora_send() wait, as the SX126x driver does, for a work item
 *        on the system work queue that ends the transmission (at most 2 s).
 *        Off after ls_fake_radio_reset().
 *
 * @param on  true to make it wait.
 */
void ls_fake_radio_dio1_on_sysworkq(bool on);

/**
 * @brief Wait until a send starts (with ls_fake_radio_dio1_on_sysworkq()).
 *
 * @param timeout  How long to wait.
 * @return 0, or -EAGAIN on timeout.
 */
int ls_fake_radio_wait_send(k_timeout_t timeout);

/**
 * @brief Get how long the last send waited for its system work queue item.
 *
 * @return The time in ms: about 2000 if the queue was blocked meanwhile.
 */
uint32_t ls_fake_radio_last_send_wait_ms(void);

/** A frame sent, as logged by the fake radio. */
struct ls_fake_tx_entry {
	uint8_t type;     /**< Its first byte (version and type) */
	uint32_t len;     /**< Its length in bytes */
	uint8_t data[32]; /**< Its first bytes */
	int64_t at_ms;    /**< Uptime it was sent at, in ms */
};

/**
 * @brief Get the frames sent since the last ls_fake_radio_reset().
 *
 * @param log  Set to the first of them.
 * @return How many there are; the first 64 are kept.
 */
size_t ls_fake_radio_tx_log(const struct ls_fake_tx_entry **log);
