/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file radio.h
 * @brief LoRa Star radio transport API.
 *
 * Thin wrapper around the Zephyr LoRa driver API, applying the LoRa Star
 * modem configuration (frequency, BW125, CR4/8 or 4/5) on every TX/RX
 * switch, at the spreading factor given: CONFIG_LORA_STAR_MODEM_SF, or
 * LS_PAIRING_SF for pairing.
 */

#ifndef LS_RADIO_H
#define LS_RADIO_H

#include <stdint.h>
#include <stddef.h>
#include <zephyr/device.h>
#include <zephyr/drivers/lora.h>

/** Coding rate of LoRa Star's own frames (Kconfig), as 4/x: 5 or 8. */
#if defined(CONFIG_LORA_STAR_CODING_RATE_4_5)
#define LS_CODING_RATE 5
#else
#define LS_CODING_RATE 8
#endif

/**
 * Coding rate assumed for a peer's frames when sizing a response window:
 * the slowest, so that a peer built with the other coding rate (LoRa
 * explicit-header frames carry it, and are decoded either way) still fits.
 */
#define LS_PEER_CODING_RATE 8

/** Preamble length, in symbols. */
#define LS_PREAMBLE_LEN 12

/**
 * @brief Spreading factor to use for a given @p sf argument.
 *
 * @param sf  7 to 12, or 0 for the network's.
 * @return @p sf, or CONFIG_LORA_STAR_MODEM_SF if it is 0.
 */
static inline uint8_t ls_radio_sf(uint8_t sf)
{
	return sf != 0 ? sf : CONFIG_LORA_STAR_MODEM_SF;
}

/**
 * @brief Initialise the radio for transmission.
 *
 * Applies the fixed LoRa Star modem configuration in TX mode.
 *
 * @param lora_dev  LoRa radio device.
 * @return 0 on success, negative errno on failure.
 */
int ls_radio_init(const struct device *lora_dev);

/**
 * @brief Transmit a buffer over the radio.
 *
 * Reconfigures the radio for TX, then blocks until the transmission
 * completes.
 *
 * @param lora_dev  LoRa radio device.
 * @param data      Buffer to transmit.
 * @param len       Number of bytes to transmit.
 * @param sf        Spreading factor (see ls_radio_sf()).
 * @param on_air    Set to true if the frame was handed to the radio (it
 *                  may have been sent, even on error); may be NULL.
 * @return 0 on success, negative errno on failure.
 */
int ls_radio_tx(const struct device *lora_dev, uint8_t *data, size_t len, uint8_t sf, bool *on_air);

/**
 * @brief Frequency a device transmits on.
 *
 * @param coordinator  True for a coordinator, false for a node.
 * @return The frequency, in Hz.
 */
uint32_t ls_radio_tx_frequency(bool coordinator);

/**
 * @brief Start asynchronous reception.
 *
 * Reconfigures the radio for RX, then arms asynchronous reception; @p rx_cb
 * is invoked by the Zephyr LoRa driver for every received frame.
 *
 * @param lora_dev   LoRa radio device.
 * @param sf         Spreading factor (see ls_radio_sf()).
 * @param rx_cb      Callback invoked on frame reception.
 * @param user_data  Opaque pointer forwarded to @p rx_cb.
 * @return 0 on success, -EINVAL if @p rx_cb is NULL, negative errno on
 *         other failures.
 */
int ls_radio_rx_start(const struct device *lora_dev, uint8_t sf, lora_recv_cb rx_cb,
		      void *user_data);

/**
 * @brief Stop asynchronous reception.
 *
 * Safe to call when RX is not running.
 *
 * @param lora_dev  LoRa radio device.
 * @return 0 on success, negative errno on failure.
 */
int ls_radio_rx_stop(const struct device *lora_dev);

/**
 * @brief Select the frequencies of a role, for the next TX and RX start.
 *
 * A node sends on CONFIG_LORA_STAR_UPLINK_FREQUENCY and receives on
 * CONFIG_LORA_STAR_DOWNLINK_FREQUENCY; a coordinator the other way round.
 * Before the first call, the frequencies are those of a node.
 *
 * @param coordinator  True for a coordinator, false for a node.
 */
void ls_radio_set_coordinator(bool coordinator);

/**
 * @brief Time on air of a frame this device sends.
 *
 * Computed from the modem configuration (CONFIG_LORA_STAR_MODEM_SF,
 * BW125, the configured coding rate, preamble LS_PREAMBLE_LEN).
 *
 * @param lora_dev  LoRa radio device (unused).
 * @param frame_len Total frame length in bytes as passed to the radio.
 * @return Time on air in milliseconds, rounded up.
 */
uint32_t ls_radio_airtime_ms(const struct device *lora_dev, size_t frame_len);

/**
 * @brief Longest time on air of a frame a peer sends.
 *
 * As ls_radio_airtime_ms(), at the slowest coding rate, 4/8: the peer may be
 * built with another one than this device.
 *
 * @param frame_len Total frame length in bytes.
 * @return Time on air in milliseconds, rounded up.
 */
uint32_t ls_radio_peer_airtime_ms(size_t frame_len);

/**
 * @brief ls_radio_airtime_ms() at a given spreading factor.
 *
 * @param sf        Spreading factor (see ls_radio_sf()).
 * @param frame_len Total frame length in bytes.
 * @return Time on air in milliseconds, rounded up.
 */
uint32_t ls_radio_airtime_sf_ms(uint8_t sf, size_t frame_len);

/**
 * @brief ls_radio_peer_airtime_ms() at a given spreading factor.
 *
 * @param sf        Spreading factor (see ls_radio_sf()).
 * @param frame_len Total frame length in bytes.
 * @return Time on air in milliseconds, rounded up.
 */
uint32_t ls_radio_peer_airtime_sf_ms(uint8_t sf, size_t frame_len);

#endif /* LS_RADIO_H */
