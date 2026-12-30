/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file airtime.h
 * @brief LoRa time on air, computed from the modem settings.
 *
 * The stack sizes its response windows (and its duty-cycle budget) with this:
 * it gives the airtime at any setting, while lora_airtime() gives it at the
 * last one the radio was configured with. Explicit header and CRC on, as LoRa Star always sends;
 * low data rate optimisation on at SF11/SF12 with 125 kHz, as the SX126x
 * driver sets it.
 */

#ifndef LS_AIRTIME_H
#define LS_AIRTIME_H

#include <stddef.h>
#include <stdint.h>

/**
 * @brief Time on air of a LoRa frame, rounded up to the millisecond.
 *
 * @param len       Frame length in bytes (the PHY payload).
 * @param sf        Spreading factor, 6..12.
 * @param bw_khz    Bandwidth in kHz: 125, 250 or 500.
 * @param cr        Coding rate 4/cr: 5..8.
 * @param preamble  Preamble length in symbols.
 * @return Time on air in ms, or 0 for an invalid setting.
 */
uint32_t ls_airtime_ms(size_t len, unsigned int sf, unsigned int bw_khz, unsigned int cr,
		       unsigned int preamble);

#endif /* LS_AIRTIME_H */
