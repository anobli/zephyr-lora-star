/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief State kept across reboots, internal API: the duty-cycle record.
 */

#ifndef LS_NVM_INTERNAL_H
#define LS_NVM_INTERNAL_H

#include <lora_star/nvm.h>

/** Slots of a duty-cycle record: together they hold the last hour. */
#define LS_NVM_DC_SLOTS    12U
/** Minutes in a slot. */
#define LS_NVM_DC_SLOT_MIN 5U

/** Unit of the airtime in a slot, in ms. */
#define LS_NVM_DC_UNIT_MS 100U

/** RTC time that means "not known". */
#define LS_NVM_TIME_NONE 0U

/** Bands kept: both if the device can take both roles, else the one it sends on. */
#if defined(CONFIG_LORA_STAR_NODE) && defined(CONFIG_LORA_STAR_COORDINATOR)
#define LS_NVM_DC_BANDS 2U
#else
#define LS_NVM_DC_BANDS 1U
#endif

/** @brief Airtime of the last hour on a band, in a duty-cycle record. */
struct ls_nvm_dc_band {
	/** The band (@ref ls_dc_band), UINT8_MAX if this entry is unused. */
	uint8_t band;
	/** 0. */
	uint8_t reserved;
	/**
	 * Airtime of each 5 minutes, in units of @ref LS_NVM_DC_UNIT_MS,
	 * rounded up; the latest 5 minutes first.
	 */
	uint16_t slot[LS_NVM_DC_SLOTS];
};

/** @brief Duty-cycle record, as stored (group @ref LS_NVM_GROUP_DC). */
struct ls_nvm_dc_rec {
	/** Version of this layout: 1. */
	uint8_t version;
	/** @ref LS_NVM_GROUP_DC. */
	uint8_t group;
	/** Length of the record, in bytes. */
	uint8_t len;
	/** Number of entries in @c b: @ref LS_NVM_DC_BANDS. */
	uint8_t bands;
	/**
	 * RTC time it was saved at, in seconds since 1970, or
	 * @ref LS_NVM_TIME_NONE.
	 */
	uint32_t time_s;
	/** The bands. */
	struct ls_nvm_dc_band b[LS_NVM_DC_BANDS];
	/** CRC-32 (IEEE) of the bytes before, padding (zero) included. */
	uint32_t crc;
};

/**
 * @brief Restore the airtime spent before the reboot.
 *
 * It starts from nothing if there is no valid record.  On flash, also counts
 * the airtime that may have gone unsaved
 * (@c CONFIG_LORA_STAR_NVM_FLASH_GUARD_PERCENT of the limit) as spent, and
 * stores it.  Called by ls_init(), once the role is known; tests also call it
 * in the LoRa Star thread, to act as a reboot.
 *
 * @param ctx  LoRa Star context.
 */
void ls_nvm_boot(struct ls_ctx *ctx);

/**
 * @brief A frame is about to be sent: store the record with it, if needed.
 *
 * Always on a RAM-like backend.  On flash, when the frame takes the airtime
 * unsaved up to the guard.  Call from the LoRa Star thread.
 *
 * @param ctx     LoRa Star context.
 * @param band    Band it is sent on.
 * @param air_ms  Its time on air, in ms.
 * @param now     The duty-cycle clock now (ls_dc_now()), in ms.
 */
void ls_nvm_dc_pre_tx(struct ls_ctx *ctx, enum ls_dc_band band, uint32_t air_ms, int64_t now);

/**
 * @brief The send ended: store the record if ls_nvm_dc_pre_tx() did not, or if
 *        the frame was not sent after all.
 *
 * On flash, the record may be stored later.  Call from the LoRa Star thread,
 * once the frame is counted.
 *
 * @param ctx     LoRa Star context.
 * @param band    Band it was sent on.
 * @param air_ms  Its time on air, in ms.
 * @param on_air  true if it was handed to the radio, and so counted.
 */
void ls_nvm_dc_tx_done(struct ls_ctx *ctx, enum ls_dc_band band, uint32_t air_ms, bool on_air);

/** @brief Erase every record.  Call from the LoRa Star thread. */
void ls_nvm_erase_all(void);

/** @brief ls_nvm_erase_all() from any thread (ls_factory_reset()). */
void ls_nvm_erase_all_sync(void);

/**
 * @brief Number of times a record was stored since boot, for tests.
 *
 * @param group  Group of the record.
 * @return The number.
 */
uint32_t ls_nvm_store_count(enum ls_nvm_group group);

/**
 * @brief Build a record from the airtime of the last hour.
 *
 * @param dc      Duty-cycle state.
 * @param bands   Bands to keep.
 * @param n       Number of @p bands, up to @ref LS_NVM_DC_BANDS.
 * @param now     The duty-cycle clock now, in ms.
 * @param time_s  RTC time now, in seconds since 1970, or
 *                @ref LS_NVM_TIME_NONE.
 * @param rec     Receives the record.
 */
void ls_nvm_dc_encode(const struct ls_dc *dc, const enum ls_dc_band *bands, size_t n, int64_t now,
		      uint32_t time_s, struct ls_nvm_dc_rec *rec);

/**
 * @brief Restore the airtime a record holds.
 *
 * It is made older by the time spent off, when both RTC times are known; else
 * it is restored as if the device had not been off.
 *
 * @param rec    The record.
 * @param now    The duty-cycle clock now, in ms.
 * @param now_s  RTC time now, in seconds since 1970, or
 *               @ref LS_NVM_TIME_NONE.
 * @param dc     Duty-cycle state the airtime is added to.
 * @return true if restored, false if the record is not valid (@p dc is then
 *         unchanged).
 */
bool ls_nvm_dc_decode(const struct ls_nvm_dc_rec *rec, int64_t now, uint32_t now_s,
		      struct ls_dc *dc);

#endif /* LS_NVM_INTERNAL_H */
