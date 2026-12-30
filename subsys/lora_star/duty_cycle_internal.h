/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Duty-cycle accounting, internal API.
 */

#ifndef LS_DUTY_CYCLE_INTERNAL_H
#define LS_DUTY_CYCLE_INTERNAL_H

#include <lora_star/duty_cycle.h>
#include <lora_star/frame.h>

/**
 * @brief Forget the airtime spent, the one kept across reboots too.  For
 *        tests only: the legal limit is no longer kept.
 *
 * @param ctx  LoRa Star context.
 * @return 0, -ENODEV if ls_init() was not called, -EWOULDBLOCK from an ISR,
 *         -EDEADLK from the system work queue.
 */
int ls_dc_reset(struct ls_ctx *ctx);

/**
 * @brief Base of the duty-cycle clock, in ms: it starts at 2 hours at boot.
 *
 * So the airtime restored at boot (see lora_star/nvm.h), spent before it,
 * falls in positive minutes.
 */
#define LS_DC_CLOCK_BASE_MS (2LL * 60 * 60 * 1000)

/**
 * @brief The duty-cycle clock: the uptime plus @ref LS_DC_CLOCK_BASE_MS.
 *
 * The stack passes it as @c now_ms to the functions below.
 *
 * @return The duty-cycle clock now, in ms.
 */
int64_t ls_dc_now(void);

/**
 * @brief Band a frequency belongs to.
 *
 * @param frequency_hz  Frequency, in Hz.
 * @return The band; @ref LS_DC_BAND_G1, the strictest, for a frequency in
 *         none of them (see ls_dc_in_band()).
 */
enum ls_dc_band ls_dc_band_of(uint32_t frequency_hz);

/**
 * @brief Is a frequency in one of the bands of @ref ls_dc_band?
 *
 * @param frequency_hz  Frequency, in Hz.
 * @return true in 868.0-868.6 MHz or 869.4-869.65 MHz.
 */
bool ls_dc_in_band(uint32_t frequency_hz);

/**
 * @brief Airtime allowed per hour on a band.
 *
 * @param band  The band.
 * @return The limit, in ms: 36000 (1 %) or 360000 (10 %).
 */
uint32_t ls_dc_limit_ms(enum ls_dc_band band);

/**
 * @brief Count the airtime of a frame.
 *
 * A frame that goes on past the end of the minute is split: the rest is
 * counted in the next minute.
 *
 * @param b           Airtime state to count it in.
 * @param airtime_ms  Time on air of the frame, in ms.
 * @param now_ms      When the frame started (duty-cycle clock, in ms).
 */
void ls_dc_state_record(struct ls_dc_band_state *b, uint32_t airtime_ms, int64_t now_ms);

/**
 * @brief Count airtime spent earlier, as restored after a reboot.
 *
 * Fills the minute given up to 60 s, then the one before it, and so on.
 * What would be more than an hour old is dropped.
 *
 * @param b           Airtime state to count it in.
 * @param airtime_ms  Airtime, in ms.
 * @param age         Latest minute it was spent in: 1 for the one before
 *                    the current one, up to LS_DC_MINUTES.
 * @param now_ms      The duty-cycle clock now, in ms.
 */
void ls_dc_state_restore(struct ls_dc_band_state *b, uint32_t airtime_ms, uint32_t age,
			 int64_t now_ms);

/**
 * @brief Airtime of one minute of the last hour.
 *
 * @param b       Airtime state.
 * @param age     Which minute: 0 for the current one, up to LS_DC_MINUTES
 *                for the oldest.
 * @param now_ms  The duty-cycle clock now, in ms.
 * @return The time spent transmitting in that minute, in ms.
 */
uint32_t ls_dc_state_minute_ms(const struct ls_dc_band_state *b, uint32_t age, int64_t now_ms);

/**
 * @brief Airtime spent in the last hour.
 *
 * @param b       Airtime state.
 * @param now_ms  The duty-cycle clock now, in ms.
 * @return The airtime, in ms.
 */
uint32_t ls_dc_state_used_ms(const struct ls_dc_band_state *b, int64_t now_ms);

/**
 * @brief Least wait until a frame fits in a limit.
 *
 * @param b         Airtime state.
 * @param limit_ms  Airtime allowed per hour, in ms.
 * @param need_ms   Time on air of the frame, in ms.
 * @param now_ms    The duty-cycle clock now, in ms.
 * @return The wait in ms, 0 if the frame fits now, UINT32_MAX if it never
 *         does (@p need_ms above @p limit_ms).
 */
uint32_t ls_dc_state_fit_ms(const struct ls_dc_band_state *b, uint32_t limit_ms, uint32_t need_ms,
			    int64_t now_ms);

/**
 * @brief ls_dc_state_record() on a band.
 *
 * @param dc          Duty-cycle state.
 * @param band        Band the frame is sent on.
 * @param airtime_ms  Time on air of the frame, in ms.
 * @param now_ms      When the frame started (duty-cycle clock, in ms).
 */
void ls_dc_record(struct ls_dc *dc, enum ls_dc_band band, uint32_t airtime_ms, int64_t now_ms);

/**
 * @brief ls_dc_state_used_ms() on a band.
 *
 * @param dc      Duty-cycle state.
 * @param band    The band.
 * @param now_ms  The duty-cycle clock now, in ms.
 * @return The airtime spent on the band in the last hour, in ms.
 */
uint32_t ls_dc_used_ms(const struct ls_dc *dc, enum ls_dc_band band, int64_t now_ms);

/**
 * @brief ls_dc_state_fit_ms() on a band, against its legal limit.
 *
 * @param dc       Duty-cycle state.
 * @param band     Band the frame is to be sent on.
 * @param need_ms  Time on air of the frame, in ms.
 * @param now_ms   The duty-cycle clock now, in ms.
 * @return The wait in ms, 0 if the frame fits now, UINT32_MAX if it never
 *         does.
 */
uint32_t ls_dc_fit_ms(const struct ls_dc *dc, enum ls_dc_band band, uint32_t need_ms,
		      int64_t now_ms);

/**
 * @brief Start with no airtime spent, no watcher and the level OK.
 *
 * Called by @ref ls_init(). Logs a warning if a frequency of the network is
 * in none of the bands of @ref ls_dc_band.
 *
 * @param ctx  LoRa Star context.
 */
void ls_dc_init(struct ls_ctx *ctx);

/**
 * @brief Least wait until this device may send a frame.
 *
 * Replies (ACKs, accepts) may use all of the limit. The other frames leave
 * room for them, and the coordinator's notices also have a limit of their own.
 *
 * @param ctx        LoRa Star context.
 * @param type       Type of the frame.
 * @param sf         SF it is sent at; 0 for CONFIG_LORA_STAR_MODEM_SF.
 * @param frame_len  Length of the whole frame, in bytes.
 * @return The wait in ms, 0 if the frame fits now, UINT32_MAX if it never
 *         does.
 */
uint32_t ls_dc_frame_wait_ms(struct ls_ctx *ctx, enum ls_frame_type type, uint8_t sf,
			     size_t frame_len);

/**
 * @brief May this device send a frame now?
 *
 * A frame refused is counted in @ref ls_stats::tx_dc_refused.
 *
 * @param ctx        LoRa Star context.
 * @param type       Type of the frame.
 * @param sf         SF it is sent at; 0 for CONFIG_LORA_STAR_MODEM_SF.
 * @param frame_len  Length of the whole frame, in bytes.
 * @return true if it fits, or without @c CONFIG_LORA_STAR_DUTY_CYCLE.
 */
bool ls_dc_fits(struct ls_ctx *ctx, enum ls_frame_type type, uint8_t sf, size_t frame_len);

/**
 * @brief Compute the level, and tell the watchers if it changed.
 *
 * Called in the LoRa Star thread after each event, and every minute until
 * the level is OK again.
 *
 * @param ctx  LoRa Star context.
 * @param out  Set to the duty-cycle state. May be NULL.
 */
void ls_dc_level_update(struct ls_ctx *ctx, struct ls_dc_info *out);

#endif /* LS_DUTY_CYCLE_INTERNAL_H */
