/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef LORA_STAR_DUTY_CYCLE_H_
#define LORA_STAR_DUTY_CYCLE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/**
 * @file
 * @brief Duty-cycle accounting (EU868).
 *
 * The airtime a device spends on each band over the last hour, minute
 * by minute; kept across reboots with @c CONFIG_LORA_STAR_NVM
 * (see lora_star/nvm.h).
 */

/** Minutes in the accounting window. */
#define LS_DC_MINUTES 60U

/** EU868 sub-bands the stack transmits on. */
enum ls_dc_band {
	/** 868.0-868.6 MHz, 1 %: nodes' uplinks (and any frequency off band). */
	LS_DC_BAND_G1,
	/** 869.4-869.65 MHz, 10 %: the coordinator's downlinks. */
	LS_DC_BAND_G3,
	/** Number of bands. */
	LS_DC_BAND_COUNT,
};

/** @cond INTERNAL */
/** Minutes kept: the current one and the 60 before it. */
#define LS_DC_BOXES (LS_DC_MINUTES + 1U)

/**
 * @brief Airtime spent over the last hour, minute by minute.
 *
 * ms[] has one box per minute.  Minute m (duty-cycle clock / 60 s) uses box
 * m % LS_DC_BOXES, so each box is used again 61 minutes later.
 */
struct ls_dc_band_state {
	/** Latest minute counted: duty-cycle clock / 60 s. */
	uint32_t last;
	/** Time spent transmitting in each minute, in ms: 60000 at most. */
	uint16_t ms[LS_DC_BOXES];
};

/** @brief Duty-cycle state of a device. */
struct ls_dc {
	/** Airtime spent on each band. */
	struct ls_dc_band_state band[LS_DC_BAND_COUNT];
	/**
	 * Airtime of the coordinator's notices (SESSION_UNKNOWN, HELLO),
	 * which have a limit of their own.  Counted in band[] too.
	 */
	struct ls_dc_band_state notice;
};
/** @endcond */

/* Protocol context, see lora_star/lora_star.h. */
struct ls_ctx;

/** Duty-cycle level of the band this device transmits on. */
enum ls_dc_level {
	/** Room to send. */
	LS_DC_OK,
	/**
	 * @c CONFIG_LORA_STAR_DC_LOW_PERCENT of the limit used, or more; back
	 * to OK below @c CONFIG_LORA_STAR_DC_OK_PERCENT.
	 */
	LS_DC_LOW,
	/** Not even a 1-byte frame without ACK fits: nothing can be sent. */
	LS_DC_FULL,
	/** @cond INTERNAL */
	/** Number of levels. */
	LS_DC_LEVEL_COUNT,
	/** @endcond */
};

/** Duty-cycle state, see ls_dc_get(). */
struct ls_dc_info {
	/** Airtime spent in the last hour, in ms. */
	uint32_t used_ms;
	/** Airtime allowed per hour, in ms (36000 at 1 %, 360000 at 10 %). */
	uint32_t limit_ms;
	/**
	 * Level: a hint, the same the watchers are told (see ls_dc_watch());
	 * whether a given frame fits, ls_dc_wait_ms() tells.
	 */
	enum ls_dc_level level;
};

/**
 * @brief Duty-cycle level callback.
 *
 * Runs in the LoRa Star thread: it must not block, and the synchronous
 * sends fail there with -EDEADLK (use the asynchronous ones).
 *
 * @param ctx        LoRa Star context.
 * @param info       The state that made the level change.
 * @param user_data  As given to ls_dc_watch().
 */
typedef void (*ls_dc_watch_cb)(struct ls_ctx *ctx, const struct ls_dc_info *info, void *user_data);

/** A registered duty-cycle level callback (see ls_dc_watch()). */
struct ls_dc_watcher;

/**
 * @brief Read the duty-cycle state of the band this device transmits on.
 *
 * Call from any thread but an ISR; may be called from the LoRa Star thread.
 *
 * @param ctx   LoRa Star context.
 * @param info  Filled with the state.
 * @return 0, -EINVAL if @p info is NULL, -ENODEV if ls_init() was not
 *         called, -EWOULDBLOCK from an ISR, -EDEADLK from the system work
 *         queue.
 */
int ls_dc_get(struct ls_ctx *ctx, struct ls_dc_info *info);

/**
 * @brief Least time until a DATA frame fits in the duty cycle.
 *
 * The rule the stack applies when it sends one (with
 * @c CONFIG_LORA_STAR_DUTY_CYCLE): on a node, the frame and one ACK the
 * node may owe the coordinator must fit; on the coordinator, the frame
 * must leave @c CONFIG_LORA_STAR_DC_COORD_RESERVE_PERCENT of the limit
 * free (for its ACKs and replies).  Each retry of a frame asking for an
 * ACK is checked the same way when it is due: a retry that does not fit
 * ends the send with -EAGAIN.
 *
 * Only the duty cycle: the radio may still be busy then.
 *
 * @param ctx  LoRa Star context.
 * @param len  Application payload length, in bytes.
 * @return The wait in ms, 0 if it fits now; UINT32_MAX if it never fits
 *         (larger than the hourly limit, or @p len above
 *         @ref LS_MAX_PAYLOAD_SIZE), or on error (no context, ISR, system
 *         work queue).
 */
uint32_t ls_dc_wait_ms(struct ls_ctx *ctx, size_t len);

/**
 * @brief Be told when the duty-cycle level changes.
 *
 * @p cb is called each time the level changes: when frames are sent, and
 * as time passes (the airtime of each minute is forgotten an hour later).
 * Several callbacks may be registered.  Any thread, not an ISR.
 *
 * @param ctx        LoRa Star context.
 * @param cb         Called at each change of level.
 * @param user_data  Forwarded to @p cb.
 * @return The registration, for ls_dc_unwatch(); NULL if @p cb is NULL or
 *         @c CONFIG_LORA_STAR_MAX_DC_WATCHERS are registered already.
 */
struct ls_dc_watcher *ls_dc_watch(struct ls_ctx *ctx, ls_dc_watch_cb cb, void *user_data);

/**
 * @brief Stop calling a callback registered with ls_dc_watch().
 *
 * Once it returns, the callback is not running and is not called again
 * (it may unregister itself).  Any thread, not an ISR; it waits for a
 * callback running, so never from a thread a callback waits for.
 *
 * @param ctx      LoRa Star context.
 * @param watcher  What ls_dc_watch() returned; NULL does nothing.
 */
void ls_dc_unwatch(struct ls_ctx *ctx, struct ls_dc_watcher *watcher);

#endif /* LORA_STAR_DUTY_CYCLE_H_ */
