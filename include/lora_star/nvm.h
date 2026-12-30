/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef LORA_STAR_NVM_H_
#define LORA_STAR_NVM_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <lora_star/duty_cycle.h>

/**
 * @file
 * @brief State kept across reboots (NVM).
 *
 * State that must survive a reboot is split into groups, each stored as
 * one record with its own CRC.  The stack builds the records and tells
 * when to store them; a backend keeps them: battery-backed RAM (BBRAM),
 * retained RAM (retention), flash (Settings), or one the application
 * gives (@c CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM).
 *
 * The duty cycle (group @ref LS_NVM_GROUP_DC) is its first group: the
 * airtime of the last hour is kept, and restored as if no time went by
 * while the device was off: never more is sent than allowed, and at worst
 * the airtime is back an hour after the boot.  With an RTC (optional: DT
 * chosen @c lora-star,rtc, else alias @c rtc) whose time is set, the time
 * spent off counts.  Without it, the record is stored again as it ages.
 *
 * A RAM-like backend stores the record before
 * each frame goes out.  On flash, the record is stored every
 * @c CONFIG_LORA_STAR_NVM_FLASH_SAVE_MIN minutes if it changed, and as
 * soon as @c CONFIG_LORA_STAR_NVM_FLASH_GUARD_PERCENT of the limit went
 * unsaved; each boot then counts that much airtime as spent (a reboot
 * loses less), and stores it.
 *
 * The airtime starts from nothing if the record is missing (the backend
 * lost its power, say) or damaged (warning logged).
 */

/** Groups of state kept across reboots. */
enum ls_nvm_group {
	/** Duty cycle: the airtime of the last hour, on the band sent on. */
	LS_NVM_GROUP_DC,
	/** @cond INTERNAL */
	/** Number of groups. */
	LS_NVM_GROUP_COUNT,
	/** @endcond */
};

/**
 * @brief A storage for the records (@c CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM).
 *
 * Records are opaque bytes, with their own CRC: the backend keeps them as
 * given, one per group.  Called from the LoRa Star thread, and from
 * ls_init() and ls_factory_reset().
 */
struct ls_nvm_backend {
	/**
	 * @brief Read a record.
	 *
	 * @param group      Group to read the record of.
	 * @param buf        Receives the record.
	 * @param len        Length of the record, in bytes.
	 * @param user_data  @c user_data of this backend.
	 * @return 0, -ENOENT if there is none, another negative errno on error.
	 */
	int (*load)(enum ls_nvm_group group, void *buf, size_t len, void *user_data);
	/**
	 * @brief Store a record, in place of the previous one.
	 *
	 * @param group      Group the record is of.
	 * @param buf        The record.
	 * @param len        Its length, in bytes: the same at each call.
	 * @param user_data  @c user_data of this backend.
	 * @return 0 or a negative errno.
	 */
	int (*store)(enum ls_nvm_group group, const void *buf, size_t len, void *user_data);
	/**
	 * @brief Erase a record.
	 *
	 * @param group      Group to erase the record of.
	 * @param user_data  @c user_data of this backend.
	 * @return 0, also if there was none, or a negative errno.
	 */
	int (*erase)(enum ls_nvm_group group, void *user_data);
	/**
	 * Writes cost nothing (RAM): the record is stored on every change.
	 * Else (flash) as for the Settings backend: see the file comment.
	 */
	bool ram_like;
	/** Passed to the functions. */
	void *user_data;
};

/**
 * @brief Give the storage for the records.
 *
 * With @c CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM, before ls_init(); the
 * backend must stay valid.  Without one, nothing is kept.
 *
 * @param backend  The storage: its three functions must be set.
 * @return 0, -EINVAL if @p backend or one of its functions is NULL,
 *         -EBUSY after ls_init(), -ENOTSUP without
 *         @c CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM.
 */
int ls_nvm_set_backend(const struct ls_nvm_backend *backend);

/* Protocol context, see lora_star/lora_star.h. */
struct ls_ctx;

/**
 * @brief Store now the records that changed since last stored.
 *
 * For a backend on flash, before a reboot the application plans: the
 * airtime since the last store would be lost, though the next boot counts
 * a guard for it.  Nothing to do for a RAM-like backend.  Any thread but
 * an ISR or the system work queue: not from a fatal error handler.
 *
 * @param ctx  LoRa Star context.
 * @return 0 (also if nothing is kept: no backend), the
 *         backend's error, -ENODEV if ls_init() was not called,
 *         -EWOULDBLOCK from an ISR, -EDEADLK from the system work queue.
 */
int ls_nvm_flush(struct ls_ctx *ctx);

#endif /* LORA_STAR_NVM_H_ */
