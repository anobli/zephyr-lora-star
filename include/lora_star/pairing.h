/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Pairing API: give a node the network key, at close range.
 */

#ifndef LORA_STAR_PAIRING_H
#define LORA_STAR_PAIRING_H

#include <stdint.h>
#include <zephyr/kernel.h>
#include <lora_star/lora_star.h>
#include <lora_star/frame.h>
#include <lora_star/coord.h>

/**
 * @brief Callback invoked once when a pairing attempt ends.
 *
 * Given when pairing is started (@ref ls_pairing_trigger(),
 * ls_pairing_coord_start(), ls_pairing_node_start()) and bound to
 * that attempt: it cannot be changed while pairing runs, and it is called
 * exactly once, after the attempt is over, so it may start a new one.
 *
 * Pairing only exchanges the network key; addresses come from the join
 * handshake (see lora_star/join.h), reported to notification listeners
 * (see @ref ls_notify_register()).
 *
 * On a coordinator, @p result is 0 once the node the network key was sent
 * to joined and used its new session (it is then in the node table, see
 * also @ref LS_NOTIFY_NODE_JOIN), -ETIMEDOUT when the window closed first
 * (@p dev_eui is that node's, or NULL if no node asked), or another
 * negative errno on failure.
 *
 * On a node, @p result is 0 when the network key was received and saved,
 * -ETIMEDOUT if all retries were exhausted, or another negative errno on
 * failure.  @p dev_eui is the node's own.  The join handshake starts right
 * after a success; its outcome, with the assigned address, is reported as
 * @ref LS_NOTIFY_JOIN.
 *
 * @param ctx        LoRa Star context.
 * @param result     0 on success, negative errno on failure.
 * @param dev_eui    DevEUI of the paired node (8 bytes), or NULL when no
 *                   node was sent the key.
 *                   Valid only for the duration of the call.
 * @param user_data  Opaque pointer given with the callback.
 */
typedef void (*ls_pairing_cb)(struct ls_ctx *ctx, int result, const uint8_t *dev_eui,
			      void *user_data);

/**
 * @brief Start pairing in this device's role.
 *
 * Opens the pairing window on a coordinator, or broadcasts a PAIR_REQ on a
 * node, as @c ls_ctx::role says (see @ref ls_is_coordinator()).
 * This is what the pairing button and the "lora_star pair" shell command
 * call; applications starting pairing themselves should use it too.
 *
 * Thread-safe; must not be called from an ISR.
 *
 * @param cb         Called once when this attempt ends; may be NULL.
 * @param user_data  Forwarded to @p cb.
 * @return 0 on success (@p cb will be called), -EALREADY if pairing is
 *         already in progress (@p cb will not be called), negative errno on
 *         other failure (@p cb will not be called).
 */
int ls_pairing_trigger(ls_pairing_cb cb, void *user_data);

/**
 * @brief Stop the pairing started with @ref ls_pairing_trigger().
 *
 * Its callback is called with -ECANCELED.  Not from an ISR, nor from a
 * pairing callback.  From the system work queue (a button, say), the stop
 * is posted to the LoRa Star thread and the callback follows the return.
 *
 * @return 0 when stopped (or, from the system work queue, about to be),
 *         -EALREADY if no pairing was in progress, -EBUSY if the LoRa Star
 *         event queue is full (system work queue only: try again).
 */
int ls_pairing_cancel(void);

/**
 * @brief Check whether a pairing started with @ref ls_pairing_trigger() runs.
 *
 * @return true from the start of the pairing until its callback is called.
 */
bool ls_pairing_in_progress(void);

#endif /* LORA_STAR_PAIRING_H */
