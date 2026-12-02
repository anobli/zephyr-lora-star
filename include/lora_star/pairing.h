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
 * On a coordinator, @p result is 0 when the network key was sent to a node
 * (PAIR_ACCEPT queued), -ETIMEDOUT when the window closed with no request,
 * or another negative errno on failure.  @p dev_eui is that node's.  The
 * node shows up in the node table, with an address, once it joins
 * (@ref LS_NOTIFY_NODE_JOIN).
 *
 * On a node, @p result is 0 when the network key was received and saved,
 * -ETIMEDOUT if all retries were exhausted, or another negative errno on
 * failure.  @p dev_eui is the node's own.  The join handshake starts right
 * after a success; its outcome, with the assigned address, is reported as
 * @ref LS_NOTIFY_JOIN.
 *
 * @param ctx        LoRa Star context.
 * @param result     0 on success, negative errno on failure.
 * @param dev_eui    DevEUI of the paired node (8 bytes), or NULL on failure.
 *                   Valid only for the duration of the call.
 * @param user_data  Opaque pointer given with the callback.
 */
typedef void (*ls_pairing_cb)(struct ls_ctx *ctx, int result, const uint8_t *dev_eui,
			      void *user_data);

/**
 * @brief Start pairing in this device's role.
 *
 * Opens the pairing window on a coordinator, or broadcasts a PAIR_REQ on a
 * node.  In dual-role builds the role comes from @ref ls_pairing_set_role().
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

#if defined(CONFIG_LORA_STAR_COORDINATOR) && defined(CONFIG_LORA_STAR_NODE)

/**
 * @brief Set the role @ref ls_pairing_trigger() pairs as.
 *
 * Required only for dual-role builds (@c CONFIG_LORA_STAR_ROLE_DUAL), where
 * the role is chosen at runtime and cannot be inferred from the build. Call
 * once, as soon as the application has decided its own role.
 *
 * @param is_coordinator  True to open a pairing window, false to broadcast a
 *                        PAIR_REQ.
 */
void ls_pairing_set_role(bool is_coordinator);

#endif /* CONFIG_LORA_STAR_COORDINATOR && CONFIG_LORA_STAR_NODE */

#endif /* LORA_STAR_PAIRING_H */
