/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef LORA_STAR_PAIRING_TRIGGER_H
#define LORA_STAR_PAIRING_TRIGGER_H

/**
 * @brief Start pairing in this device's role (internal).
 *
 * Shared by every pairing trigger (GPIO button, shell): opens the pairing
 * window on a coordinator, or broadcasts a JOIN_REQ on a node. In dual-role
 * builds the role comes from ls_pairing_button_set_role(). The callbacks
 * registered with ls_pairing_button_set_join_cb() /
 * ls_pairing_button_set_done_cb() apply whichever trigger is used.
 *
 * Thread-safe; must not be called from an ISR.
 *
 * @return 0 on success, -EALREADY if pairing is already in progress,
 *         negative errno on other failure.
 */
int ls_pairing_trigger(void);

#endif /* LORA_STAR_PAIRING_TRIGGER_H */
