/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Pairing button: a press starts pairing.
 */

#ifndef LORA_STAR_PAIRING_BUTTON_H
#define LORA_STAR_PAIRING_BUTTON_H

#include <lora_star/pairing.h>

/**
 * @brief Set the callback a pairing button press starts pairing with.
 *
 * Optional: the button works with no application code at all.  Each press
 * calls @ref ls_pairing_trigger() with this callback, which binds it to the
 * pairing it starts; setting a new one only applies to the next press.
 *
 * @param cb         Called once when a button-started pairing ends; may be NULL.
 * @param user_data  Forwarded to @p cb.
 */
void ls_pairing_button_set_cb(ls_pairing_cb cb, void *user_data);

#endif /* LORA_STAR_PAIRING_BUTTON_H */
