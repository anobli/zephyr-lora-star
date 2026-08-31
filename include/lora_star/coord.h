/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Coordinator API.
 */

#ifndef LORA_STAR_COORD_H
#define LORA_STAR_COORD_H

#include <lora_star/lora_star.h>

#ifdef CONFIG_LORA_STAR_COORDINATOR

/**
 * @brief Coordinator node table and per-node anti-replay state.
 *
 * Tracks every node this coordinator knows about — its short address,
 * DevEUI, and last-accepted frame counter (@ref ls_node_record) — regardless
 * of how the node was provisioned: via pairing (ls_pairing_coord_init())
 * or registered directly with ls_coord_add_node() for a fixed-key
 * deployment that never uses pairing.  A single static instance is owned by
 * @c coord.c and initialised by @ref ls_init_coord(); obtain a pointer to it
 * via @ref ls_coord_get().
 *
 * The @c nodes array may be read directly by the coordinator application for
 * data-path lookups.
 */
struct ls_coord_ctx {
	/** The nodes; an entry is used if its @c active is set. */
	struct coord_node nodes[CONFIG_LORA_STAR_MAX_NODES];
	/** Address the next new node gets; starts at @ref LS_ADDR_MIN. */
	uint16_t next_addr;
};

/**
 * @brief Get the coordinator's node table.
 *
 * @return Pointer to the static @ref ls_coord_ctx instance, initialised by
 *         @ref ls_init_coord().
 */
struct ls_coord_ctx *ls_coord_get(void);

/**
 * @brief Look up a node by short address.
 *
 * @param short_addr  Address to search for.
 * @return Pointer to the node entry, or NULL if not found.
 */
struct coord_node *ls_coord_find_node(uint16_t short_addr);

/**
 * @brief Look up a node by DevEUI.
 *
 * @param dev_eui  DevEUI to search for.
 * @return Pointer to the node entry, or NULL if not found or @p dev_eui is
 *         NULL.
 */
struct coord_node *ls_coord_find_node_by_eui(const uint8_t dev_eui[LS_DEV_EUI_SIZE]);

#endif /* CONFIG_LORA_STAR_COORDINATOR */

#endif /* LORA_STAR_COORD_H */
