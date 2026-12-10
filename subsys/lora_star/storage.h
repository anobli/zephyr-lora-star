/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief What the stack saves in Settings.
 */

#ifndef STORAGE_H
#define STORAGE_H

#include <stdint.h>
#include <lora_star/lora_star.h>

/**
 * @brief Initialise the Settings subsystem and register the LoRa Star handlers.
 *
 * Must be called once before any load or save function.
 *
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_init(void);

/**
 * @brief Load the network key from Settings into @p ctx->network_key.
 *
 * Sets @p ctx->network_key_found if the key was stored.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_load_network_key(struct ls_ctx *ctx);

/**
 * @brief Save a network key to Settings.
 *
 * Save first, then use: a key that could not be saved must not be used
 * (it would be gone after a reboot).
 *
 * @param key  The key.
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_save_network_key(const uint8_t key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Delete the network key from Settings.
 *
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_delete_network_key(void);

/**
 * @brief Load the role to boot as.
 *
 * @param role  Left untouched if no role is stored.
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_load_role(uint8_t *role);

/**
 * @brief Save the role to boot as.
 *
 * @param role  An @ref ls_role value.
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_save_role(uint8_t role);

#ifdef CONFIG_LORA_STAR_COORDINATOR
/**
 * @brief Callback invoked for each node record loaded during coordinator startup.
 *
 * @param short_addr  Node short address.
 * @param rec         Persistent node record (valid only for the duration of the call).
 * @param user_data   Opaque pointer supplied at @ref ls_storage_coord_load() time.
 */
typedef void (*ls_storage_node_load_cb)(uint16_t short_addr, const struct ls_node_record *rec,
					void *user_data);

/**
 * @brief Load coordinator persistent state.
 *
 * Populates @p next_addr from coordinator storage and invokes @p cb for
 * every persisted node record. Does not touch common storage (the
 * network key) — see @ref ls_storage_load_network_key() for that.
 *
 * @param ctx        LoRa Star context (reserved, not used).
 * @param next_addr  Receives the next ShortAddr to assign; defaults to LS_ADDR_MIN.
 * @param cb         Called for every persisted node record; may be NULL.
 * @param user_data  Forwarded to @p cb.
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_coord_load(struct ls_ctx *ctx, uint16_t *next_addr, ls_storage_node_load_cb cb,
			  void *user_data);

/**
 * @brief Save the coordinator's next ShortAddr to Settings.
 *
 * @param ctx        LoRa Star context (reserved, not used).
 * @param next_addr  Next ShortAddr to persist.
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_coord_save_next_addr(struct ls_ctx *ctx, uint16_t next_addr);

/**
 * @brief Persist a node record under `ls/coord/node/<addr>`.
 *
 * @param short_addr  Node short address.
 * @param rec         Node record to persist.
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_coord_save_node(uint16_t short_addr, const struct ls_node_record *rec);

/**
 * @brief Delete the record of the node at @p short_addr.
 *
 * @param short_addr  Node short address.
 * @return 0 on success, negative errno on failure.
 */
int ls_storage_coord_delete_node(uint16_t short_addr);
#endif

#endif /* STORAGE_H */
