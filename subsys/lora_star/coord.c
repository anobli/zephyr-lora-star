/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/kernel.h>

#include <lora_star/coord.h>

#include "coord_internal.h"
#include "storage.h"

#include <zephyr/logging/log.h>
LOG_MODULE_REGISTER(ls_coord, CONFIG_LORA_STAR_LOG_LEVEL);

static struct ls_coord_ctx coord_ctx_instance;

struct ls_coord_ctx *ls_coord_get(void)
{
	return &coord_ctx_instance;
}

static void ls_coord_on_node_loaded(uint16_t short_addr, const struct ls_node_record *rec,
				    void *user_data)
{
	struct ls_coord_ctx *coord = user_data;
	int i;

	for (i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
		if (!coord->nodes[i].active) {
			coord->nodes[i].active = true;
			coord->nodes[i].short_addr = short_addr;
			coord->nodes[i].rec = *rec;
			return;
		}
	}
	LOG_WRN("Node table full — dropping addr 0x%04x", short_addr);
}

struct coord_node *ls_coord_find_node(uint16_t short_addr)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	int i;

	for (i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
		if (coord->nodes[i].active && coord->nodes[i].short_addr == short_addr) {
			return &coord->nodes[i];
		}
	}
	return NULL;
}

struct coord_node *ls_coord_find_node_by_eui(const uint8_t dev_eui[LS_DEV_EUI_SIZE])
{
	struct ls_coord_ctx *coord = ls_coord_get();
	int i;

	if (dev_eui == NULL) {
		return NULL;
	}

	for (i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
		if (coord->nodes[i].active &&
		    memcmp(coord->nodes[i].rec.dev_eui, dev_eui, LS_DEV_EUI_SIZE) == 0) {
			return &coord->nodes[i];
		}
	}
	return NULL;
}

static int ls_coord_alloc_slot(struct ls_coord_ctx *coord)
{
	int i;

	for (i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
		if (!coord->nodes[i].active) {
			return i;
		}
	}
	return -1;
}

/* The address of a node of the table, 0 if it is not in it, -EINVAL on a NULL argument. */
static int ls_coord_known_addr(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			       bool *is_repair)
{
	struct coord_node *node;

	if (ctx == NULL || dev_eui == NULL) {
		return -EINVAL;
	}

	node = ls_coord_find_node_by_eui(dev_eui);
	if (is_repair) {
		*is_repair = node != NULL;
	}
	return node != NULL ? node->short_addr : 0;
}

/* Add a node in a free slot, and save it. Returns its address, or a negative errno. */
static int ls_coord_store_node(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			       uint16_t short_addr)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	int slot;

	slot = ls_coord_alloc_slot(coord);
	if (slot < 0) {
		LOG_ERR("Node table full");
		return -ENOSPC;
	}

	coord->nodes[slot].active = true;
	coord->nodes[slot].short_addr = short_addr;
	memset(&coord->nodes[slot].rec, 0, sizeof(coord->nodes[slot].rec));
	memcpy(coord->nodes[slot].rec.dev_eui, dev_eui, LS_DEV_EUI_SIZE);

	ls_storage_coord_save_node(short_addr, &coord->nodes[slot].rec);
	return short_addr;
}

int ls_coord_add_node(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
		      uint16_t short_addr, bool *is_repair)
{
	int ret;

	ret = ls_coord_known_addr(ctx, dev_eui, is_repair);
	if (ret != 0) {
		return ret;
	}

	if (short_addr < LS_ADDR_MIN || short_addr > LS_ADDR_MAX) {
		LOG_ERR("Invalid short address 0x%04x", short_addr);
		return -EINVAL;
	}

	return ls_coord_store_node(ctx, dev_eui, short_addr);
}

int ls_coord_add_node_auto(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			   bool *is_repair)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	uint16_t short_addr;
	int ret;

	ret = ls_coord_known_addr(ctx, dev_eui, is_repair);
	if (ret != 0) {
		return ret;
	}

	if (coord->next_addr > LS_ADDR_MAX) {
		LOG_ERR("Address space exhausted");
		return -ENOSPC;
	}
	short_addr = coord->next_addr++;
	ls_storage_coord_save_next_addr(ctx, coord->next_addr);
	return ls_coord_store_node(ctx, dev_eui, short_addr);
}

bool ls_coord_replay_check(struct ls_ctx *ctx, uint16_t src, uint32_t fcnt)
{
	struct coord_node *node;

	ARG_UNUSED(ctx);

	node = ls_coord_find_node(src);
	if (node == NULL || !node->session_active || fcnt <= node->session_fcnt_last) {
		return false;
	}

	node->session_fcnt_last = fcnt;
	return true;
}

const uint8_t *ls_coord_get_session_key(uint16_t short_addr)
{
	struct coord_node *node = ls_coord_find_node(short_addr);

	return (node && node->session_active) ? node->session_key : NULL;
}

void ls_coord_set_session(uint16_t short_addr, const uint8_t session_key[LS_NETWORK_KEY_SIZE])
{
	struct coord_node *node = ls_coord_find_node(short_addr);

	if (!node) {
		return;
	}

	memcpy(node->session_key, session_key, LS_NETWORK_KEY_SIZE);
	node->session_fcnt_last = 0;
	node->session_active = true;
}

bool ls_coord_notify_allowed(uint16_t short_addr)
{
	struct coord_node *node = ls_coord_find_node(short_addr);
	int64_t now;

	if (!node) {
		return false;
	}

	now = k_uptime_get();
	if (node->last_notify_uptime != 0 &&
	    (now - node->last_notify_uptime) < CONFIG_LORA_STAR_SESSION_UNKNOWN_COOLDOWN_MS) {
		return false;
	}

	node->last_notify_uptime = now;
	return true;
}

int ls_coord_table_init(struct ls_ctx *ctx)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	int ret;

	memset(coord, 0, sizeof(*coord));
	coord->next_addr = LS_ADDR_MIN;

	ret = ls_storage_coord_load(ctx, &coord->next_addr, ls_coord_on_node_loaded, coord);
	if (ret < 0) {
		return ret;
	}

	return 0;
}
