/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Role-aware "start pairing now" entry point, shared by the pairing button
 * and the shell, so both drive the same pairing context and the same
 * application callbacks.
 */

#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/drivers/hwinfo.h>
#include <zephyr/logging/log.h>

#include <lora_star/lora_star.h>
#include <lora_star/pairing.h>
#include <lora_star/pairing_button.h>

#include "pairing_trigger.h"

LOG_MODULE_REGISTER(ls_pairing_trigger, CONFIG_LORA_STAR_LOG_LEVEL);

/* Serialises triggers coming from different threads (workqueue, shell). */
static K_MUTEX_DEFINE(trigger_lock);

/* --------------------------------------------------------------------------
 * Coordinator path
 * -------------------------------------------------------------------------- */

#ifdef CONFIG_LORA_STAR_COORDINATOR

static struct ls_coord_pairing_ctx coord_pair_ctx;
static bool                        coord_pair_ready;
static ls_pairing_join_cb          coord_join_cb;
static void                       *coord_join_cb_ud;

void ls_pairing_button_set_join_cb(ls_pairing_join_cb cb, void *user_data)
{
	coord_join_cb    = cb;
	coord_join_cb_ud = user_data;
}

static int coord_pairing_trigger(struct ls_ctx *ctx)
{
	int ret;

	if (!coord_pair_ready) {
		ret = ls_pairing_coord_init(ctx, &coord_pair_ctx, coord_join_cb, coord_join_cb_ud);
		if (ret < 0) {
			LOG_ERR("ls_pairing_coord_init failed: %d", ret);
			return ret;
		}
		coord_pair_ready = true;
	}

	LOG_INF("Opening pairing window");
	ret = ls_pairing_coord_start(&coord_pair_ctx);
	if (ret < 0) {
		LOG_WRN("Failed to open pairing window: %d", ret);
	}

	return ret;
}

#endif /* CONFIG_LORA_STAR_COORDINATOR */

/* --------------------------------------------------------------------------
 * Node path
 * -------------------------------------------------------------------------- */

#ifdef CONFIG_LORA_STAR_NODE

static struct ls_node_pairing_ctx node_pair_ctx;
static ls_pairing_node_done_cb    node_done_cb;
static void                      *node_done_cb_ud;

void ls_pairing_button_set_done_cb(ls_pairing_node_done_cb cb, void *user_data)
{
	node_done_cb    = cb;
	node_done_cb_ud = user_data;
}

static int node_pairing_trigger(struct ls_ctx *ctx)
{
	int ret;

	hwinfo_get_device_id(node_pair_ctx.dev_eui, LS_DEV_EUI_SIZE);
	node_pair_ctx.done_cb        = node_done_cb;
	node_pair_ctx.done_user_data = node_done_cb_ud;

	LOG_INF("Starting pairing");
	ret = ls_pairing_node_start(ctx, &node_pair_ctx);
	if (ret < 0) {
		LOG_WRN("Failed to start pairing: %d", ret);
	}

	return ret;
}

#endif /* CONFIG_LORA_STAR_NODE */

/* --------------------------------------------------------------------------
 * Role dispatch
 * -------------------------------------------------------------------------- */

#if defined(CONFIG_LORA_STAR_COORDINATOR) && defined(CONFIG_LORA_STAR_NODE)

static bool dual_role_set;
static bool dual_role_is_coord;

void ls_pairing_button_set_role(bool is_coordinator)
{
	dual_role_set      = true;
	dual_role_is_coord = is_coordinator;
}

static int role_pairing_trigger(struct ls_ctx *ctx)
{
	if (!dual_role_set) {
		LOG_WRN("Role not set — call ls_pairing_button_set_role() first; "
			"defaulting to node");
	}

	return dual_role_is_coord ? coord_pairing_trigger(ctx) : node_pairing_trigger(ctx);
}

#elif defined(CONFIG_LORA_STAR_COORDINATOR)

static int role_pairing_trigger(struct ls_ctx *ctx)
{
	return coord_pairing_trigger(ctx);
}

#elif defined(CONFIG_LORA_STAR_NODE)

static int role_pairing_trigger(struct ls_ctx *ctx)
{
	return node_pairing_trigger(ctx);
}

#endif

int ls_pairing_trigger(void)
{
	int ret;

	k_mutex_lock(&trigger_lock, K_FOREVER);
	ret = role_pairing_trigger(ls_get_ctx());
	k_mutex_unlock(&trigger_lock);

	return ret;
}
