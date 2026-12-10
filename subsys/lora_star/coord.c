/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>

#include <lora_star/coord.h>

#include "coord_internal.h"
#include "crypto.h"
#include "lora_star_internal.h"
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
			       bool *is_known)
{
	struct coord_node *node;

	if (ctx == NULL || dev_eui == NULL) {
		return -EINVAL;
	}

	node = ls_coord_find_node_by_eui(dev_eui);
	if (is_known) {
		*is_known = node != NULL;
	}
	return node != NULL ? node->short_addr : 0;
}

/* Add a node in a free slot, and save it. Returns its address, or a negative errno. */
static int ls_coord_store_node(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			       uint16_t short_addr)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	struct ls_node_record rec;
	int slot, ret;

	slot = ls_coord_alloc_slot(coord);
	if (slot < 0) {
		LOG_ERR("Node table full");
		return -ENOSPC;
	}

	/*
	 * Saved first, then added: a node that would be gone after a reboot
	 * (its address given to another one) is not added.
	 *
	 * Keep every address in use below next_addr: auto-assignment then
	 * never hands it out again, and a factory reset finds its record.
	 * Saved before the record: an address saved as used but whose
	 * record could not be is only skipped, never given twice.
	 */
	if (short_addr >= coord->next_addr) {
		ret = ls_storage_coord_save_next_addr(ctx, short_addr + 1);
		if (ret < 0) {
			LOG_ERR("Cannot save the next address: %d", ret);
			return ret;
		}
		coord->next_addr = short_addr + 1;
	}

	memset(&rec, 0, sizeof(rec));
	memcpy(rec.dev_eui, dev_eui, LS_DEV_EUI_SIZE);
	/* Added back: its old JOIN_REQs are still replays. */
	rec.join_cnt = ls_storage_coord_load_tomb(dev_eui);
	ret = ls_storage_coord_save_node(short_addr, &rec);
	if (ret < 0) {
		LOG_ERR("Cannot save node 0x%04x: %d", short_addr, ret);
		return ret;
	}

	coord->nodes[slot].active = true;
	coord->nodes[slot].short_addr = short_addr;
	coord->nodes[slot].rec = rec;
	return short_addr;
}

int ls_coord_add_node(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
		      uint16_t short_addr, bool *is_known)
{
	int ret;

	ret = ls_coord_known_addr(ctx, dev_eui, is_known);
	if (ret != 0) {
		return ret;
	}

	if (short_addr < LS_ADDR_MIN || short_addr > LS_ADDR_MAX) {
		LOG_ERR("Invalid short address 0x%04x", short_addr);
		return -EINVAL;
	}
	if (ls_coord_find_node(short_addr) != NULL) {
		LOG_ERR("Short address 0x%04x already in use", short_addr);
		return -EEXIST;
	}

	return ls_coord_store_node(ctx, dev_eui, short_addr);
}

int ls_coord_add_node_auto(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
			   bool *is_known)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	int ret;

	ret = ls_coord_known_addr(ctx, dev_eui, is_known);
	if (ret != 0) {
		return ret;
	}

	if (coord->next_addr > LS_ADDR_MAX) {
		LOG_ERR("Address space exhausted");
		return -ENOSPC;
	}
	/* ls_coord_store_node() moves next_addr on once the node has a slot. */
	return ls_coord_store_node(ctx, dev_eui, coord->next_addr);
}

struct ls_session *ls_coord_session(uint16_t short_addr)
{
	struct coord_node *node = ls_coord_find_node(short_addr);

	return (node && node->session.active) ? &node->session : NULL;
}

void ls_coord_set_session(uint16_t short_addr, const uint8_t session_key[LS_NETWORK_KEY_SIZE])
{
	struct coord_node *node = ls_coord_find_node(short_addr);

	if (!node) {
		return;
	}

	ls_session_start(&node->session, session_key);
	memset(&node->pending, 0, sizeof(node->pending));
}

void ls_coord_join_session(uint16_t short_addr, const uint8_t session_key[LS_NETWORK_KEY_SIZE])
{
	struct coord_node *node = ls_coord_find_node(short_addr);

	if (!node) {
		return;
	}

	if (node->session.active) {
		ls_session_start(&node->pending, session_key);
	} else {
		ls_coord_set_session(short_addr, session_key);
	}
}

struct ls_session *ls_coord_promote_pending(uint16_t short_addr, struct ls_frame *frame)
{
	struct coord_node *node = ls_coord_find_node(short_addr);

	if (!node || !node->pending.active ||
	    ls_frame_check_signature(frame, node->pending.key) < 0) {
		return NULL;
	}

	LOG_INF("Node 0x%04x uses its new session", short_addr);
	node->session = node->pending;
	memset(&node->pending, 0, sizeof(node->pending));
	return &node->session;
}

int ls_coord_set_join_cnt(uint16_t short_addr, uint32_t join_cnt)
{
	struct coord_node *node = ls_coord_find_node(short_addr);
	struct ls_node_record rec;
	int ret;

	if (!node) {
		return -ENOENT;
	}

	/*
	 * Saved from a copy: if that fails, node->rec keeps the JoinCnt that
	 * is stored. With the new one, the node's retry of this JOIN_REQ
	 * would be refused as a replay.
	 */
	rec = node->rec;
	rec.join_cnt = join_cnt;
	ret = ls_storage_coord_save_node(short_addr, &rec);
	if (ret < 0) {
		return ret;
	}
	node->rec = rec;
	return 0;
}

void ls_coord_clear_sessions(void)
{
	struct ls_coord_ctx *coord = ls_coord_get();

	for (int i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
		memset(&coord->nodes[i].session, 0, sizeof(coord->nodes[i].session));
		memset(&coord->nodes[i].pending, 0, sizeof(coord->nodes[i].pending));
		/* Its JOIN_ACCEPT would name a session dropped here. */
		coord->nodes[i].accept_cached = false;
	}
}

/*
 * Downlinks queued with ls_coord_send(), one per node table slot.  Kept out
 * of struct coord_node: they are RAM-only, and guarded by their own lock
 * since the application queues them from its thread while the LoRa Star
 * thread takes them to acknowledge the uplink.
 */
struct coord_downlink {
	bool queued;
	uint8_t len;
	uint8_t data[LS_MAX_DOWNLINK_SIZE];
	ls_send_cb done_cb;
	void *user_data;
};

static struct coord_downlink coord_downlinks[CONFIG_LORA_STAR_MAX_NODES];
static K_MUTEX_DEFINE(coord_downlinks_lock);

static struct coord_downlink *ls_coord_downlink_of(uint16_t short_addr)
{
	struct coord_node *node = ls_coord_find_node(short_addr);

	return node ? &coord_downlinks[node - ls_coord_get()->nodes] : NULL;
}

int ls_coord_send(struct ls_ctx *ctx, uint16_t short_addr, const uint8_t *data, size_t len,
		  ls_send_cb done_cb, void *user_data)
{
	struct coord_downlink *dl;
	int ret = 0;

	if (k_is_in_isr()) {
		return -EWOULDBLOCK;
	}
	if (ctx == NULL || data == NULL || len == 0 || len > LS_MAX_DOWNLINK_SIZE) {
		return -EINVAL;
	}

	k_mutex_lock(&coord_downlinks_lock, K_FOREVER);

	dl = ls_coord_downlink_of(short_addr);
	if (dl == NULL) {
		ret = -ENOENT;
	} else if (dl->queued) {
		ret = -EBUSY;
	} else {
		memcpy(dl->data, data, len);
		dl->len = len;
		dl->done_cb = done_cb;
		dl->user_data = user_data;
		dl->queued = true;
	}

	k_mutex_unlock(&coord_downlinks_lock);
	return ret;
}

size_t ls_coord_downlink_len(uint16_t short_addr)
{
	struct coord_downlink *dl;
	size_t len = 0;

	k_mutex_lock(&coord_downlinks_lock, K_FOREVER);
	dl = ls_coord_downlink_of(short_addr);
	if (dl != NULL && dl->queued) {
		len = dl->len;
	}
	k_mutex_unlock(&coord_downlinks_lock);
	return len;
}

bool ls_coord_take_downlink(uint16_t short_addr, uint8_t *buf, size_t *len, ls_send_cb *done_cb,
			    void **user_data)
{
	struct coord_downlink *dl;
	bool taken = false;

	k_mutex_lock(&coord_downlinks_lock, K_FOREVER);

	dl = ls_coord_downlink_of(short_addr);
	if (dl != NULL && dl->queued) {
		memcpy(buf, dl->data, dl->len);
		*len = dl->len;
		*done_cb = dl->done_cb;
		*user_data = dl->user_data;
		dl->queued = false;
		taken = true;
	}

	k_mutex_unlock(&coord_downlinks_lock);
	return taken;
}

int ls_coord_remove_node(struct ls_ctx *ctx, uint16_t short_addr)
{
	struct coord_node *node = ls_coord_find_node(short_addr);
	struct coord_downlink *dl;
	ls_send_cb done_cb = NULL;
	void *user_data = NULL;
	int ret;

	ARG_UNUSED(ctx);

	if (node == NULL) {
		return -ENOENT;
	}

	/*
	 * Its JoinCnt kept first: replaying one of its JOIN_REQs must not
	 * add it back. Then erased: a node that would be back after a
	 * reboot stays.
	 */
	if (node->rec.join_cnt != 0) {
		ret = ls_storage_coord_save_tomb(node->rec.dev_eui, node->rec.join_cnt);
		if (ret < 0) {
			LOG_ERR("Cannot save node 0x%04x's JoinCnt: %d", short_addr, ret);
			return ret;
		}
	}
	ret = ls_storage_coord_delete_node(short_addr);
	if (ret < 0 && ret != -ENOENT) {
		LOG_ERR("Cannot erase node 0x%04x: %d", short_addr, ret);
		return ret;
	}

	k_mutex_lock(&coord_downlinks_lock, K_FOREVER);
	dl = &coord_downlinks[node - ls_coord_get()->nodes];
	if (dl->queued) {
		done_cb = dl->done_cb;
		user_data = dl->user_data;
	}
	memset(dl, 0, sizeof(*dl));
	k_mutex_unlock(&coord_downlinks_lock);

	memset(node, 0, sizeof(*node));

	if (done_cb != NULL) {
		done_cb(-ECANCELED, user_data);
	}

	return 0;
}

bool ls_coord_notify_allowed(uint16_t short_addr)
{
	/* Nodes not in the table (e.g. it was reset) share one cooldown. */
	static int64_t unknown_last;
	struct coord_node *node = ls_coord_find_node(short_addr);
	int64_t *last = node ? &node->last_notify_uptime : &unknown_last;
	int64_t now;

	if (short_addr < LS_ADDR_MIN || short_addr > LS_ADDR_MAX) {
		return false;
	}

	now = k_uptime_get();
	if (*last != 0 && (now - *last) < CONFIG_LORA_STAR_SESSION_UNKNOWN_COOLDOWN_MS) {
		return false;
	}

	*last = now;
	return true;
}

int ls_coord_table_init(struct ls_ctx *ctx)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	int ret;

	memset(coord, 0, sizeof(*coord));
	memset(coord_downlinks, 0, sizeof(coord_downlinks));
	coord->next_addr = LS_ADDR_MIN;

	ret = ls_storage_coord_load(ctx, &coord->next_addr, ls_coord_on_node_loaded, coord);
	if (ret < 0) {
		return ret;
	}

	return 0;
}
