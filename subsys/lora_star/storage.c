/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/logging/log.h>
#include <lora_star/nvm.h>
#include "nvm_internal.h"
#include "storage.h"
#include "lora_star_internal.h"

LOG_MODULE_REGISTER(ls_storage, CONFIG_LORA_STAR_LOG_LEVEL);

#define KEY_COMMON_ROOT   "ls/common"
/* Node address, persisted by older versions; now RAM-only, deleted on reset. */
#define KEY_COMMON_ADDR   "ls/common/addr"
#define KEY_COMMON_NETKEY "ls/common/netkey"
#define KEY_COMMON_ROLE   "ls/common/role"

#define KEY_COORD_ROOT      "ls/coord"
#define KEY_COORD_NEXT_ADDR "ls/coord/next_addr"
#define KEY_COORD_NODE_FMT  "ls/coord/node/%04x"
#define KEY_COORD_BOOT_CNT  "ls/coord/boot_cnt"
#define KEY_COORD_TOMB_ROOT "ls/coord/tomb"
#define KEY_COORD_TOMB_FMT  "ls/coord/tomb/%02x%02x%02x%02x%02x%02x%02x%02x"

/* NVM records (CONFIG_LORA_STAR_NVM_FLASH), one per group. */
#define KEY_NVM_FMT "ls/nvm/%u"

/* Not under ls/common: a factory reset keeps it (see storage.h). */
#define KEY_NODE_JOIN_CNT "ls/node/join_cnt"

static struct ls_ctx *g_ctx;

/* Values found damaged by the settings handlers (they cannot return it). */
static atomic_t load_errors;

void ls_storage_report_load_errors(struct ls_ctx *ctx)
{
	for (atomic_val_t n = atomic_set(&load_errors, 0); n > 0; n--) {
		ls_storage_error(ctx, -EIO);
	}
}

/* One value, read directly: its result (the loader ignores a callback's). */
struct ls_storage_load_one {
	void *dst;
	size_t size;
	int ret;
};

static int ls_storage_load_one_cb(const char *key, size_t len, settings_read_cb read_cb,
				  void *cb_arg, void *param)
{
	struct ls_storage_load_one *l = param;
	/* As large as the largest value loaded this way (an NVM record). */
	uint8_t buf[64];

	/* A key below this one: not it. */
	if (key != NULL) {
		return 0;
	}
	if (len == l->size && len <= sizeof(buf) && read_cb(cb_arg, buf, len) == (ssize_t)len) {
		memcpy(l->dst, buf, len);
		l->ret = 0;
	} else {
		l->ret = -EIO;
	}
	return 0;
}

/* 0; -ENOENT if not saved; -EIO if damaged (@p dst then untouched). */
static int __maybe_unused ls_storage_load_one(const char *key, void *dst, size_t size)
{
	struct ls_storage_load_one l = {.dst = dst, .size = size, .ret = -ENOENT};
	int ret = settings_load_subtree_direct(key, ls_storage_load_one_cb, &l);

	return ret < 0 ? ret : l.ret;
}

#ifdef CONFIG_LORA_STAR_COORDINATOR
static struct {
	uint16_t *next_addr;
	ls_storage_node_load_cb cb;
	void *user_data;
	/* Highest address of a record loaded, 0 if none. */
	uint16_t highest;
} g_coord;

static int ls_storage_coord_h_set(const char *key, size_t len, settings_read_cb read_cb,
				  void *cb_arg)
{
	ssize_t n;

	if (strcmp(key, "next_addr") == 0) {
		if (!g_coord.next_addr) {
			return 0;
		}
		uint16_t next_addr;

		n = read_cb(cb_arg, &next_addr, sizeof(next_addr));
		if (n != sizeof(next_addr) || len != sizeof(next_addr)) {
			/* Damaged: the records loaded bound it (see ls_storage_coord_load()). */
			LOG_ERR("next_addr damaged (%zd bytes)", n);
			atomic_inc(&load_errors);
			return -EINVAL;
		}
		*g_coord.next_addr = next_addr;
	} else if (strncmp(key, "node/", 5) == 0) {
		uint16_t addr = (uint16_t)strtoul(key + 5, NULL, 16);
		struct ls_node_record rec;

		/* Records saved before JoinCnt existed: JoinCnt 0. */
		memset(&rec, 0, sizeof(rec));
		n = read_cb(cb_arg, &rec, sizeof(rec));
		if (n < LS_DEV_EUI_SIZE) {
			LOG_ERR("node 0x%04x record damaged (%zd bytes)", addr, n);
			atomic_inc(&load_errors);
			return -EINVAL;
		}
		g_coord.highest = MAX(g_coord.highest, addr);
		if (g_coord.cb) {
			g_coord.cb(addr, &rec, g_coord.user_data);
		}
	}

	return 0;
}

static struct settings_handler coord_handler = {
	.name = KEY_COORD_ROOT,
	.h_set = ls_storage_coord_h_set,
};
#endif

static int ls_storage_common_h_set(const char *key, size_t len, settings_read_cb read_cb,
				   void *cb_arg)
{
	ssize_t n;

	if (!g_ctx) {
		return 0;
	}

	if (strcmp(key, "netkey") == 0) {
		n = read_cb(cb_arg, g_ctx->network_key, LS_NETWORK_KEY_SIZE);
		if (n != LS_NETWORK_KEY_SIZE || len != LS_NETWORK_KEY_SIZE) {
			/* Not part of a key: none (unpaired). */
			LOG_ERR("netkey damaged (%zd bytes)", n);
			memset(g_ctx->network_key, 0, sizeof(g_ctx->network_key));
			g_ctx->network_key_found = false;
			atomic_inc(&load_errors);
			return -EINVAL;
		}

		/* TODO: improve the way to load key and manage override default key */
		if (ls_is_network_key_set(g_ctx)) {
			g_ctx->network_key_found = true;
		}
	}

	return 0;
}

static struct settings_handler common_handler = {
	.name = KEY_COMMON_ROOT,
	.h_set = ls_storage_common_h_set,
};

int ls_storage_init(void)
{
	static bool initialized;
	int ret;

	if (initialized) {
		return 0;
	}

	ret = settings_subsys_init();
	if (ret < 0) {
		return ret;
	}

	ret = settings_register(&common_handler);
	if (ret < 0) {
		return ret;
	}

#ifdef CONFIG_LORA_STAR_COORDINATOR
	ret = settings_register(&coord_handler);
	if (ret < 0) {
		return ret;
	}
#endif

	initialized = true;
	return 0;
}

int ls_storage_load_network_key(struct ls_ctx *ctx)
{
	int ret;

	g_ctx = ctx;
	ret = settings_load_subtree(KEY_COMMON_NETKEY);
	g_ctx = NULL;
	return ret;
}

int ls_storage_save_network_key(const uint8_t key[LS_NETWORK_KEY_SIZE])
{
	return settings_save_one(KEY_COMMON_NETKEY, key, LS_NETWORK_KEY_SIZE);
}

int ls_storage_delete_network_key(void)
{
	return settings_delete(KEY_COMMON_NETKEY);
}

static int ls_storage_read_u8_cb(const char *key, size_t len, settings_read_cb read_cb,
				 void *cb_arg, void *param)
{
	ARG_UNUSED(key);

	if (len == sizeof(uint8_t) && read_cb(cb_arg, param, len) == len) {
		return 0;
	}

	return -EINVAL;
}

int ls_storage_load_role(uint8_t *role)
{
	return settings_load_subtree_direct(KEY_COMMON_ROLE, ls_storage_read_u8_cb, role);
}

int ls_storage_save_role(uint8_t role)
{
	return settings_save_one(KEY_COMMON_ROLE, &role, sizeof(role));
}

#ifdef CONFIG_LORA_STAR_COORDINATOR
int ls_storage_coord_load(struct ls_ctx *ctx, uint16_t *next_addr, ls_storage_node_load_cb cb,
			  void *user_data)
{
	int ret;

	ARG_UNUSED(ctx);
	*next_addr = LS_ADDR_MIN;

	g_coord.next_addr = next_addr;
	g_coord.cb = cb;
	g_coord.user_data = user_data;
	g_coord.highest = 0;

	ret = settings_load_subtree(KEY_COORD_ROOT);

	/*
	 * next_addr, the next address to give to a node, must be above those
	 * of all the nodes. If its record was lost or damaged, it is back to
	 * LS_ADDR_MIN: set it just above the highest address of the node
	 * records loaded, so that each node keeps an address of its own.
	 */
	if (g_coord.highest >= *next_addr) {
		LOG_WRN("next_addr 0x%04x below node 0x%04x: raised", *next_addr, g_coord.highest);
		*next_addr = g_coord.highest + 1;
	}

	g_coord.next_addr = NULL;
	g_coord.cb = NULL;
	g_coord.user_data = NULL;

	return ret;
}

int ls_storage_coord_save_next_addr(struct ls_ctx *ctx, uint16_t next_addr)
{
	ARG_UNUSED(ctx);
	return settings_save_one(KEY_COORD_NEXT_ADDR, &next_addr, sizeof(next_addr));
}

int ls_storage_coord_save_node(uint16_t short_addr, const struct ls_node_record *rec)
{
	char key[32];

	snprintf(key, sizeof(key), KEY_COORD_NODE_FMT, short_addr);
	return settings_save_one(key, rec, sizeof(*rec));
}

int ls_storage_coord_delete_node(uint16_t short_addr)
{
	char key[32];

	snprintf(key, sizeof(key), KEY_COORD_NODE_FMT, short_addr);
	return settings_delete(key);
}

static void ls_storage_tomb_key(char *key, size_t size, const uint8_t eui[LS_DEV_EUI_SIZE])
{
	snprintf(key, size, KEY_COORD_TOMB_FMT, eui[0], eui[1], eui[2], eui[3], eui[4], eui[5],
		 eui[6], eui[7]);
}

int ls_storage_coord_save_tomb(const uint8_t dev_eui[LS_DEV_EUI_SIZE], uint32_t join_cnt)
{
	char key[48];

	ls_storage_tomb_key(key, sizeof(key), dev_eui);
	return settings_save_one(key, &join_cnt, sizeof(join_cnt));
}

static int ls_storage_read_u32_cb(const char *key, size_t len, settings_read_cb read_cb,
				  void *cb_arg, void *param)
{
	ARG_UNUSED(key);

	if (len == sizeof(uint32_t) && read_cb(cb_arg, param, len) == len) {
		return 0;
	}
	return -EINVAL;
}

int ls_storage_coord_load_boot_cnt(uint32_t *boot_cnt)
{
	*boot_cnt = 0;
	return ls_storage_load_one(KEY_COORD_BOOT_CNT, boot_cnt, sizeof(*boot_cnt));
}

int ls_storage_coord_save_boot_cnt(uint32_t boot_cnt)
{
	return settings_save_one(KEY_COORD_BOOT_CNT, &boot_cnt, sizeof(boot_cnt));
}

uint32_t ls_storage_coord_load_tomb(const uint8_t dev_eui[LS_DEV_EUI_SIZE])
{
	uint32_t join_cnt = 0;
	char key[48];

	ls_storage_tomb_key(key, sizeof(key), dev_eui);
	(void)settings_load_subtree_direct(key, ls_storage_read_u32_cb, &join_cnt);
	return join_cnt;
}

/* Tombstone keys found by a pass of ls_storage_delete_tombs(). */
struct tomb_list {
	char keys[8][48];
	size_t count;
	bool more;
};

static int ls_storage_list_tomb_cb(const char *key, size_t len, settings_read_cb read_cb,
				   void *cb_arg, void *param)
{
	struct tomb_list *list = param;

	ARG_UNUSED(len);
	ARG_UNUSED(read_cb);
	ARG_UNUSED(cb_arg);

	if (key == NULL) {
		return 0;
	}
	if (list->count == ARRAY_SIZE(list->keys)) {
		list->more = true;
		return 0;
	}
	snprintf(list->keys[list->count++], sizeof(list->keys[0]), KEY_COORD_TOMB_ROOT "/%s", key);
	return 0;
}

/*
 * Delete every tombstone: listed first, deleted after, a few at a time.
 * Stops on the first failed delete (it would list the same keys again).
 */
static void ls_storage_delete_tombs(void)
{
	struct tomb_list list;

	do {
		memset(&list, 0, sizeof(list));
		(void)settings_load_subtree_direct(KEY_COORD_TOMB_ROOT, ls_storage_list_tomb_cb,
						   &list);
		for (size_t i = 0; i < list.count; i++) {
			if (settings_delete(list.keys[i]) < 0) {
				return;
			}
		}
	} while (list.more && list.count > 0);
}
#endif

#ifdef CONFIG_LORA_STAR_NODE
int ls_storage_node_load_join_cnt(uint32_t *join_cnt)
{
	*join_cnt = 0;
	return ls_storage_load_one(KEY_NODE_JOIN_CNT, join_cnt, sizeof(*join_cnt));
}

int ls_storage_node_save_join_cnt(uint32_t join_cnt)
{
	return settings_save_one(KEY_NODE_JOIN_CNT, &join_cnt, sizeof(join_cnt));
}
#endif

#ifdef CONFIG_LORA_STAR_COORDINATOR
static int ls_storage_read_next_addr_cb(const char *key, size_t len, settings_read_cb read_cb,
					void *cb_arg, void *param)
{
	ARG_UNUSED(key);

	if (len == sizeof(uint16_t) && read_cb(cb_arg, param, len) == len) {
		return 0;
	}

	return -EINVAL;
}

/*
 * Delete every per-node record. Addresses are handed out incrementally from
 * LS_ADDR_MIN, so all records sit below the persisted next_addr.
 */
static void ls_storage_delete_coord_nodes(void)
{
	uint16_t next_addr = LS_ADDR_MIN;

	settings_load_subtree_direct(KEY_COORD_NEXT_ADDR, ls_storage_read_next_addr_cb, &next_addr);

	for (uint32_t addr = LS_ADDR_MIN; addr < next_addr; addr++) {
		char key[32];

		snprintf(key, sizeof(key), KEY_COORD_NODE_FMT, addr);
		settings_delete(key);
	}
}
#endif

#ifdef CONFIG_LORA_STAR_NVM_FLASH
int ls_storage_nvm_load(unsigned int group, void *buf, size_t len)
{
	char key[16];

	if (len > 64) {
		return -EINVAL;
	}
	snprintf(key, sizeof(key), KEY_NVM_FMT, group);
	return ls_storage_load_one(key, buf, len);
}

int ls_storage_nvm_save(unsigned int group, const void *buf, size_t len)
{
	char key[16];

	snprintf(key, sizeof(key), KEY_NVM_FMT, group);
	return settings_save_one(key, buf, len);
}

int ls_storage_nvm_delete(unsigned int group)
{
	char key[16];

	snprintf(key, sizeof(key), KEY_NVM_FMT, group);
	return settings_delete(key);
}
#endif

int ls_factory_reset(void)
{
	/* The duty cycle too: the operator provisions the device again. */
	ls_nvm_erase_all_sync();

#ifdef CONFIG_LORA_STAR_COORDINATOR
	/* Before next_addr itself is deleted: it bounds the node records. */
	ls_storage_delete_coord_nodes();
	ls_storage_delete_tombs();
#endif

	settings_delete(KEY_COMMON_ADDR);
	settings_delete(KEY_COMMON_NETKEY);
	settings_delete(KEY_COMMON_ROLE);
	settings_delete(KEY_COORD_NEXT_ADDR);

#ifdef CONFIG_REBOOT
	sys_reboot(SYS_REBOOT_COLD);
#endif

	return 0;
}
