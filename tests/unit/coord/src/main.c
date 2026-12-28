/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The coordinator's node table at its limits: full, out of addresses,
 * reloaded from Settings (a reboot), with a table of
 * CONFIG_LORA_STAR_MAX_NODES=4 entries.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/drivers/flash/flash_simulator.h>
#include <zephyr/kernel.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/ztest.h>
#include <zephyr/settings/settings.h>
#include "ls_fake_radio.h"

#include <lora_star/lora_star.h>
#include <lora_star/coord.h>
#include <lora_star/frame.h>

#include "coord_internal.h"
#include "join_internal.h"
#include "storage.h"

BUILD_ASSERT(CONFIG_LORA_STAR_MAX_NODES == 4);

static struct ls_ctx *g_ctx;

/* A DevEUI per node number. */
static const uint8_t *eui(uint8_t n)
{
	static uint8_t euis[16][LS_DEV_EUI_SIZE];

	__ASSERT_NO_MSG(n < ARRAY_SIZE(euis));
	memset(euis[n], 0, LS_DEV_EUI_SIZE);
	euis[n][0] = 0xE0;
	euis[n][7] = n;
	return euis[n];
}

/* The simulated flash's Settings partition: a write to Settings changes it. */
#define STORAGE_OFFSET PARTITION_OFFSET(storage_partition)
#define STORAGE_SIZE   PARTITION_SIZE(storage_partition)
static const struct device *const flash = DEVICE_DT_GET(DT_CHOSEN(zephyr_flash_controller));
static uint8_t storage_copy[STORAGE_SIZE];

static const uint8_t *storage_mem(void)
{
	size_t size;
	const uint8_t *mem = flash_simulator_get_memory(flash, &size);

	__ASSERT_NO_MSG(STORAGE_OFFSET + STORAGE_SIZE <= size);
	return mem + STORAGE_OFFSET;
}

static void flash_snapshot(void)
{
	memcpy(storage_copy, storage_mem(), STORAGE_SIZE);
}

static bool flash_written(void)
{
	return memcmp(storage_copy, storage_mem(), STORAGE_SIZE) != 0;
}

static int active_nodes(void)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	int n = 0;

	for (int i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
		n += coord->nodes[i].active;
	}
	return n;
}

/* Restart the coordinator's table from what it saved: as after a reboot. */
static void reload(void)
{
	zassert_ok(ls_coord_table_init(g_ctx));
}

/* Fill the table with nodes 0..MAX_NODES-1, auto-assigned addresses. */
static void fill_table(void)
{
	for (uint8_t n = 0; n < CONFIG_LORA_STAR_MAX_NODES; n++) {
		zassert_true(ls_coord_add_node_auto(g_ctx, eui(n), NULL) > 0);
	}
	zassert_equal(active_nodes(), CONFIG_LORA_STAR_MAX_NODES);
}

static void *coord_setup(void)
{
	ls_fake_radio_reset();
	g_ctx = ls_init(ls_fake_radio_dev());
	zassert_not_null(g_ctx);
	zassert_true(ls_is_coordinator(g_ctx));
	return NULL;
}

/* Each test starts from an empty table, in RAM and in Settings. */
static void coord_before(void *fixture)
{
	struct ls_coord_ctx *coord = ls_coord_get();

	ARG_UNUSED(fixture);

	/* Twice: what a failed flash test left saved comes back on reload. */
	for (int pass = 0; pass < 2; pass++) {
		for (int i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
			if (coord->nodes[i].active) {
				zassert_ok(ls_coord_remove_node(g_ctx, coord->nodes[i].short_addr));
			}
		}
		zassert_ok(ls_storage_coord_save_next_addr(g_ctx, LS_ADDR_MIN));
		reload();
	}
	zassert_equal(coord->next_addr, LS_ADDR_MIN);
	zassert_equal(active_nodes(), 0);
}

ZTEST(coord_table, test_addresses_assigned_in_order)
{
	for (uint8_t n = 0; n < CONFIG_LORA_STAR_MAX_NODES; n++) {
		flash_snapshot();
		zassert_equal(ls_coord_add_node_auto(g_ctx, eui(n), NULL), LS_ADDR_MIN + n);
		/* Also shows that flash_written() sees a write. */
		zassert_true(flash_written(), "node %u not saved", n);
	}
}

ZTEST(coord_table, test_known_node_keeps_its_address_when_full)
{
	bool is_known;

	fill_table();
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(2), &is_known), LS_ADDR_MIN + 2);
	zassert_true(is_known);
}

/*
 * A node that cannot join because the table is full retries: each attempt
 * must not use up an address (nor write it to flash).
 */
ZTEST(coord_table, test_full_table_uses_no_address)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	uint16_t next_addr;

	fill_table();
	next_addr = coord->next_addr;

	flash_snapshot();
	for (uint8_t n = CONFIG_LORA_STAR_MAX_NODES; n < 10; n++) {
		zassert_equal(ls_coord_add_node_auto(g_ctx, eui(n), NULL), -ENOSPC);
	}
	zassert_false(flash_written(), "refused nodes wrote to flash");
	zassert_equal(coord->next_addr, next_addr, "0x%04x addresses used by refused nodes",
		      coord->next_addr - next_addr);

	reload();
	zassert_equal(coord->next_addr, next_addr, "saved next_addr changed");

	/* A slot freed: the next node gets the next address. */
	zassert_ok(ls_coord_remove_node(g_ctx, LS_ADDR_MIN));
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(12), NULL), next_addr);
}

ZTEST(coord_table, test_full_table_refuses_explicit_address)
{
	fill_table();
	flash_snapshot();
	zassert_equal(ls_coord_add_node(g_ctx, eui(8), 0x0100, NULL), -ENOSPC);
	zassert_is_null(ls_coord_find_node(0x0100));
	zassert_false(flash_written(), "a refused node wrote to flash");
}

ZTEST(coord_table, test_address_space_exhausted)
{
	struct ls_coord_ctx *coord = ls_coord_get();

	coord->next_addr = LS_ADDR_MAX;
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(0), NULL), LS_ADDR_MAX);

	/* Never the broadcast address, never wrapped to the coordinator's. */
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(1), NULL), -ENOSPC);
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(1), NULL), -ENOSPC);
	zassert_is_null(ls_coord_find_node_by_eui(eui(1)));

	reload();
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(1), NULL), -ENOSPC,
		      "exhausted after a reboot too");
	zassert_not_null(ls_coord_find_node(LS_ADDR_MAX));
}

ZTEST(coord_table, test_explicit_address_bounds)
{
	zassert_equal(ls_coord_add_node(g_ctx, eui(0), LS_COORD_ADDR, NULL), -EINVAL);
	zassert_equal(ls_coord_add_node(g_ctx, eui(0), LS_BCAST_ADDR, NULL), -EINVAL);
	zassert_equal(active_nodes(), 0);
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(0), NULL), LS_ADDR_MIN);
	zassert_equal(ls_coord_add_node(g_ctx, eui(1), LS_ADDR_MAX, NULL), LS_ADDR_MAX);
	zassert_equal(ls_coord_add_node(g_ctx, eui(2), LS_ADDR_MAX, NULL), -EEXIST);
	zassert_equal(ls_coord_get()->next_addr, LS_ADDR_MAX + 1);
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(3), NULL), -ENOSPC,
		      "no address left above the explicit one");
}

ZTEST(coord_table, test_null_arguments)
{
	zassert_equal(ls_coord_add_node(NULL, eui(0), LS_ADDR_MIN, NULL), -EINVAL);
	zassert_equal(ls_coord_add_node(g_ctx, NULL, LS_ADDR_MIN, NULL), -EINVAL);
	zassert_equal(ls_coord_add_node_auto(NULL, eui(0), NULL), -EINVAL);
	zassert_equal(ls_coord_add_node_auto(g_ctx, NULL, NULL), -EINVAL);
	zassert_equal(active_nodes(), 0);

	/* With a node to compare with. */
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(0), NULL), LS_ADDR_MIN);
	zassert_is_null(ls_coord_find_node_by_eui(NULL));
}

ZTEST(coord_table, test_reload_restores_table)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	uint16_t next_addr;

	fill_table();
	zassert_ok(ls_coord_remove_node(g_ctx, LS_ADDR_MIN + 1));
	next_addr = coord->next_addr;

	reload();
	zassert_equal(active_nodes(), CONFIG_LORA_STAR_MAX_NODES - 1);
	zassert_equal(coord->next_addr, next_addr);
	zassert_is_null(ls_coord_find_node(LS_ADDR_MIN + 1));
	for (uint8_t n = 0; n < CONFIG_LORA_STAR_MAX_NODES; n++) {
		struct coord_node *node = ls_coord_find_node_by_eui(eui(n));

		if (n == 1) {
			zassert_is_null(node);
			continue;
		}
		zassert_not_null(node, "node %u lost", n);
		zassert_equal(node->short_addr, LS_ADDR_MIN + n);
	}
}

static int dl_result;
static int dl_calls;

static void dl_done(int ret, void *user_data)
{
	ARG_UNUSED(user_data);
	dl_result = ret;
	dl_calls++;
}

/* A node removed with a downlink queued: the next node in its slot must not get it. */
ZTEST(coord_table, test_removed_node_downlink_not_inherited)
{
	static const uint8_t data[] = {0xD1};
	uint16_t addr;

	fill_table();
	dl_calls = 0;
	zassert_ok(ls_coord_send(g_ctx, LS_ADDR_MIN + 3, data, sizeof(data), dl_done, NULL));
	zassert_ok(ls_coord_remove_node(g_ctx, LS_ADDR_MIN + 3));
	zassert_equal(dl_calls, 1);
	zassert_equal(dl_result, -ECANCELED);

	addr = ls_coord_add_node_auto(g_ctx, eui(9), NULL);
	zassert_not_equal(addr, 0);
	zassert_equal(ls_coord_downlink_len(addr), 0,
		      "the new node got the removed node's downlink");
}

/* Flash writes fail (e.g. worn out flash): -EIO, as the driver reports. */
static int fail_write(const struct device *dev, off_t offset, uint8_t data)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(offset);
	ARG_UNUSED(data);
	return -EIO;
}

static const struct flash_simulator_cb failing_flash = {
	.write_byte = fail_write,
};

static void flash_fail(bool fail)
{
	flash_simulator_set_callbacks(flash, fail ? &failing_flash : NULL);
}

static void coord_after(void *fixture)
{
	ARG_UNUSED(fixture);
	flash_fail(false);
}

/*
 * A3: a node the coordinator cannot save is not added: after a reboot it
 * would be gone, and its address handed out again to another node.
 */
ZTEST(coord_table, test_add_node_flash_failure)
{
	struct ls_coord_ctx *coord = ls_coord_get();

	flash_fail(true);
	zassert_true(ls_coord_add_node_auto(g_ctx, eui(0), NULL) < 0,
		     "node added without being saved");
	zassert_equal(active_nodes(), 0);
	zassert_is_null(ls_coord_find_node_by_eui(eui(0)));

	/* Nothing half done: after a reboot too. */
	flash_fail(false);
	reload();
	zassert_equal(active_nodes(), 0);
	zassert_equal(coord->next_addr, LS_ADDR_MIN);
}

/* The BootCnt cannot be saved: the coordinator does not start. */
ZTEST(coord_table, test_boot_cnt_flash_failure)
{
	flash_fail(true);
	zassert_true(ls_join_coord_init(g_ctx) < 0, "started without its BootCnt saved");
}

/*
 * A3: a node the coordinator cannot erase from flash is not removed: after
 * a reboot it would be back.
 */
ZTEST(coord_table, test_remove_node_flash_failure)
{
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(0), NULL), LS_ADDR_MIN);

	flash_fail(true);
	zassert_true(ls_coord_remove_node(g_ctx, LS_ADDR_MIN) < 0,
		     "node removed without being erased");
	zassert_not_null(ls_coord_find_node(LS_ADDR_MIN));

	flash_fail(false);
	reload();
	zassert_not_null(ls_coord_find_node(LS_ADDR_MIN));
	zassert_equal(active_nodes(), 1);
}

/* next_addr lost: an address in use is not handed out again. */
ZTEST(coord_table, test_next_addr_lost)
{
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(0), NULL), LS_ADDR_MIN);
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(1), NULL), LS_ADDR_MIN + 1);
	zassert_ok(settings_delete("ls/coord/next_addr"));
	reload();
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(2), NULL), LS_ADDR_MIN + 2);
}

/* next_addr damaged: the same. */
ZTEST(coord_table, test_next_addr_damaged)
{
	static const uint8_t bad = 1;

	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(0), NULL), LS_ADDR_MIN);
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(1), NULL), LS_ADDR_MIN + 1);
	zassert_ok(settings_save_one("ls/coord/next_addr", &bad, sizeof(bad)));
	reload();
	zassert_equal(ls_coord_add_node_auto(g_ctx, eui(2), NULL), LS_ADDR_MIN + 2);
}

/* A factory reset erases every node, though next_addr does not bound them. */
ZTEST(coord_table, test_factory_reset_next_addr_lost)
{
	fill_table();
	zassert_ok(settings_delete("ls/coord/next_addr"));
	zassert_ok(ls_factory_reset());
	reload();
	zassert_equal(active_nodes(), 0, "%d nodes left", active_nodes());
	zassert_equal(ls_coord_get()->next_addr, LS_ADDR_MIN);
}

ZTEST_SUITE(coord_table, NULL, coord_setup, coord_before, coord_after, NULL);
