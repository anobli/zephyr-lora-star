/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 *
 * "lora_star" shell commands, run through the dummy shell backend on a
 * coordinator over the fake radio.  The debug commands are checked only in
 * the build that enables CONFIG_LORA_STAR_SHELL_DEBUG; the other build
 * checks that they are not there.
 */

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>
#include <zephyr/shell/shell_dummy.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <lora_star/lora_star.h>
#include <lora_star/coord.h>

#include "ls_fake_radio.h"

static struct ls_ctx *g_ctx;

static const uint8_t test_key[LS_NETWORK_KEY_SIZE] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
};
#define TEST_KEY_HEX "0102030405060708090a0b0c0d0e0f10"
#define TEST_KEY_KCV "8cd37001"

/* Output of the last command, and of any event it caused. */
static char out[CONFIG_SHELL_BACKEND_DUMMY_BUF_SIZE + 1];

static int run(const char *cmd)
{
	const struct shell *sh = shell_backend_dummy_get_ptr();
	const char *o;
	size_t len;
	int ret;

	shell_backend_dummy_clear_output(sh);
	ret = shell_execute_cmd(sh, cmd);
	o = shell_backend_dummy_get_output(sh, &len);
	len = MIN(len, sizeof(out) - 1);
	memcpy(out, o, len);
	out[len] = '\0';
	TC_PRINT("%s -> %d\n%s\n", cmd, ret, out);
	return ret;
}

/* Output since the last run(), e.g. events. */
static __maybe_unused const char *more_output(void)
{
	const struct shell *sh = shell_backend_dummy_get_ptr();
	const char *o;
	size_t len;

	o = shell_backend_dummy_get_output(sh, &len);
	len = MIN(len, sizeof(out) - 1);
	memcpy(out, o, len);
	out[len] = '\0';
	return out;
}

#define zassert_out(s)    zassert_not_null(strstr(out, s), "expected \"%s\" in:\n%s", s, out)
#define zassert_no_out(s) zassert_is_null(strstr(out, s), "unexpected \"%s\" in:\n%s", s, out)

static void *shell_setup(void)
{
	const struct shell *sh = shell_backend_dummy_get_ptr();

	WAIT_FOR(shell_ready(sh), 20000, k_msleep(1));
	zassert_true(shell_ready(sh), "dummy shell backend not ready");

	if (!g_ctx) {
		/* Hooks first: the stack may arm RX right away. */
		ls_fake_radio_reset();
		g_ctx = ls_init(ls_fake_radio_dev());
		zassert_not_null(g_ctx, "ls_init failed");
		zassert_ok(ls_init_coord(g_ctx));
	}
	return NULL;
}

static void shell_before(void *fixture)
{
	ARG_UNUSED(fixture);

	ls_fake_radio_reset();
	/* The reset forgot the receive callback: arm it again. */
	zassert_ok(ls_set_rx_always_on(g_ctx, true));
	zassert_ok(ls_network_key_update(g_ctx, test_key));
}

ZTEST_SUITE(lora_star_shell, NULL, shell_setup, shell_before, NULL, NULL);

ZTEST(lora_star_shell, test_netkey_kcv)
{
	run("lora_star netkey");
	zassert_out("kcv: " TEST_KEY_KCV);
	zassert_out("Done");
	zassert_no_out(TEST_KEY_HEX);
}

ZTEST(lora_star_shell, test_unknown_node)
{
	run("lora_star downlink 0x0f00 aa");
	zassert_out("Error 2 (ENOENT): unknown node");
}

#ifndef CONFIG_LORA_STAR_SHELL_DEBUG

ZTEST(lora_star_shell, test_debug_commands_absent)
{
	run("lora_star netkey show");
	zassert_out("Error 22 (EINVAL)");
	zassert_no_out(TEST_KEY_HEX);

	run("lora_star nodes add 0102030405060708");
	zassert_out("Error 22 (EINVAL)");

	zassert_not_equal(run("lora_star raw tx 00"), 0, "raw must not exist");
	zassert_no_out("Done");
	zassert_is_null(ls_fake_radio_get_tx(NULL), "nothing may be sent");
}

#else /* CONFIG_LORA_STAR_SHELL_DEBUG */

ZTEST(lora_star_shell, test_netkey_show)
{
	run("lora_star netkey show");
	zassert_out("key: " TEST_KEY_HEX);
	zassert_out("kcv: " TEST_KEY_KCV);
	zassert_out("Done");
}

ZTEST(lora_star_shell, test_netkey_set)
{
	run("lora_star netkey 00112233445566778899aabbccddeeff");
	zassert_out("kcv: ");
	zassert_out("Done");
	zassert_no_out("kcv: " TEST_KEY_KCV);
	zassert_equal(g_ctx->network_key[15], 0xff, "key not installed");

	run("lora_star netkey " TEST_KEY_HEX);
	zassert_out("kcv: " TEST_KEY_KCV);
	zassert_mem_equal(g_ctx->network_key, test_key, sizeof(test_key));
}

ZTEST(lora_star_shell, test_netkey_set_refused)
{
	run("lora_star netkey 0102");
	zassert_out("Error 22 (EINVAL): the key is 32 hex digits");

	run("lora_star netkey 0102030405060708090a0b0c0d0e0f1g");
	zassert_out("Error 22 (EINVAL)");

	run("lora_star netkey 00000000000000000000000000000000");
	zassert_out("Error 22 (EINVAL): the key must not be all zeros");

	zassert_mem_equal(g_ctx->network_key, test_key, sizeof(test_key),
			  "a refused key must not change anything");
}

ZTEST(lora_star_shell, test_netkey_generate)
{
	run("lora_star netkey generate");
	zassert_out("kcv: ");
	zassert_out("Done");
	zassert_no_out("kcv: " TEST_KEY_KCV);
	zassert_true(ls_is_network_key_set(g_ctx));
}

ZTEST(lora_star_shell, test_netkey_clear)
{
	run("lora_star netkey clear");
	zassert_out("Done");
	zassert_false(ls_is_network_key_set(g_ctx));

	run("lora_star netkey");
	zassert_out("Error 2 (ENOENT): no network key");

	run("lora_star netkey show");
	zassert_out("Error 2 (ENOENT): no network key");
}

ZTEST(lora_star_shell, test_nodes_add_del)
{
	run("lora_star nodes add a1a1a1a1a1a1a1a1 0x0200");
	zassert_out("addr: 0x0200");
	zassert_out("Done");

	/* Auto-assignment continues after the highest address given. */
	run("lora_star nodes add a2a2a2a2a2a2a2a2");
	zassert_out("addr: 0x0201");

	run("lora_star nodes");
	zassert_out("node: addr=0x0200 eui=a1a1a1a1a1a1a1a1 session=no");
	zassert_out("node: addr=0x0201 eui=a2a2a2a2a2a2a2a2 session=no");

	run("lora_star nodes add a1a1a1a1a1a1a1a1");
	zassert_out("Error 17 (EEXIST)");
	run("lora_star nodes add a3a3a3a3a3a3a3a3 0x0200");
	zassert_out("Error 17 (EEXIST)");
	run("lora_star nodes add a3a3a3a3a3a3a3a3 0xffff");
	zassert_out("Error 22 (EINVAL): address out of range");
	run("lora_star nodes add a3a3");
	zassert_out("Error 22 (EINVAL): the EUI is 16 hex digits");

	run("lora_star nodes del 0x0200");
	zassert_out("Done");
	zassert_is_null(ls_coord_find_node(0x0200));
	run("lora_star nodes del 0x0200");
	zassert_out("Error 2 (ENOENT): unknown node");

	/* The address is free again. */
	run("lora_star nodes add a3a3a3a3a3a3a3a3 0x0200");
	zassert_out("addr: 0x0200");

	run("lora_star nodes del 0x0200");
	run("lora_star nodes del 0x0201");
	zassert_out("Done");
}

ZTEST(lora_star_shell, test_nodes_del_cancels_downlink)
{
	run("lora_star nodes add b1b1b1b1b1b1b1b1 0x0300");
	zassert_out("addr: 0x0300");

	run("lora_star downlink 0x0300 aabb");
	zassert_out("Done");

	run("lora_star nodes del 0x0300");
	zassert_out("downlink id=");
	zassert_out("result=ECANCELED");
	zassert_out("Done");
}

ZTEST(lora_star_shell, test_raw_tx)
{
	const uint8_t want[] = {0x01, 0x02, 0xff};
	const uint8_t *sent;
	uint32_t len;

	run("lora_star raw tx 0102ff");
	zassert_out("Done");

	sent = ls_fake_radio_get_tx(&len);
	zassert_not_null(sent, "nothing sent");
	zassert_equal(len, sizeof(want));
	zassert_mem_equal(sent, want, sizeof(want), "bytes must go out unchanged");

	run("lora_star raw tx 012");
	zassert_out("Error 22 (EINVAL)");
	run("lora_star raw tx");
	zassert_out("Error 22 (EINVAL)");
}

ZTEST(lora_star_shell, test_raw_tx_full_frame)
{
	char cmd[sizeof("lora_star raw tx ") + 2 * LS_MAX_FRAME_SIZE] = "lora_star raw tx ";
	uint32_t len;

	for (int i = 0; i < LS_MAX_FRAME_SIZE; i++) {
		strcat(cmd, "5a");
	}

	run(cmd);
	zassert_out("Done");
	zassert_not_null(ls_fake_radio_get_tx(&len));
	zassert_equal(len, LS_MAX_FRAME_SIZE);
}

ZTEST(lora_star_shell, test_raw_rx)
{
	const uint8_t frame[] = {0x01, 0x02, 0x03};

	run("lora_star raw rx on");
	zassert_out("raw_rx: on");
	zassert_out("Done");

	/* Too short to be a frame: shown anyway. */
	ls_fake_radio_set_rx(frame, sizeof(frame), -50, 5);
	ls_fake_radio_trigger_rx();
	more_output();
	zassert_out("[ls] raw rssi=-50 snr=5 len=3 data=010203");

	run("lora_star raw rx off");
	zassert_out("raw_rx: off");

	ls_fake_radio_trigger_rx();
	more_output();
	zassert_no_out("[ls] raw");

	/* Already off: same answer. */
	run("lora_star raw rx off");
	zassert_out("Done");

	run("lora_star raw rx maybe");
	zassert_out("Error 22 (EINVAL)");
}

#endif /* CONFIG_LORA_STAR_SHELL_DEBUG */
