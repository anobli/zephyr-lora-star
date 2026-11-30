/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Shell commands for driving LoRa Star by hand, e.g. on native_sim boards
 * with no pairing button:
 *
 *   lora_star pair           - same as pressing the pairing button
 *   lora_star factory_reset  - erase all LoRa Star settings
 */

#include <errno.h>

#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>

#include <lora_star/lora_star.h>

#ifdef CONFIG_LORA_STAR_PAIRING
#include <lora_star/pairing.h>

/* Runs in the LoRa Star thread, once the pairing started by cmd_pair ends. */
static void cmd_pair_done(struct ls_ctx *ctx, int result, uint16_t short_addr,
			  const uint8_t *dev_eui, void *user_data)
{
	const struct shell *sh = user_data;

	ARG_UNUSED(ctx);

	if (result < 0) {
		shell_warn(sh, "Pairing failed: %d", result);
		return;
	}

	shell_print(sh,
		    "Pairing succeeded: addr=0x%04x "
		    "EUI=%02x%02x%02x%02x%02x%02x%02x%02x",
		    short_addr, dev_eui[0], dev_eui[1], dev_eui[2], dev_eui[3], dev_eui[4],
		    dev_eui[5], dev_eui[6], dev_eui[7]);
}

static int cmd_pair(const struct shell *sh, size_t argc, char **argv)
{
	int ret;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);

	ret = ls_pairing_trigger(cmd_pair_done, (void *)sh);
	if (ret == -EALREADY) {
		shell_warn(sh, "Pairing already in progress");
		return ret;
	}
	if (ret < 0) {
		shell_error(sh, "Failed to start pairing: %d", ret);
		return ret;
	}

	shell_print(sh, "Pairing started");
	return 0;
}
#endif /* CONFIG_LORA_STAR_PAIRING */

static int cmd_factory_reset(const struct shell *sh, size_t argc, char **argv)
{
	int ret;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);

	shell_print(sh, "Erasing LoRa Star settings");

	/* Reboots when CONFIG_REBOOT is enabled, so this may not return. */
	ret = ls_factory_reset();
	if (ret < 0) {
		shell_error(sh, "Factory reset failed: %d", ret);
		return ret;
	}

	shell_print(sh, "Done; reboot to start from a blank state");
	return 0;
}

SHELL_STATIC_SUBCMD_SET_CREATE(
	ls_cmds,
	SHELL_COND_CMD(CONFIG_LORA_STAR_PAIRING, pair, NULL,
		       "Start pairing: open the pairing window (coordinator) or "
		       "send a JOIN_REQ (node)",
		       cmd_pair),
	SHELL_CMD(factory_reset, NULL,
		  "Erase the network key, address and paired nodes, then reboot "
		  "(if CONFIG_REBOOT)",
		  cmd_factory_reset),
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(lora_star, &ls_cmds, "LoRa Star commands", NULL);
