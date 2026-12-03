/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 *
 * LoRa Star test and development CLI.
 *
 * One image for every device, coordinator or node: the role is chosen with
 * "lora_star role node|coordinator" and applied at the next boot ("kernel
 * reboot cold").  Everything else is done from the "lora_star" shell
 * command, whose output is meant for scripts as well as people; see
 * subsys/lora_star/shell.c.
 *
 * Once the stack runs, the app prints
 *     [ls] ready role=<node|coordinator>
 * so a script knows when the device takes commands, after power-up or a
 * reboot.
 */

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/shell/shell.h>
#include <zephyr/shell/shell_uart.h>

#include <lora_star/lora_star.h>

int main(void)
{
	const struct device *lora_dev = DEVICE_DT_GET(DT_ALIAS(lora0));
	const struct shell *sh = shell_backend_uart_get_ptr();
	struct ls_ctx *ctx;
	int ret;

	/*
	 * Before the stack starts, so the events of a join at boot are
	 * printed too: the shell drops output until it is up.
	 */
	while (!shell_ready(sh)) {
		k_msleep(1);
	}

	ctx = ls_init(lora_dev);
	if (ctx == NULL) {
		shell_error(sh, "LoRa Star initialisation failed");
		return -EIO;
	}

	if (ls_get_boot_role(ctx) == LS_ROLE_COORDINATOR) {
		ret = ls_init_coord(ctx);
		if (ret < 0) {
			shell_error(sh, "coordinator initialisation failed: %d", ret);
			return ret;
		}
	}

	shell_print(sh, "[ls] ready role=%s",
		    ctx->role == LS_ROLE_COORDINATOR ? "coordinator" : "node");
	return 0;
}
