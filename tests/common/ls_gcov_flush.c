/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Keep the coverage a native_sim process collected before it reboots.
 *
 * With CONFIG_NATIVE_SIM_REBOOT, a reboot restarts the process in place
 * with execv() from an ON_EXIT_POST task: the process image is replaced
 * without exit(), so libgcov never writes the counters gathered since the
 * process started. Dump them from an ON_EXIT task, which runs before. On a
 * plain exit libgcov does not dump them a second time.
 */

#include <posix_native_task.h>

extern void __gcov_dump(void);

static void ls_gcov_flush(void)
{
	__gcov_dump();
}

NATIVE_TASK(ls_gcov_flush, ON_EXIT, 999);
