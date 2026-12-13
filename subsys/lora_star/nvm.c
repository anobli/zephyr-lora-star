/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 *
 * State kept across reboots (see lora_star/nvm.h): not yet, nothing is
 * kept.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>

#include <lora_star/lora_star.h>
#include <lora_star/nvm.h>

#include "duty_cycle_internal.h"
#include "event.h"
#include "nvm_internal.h"

int64_t ls_dc_now(void)
{
	return k_uptime_get() + LS_DC_CLOCK_BASE_MS;
}

void ls_nvm_dc_encode(const struct ls_dc *dc, const enum ls_dc_band *bands, size_t n, int64_t now,
		      uint32_t time_s, struct ls_nvm_dc_rec *rec)
{
	ARG_UNUSED(dc);
	ARG_UNUSED(bands);
	ARG_UNUSED(n);
	ARG_UNUSED(now);
	ARG_UNUSED(time_s);
	memset(rec, 0, sizeof(*rec));
}

bool ls_nvm_dc_decode(const struct ls_nvm_dc_rec *rec, int64_t now, uint32_t now_s,
		      struct ls_dc *dc)
{
	ARG_UNUSED(rec);
	ARG_UNUSED(now);
	ARG_UNUSED(now_s);
	ARG_UNUSED(dc);
	return false;
}

static bool booted;

int ls_nvm_set_backend(const struct ls_nvm_backend *be)
{
#ifdef CONFIG_LORA_STAR_NVM_BACKEND_CUSTOM
	if (be == NULL || be->load == NULL || be->store == NULL || be->erase == NULL) {
		return -EINVAL;
	}
	return booted ? -EBUSY : 0;
#else
	ARG_UNUSED(be);
	return -ENOTSUP;
#endif
}

void ls_nvm_boot(struct ls_ctx *ctx)
{
	booted = true;
	memset(&ctx->_dc, 0, sizeof(ctx->_dc));
}

void ls_nvm_dc_pre_tx(struct ls_ctx *ctx, enum ls_dc_band band, uint32_t air_ms, int64_t now)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(band);
	ARG_UNUSED(air_ms);
	ARG_UNUSED(now);
}

void ls_nvm_dc_tx_done(struct ls_ctx *ctx, enum ls_dc_band band, uint32_t air_ms, bool on_air)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(band);
	ARG_UNUSED(air_ms);
	ARG_UNUSED(on_air);
}

void ls_nvm_erase_all(void)
{
}

void ls_nvm_erase_all_sync(void)
{
}

static int ls_nvm_flush_fn(struct ls_ctx *ctx, void *arg)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);
	return 0;
}

int ls_nvm_flush(struct ls_ctx *ctx)
{
	return ls_call_sync(ctx, ls_nvm_flush_fn, NULL);
}

uint32_t ls_nvm_store_count(enum ls_nvm_group group)
{
	ARG_UNUSED(group);
	return 0;
}
