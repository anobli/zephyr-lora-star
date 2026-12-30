/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include <zephyr/kernel.h>

#include <lora_star/pairing.h>
#include <lora_star/nvm.h>

#include "crypto.h"
#include "duty_cycle_internal.h"
#include "event.h"
#include "frame_internal.h"
#include "lora_star_internal.h"
#include "mac.h"
#include "nvm_internal.h"
#include "pairing_internal.h"
#include "radio.h"

#include <zephyr/logging/log.h>
LOG_MODULE_REGISTER(ls_mac, CONFIG_LORA_STAR_LOG_LEVEL);

int ls_mac_init(struct ls_ctx *ctx)
{
	return ls_radio_init(ctx->radio_dev);
}

static void ls_mac_recv_cb(const struct device *dev, uint8_t *data, uint16_t size, int16_t rssi,
			   int8_t snr, void *user_data);

/*
 * SF to receive at: a request's response at its SF; else the coordinator
 * at the pairing SF while it pairs, the network's otherwise.
 */
static uint8_t ls_mac_rx_sf(struct ls_ctx *ctx)
{
	if (ctx->_rx_listen) {
		return ctx->_rx_listen_sf;
	}
	if (ls_is_coordinator(ctx) && k_uptime_get() < ctx->_pairing_sf_until) {
		return LS_PAIRING_SF;
	}
	return CONFIG_LORA_STAR_MODEM_SF;
}

/*
 * Start or stop receiving, unless the radio already does.  The radio
 * refuses to be reconfigured, or started again, while it receives (SX12xx:
 * -EBUSY), so the state is tracked here.  A failed stop still counts as
 * stopped: there is nothing more to try.
 */
static int ls_mac_rx_set(struct ls_ctx *ctx, bool on)
{
	uint8_t sf = ls_mac_rx_sf(ctx);
	int ret;

	/* Receiving, but for another role (frequency) or at another SF: start again. */
	if (ctx->_rx_on == on &&
	    (!on || (ctx->_rx_coord == ls_is_coordinator(ctx) && ctx->_rx_sf == sf))) {
		return 0;
	}

	if (on) {
		if (ctx->_rx_on) {
			ctx->_rx_on = false;
			(void)ls_radio_rx_stop(ctx->radio_dev);
		}
		ls_radio_set_coordinator(ls_is_coordinator(ctx));
		/* Before: what it receives is at this SF. */
		ctx->_rx_sf = sf;
		ret = ls_radio_rx_start(ctx->radio_dev, sf, ls_mac_recv_cb, ctx);
		if (ret == 0) {
			ctx->_rx_on = true;
			ctx->_rx_coord = ls_is_coordinator(ctx);
		}
		return ret;
	}

	ctx->_rx_on = false;
	return ls_radio_rx_stop(ctx->radio_dev);
}

int ls_mac_rx_update(struct ls_ctx *ctx)
{
	bool on = ctx->always_on_rx || ctx->_rx_listen;
	int ret = ls_mac_rx_set(ctx, on);

	if (ret < 0) {
		LOG_WRN("Cannot %s receiving: %d", on ? "start" : "stop", ret);
	}
	return ret;
}

/* Transmit at sf with RX stopped, then receive again if wanted. */
static int ls_mac_radio_tx(struct ls_ctx *ctx, uint8_t *buf, size_t len, uint8_t sf, bool notice)
{
	bool coord = ls_is_coordinator(ctx);
	/* Before the send, which blocks for the airtime. */
	int64_t start = ls_dc_now();
	enum ls_dc_band band = ls_dc_band_of(ls_radio_tx_frequency(coord));
	uint32_t air = ls_mac_airtime_sf_ms(ctx, sf, len);
	bool on_air;
	int ret;

	/*
	 * Stopped even if believed stopped: frees the radio should something
	 * else have left it receiving.  An error just means it was not.
	 */
	ctx->_rx_on = false;
	(void)ls_radio_rx_stop(ctx->radio_dev);

	ls_radio_set_coordinator(coord);
	/* Kept across a reboot before it goes out (RAM-like NVM). */
	ls_nvm_dc_pre_tx(ctx, band, air, start);
	ret = ls_radio_tx(ctx->radio_dev, buf, len, sf, &on_air);
	/* Counted if it may have gone on air, even on error. */
	if (on_air) {
		ls_dc_record(&ctx->_dc, band, air, start);
		if (notice) {
			ls_dc_state_record(&ctx->_dc.notice, air, start);
		}
	}
	ls_nvm_dc_tx_done(ctx, band, air, on_air);
	if (ret < 0) {
		LS_STAT_INC(ctx, tx_errors);
	} else {
		LS_STAT_INC(ctx, tx_frames);
	}

	(void)ls_mac_rx_update(ctx);

	return ret;
}

int ls_mac_send(struct ls_ctx *ctx, struct ls_frame *frame, const uint8_t *key)
{
	enum ls_frame_type type;
	int ret;

	if (ctx == NULL || ctx->radio_dev == NULL) {
		return -ENODEV;
	}

	if (frame == NULL) {
		return -EINVAL;
	}

	if (key == NULL) {
		return -EINVAL;
	}

	/* Chosen by now (LS_SF_PAIRING_WINDOW is the request's). */
	if (frame->sf != 0 && (frame->sf < 7 || frame->sf > 12)) {
		return -EINVAL;
	}

	type = ls_frame_get_type(frame);

	/* A device pairing is in no network yet. */
	ls_frame_set_netid(frame,
			   type == LS_TYPE_PAIR_REQ ? LS_NETID_NONE : ls_get_network_id(ctx));

	if ((type == LS_TYPE_DATA || type == LS_TYPE_ACK || type == LS_TYPE_PAIR_ACCEPT ||
	     type == LS_TYPE_JOIN_ACCEPT) &&
	    ls_frame_get_fcnt(frame) == 0) {
		/*
		 * Unless the caller stamped it (from a session's counter).
		 * Pre-increment: FCNT values start at 1, never 0, which no
		 * session accepts.
		 */
		ls_frame_set_fcnt(frame, ++ctx->fcnt);
	}

	if (type == LS_TYPE_DATA || type == LS_TYPE_ACK) {
		ret = ls_frame_encrypt(frame, key);
		if (ret) {
			LOG_ERR("Failed to encrypt the frame");
			return ret;
		}
		ret = ls_frame_sign(frame, key);
		if (ret) {
			LOG_ERR("Failed to sign the frame");
			return ret;
		}
	} else {
		ret = ls_frame_sign(frame, key);
		if (ret) {
			LOG_ERR("Failed to sign the frame");
			return ret;
		}
	}

	return ls_mac_radio_tx(ctx, frame->buf, LS_FRAME_SIZE(frame->payload_len), frame->sf,
			       type == LS_TYPE_SESSION_UNKNOWN || type == LS_TYPE_COORD_HELLO);
}

int ls_mac_send_raw(struct ls_ctx *ctx, const uint8_t *data, size_t len)
{
	uint8_t buf[UINT8_MAX];

	if (ctx == NULL || ctx->radio_dev == NULL) {
		return -ENODEV;
	}
	if (data == NULL || len == 0) {
		return -EINVAL;
	}
	if (len > sizeof(buf)) {
		return -EMSGSIZE;
	}

	/* The radio API takes a non-const buffer. */
	memcpy(buf, data, len);

	/* At the network's SF. */
	return ls_mac_radio_tx(ctx, buf, len, 0, false);
}

/* Receive monitor: sees every frame the radio delivers, before any check. */
static struct {
	ls_mac_monitor_cb cb;
	void *user_data;
} monitor;
static struct k_spinlock monitor_lock;

int ls_mac_monitor_start(struct ls_ctx *ctx, ls_mac_monitor_cb cb, void *user_data)
{
	k_spinlock_key_t key;
	int ret = 0;

	ARG_UNUSED(ctx);

	if (cb == NULL) {
		return -EINVAL;
	}

	key = k_spin_lock(&monitor_lock);
	if (monitor.cb != NULL) {
		ret = -EALREADY;
	} else {
		monitor.cb = cb;
		monitor.user_data = user_data;
	}
	k_spin_unlock(&monitor_lock, key);

	return ret;
}

int ls_mac_monitor_stop(struct ls_ctx *ctx)
{
	k_spinlock_key_t key;
	int ret = 0;

	ARG_UNUSED(ctx);

	key = k_spin_lock(&monitor_lock);
	if (monitor.cb == NULL) {
		ret = -EALREADY;
	}
	monitor.cb = NULL;
	monitor.user_data = NULL;
	k_spin_unlock(&monitor_lock, key);

	return ret;
}

static void ls_mac_monitor_frame(struct ls_ctx *ctx, const uint8_t *data, uint16_t size,
				 int16_t rssi, int8_t snr)
{
	ls_mac_monitor_cb cb;
	void *user_data;
	k_spinlock_key_t key;

	key = k_spin_lock(&monitor_lock);
	cb = monitor.cb;
	user_data = monitor.user_data;
	k_spin_unlock(&monitor_lock, key);

	if (cb != NULL && data != NULL) {
		cb(ctx, data, size, rssi, snr, user_data);
	}
}

static void ls_mac_recv_cb(const struct device *dev, uint8_t *data, uint16_t size, int16_t rssi,
			   int8_t snr, void *user_data)
{
	struct ls_ctx *ctx = user_data;
	struct ls_event ev;

	ARG_UNUSED(dev);

	ls_mac_monitor_frame(ctx, data, size, rssi, snr);

	if (!data || size < LS_OVERHEAD_SIZE || size > LS_MAX_FRAME_SIZE) {
		LS_STAT_INC(ctx, rx_malformed);
		return;
	}
	LS_STAT_INC(ctx, rx_frames);

	ls_frame_init(&ev.rx);
	ev.type = LS_EVENT_RX;
	/* What the radio was started at for this reception. */
	ev.rx.sf = ctx->_rx_sf;
	ev.rx.rssi = rssi;
	ev.rx.rx_time = k_uptime_get();
	ev.rx.payload_len = size - LS_OVERHEAD_SIZE;
	memcpy(ev.rx.buf, data, size);

	/* DATA/ACK are verified in the LoRa Star thread, with the session state. */
	if (k_msgq_put(&ctx->_msgq, &ev, K_NO_WAIT) < 0) {
		LOG_WRN("RX queue full, frame dropped");
		LS_STAT_INC(ctx, rx_queue_full);
	}
}

int ls_mac_recv(struct ls_ctx *ctx)
{
	if (ctx == NULL || ctx->radio_dev == NULL) {
		return -ENODEV;
	}

	return ls_mac_rx_set(ctx, true);
}

int ls_mac_rx_stop(struct ls_ctx *ctx)
{
	if (ctx == NULL || ctx->radio_dev == NULL) {
		return -ENODEV;
	}

	return ls_mac_rx_set(ctx, false);
}

uint32_t ls_mac_airtime_ms(struct ls_ctx *ctx, size_t frame_len)
{
	return ls_radio_airtime_ms(ctx->radio_dev, frame_len);
}

uint32_t ls_mac_airtime_sf_ms(struct ls_ctx *ctx, uint8_t sf, size_t frame_len)
{
	ARG_UNUSED(ctx);
	return ls_radio_airtime_sf_ms(sf, frame_len);
}
