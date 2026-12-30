/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * lora_udp - LoRa driver that carries frames between native_sim processes
 * over a host-local UDP multicast group, instead of the air.
 *
 * Every radio (in any number of processes) that joins the same group:port
 * hears every frame sent by every other radio, like devices sharing one LoRa
 * channel. This lets any mix of coordinators and nodes built for native_sim
 * exercise the real LoRa Star join/pairing/keepalive/data protocol against
 * each other on one machine, instead of each talking to the no-op ztest mock
 * (lora_fake.c). A radio never receives its own transmissions.
 *
 * The group and port are set at runtime with --lora-udp-group= and
 * --lora-udp-port= (both optional), not via devicetree, so separate
 * simulations can run side by side by picking different ports.
 *
 * Link quality: every datagram starts with a small header carrying the
 * RSSI/SNR that receivers report for it, set per process with
 * --lora-udp-rssi= and --lora-udp-snr= (default 0 dBm / 0 dB). The value is
 * a property of the sender, as seen by every receiver: enough to model a
 * star where each node sits at its own distance from the coordinator, so a
 * test can e.g. place one node too far away to pair. Wire format of one
 * datagram:
 *
 *   rssi (int16, little-endian) | snr (int8) | reserved (0) | LoRa frame
 *
 * Not modelled: airtime, collisions and packet loss.
 */

#define DT_DRV_COMPAT zephyr_lora_udp

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/device.h>
#include <zephyr/drivers/lora.h>

#include "cmdline.h" /* native_sim command line options header */
#include "soc.h"
#include "lora_udp_bottom.h"

#include <zephyr/logging/log.h>
LOG_MODULE_REGISTER(lora_udp, CONFIG_LORA_LOG_LEVEL);

#define LORA_UDP_MAX_FRAME        255
#define LORA_UDP_RX_THREAD_PRIO   10
#define LORA_UDP_DEFAULT_GROUP    "239.255.76.83"
#define LORA_UDP_DEFAULT_PORT     47000
#define LORA_UDP_DEFAULT_PORT_STR STRINGIFY(LORA_UDP_DEFAULT_PORT)
#define LORA_UDP_HDR_SIZE         4

struct lora_udp_data {
	struct lora_udp_bottom bottom;
	lora_recv_cb cb;
	void *user_data;
	/* A blocking lora_recv() owns the socket: the RX thread keeps off it. */
	atomic_t sync_rx;
	struct k_thread rx_thread;
	k_thread_stack_t *rx_stack;
	size_t rx_stack_size;
};

/*
 * Set via --lora-udp-group= / --lora-udp-port=; see
 * add_lora_udp_cmdline_opts(). The native command line parser sets options
 * that were not passed to NULL ('s') or UINT32_MAX ('u'), which is how the
 * defaults are detected in lora_udp_init().
 */
static char *mcast_group;
static unsigned int mcast_port;

/*
 * Set via --lora-udp-rssi= / --lora-udp-snr=: the link quality other radios
 * report for this process's transmissions. Options that were not passed are
 * left at INT32_MAX ('i'), which means 0.
 */
static int32_t tx_rssi = INT32_MAX;
static int32_t tx_snr = INT32_MAX;

/* Split one received datagram into link metadata and the LoRa frame. */
static int lora_udp_parse(const uint8_t *dgram, int len, uint8_t *data, size_t size, int16_t *rssi,
			  int8_t *snr)
{
	int frame_len = len - LORA_UDP_HDR_SIZE;

	if (frame_len < 0) {
		return -EBADMSG; /* not one of ours */
	}

	frame_len = MIN(frame_len, (int)size);
	memcpy(data, dgram + LORA_UDP_HDR_SIZE, frame_len);
	if (rssi) {
		*rssi = (int16_t)sys_get_le16(dgram);
	}
	if (snr) {
		*snr = (int8_t)dgram[2];
	}

	return frame_len;
}

/*
 * Polls the UDP socket for one device. There is no OS-level async recv on a
 * plain datagram socket, so -- like drivers/bluetooth/hci/userchan.c's
 * rx_thread -- a dedicated thread polls and hands frames to the registered
 * callback as they arrive. Frames received while neither a callback is
 * registered nor a blocking lora_recv() is waiting are dropped, as a real
 * radio that is not listening would miss them.
 */
static void lora_udp_rx_thread(void *p1, void *p2, void *p3)
{
	const struct device *dev = p1;
	struct lora_udp_data *data = dev->data;

	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	while (1) {
		uint8_t dgram[LORA_UDP_HDR_SIZE + LORA_UDP_MAX_FRAME];
		uint8_t frame[LORA_UDP_MAX_FRAME];
		int16_t rssi;
		int8_t snr;
		int len;

		if ((data->cb == NULL && atomic_get(&data->sync_rx)) ||
		    !lora_udp_bottom_rx_ready(&data->bottom)) {
			k_sleep(K_MSEC(1));
			continue;
		}

		len = lora_udp_bottom_recv(&data->bottom, dgram, sizeof(dgram));
		if (len < 0) {
			continue;
		}

		len = lora_udp_parse(dgram, len, frame, sizeof(frame), &rssi, &snr);
		if (len < 0) {
			continue;
		}

		if (data->cb) {
			data->cb(dev, frame, (uint16_t)len, rssi, snr, data->user_data);
		}
	}
}

static int lora_udp_config(const struct device *dev, const struct lora_modem_config *config)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(config);

	/* Carries raw bytes over UDP: SF/BW/frequency/power don't apply. */
	return 0;
}

static uint32_t lora_udp_airtime(const struct device *dev, uint32_t data_len)
{
	ARG_UNUSED(dev);

	/*
	 * Not a real on-air time -- UDP delivery is effectively instant.
	 * Just a plausible-enough estimate (roughly SF12/BW125) so lora_star's
	 * ACK-window sizing produces a sensible, testable timeout instead of 0.
	 */
	return 50 + 2 * data_len;
}

static int lora_udp_send(const struct device *dev, uint8_t *data, uint32_t data_len)
{
	struct lora_udp_data *dev_data = dev->data;
	uint8_t dgram[LORA_UDP_HDR_SIZE + LORA_UDP_MAX_FRAME];

	if (data_len > LORA_UDP_MAX_FRAME) {
		return -EINVAL;
	}

	sys_put_le16((uint16_t)(int16_t)(tx_rssi != INT32_MAX ? tx_rssi : 0), dgram);
	dgram[2] = (uint8_t)(int8_t)(tx_snr != INT32_MAX ? tx_snr : 0);
	dgram[3] = 0;
	memcpy(dgram + LORA_UDP_HDR_SIZE, data, data_len);

	return lora_udp_bottom_send(&dev_data->bottom, dgram, LORA_UDP_HDR_SIZE + data_len);
}

static int lora_udp_send_async(const struct device *dev, uint8_t *data, uint32_t data_len,
			       struct k_poll_signal *async)
{
	int ret = lora_udp_send(dev, data, data_len);

	if (async) {
		k_poll_signal_raise(async, ret);
	}

	return ret;
}

static int lora_udp_recv(const struct device *dev, uint8_t *data, uint8_t size, k_timeout_t timeout,
			 int16_t *rssi, int8_t *snr)
{
	struct lora_udp_data *dev_data = dev->data;
	k_timepoint_t end = sys_timepoint_calc(timeout);
	int ret = -EAGAIN;

	atomic_set(&dev_data->sync_rx, 1);

	do {
		if (lora_udp_bottom_rx_ready(&dev_data->bottom)) {
			uint8_t dgram[LORA_UDP_HDR_SIZE + LORA_UDP_MAX_FRAME];
			int len = lora_udp_bottom_recv(&dev_data->bottom, dgram, sizeof(dgram));

			if (len >= 0) {
				len = lora_udp_parse(dgram, len, data, size, rssi, snr);
			}
			if (len >= 0) {
				ret = len;
				break;
			}
		}
		k_sleep(K_MSEC(1));
	} while (!sys_timepoint_expired(end));

	atomic_set(&dev_data->sync_rx, 0);

	return ret;
}

static int lora_udp_recv_async(const struct device *dev, lora_recv_cb cb, void *user_data)
{
	struct lora_udp_data *dev_data = dev->data;

	dev_data->cb = cb;
	dev_data->user_data = user_data;

	return 0;
}

static DEVICE_API(lora, lora_udp_driver_api) = {
	.config = lora_udp_config,
	.airtime = lora_udp_airtime,
	.send = lora_udp_send,
	.send_async = lora_udp_send_async,
	.recv = lora_udp_recv,
	.recv_async = lora_udp_recv_async,
};

static int lora_udp_init(const struct device *dev)
{
	struct lora_udp_data *data = dev->data;
	const char *group = mcast_group ? mcast_group : LORA_UDP_DEFAULT_GROUP;
	unsigned int port = mcast_port != UINT32_MAX ? mcast_port : LORA_UDP_DEFAULT_PORT;
	int ret;

	ret = lora_udp_bottom_open(&data->bottom, group, port);
	if (ret < 0) {
		LOG_ERR("%s: failed to join %s:%u: %d", dev->name, group, port, ret);
		return ret;
	}

	LOG_INF("%s: on air %s:%u", dev->name, group, port);

	k_thread_create(&data->rx_thread, data->rx_stack, data->rx_stack_size, lora_udp_rx_thread,
			(void *)dev, NULL, NULL, K_PRIO_COOP(LORA_UDP_RX_THREAD_PRIO), 0,
			K_NO_WAIT);
	k_thread_name_set(&data->rx_thread, dev->name);

	return 0;
}

#define LORA_UDP_INIT(inst)                                                                        \
	static K_KERNEL_STACK_DEFINE(lora_udp_rx_stack_##inst,                                     \
				     CONFIG_ARCH_POSIX_RECOMMENDED_STACK_SIZE);                    \
	static struct lora_udp_data lora_udp_data_##inst = {                                       \
		.bottom = {.rx_fd = -1, .tx_fd = -1},                                              \
		.rx_stack = lora_udp_rx_stack_##inst,                                              \
		.rx_stack_size = K_KERNEL_STACK_SIZEOF(lora_udp_rx_stack_##inst),                  \
	};                                                                                         \
	DEVICE_DT_INST_DEFINE(inst, lora_udp_init, NULL, &lora_udp_data_##inst, NULL, POST_KERNEL, \
			      CONFIG_LORA_INIT_PRIORITY, &lora_udp_driver_api);

DT_INST_FOREACH_STATUS_OKAY(LORA_UDP_INIT)

static void add_lora_udp_cmdline_opts(void)
{
	static struct args_struct_t lora_udp_opts[] = {
		{
			.option = "lora-udp-group",
			.name = "ipv4",
			.type = 's',
			.dest = (void *)&mcast_group,
			.descript = "Multicast group simulating the LoRa channel shared by "
				    "all lora_udp radios (default " LORA_UDP_DEFAULT_GROUP ")",
		},
		{
			.option = "lora-udp-port",
			.name = "port",
			.type = 'u',
			.dest = (void *)&mcast_port,
			.descript = "UDP port of the simulated LoRa channel; radios only "
				    "hear each other if they share group and port "
				    "(default " LORA_UDP_DEFAULT_PORT_STR ")",
		},
		{
			.option = "lora-udp-rssi",
			.name = "dBm",
			.type = 'i',
			.dest = (void *)&tx_rssi,
			.descript = "RSSI other radios report for this process's "
				    "transmissions, to simulate its distance (default 0)",
		},
		{
			.option = "lora-udp-snr",
			.name = "dB",
			.type = 'i',
			.dest = (void *)&tx_snr,
			.descript = "SNR other radios report for this process's "
				    "transmissions (default 0)",
		},
		ARG_TABLE_ENDMARKER,
	};

	native_add_command_line_opts(lora_udp_opts);
}

NATIVE_TASK(add_lora_udp_cmdline_opts, PRE_BOOT_1, 10);
