/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Host side of the simulated radio (native_sim): UDP multicast sockets.
 */

#ifndef DRIVERS_LORA_LORA_UDP_BOTTOM_H
#define DRIVERS_LORA_LORA_UDP_BOTTOM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * One simulated radio attached to the shared "air": a UDP multicast group on
 * the host loopback interface.
 *
 * Two sockets are needed so a radio can recognise (and drop) the copy of its
 * own transmissions that multicast loopback hands back: every transmitter
 * sends from its own ephemeral port (@c self_port), while all receivers
 * share the group port.
 */
struct lora_udp_bottom {
	int rx_fd;          /**< Bound to group:port, member of the group */
	int tx_fd;          /**< Bound to 127.0.0.1, any free port */
	uint32_t group;     /**< Multicast group, network byte order */
	uint16_t port;      /**< Group port, host byte order */
	uint16_t self_port; /**< tx_fd's local port, network byte order */
};

/**
 * @brief Join the simulated air.
 *
 * @param b     Radio state to fill in.
 * @param group IPv4 multicast group (dotted quad, 224.0.0.0/4).
 * @param port  UDP port shared by every radio on this air.
 * @return 0 on success, -errno (mid-layer) on failure.
 */
int lora_udp_bottom_open(struct lora_udp_bottom *b, const char *group, unsigned int port);

/**
 * @brief Leave the air and close both sockets.
 *
 * @param b  Radio state; its sockets may be closed already.
 */
void lora_udp_bottom_close(struct lora_udp_bottom *b);

/**
 * @brief Transmit one frame to every other radio on the air.
 *
 * @param b     Radio state.
 * @param data  The frame.
 * @param len   Its length in bytes.
 * @return 0 on success, -errno (mid-layer) on failure.
 */
int lora_udp_bottom_send(struct lora_udp_bottom *b, const uint8_t *data, size_t len);

/**
 * @brief Check whether a datagram is waiting to be read.  Returns at once.
 *
 * @param b  Radio state.
 * @return true if there is one.
 */
bool lora_udp_bottom_rx_ready(struct lora_udp_bottom *b);

/**
 * @brief Read one waiting frame, if any.
 *
 * The echo of this radio's own transmissions is consumed and dropped.
 *
 * @param b     Radio state.
 * @param data  Receives the frame.
 * @param size  Size of @p data; what is beyond is lost.
 * @return Number of bytes read (>= 0) on success, -errno (mid-layer) on
 * failure. -EAGAIN when nothing was waiting or the datagram was our own echo.
 */
int lora_udp_bottom_recv(struct lora_udp_bottom *b, uint8_t *data, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* DRIVERS_LORA_LORA_UDP_BOTTOM_H */
