/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * "Bottom"/Linux/host side of the lora_udp driver: built in the
 * native_simulator runner context with the host libC (real sockets), called
 * from the "embedded" side (lora_udp.c) -- same split as
 * drivers/bluetooth/hci/userchan_bottom.c, for the same reason: avoid mixing
 * host socket headers into a translation unit built against Zephyr's own
 * libc.
 *
 * The "air" is an IPv4 multicast group on the loopback interface, with
 * TTL 0 so nothing ever leaves the host. Every process that joins the group
 * hears every frame, like radios sharing a channel.
 */

/* struct ip_mreq and SO_REUSEPORT are not part of strict POSIX. */
#define _DEFAULT_SOURCE

#include "lora_udp_bottom.h"

#include <errno.h>
#include <string.h>
#include <poll.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <nsi_errno.h>

static int open_rx(struct lora_udp_bottom *b)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(b->port),
		.sin_addr.s_addr = b->group,
	};
	struct ip_mreq mreq = {
		.imr_multiaddr.s_addr = b->group,
		.imr_interface.s_addr = htonl(INADDR_LOOPBACK),
	};
	int one = 1;
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) {
		return -errno;
	}

	/* Every radio on the air binds the same group:port. */
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0 ||
	    bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
		int err = -errno;

		close(fd);
		return err;
	}

	return fd;
}

static int open_tx(struct lora_udp_bottom *b)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = 0,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	socklen_t addr_len = sizeof(addr);
	struct in_addr ifaddr = {.s_addr = htonl(INADDR_LOOPBACK)};
	unsigned char ttl = 0;  /* never leave the host */
	unsigned char loop = 1; /* deliver to the other local processes */
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) {
		return -errno;
	}

	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    getsockname(fd, (struct sockaddr *)&addr, &addr_len) < 0 ||
	    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &ifaddr, sizeof(ifaddr)) < 0 ||
	    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) < 0 ||
	    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) < 0) {
		int err = -errno;

		close(fd);
		return err;
	}

	b->self_port = addr.sin_port;

	return fd;
}

int lora_udp_bottom_open(struct lora_udp_bottom *b, const char *group, unsigned int port)
{
	struct in_addr group_addr;
	int ret;

	b->rx_fd = -1;
	b->tx_fd = -1;

	if (inet_pton(AF_INET, group, &group_addr) != 1 ||
	    !IN_MULTICAST(ntohl(group_addr.s_addr)) || port == 0 || port > UINT16_MAX) {
		return -NSI_ERRNO_MID_EINVAL;
	}

	b->group = group_addr.s_addr;
	b->port = (uint16_t)port;

	ret = open_rx(b);
	if (ret < 0) {
		return -nsi_errno_to_mid(-ret);
	}
	b->rx_fd = ret;

	ret = open_tx(b);
	if (ret < 0) {
		close(b->rx_fd);
		b->rx_fd = -1;
		return -nsi_errno_to_mid(-ret);
	}
	b->tx_fd = ret;

	return 0;
}

void lora_udp_bottom_close(struct lora_udp_bottom *b)
{
	if (b->rx_fd >= 0) {
		close(b->rx_fd);
		b->rx_fd = -1;
	}
	if (b->tx_fd >= 0) {
		close(b->tx_fd);
		b->tx_fd = -1;
	}
}

int lora_udp_bottom_send(struct lora_udp_bottom *b, const uint8_t *data, size_t len)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(b->port),
		.sin_addr.s_addr = b->group,
	};

	if (sendto(b->tx_fd, data, len, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		return -nsi_errno_to_mid(errno);
	}

	return 0;
}

bool lora_udp_bottom_rx_ready(struct lora_udp_bottom *b)
{
	struct pollfd pollfd = {.fd = b->rx_fd, .events = POLLIN};

	return poll(&pollfd, 1, 0) == 1;
}

int lora_udp_bottom_recv(struct lora_udp_bottom *b, uint8_t *data, size_t size)
{
	struct sockaddr_in src;
	socklen_t src_len = sizeof(src);
	ssize_t ret;

	ret = recvfrom(b->rx_fd, data, size, 0, (struct sockaddr *)&src, &src_len);
	if (ret < 0) {
		return -nsi_errno_to_mid(errno);
	}

	/* A radio doesn't hear itself: drop the loopback copy of our own TX. */
	if (src.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && src.sin_port == b->self_port) {
		return -NSI_ERRNO_MID_EAGAIN;
	}

	return (int)ret;
}
