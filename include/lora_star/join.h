/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file join.h
 * @brief Session (re)establishment handshake for already-keyed devices.
 *
 * A device that already holds the network key — because it was paired
 * earlier (see lora_star/pairing.h) or provisioned with a fixed key —
 * announces itself to the coordinator on every boot with JOIN_REQ. The
 * coordinator challenges it to prove it holds the network key and, on
 * success, assigns it a short address (the same one every time, kept per
 * DevEUI in the node table), and both sides derive a fresh session key and
 * reset their frame counters to 0. Join is the only way a node gets an
 * address; the node does not persist it.
 *
 * Because the session key is different every time, a frame captured from a
 * previous session fails MIC verification under the new key — replay
 * protection comes from session freshness, not from a saved counter, so
 * nothing about FCNT needs to be persisted on either side.
 *
 * This is a distinct handshake from pairing: pairing's ECDH exchange is how
 * a device gets the network key in the first place (once, requiring
 * physical proximity); join is how it establishes a working session with
 * that key (every boot, no proximity requirement — trust comes from
 * already holding the key).
 *
 * A node rebooting is not the only way a session goes stale — the
 * coordinator's session state is RAM-only too, so a coordinator reboot
 * silently drops every node's session while the nodes themselves stay up
 * and none the wiser. Two network-key-signed notices close that gap without
 * either side persisting anything: LS_TYPE_SESSION_UNKNOWN, sent back to a
 * node whose DATA/ACK the coordinator can no longer verify, and
 * LS_TYPE_COORD_HELLO, broadcast a few times right after the coordinator
 * boots. Both are handled automatically by ls_join_node_init(); see
 * its doc comment for which failure mode each one covers.
 */

#ifndef LORA_STAR_JOIN_H
#define LORA_STAR_JOIN_H

#include <lora_star/lora_star.h>

#ifdef CONFIG_LORA_STAR_NODE

/**
 * @brief Completion callback type for the join handshake.
 *
 * Called from the LoRa Star thread context.
 *
 * @param ctx       LoRa Star context.
 * @param result    0 on success, -ETIMEDOUT if all retries were exhausted,
 *                  another negative errno on hard failure.
 * @param user_data Opaque pointer supplied to @ref ls_join_start().
 */
typedef void (*ls_join_done_cb)(struct ls_ctx *ctx, int result, void *user_data);

/**
 * @brief Start the join handshake asynchronously.
 *
 * Generates a fresh nonce, broadcasts a JOIN_REQ signed with the network
 * key, and waits for a valid JOIN_ACCEPT. On success, installs a fresh
 * session key, resets @p ctx->fcnt and the RX anti-replay checkpoint to 0,
 * and sets @p ctx->own_addr to the address the coordinator assigned (RAM
 * only: the coordinator keeps it per DevEUI and returns it on every join).
 * The outcome is also reported to listeners as @ref LS_NOTIFY_JOIN. Retries up to
 * @c CONFIG_LORA_STAR_TX_MAX_RETRIES times with backoff, reusing the same
 * retry machinery as pairing and ordinary sends.
 *
 * Called automatically by @ref ls_init() when the node holds a network key,
 * and by the pairing handshake right after a fresh pairing completes — most
 * applications never need to call this directly.
 * It is exposed for an application that wants to manually re-establish a
 * session after detecting it has gone stale (e.g. repeated ACK timeouts
 * following a coordinator reboot).
 *
 * @param ctx        LoRa Star context; @p ctx->network_key must already be set.
 * @param dev_eui    This device's DevEUI (e.g. from @ref ls_get_dev_eui()).
 * @param done_cb    Called with the result; may be NULL.
 * @param user_data  Forwarded to @p done_cb.
 * @return 0 if the handshake was submitted, -EBUSY if a join is already in
 *         flight, -ENOTSUP on the coordinator, negative errno on other
 *         errors.
 */
int ls_join_start(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
		  ls_join_done_cb done_cb, void *user_data);

#endif /* CONFIG_LORA_STAR_NODE */

#endif /* LORA_STAR_JOIN_H */
