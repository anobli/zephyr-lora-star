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
 * announces itself to the coordinator on every boot with JOIN_REQ, signed with
 * that key. The coordinator checks the signature and that the JoinCnt is a
 * new one, assigns the node a short address (the same one every time, kept per
 * DevEUI in the node table), and both sides derive a fresh session key and
 * start its frame counters at 0. Join is the only way a node gets an
 * address; the node does not persist it.
 *
 * Because the session key is different every time, a frame captured from a
 * previous session fails MIC verification under the new key: the frame
 * counters can stay in RAM. What is saved is the JoinCnt, on both sides: it
 * goes up with each join, so that an old JOIN_REQ is recognised as a replay.
 *
 * This is a distinct handshake from pairing: pairing's ECDH exchange is how
 * a device gets the network key in the first place (once, requiring
 * physical proximity); join is how it establishes a working session with
 * that key (every boot, no proximity requirement — trust comes from
 * already holding the key).
 *
 * A node rebooting is not the only way a session goes stale — the
 * coordinator keeps the sessions in RAM too, so it loses them all when it
 * reboots, while the nodes still use theirs. The node then joins again on its
 * own, when it gets one of two notices signed with the network key, or none:
 *  - @ref LS_TYPE_SESSION_UNKNOWN, the answer to a DATA frame asking for an
 *    ACK that the coordinator cannot verify,
 *  - @ref LS_TYPE_COORD_HELLO, broadcast a few times after the coordinator
 *    boots, for the nodes that are listening,
 *  - after CONFIG_LORA_STAR_REJOIN_AFTER_TIMEOUTS uplinks in a row without
 *    an ACK.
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
 * @param result    0 on success, -ETIMEDOUT if no attempt got an answer,
 *                  -EAGAIN if a JOIN_REQ did not fit in the duty cycle,
 *                  -ECANCELED if a pairing replaced this join, another
 *                  negative errno on other failures.
 * @param user_data Opaque pointer supplied to @ref ls_join_start().
 */
typedef void (*ls_join_done_cb)(struct ls_ctx *ctx, int result, void *user_data);

/**
 * @brief Start the join handshake asynchronously.
 *
 * Saves the next JoinCnt, broadcasts a JOIN_REQ with it, signed with the
 * network key, and waits for a valid JOIN_ACCEPT, with up to
 * @c CONFIG_LORA_STAR_TX_MAX_RETRIES retries. On success, starts a new
 * session, its counters at 0, and sets @p ctx->own_addr to the address the
 * coordinator assigned (RAM only: the coordinator keeps it per DevEUI and
 * returns it on every join). The outcome is also reported to listeners as
 * @ref LS_NOTIFY_JOIN.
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
 * @return 0 if the join was started (@p done_cb will be called), -EINVAL if
 *         @p ctx or @p dev_eui is NULL, -EBUSY if a join is already in
 *         flight, -ENOTSUP on the coordinator, -ENOMSG if the event queue is
 *         full, or the Settings error if the JoinCnt cannot be saved.
 */
int ls_join_start(struct ls_ctx *ctx, const uint8_t dev_eui[LS_DEV_EUI_SIZE],
		  ls_join_done_cb done_cb, void *user_data);

#endif /* CONFIG_LORA_STAR_NODE */

#endif /* LORA_STAR_JOIN_H */
