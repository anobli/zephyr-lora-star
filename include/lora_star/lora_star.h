/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief LoRa Star public API: start the stack, send and receive frames.
 */

#ifndef LORA_STAR_H
#define LORA_STAR_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/slist.h>
#include <lora_star/frame.h>
#include <lora_star/duty_cycle.h>

/** Device EUI length in bytes (EUI-64). */
#define LS_DEV_EUI_SIZE 8U

/* Protocol context, defined below. */
struct ls_ctx;

/**
 * @brief Filter criteria for a registered frame callback.
 *
 * Each field acts as a wildcard when set to @ref LS_TYPE_NONE (type)
 * or @ref LS_BCAST_ADDR (src, dst), matching any value in that position.
 */
struct ls_frame_filter {
	/** Frame type to match, or @ref LS_TYPE_NONE to match any type. */
	enum ls_frame_type type;
	/** Source address to match, or @ref LS_BCAST_ADDR to match any source. */
	uint16_t src;
	/** Destination address to match, or @ref LS_BCAST_ADDR to match any destination. */
	uint16_t dst;
};

/**
 * @brief Frame receive callback type.
 *
 * Invoked from the LoRa Star thread when a received frame matches a registered
 * filter.  The callback must not block for long.
 *
 * The sender's ACK tells that the frame was received, whatever this returns.
 * A result it must know is sent back in a frame of its own: e.g. a node that
 * drives a valve sends the state the valve is in.
 *
 * @param ctx        LoRa Star context.
 * @param frame      Received frame.  Valid only for the duration of the call.
 * @param user_data  Opaque pointer supplied at registration time.
 * @return 0 if the frame was handled; the next matching handler then gets it.
 *         A negative errno if it could not be: the error is logged and counted
 *         (@ref ls_stats::rx_handler_errors), and the next handlers do not
 *         get the frame.
 */
typedef int (*ls_frame_cb)(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data);

/**
 * @brief One entry in the frame handler registry.
 *
 * @note Internal — use @ref ls_register_frame_cb() to register handlers.
 */
struct ls_frame_handler {
	/** Filter that selects which frames trigger this handler. */
	struct ls_frame_filter filter;
	/** Callback to invoke on a matching frame. */
	ls_frame_cb cb;
	/** Opaque pointer forwarded to @p cb. */
	void *user_data;
};

/** @brief Role a device plays in the network. */
enum ls_role {
	/** Node: joins a coordinator and talks only to it. */
	LS_ROLE_NODE,
	/** Coordinator: owns the network and its node table. */
	LS_ROLE_COORDINATOR,
};

/**
 * @brief Traffic counters (see @ref ls_get_stats()).
 *
 * Counted since @ref ls_init() or the last @ref ls_reset_stats().  Only
 * @c uint32_t fields: they wrap around.
 */
struct ls_stats {
	/** Frames handed to the radio successfully, retransmissions included. */
	uint32_t tx_frames;
	/** Frames the radio failed to send. */
	uint32_t tx_errors;
	/** Retransmissions after a response did not arrive in time. */
	uint32_t tx_retries;
	/** Requests that got no response after all retransmissions. */
	uint32_t tx_timeouts;
	/** Frames received from the radio with a valid size. */
	uint32_t rx_frames;
	/** Frames received with an invalid size. */
	uint32_t rx_malformed;
	/** DATA/ACK frames dropped: no session with their sender. */
	uint32_t rx_no_session;
	/** DATA/ACK frames dropped: MIC check or decryption failed. */
	uint32_t rx_mic_errors;
	/**
	 * DATA/ACK frames dropped as replays: their counter was already seen,
	 * or is too far below the highest (see @ref ls_session::rx_window).
	 */
	uint32_t rx_replays;
	/** Frames dropped because the LoRa Star event queue was full. */
	uint32_t rx_queue_full;
	/** Received frames a handler failed on (see @ref ls_frame_cb). */
	uint32_t rx_handler_errors;
	/** Frames dropped: another protocol version. */
	uint32_t rx_bad_version;
	/** Frames dropped: another network's (NETID). */
	uint32_t rx_foreign_net;
	/** DATA/ACK frames dropped: addressed to another device. */
	uint32_t rx_not_mine;
	/** ACK frames dropped: no acknowledged frame counter in their payload. */
	uint32_t rx_bad_payload;
	/** Retransmitted DATA acknowledged again, not delivered again. */
	uint32_t rx_dup_reacked;
	/** ACKs not sent: too late for the sender's window. */
	uint32_t tx_ack_late;
	/** Frames not sent: they did not fit in the duty cycle. */
	uint32_t tx_dc_refused;
	/**
	 * Settings writes that failed, or values read back damaged (at boot
	 * included, before any listener: see @ref LS_NOTIFY_STORAGE_ERROR).
	 */
	uint32_t storage_errors;
};

/**
 * @brief Session with a peer, established by the join handshake.
 *
 * A node has one, with the coordinator (@ref ls_ctx); the coordinator has
 * one per node (@ref coord_node).  RAM only: a session disappears on either
 * side's reboot, and the next join starts another one.  Every join derives a
 * new key, so a frame from an earlier session fails its MIC.
 */
struct ls_session {
	/** Session key; valid only while @c active is true. */
	uint8_t key[LS_NETWORK_KEY_SIZE];
	/** Highest counter of the frames accepted from the peer; 0 after a join. */
	uint32_t rx_fcnt;
	/**
	 * Frames accepted below @c rx_fcnt: bit n set if rx_fcnt - n was
	 * (bit 0: rx_fcnt itself). A frame up to 31 below the highest is
	 * accepted once: a retransmission keeps its counter, and frames sent
	 * meanwhile (ACKs) may have overtaken it.
	 */
	uint32_t rx_window;
	/** Counter of the last DATA accepted from the peer with ACK_REQ. */
	uint32_t last_req_fcnt;
	/** ACKs sent again for @c last_req_fcnt (its copies), up to LS_MAX_REACKS. */
	uint8_t reacks;
	/** Counter of the last frame sent to the peer; 0 after a join. */
	uint32_t tx_fcnt;
	/** Differs for every session started (never 0): see ls_session_start(). */
	uint32_t gen;
	/** True once the join handshake completed. */
	bool active;
	/** Node: DLSEQ of the last downlink received in this session. */
	uint8_t dl_seq;
};

/** @cond INTERNAL */
/** Number of counters in @ref ls_stats. */
#define LS_STATS_COUNT (sizeof(struct ls_stats) / sizeof(uint32_t))
/** @endcond */

/**
 * @brief LoRa Star protocol context.
 *
 * Holds the radio device, the role and address, the network key and the
 * registered handlers.  Obtain a pointer via @ref ls_init(); do not
 * allocate or copy this struct directly.
 *
 * @note Fields prefixed with @c _ are internal; access them only through the
 *       public API.
 */
struct ls_ctx {
	/** LoRa radio device used for all TX and RX operations. */
	const struct device *radio_dev;

	/**
	 * Role this device plays: the boot role after @ref ls_init() (see
	 * @ref ls_get_boot_role()), @ref LS_ROLE_COORDINATOR after
	 * @ref ls_init_coord().  Use @ref ls_is_coordinator() rather than
	 * comparing @c own_addr with LS_COORD_ADDR: an unaddressed node
	 * must never be mistaken for the coordinator.
	 */
	enum ls_role role;

	/**
	 * Own short address stamped as SRC on every transmitted frame:
	 * @ref LS_COORD_ADDR on the coordinator, the address the coordinator
	 * assigned on a node, or @ref LS_ADDR_UNASSIGNED before that.
	 */
	uint16_t own_addr;

	/** @cond INTERNAL */
	/** Network ID of @c _netid_key (see ls_get_network_id()). */
	uint16_t _netid;
	/** Network key @c _netid was derived from. */
	uint8_t _netid_key[LS_NETWORK_KEY_SIZE];
	/** @c _netid is set. */
	bool _netid_valid;
	/** @endcond */

	/**
	 * Counter of the last frame sent outside a session (PAIR_ACCEPT,
	 * JOIN_ACCEPT).  The frames of a session use the session's own
	 * counter, @ref ls_session::tx_fcnt.
	 *
	 * RAM only: 0 at boot, and again each time a node joins.
	 */
	uint32_t fcnt;

	/**
	 * Long-term network key, persisted to Settings.
	 *
	 * Generated by the coordinator, received by a node when it pairs, or
	 * set by @ref ls_network_key_update() or the compile-time default.
	 * It signs JOIN_REQ and the coordinator's notices, and the key of each
	 * session is derived from it.  All zeros when there is none.
	 */
	uint8_t network_key[LS_NETWORK_KEY_SIZE];
	/** @c network_key was read from Settings at boot. */
	bool network_key_found;

	/**
	 * Keep the radio in continuous receive mode.
	 *
	 * When false, the radio receives only while a request waits for its
	 * response.  Set by @ref ls_init_coord(); change it with
	 * @ref ls_set_rx_always_on().
	 */
	bool always_on_rx;

	/** @cond INTERNAL */
	/** Events for the LoRa Star thread (struct ls_event). */
	struct k_msgq _msgq;
	/** Registered frame callbacks; a free entry has a NULL @c cb. */
	struct ls_frame_handler _handlers[CONFIG_LORA_STAR_MAX_FRAME_CBS];
	/** Protects @c _handlers; held while the callbacks run. */
	struct k_mutex _handlers_lock;
	/** Registered @ref ls_notify_listener. */
	sys_slist_t _listeners;
	/** Protects @c _listeners; held while the listeners run. */
	struct k_mutex _listeners_lock;
	/** The counters of @ref ls_stats, in the same order. */
	atomic_t _stats[LS_STATS_COUNT];
	/** Node: its session with the coordinator. */
	struct ls_session _session;
	/** The radio receives (see ls_mac_rx_update()). */
	bool _rx_on;
	/** The radio receives as a coordinator (on the uplink frequency). */
	bool _rx_coord;
	/** A request waits for its response: receive. */
	bool _rx_listen;
	/** SF of the request's response, when _rx_listen. */
	uint8_t _rx_listen_sf;
	/** SF the radio receives at, when _rx_on. */
	uint8_t _rx_sf;
	/**
	 * Until when (k_uptime_get()) the coordinator listens at
	 * LS_PAIRING_SF, for its pairing.  LoRa Star thread only.
	 */
	int64_t _pairing_sf_until;
	/**
	 * Until when a node sends its frames of LS_SF_PAIRING_WINDOW
	 * at LS_PAIRING_SF, as its PAIR_ACCEPT said.  LoRa Star thread only.
	 */
	int64_t _pairing_sf_send_until;
	/**
	 * MICs of the node's last DATA frames sent: a SESSION_UNKNOWN names
	 * one of them (see ls_sent_mic_take()).
	 */
	uint8_t _sent_mics[4][LS_MIC_SIZE];
	/** Entry of @c _sent_mics the next DATA frame goes to. */
	uint8_t _sent_mic_next;
	/** Airtime spent per band (LoRa Star thread only). */
	struct ls_dc _dc;
	/** @endcond */
};

/**
 * @brief Initialise the LoRa Star stack.
 *
 * Configures the radio, initialises the RX queue, and starts the protocol
 * thread.  Restores the network key from Settings (or applies the
 * compile-time default).  On @c CONFIG_LORA_STAR_NODE builds, a node that
 * holds a network key then starts the join handshake automatically, which
 * gets it an address and a fresh session — see lora_star/join.h; its outcome
 * is reported as @ref LS_NOTIFY_JOIN.  A node's address is never persisted:
 * it comes from the coordinator on every join.  The radio receives only
 * during response windows; call @ref ls_set_rx_always_on() to receive at
 * any time.
 *
 * @param lora_dev  LoRa radio device (e.g. @c DEVICE_DT_GET(DT_ALIAS(lora0))).
 * @return Pointer to the static @ref ls_ctx instance, or NULL if @p lora_dev
 *         is NULL or the radio cannot be configured.  If Settings cannot be
 *         initialised, the stack starts without the saved key and role
 *         (warning logged).
 */
struct ls_ctx *ls_init(const struct device *lora_dev);

/**
 * @brief Get the LoRa Star protocol context.
 *
 * @return Pointer to the static @ref ls_ctx instance, initialised by @ref ls_init().
 */
struct ls_ctx *ls_get_ctx(void);

#ifdef CONFIG_LORA_STAR_NODE
/**
 * @brief Get this device's DevEUI.
 *
 * The first @ref LS_DEV_EUI_SIZE bytes of the hardware device ID, zero-padded
 * when the ID is shorter (e.g. 4 bytes on native_sim), so the DevEUI is the
 * same every time it is read.
 *
 * @param dev_eui Buffer receiving the DevEUI.
 * @return 0 on success, negative errno if the device ID is unavailable
 *         (@p dev_eui is then all zeros).
 */
int ls_get_dev_eui(uint8_t dev_eui[LS_DEV_EUI_SIZE]);
#endif

#ifdef CONFIG_LORA_STAR_COORDINATOR

/* Coordinator context, see lora_star/coord.h. */
struct ls_coord_ctx;

/**
 * @brief Per-node record persisted by the coordinator.
 *
 * Stored in Settings under `ls/coord/node/<addr>` and mirrored in the
 * in-RAM node table.  The node's session, renewed by every join, is kept in
 * RAM (see @ref coord_node).
 * Populated by the join handshake (see lora_star/join.h), or directly via
 * @c ls_coord_add_node() for nodes provisioned out of band.
 */
struct ls_node_record {
	/** Device EUI — uniquely identifies the node across pairing sessions. */
	uint8_t dev_eui[LS_DEV_EUI_SIZE];
	/**
	 * JoinCnt of the node's last join accepted: a JOIN_REQ with a lower
	 * one is a replay. 0 until the first join.
	 */
	uint32_t join_cnt;
} __packed;

/**
 * @brief Entry in the coordinator's in-RAM node table.
 *
 * The coordinator fills @c session, or @c pending, when it accepts a join of
 * the node (see lora_star/join.h).  Only @c rec is saved to Settings; the
 * rest is lost when the coordinator reboots.
 */
struct coord_node {
	/** Slot is occupied. */
	bool active;
	/** Assigned short address. */
	uint16_t short_addr;
	/** Persistent record: DevEUI and JoinCnt. */
	struct ls_node_record rec;
	/** Session with the node, active once a join of it was accepted. */
	struct ls_session session;
	/**
	 * Session of a join the node may not have completed (its JOIN_ACCEPT
	 * may be lost), while @c session works: it replaces @c session once
	 * one of the node's frames verifies with it.
	 */
	struct ls_session pending;
	/** Coordinator nonce of the join with JoinCnt rec.join_cnt, to answer its copies. */
	uint8_t accept_nonce[4];
	/** @c accept_nonce is set (RAM only: lost on reboot). */
	bool accept_cached;
	/**
	 * Uptime (ms) of the last SESSION_UNKNOWN notice sent to this node, or 0
	 * if none has been sent yet. ls_coord_notify_allowed() uses it to space
	 * the notices, so that forged frames cannot use up the airtime.
	 */
	int64_t last_notify_uptime;
};

/**
 * @brief Complete coordinator-role initialisation.
 *
 * Call once after @ref ls_init().  In order:
 *  - generates and saves a random network key, if the device has none (with
 *    @c CONFIG_LORA_STAR_DEFAULT_NETWORK_KEY, it has the default one),
 *  - takes the coordinator role and address (@ref LS_COORD_ADDR),
 *  - restores the node table from Settings (see lora_star/coord.h),
 *  - accepts joins: any node that holds the network key can join, paired
 *    or not (see lora_star/join.h),
 *  - keeps the radio receiving.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno on failure.
 */
int ls_init_coord(struct ls_ctx *ctx);
#endif

/**
 * @brief Check whether the network key has been set.
 *
 * @param ctx  LoRa Star context.
 * @return true if @p ctx->network_key has been set, false otherwise.
 */
bool ls_is_network_key_set(const struct ls_ctx *ctx);

/**
 * @brief Check whether a working session is currently active.
 *
 * For a node: true once it joined.  Until then @ref ls_send_data() and the
 * other sends fail with @c -ENOTCONN.  Pairing gives the node the network
 * key (see @ref ls_is_network_key_set()); the join then starts the session.
 *
 * A coordinator has one session per node: see @ref ls_status::sessions.
 *
 * @param ctx  LoRa Star context.
 * @return true if the node has a session; false if it has none, and always
 *         on a coordinator.
 */
bool ls_is_session_active(const struct ls_ctx *ctx);

/**
 * @brief Snapshot of the stack state (see @ref ls_get_status()).
 */
struct ls_status {
	/** Role this device plays. */
	enum ls_role role;
	/** Own short address; @ref LS_ADDR_UNASSIGNED on a node not joined yet. */
	uint16_t addr;
	/** A network key is set (see @ref ls_is_network_key_set()). */
	bool network_key_set;
	/** Node: a session with the coordinator is active. */
	bool session_active;
	/**
	 * A request is waiting for its response, retransmissions included,
	 * or waiting for its turn.
	 */
	bool busy;
	/**
	 * Counter of the last frame sent: to the coordinator, on a node with
	 * a session; else outside sessions (see @ref ls_ctx::fcnt).
	 */
	uint32_t fcnt;
	/** Coordinator: nodes in the node table; 0 on a node. */
	uint16_t nodes;
	/** Coordinator: nodes with an active session; 0 on a node. */
	uint16_t sessions;
};

/**
 * @brief Take a consistent snapshot of the stack state.
 *
 * The snapshot is taken in the LoRa Star thread, so it never sees a frame
 * half processed; the caller waits for it.  May be called from that thread
 * too (e.g. from a frame or notification callback).  Not from an ISR, nor
 * from the system work queue: the radio driver ends a transmission from
 * it, which the LoRa Star thread may be waiting for.  The other calls that
 * wait for the LoRa Star thread are refused there the same way, with
 * -EDEADLK.
 *
 * @param ctx     LoRa Star context, initialised by @ref ls_init().
 * @param status  Filled with the snapshot.
 * @return 0 on success, -EINVAL if @p status is NULL, -ENODEV if
 *         @ref ls_init() was not called, -EWOULDBLOCK from an ISR,
 *         -EDEADLK from the system work queue.
 */
int ls_get_status(struct ls_ctx *ctx, struct ls_status *status);

/**
 * @brief Read the traffic counters.
 *
 * Each counter is read atomically, but not all of them at the same instant.
 * Safe from any context.
 *
 * @param ctx    LoRa Star context.
 * @param stats  Filled with the counters.
 */
void ls_get_stats(struct ls_ctx *ctx, struct ls_stats *stats);

/**
 * @brief Reset the traffic counters to 0.
 *
 * @param ctx  LoRa Star context.
 */
void ls_reset_stats(struct ls_ctx *ctx);

/** Size of a network key check value, in bytes (see @ref ls_network_key_kcv()). */
#define LS_KCV_SIZE 4U

/**
 * @brief Compute the check value of the network key.
 *
 * KCV = AES-CMAC(network key, "lora_star kcv"), first @ref LS_KCV_SIZE
 * bytes.  Devices with the same network key have the same KCV, and the key
 * cannot be found from it: it can be shown and compared freely (e.g. by
 * tests, or on a support call).
 *
 * @param ctx  LoRa Star context.
 * @param kcv  Receives the check value.
 * @return 0 on success, -ENOENT if no network key is set, -EIO on crypto
 *         failure, or an error of @ref ls_get_status() (-ENODEV,
 *         -EWOULDBLOCK, -EDEADLK).
 */
int ls_network_key_kcv(struct ls_ctx *ctx, uint8_t kcv[LS_KCV_SIZE]);

/**
 * @brief Replace the network key.
 *
 * Saves @p key to Settings, then uses it and drops every session, since they
 * were derived from the old key.  A node also forgets its address, then joins
 * the new network on its own (with @c CONFIG_LORA_STAR_JOIN_RETRY; else it
 * joins with @ref ls_join_start() or at the next boot).  A coordinator keeps
 * its node table and cancels the queued downlinks.
 * Runs in the LoRa Star thread, the caller waits.  Not from an ISR.
 *
 * @param ctx  LoRa Star context.
 * @param key  New 16-byte network key; must not be all zeros.
 * @return 0 on success, -EINVAL on a NULL or all-zero key, negative errno if
 *         it could not be saved (nothing changed then), or an error of
 *         @ref ls_get_status() (-ENODEV, -EWOULDBLOCK, -EDEADLK).
 */
int ls_network_key_update(struct ls_ctx *ctx, const uint8_t key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Replace the network key with a random one.
 *
 * Like @ref ls_network_key_update().  Meant for a coordinator starting a
 * new network: every node must then be paired again.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, -EIO if no random number could be generated, or an
 *         error of @ref ls_network_key_update().
 */
int ls_network_key_generate(struct ls_ctx *ctx);

/**
 * @brief Forget the network key.
 *
 * Deletes it from Settings, zeroes it, and drops every session (a node also
 * forgets its address, a coordinator cancels the queued downlinks).  The
 * device is then unpaired.  Runs in the LoRa Star thread, the caller waits.
 * Not from an ISR.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, negative errno if it could not be deleted (nothing
 *         changed then), or an error of @ref ls_get_status() (-ENODEV,
 *         -EWOULDBLOCK, -EDEADLK).
 */
int ls_network_key_clear(struct ls_ctx *ctx);

/**
 * @brief Drop the current session(s).
 *
 * On a node, the session with the coordinator; on a coordinator, the
 * session of every node.  Addresses and keys are kept.  DATA and ACK frames
 * are then refused until a new join.  A node whose session is cleared here
 * joins when asked to with @ref ls_join_start(): its automatic retries stop.
 * A coordinator answers the DATA it can no longer verify with
 * SESSION_UNKNOWN, which makes the node join.  Runs in the LoRa Star thread,
 * the caller waits.  Not from an ISR.
 *
 * @param ctx  LoRa Star context.
 * @return 0 on success, -ENODEV if @ref ls_init() was not called,
 *         -EWOULDBLOCK from an ISR, -EDEADLK from the system work queue.
 */
int ls_session_clear(struct ls_ctx *ctx);

/**
 * @brief Keep the radio receiving, or only during response windows.
 *
 * A node normally listens only while it waits for a response; with RX
 * always on, it also receives DATA frames the coordinator sends it directly.
 * It tells the coordinator when it joins: a change made in a session applies
 * to the downlinks (see @c ls_coord_send()) from the next join.  A
 * coordinator always listens.  Runs in the LoRa Star thread, the caller
 * waits.  Not from an ISR.
 *
 * @param ctx  LoRa Star context.
 * @param on   true to keep receiving.
 * @return 0 on success, -ENOTSUP to turn it off on a coordinator, negative
 *         errno from the radio, or an error of @ref ls_get_status()
 *         (-ENODEV, -EWOULDBLOCK, -EDEADLK).
 */
int ls_set_rx_always_on(struct ls_ctx *ctx, bool on);

/**
 * @brief Role to boot as.
 *
 * The role saved in Settings by @ref ls_set_boot_role(). Without one, @ref LS_ROLE_NODE
 * when the node role is built, @ref LS_ROLE_COORDINATOR otherwise.  @ref ls_init()
 * brings the device up in this role, except the coordinator service itself:
 * call @ref ls_init_coord() when this is @ref LS_ROLE_COORDINATOR.
 *
 * @param ctx  LoRa Star context.
 * @return The role to boot as.
 */
enum ls_role ls_get_boot_role(const struct ls_ctx *ctx);

/**
 * @brief Choose the role to boot as.
 *
 * Saved to Settings; applies from the next boot.
 *
 * @param ctx   LoRa Star context.
 * @param role  Role to boot as.
 * @return 0 on success, -EINVAL if @p ctx is NULL, -ENOTSUP if @p role is not
 *         built in, negative errno if it could not be saved.
 */
int ls_set_boot_role(struct ls_ctx *ctx, enum ls_role role);

/**
 * @brief Check whether this device runs as the coordinator.
 *
 * @param ctx LoRa Star context.
 * @return true if @c ls_ctx::role is @ref LS_ROLE_COORDINATOR, false on a node.
 */
static inline bool ls_is_coordinator(const struct ls_ctx *ctx)
{
	return ctx != NULL && ctx->role == LS_ROLE_COORDINATOR;
}

/*
 * Frames: receive and send (both roles)
 */

/**
 * @brief Register a frame receive callback with a filter.
 *
 * The callback is invoked from the LoRa Star thread whenever a received frame
 * matches all non-wildcard fields in @p filter.  Up to
 * @c CONFIG_LORA_STAR_MAX_FRAME_CBS handlers may be registered simultaneously.
 *
 * @param ctx        LoRa Star context.
 * @param filter     Match criteria; zero or @ref LS_BCAST_ADDR fields act as wildcards.
 * @param cb         Callback to invoke on a matching frame.
 * @param user_data  Opaque pointer forwarded to @p cb.
 * @return Pointer to the registered handler on success, NULL if the registry is
 *         full, or if @p ctx, @p filter or @p cb is NULL.
 *         Pass this pointer to @ref ls_unregister_frame_cb() to remove the handler.
 */
struct ls_frame_handler *ls_register_frame_cb(struct ls_ctx *ctx,
					      const struct ls_frame_filter *filter, ls_frame_cb cb,
					      void *user_data);

/**
 * @brief Register a DATA frame callback.
 *
 * Equivalent to @ref ls_register_frame_cb() with a filter of type
 * @ref LS_TYPE_DATA, any source, and the given destination.  Pass
 * @ref LS_BCAST_ADDR as @p dst to receive DATA frames addressed to any node
 * (useful on the coordinator).
 *
 * A DATA filter also matches an ACK carrying a downlink payload
 * (@ref LS_FLAG_ACK_PENDING, queued on the coordinator with
 * @c ls_coord_send()): @p cb then gets that ACK frame, whose payload is the
 * downlink.
 *
 * @param ctx        LoRa Star context.
 * @param dst        Destination address to match, or @ref LS_BCAST_ADDR for any.
 * @param cb         Callback to invoke on a matching frame.
 * @param user_data  Opaque pointer forwarded to @p cb.
 * @return The handler, for @ref ls_unregister_frame_cb(), or NULL if the
 *         registry is full, or if @p ctx or @p cb is NULL.
 */
struct ls_frame_handler *ls_register_data_cb(struct ls_ctx *ctx, uint16_t dst, ls_frame_cb cb,
					     void *user_data);

/**
 * @brief Unregister a frame callback.
 *
 * Removes the handler previously returned by @ref ls_register_frame_cb().
 * Passing a NULL or already-removed handler is safe and has no effect.
 *
 * Waits for a callback that is running to return: once this returns, the
 * callback is not called again, and its user data can be freed.  So it
 * must not be called with a lock held that a frame callback takes.  A
 * callback may unregister itself.  Not from an ISR.
 *
 * @param ctx      LoRa Star context.
 * @param handler  Pointer returned by @ref ls_register_frame_cb().
 */
void ls_unregister_frame_cb(struct ls_ctx *ctx, struct ls_frame_handler *handler);

/**
 * @brief Send a DATA frame without waiting for an acknowledgement.
 *
 * Blocking: returns once the frame has been transmitted.  The frame is
 * sent from this device's address, encrypted and signed with the session key.
 *
 * @warning Blocks for the whole transmission: up to 7.6 s for the longest
 * frame at SF12 and coding rate 4/8.  Do not call from the system workqueue, a k_work handler, or
 * an ISR.  Use @ref ls_send_data_async() instead.
 *
 * @param ctx   LoRa Star context.
 * @param dst   Destination short address.
 * @param data  Application payload buffer.
 * @param len   Payload length in bytes.
 * @return 0 on success, -EAGAIN if it does not fit in the duty cycle (see
 *         ls_dc_wait_ms()), -EDEADLK from the LoRa Star thread (e.g. a
 *         frame callback: use @ref ls_send_data_async()) or from the system
 *         work queue, -EWOULDBLOCK from an ISR, an error of
 *         @ref ls_send_data_async(), or that of the radio.
 */
int ls_send_data(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len);

/**
 * @brief Send a DATA frame and wait for an ACK.
 *
 * Blocking: after each attempt, waits for the ACK during a response window.
 * The window is the airtime of the DATA frame, plus that of the longest ACK
 * (which carries a downlink), plus @c CONFIG_LORA_STAR_ACK_GUARD_MS and 1 s
 * for the peer to process the frame.
 * Retries up to @c CONFIG_LORA_STAR_TX_MAX_RETRIES times with
 * @c CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS base backoff plus random jitter.
 *
 * @warning Can block for more than a minute across the retries: at SF12, one
 * attempt with a long frame takes over 20 s.  Do not call from the system
 * workqueue, a k_work handler, or an ISR.  Use
 * @ref ls_send_data_ack_async() instead.
 *
 * @param ctx   LoRa Star context.
 * @param dst   Destination short address.
 * @param data  Application payload buffer.
 * @param len   Payload length in bytes.
 * @return 0 on ACK received, -ETIMEDOUT if all retries are exhausted,
 *         -EAGAIN if an attempt did not fit in the duty cycle (see
 *         ls_dc_wait_ms()), -EDEADLK from the LoRa Star thread (e.g. a
 *         frame callback: use @ref ls_send_data_ack_async()) or from the
 *         system work queue, -EWOULDBLOCK from an ISR, an error of
 *         @ref ls_send_data_ack_async(), or that of the radio.
 */
int ls_send_data_ack(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len);

/**
 * @brief Completion callback type for async send operations.
 *
 * Invoked from the LoRa Star thread once the send has completed (or
 * failed).  The callback must not block for long.
 *
 * @param ret        0 on success, or:
 *                   -ETIMEDOUT when no attempt of a frame sent with
 *                   @ref ls_send_data_ack_async() got an ACK,
 *                   -EAGAIN when the frame (or a retry) did not fit in the
 *                   duty cycle: nothing more was sent,
 *                   -ENOTCONN when the session ended before the frame was
 *                   sent,
 *                   -EBUSY when too many frames already wait for their ACK,
 *                   another negative errno when the radio failed.
 * @param user_data  Opaque pointer given with the callback.
 */
typedef void (*ls_send_cb)(int ret, void *user_data);

/**
 * @brief Send a DATA frame without waiting for an acknowledgement (async).
 *
 * Copies @p data into the event queue and returns immediately.  @p done_cb is
 * called from the LoRa Star thread once the frame has been transmitted (or on failure).
 *
 * Safe to call from any context including ISRs, GPIO callbacks, and the
 * system workqueue.
 *
 * @param ctx        LoRa Star context.
 * @param dst        Destination short address.
 * @param data       Application payload buffer, or NULL when @p len is 0.
 * @param len        Payload length in bytes (0 to @ref LS_MAX_PAYLOAD_SIZE).
 * @param done_cb    Completion callback, or NULL.
 * @param user_data  Opaque pointer forwarded to @p done_cb.
 * @return 0 if the frame was queued, -ENOMSG if the event queue is full,
 *         -ENOTCONN if there is no session with @p dst, -EINVAL on invalid
 *         arguments.  @p done_cb is called only when 0 is returned.
 */
int ls_send_data_async(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len,
		       ls_send_cb done_cb, void *user_data);

/**
 * @brief Send a DATA frame and wait for an ACK (async).
 *
 * Copies @p data into the event queue and returns immediately.  @p done_cb is
 * called from the LoRa Star thread with the result (see @ref ls_send_cb): 0
 * once the ACK is received.  One such frame is in flight at a time: the next
 * ones wait for it to end, up to 4 of them.
 *
 * Safe to call from any context including ISRs, GPIO callbacks, and the
 * system workqueue.
 *
 * @param ctx        LoRa Star context.
 * @param dst        Destination short address.
 * @param data       Application payload buffer, or NULL when @p len is 0.
 * @param len        Payload length in bytes (0 to @ref LS_MAX_PAYLOAD_SIZE).
 * @param done_cb    Completion callback, or NULL.
 * @param user_data  Opaque pointer forwarded to @p done_cb.
 * @return 0 if the frame was queued, -ENOMSG if the event queue is full,
 *         -ENOTCONN if there is no session with @p dst, -EINVAL on invalid
 *         arguments.  @p done_cb is called only when 0 is returned.
 */
int ls_send_data_ack_async(struct ls_ctx *ctx, uint16_t dst, const uint8_t *data, size_t len,
			   ls_send_cb done_cb, void *user_data);

/*
 * Stack notifications
 */

/** @brief Kind of stack notification (see @ref ls_notify_register()). */
enum ls_notify_type {
	/**
	 * Node: a join handshake ended, whoever started it (boot, pairing,
	 * session recovery or the application).  @c result is 0 on success,
	 * and @c addr is then the address the coordinator assigned.
	 */
	LS_NOTIFY_JOIN,
	/**
	 * Coordinator: a join of a node was accepted, and the answer is about
	 * to be sent.  @c addr and @c dev_eui identify the node; @c result is
	 * always 0.
	 */
	LS_NOTIFY_NODE_JOIN,
	/**
	 * Persistent storage (Settings) could not be written, or a value
	 * read back was damaged: @c result is the error.  The stack carries
	 * on (see @ref ls_stats.storage_errors); a fault that lasts may need
	 * a reboot, which the application decides.  Faults found during
	 * ls_init() (the loads, the join at boot) come before any listener
	 * could register: check storage_errors after it.
	 */
	LS_NOTIFY_STORAGE_ERROR,
};

/** @brief A stack notification. */
struct ls_notify {
	/** What happened. */
	enum ls_notify_type type;
	/** 0 on success, negative errno on failure. */
	int result;
	/** Short address concerned, @ref LS_ADDR_UNASSIGNED if none. */
	uint16_t addr;
	/** DevEUI concerned (8 bytes), or NULL; valid only during the call. */
	const uint8_t *dev_eui;
};

/**
 * @brief Notification callback.
 *
 * Called from the LoRa Star thread: it must not block.  It may register
 * listeners or unregister its own, but not unregister another one.
 *
 * @param ctx        LoRa Star context.
 * @param notify     The notification; valid only during the call.
 * @param user_data  Opaque pointer from the listener.
 */
typedef void (*ls_notify_cb)(struct ls_ctx *ctx, const struct ls_notify *notify, void *user_data);

/**
 * @brief Listener for stack notifications.
 *
 * Owned by the caller and must stay valid while registered.
 */
struct ls_notify_listener {
	/** Called for every notification. */
	ls_notify_cb cb;
	/** Forwarded to @c cb. */
	void *user_data;
	/** @cond INTERNAL */
	/** Link in @c ls_ctx::_listeners. */
	sys_snode_t _node;
	/** @endcond */
};

/**
 * @brief Start receiving stack notifications.
 *
 * Unlike a completion callback, which reports the outcome of one operation
 * to whoever started it, a listener sees every notification, including those
 * of operations the stack starts on its own (e.g. the join at boot).
 *
 * @param ctx       LoRa Star context.
 * @param listener  Listener with @c cb set; must not already be registered.
 */
void ls_notify_register(struct ls_ctx *ctx, struct ls_notify_listener *listener);

/**
 * @brief Stop receiving stack notifications.
 *
 * Waits for a running listener to return, like
 * @ref ls_unregister_frame_cb(): not with a lock held that a listener
 * takes.  A listener may unregister itself, but no other listener.
 *
 * @param ctx       LoRa Star context.
 * @param listener  A registered listener; ignored if not registered.
 */
void ls_notify_unregister(struct ls_ctx *ctx, struct ls_notify_listener *listener);

/**
 * @brief Perform a factory reset.
 *
 * Erases what the device saved: its network key, its boot role, the node
 * table (coordinator) and the airtime kept across reboots.  The counters that
 * protect from replays stay: JoinCnt on a node, BootCnt on a coordinator.
 *
 * With @c CONFIG_REBOOT, the device then reboots and this does not return.
 * Without it, the state in RAM stays in use until the next reboot.
 *
 * @return 0.  A Settings key that could not be erased is ignored.
 */
int ls_factory_reset(void);

#endif /* LORA_STAR_H */
