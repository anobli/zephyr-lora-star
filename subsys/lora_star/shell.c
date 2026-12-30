/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * "lora_star" shell: a CLI to drive and inspect LoRa Star, by hand or from
 * test scripts, the same way on native_sim and on hardware.
 *
 * Output contract, which scripts rely on:
 *
 *  - A command prints zero or more "key: value" lines, then exactly one of
 *        Done
 *        Error <errno> (<NAME>): <message>
 *  - Asynchronous events print one line each, at any time:
 *        [ls] <event> key=value ...
 *    where a "result" key is "ok", or the errno name on failure.
 *
 * Events go to the shell that ran the last lora_star command, or to the
 * serial shell until then.  Logs are never part of the contract.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>
#ifdef CONFIG_SHELL_BACKEND_SERIAL
#include <zephyr/shell/shell_uart.h>
#endif
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>

#include <lora_star/lora_star.h>
#include <lora_star/coord.h>
#include <lora_star/join.h>
#ifdef CONFIG_LORA_STAR_PAIRING
#include <lora_star/pairing.h>
#endif

#include "coord_internal.h"
#include "duty_cycle_internal.h"
#include "event.h"
#include "mac.h"

/*
 * Output helpers
 */

static const struct {
	int err;
	const char *name;
} err_names[] = {
	{EPERM, "EPERM"},         {ENOENT, "ENOENT"},       {EIO, "EIO"},
	{E2BIG, "E2BIG"},         {EAGAIN, "EAGAIN"},       {ENOMEM, "ENOMEM"},
	{EFAULT, "EFAULT"},       {EBUSY, "EBUSY"},         {ENODEV, "ENODEV"},
	{EINVAL, "EINVAL"},       {ENOSPC, "ENOSPC"},       {ENOMSG, "ENOMSG"},
	{ENOEXEC, "ENOEXEC"},     {EMSGSIZE, "EMSGSIZE"},   {ENOTSUP, "ENOTSUP"},
	{ENOTCONN, "ENOTCONN"},   {ETIMEDOUT, "ETIMEDOUT"}, {EALREADY, "EALREADY"},
	{ECANCELED, "ECANCELED"}, {EEXIST, "EEXIST"},
};

static const char *err_name(int err)
{
	if (err < 0) {
		err = -err;
	}

	ARRAY_FOR_EACH(err_names, i) {
		if (err_names[i].err == err) {
			return err_names[i].name;
		}
	}

	return "EUNKNOWN";
}

/* Value of an event's "result" key. */
static const char *result_str(int result)
{
	return result == 0 ? "ok" : err_name(result);
}

/* Where asynchronous events are printed. */
static const struct shell *event_sh;

static void use_shell(const struct shell *sh)
{
	event_sh = sh;
}

#define EVENT(fmt, ...)                                                                            \
	do {                                                                                       \
		if (event_sh) {                                                                    \
			shell_print(event_sh, "[ls] " fmt, ##__VA_ARGS__);                         \
		}                                                                                  \
	} while (0)

static int done(const struct shell *sh)
{
	shell_print(sh, "Done");
	return 0;
}

/* Print the error line; returns err as a negative errno. */
static int fail(const struct shell *sh, int err, const char *msg)
{
	if (err > 0) {
		err = -err;
	}

	shell_print(sh, "Error %d (%s): %s", -err, err_name(err), msg);
	return err;
}

static const char *yes_no(bool b)
{
	return b ? "yes" : "no";
}

static const char *role_str(enum ls_role role)
{
	return role == LS_ROLE_COORDINATOR ? "coordinator" : "node";
}

/* EUI as 16 hex digits; buf must hold 2 * LS_DEV_EUI_SIZE + 1 chars. */
static const char *eui_str(const uint8_t *eui, char *buf)
{
	bin2hex(eui, LS_DEV_EUI_SIZE, buf, 2 * LS_DEV_EUI_SIZE + 1);
	return buf;
}

/*
 * Argument parsing
 */

static int parse_addr(const char *s, uint16_t *addr)
{
	char *end;
	unsigned long v = strtoul(s, &end, 0);

	if (*s == '\0' || *end != '\0' || v > UINT16_MAX) {
		return -EINVAL;
	}

	*addr = (uint16_t)v;
	return 0;
}

/* Hex string to bytes; returns the length, or a negative errno. */
static int parse_hex(const char *s, uint8_t *buf, size_t buf_len)
{
	size_t hex_len = strlen(s);
	size_t len;

	if (hex_len == 0 || hex_len % 2 != 0) {
		return -EINVAL;
	}
	if (hex_len / 2 > buf_len) {
		return -EMSGSIZE;
	}

	len = hex2bin(s, hex_len, buf, buf_len);
	return len == hex_len / 2 ? (int)len : -EINVAL;
}

/*
 * Asynchronous events
 */

static int on_rx(struct ls_ctx *ctx, struct ls_frame *frame, void *user_data)
{
	char hex[2 * LS_MAX_PAYLOAD_SIZE + 1] = "";
	uint8_t *payload;
	size_t len;

	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);

	ls_frame_get_payload(frame, &payload, &len);
	bin2hex(payload, len, hex, sizeof(hex));

	EVENT("rx type=%s src=0x%04x dst=0x%04x fcnt=%u rssi=%d ack_req=%s len=%zu data=%s",
	      ls_frame_get_type(frame) == LS_TYPE_ACK ? "ack" : "data", ls_frame_get_src(frame),
	      ls_frame_get_dst(frame), ls_frame_get_fcnt(frame), frame->rssi,
	      yes_no(ls_frame_get_flags(frame) & LS_FLAG_ACK_REQ), len, hex);

	/* Let the application see it too. */
	return 0;
}

static void on_notify(struct ls_ctx *ctx, const struct ls_notify *notify, void *user_data)
{
	char eui[2 * LS_DEV_EUI_SIZE + 1];

	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);

	switch (notify->type) {
	case LS_NOTIFY_JOIN:
		if (notify->result == 0) {
			EVENT("join result=ok addr=0x%04x", notify->addr);
		} else {
			EVENT("join result=%s", result_str(notify->result));
		}
		break;
	case LS_NOTIFY_NODE_JOIN:
		EVENT("node_join addr=0x%04x eui=%s", notify->addr, eui_str(notify->dev_eui, eui));
		break;
	case LS_NOTIFY_STORAGE_ERROR:
		EVENT("storage_error result=%s", result_str(notify->result));
		break;
	}
}

static struct ls_notify_listener notify_listener = {
	.cb = on_notify,
};

void ls_shell_init(struct ls_ctx *ctx)
{
#ifdef CONFIG_SHELL_BACKEND_SERIAL
	if (!event_sh) {
		event_sh = shell_backend_uart_get_ptr();
	}
#endif

	ls_notify_register(ctx, &notify_listener);
	(void)ls_register_data_cb(ctx, LS_BCAST_ADDR, on_rx, NULL);
}

/* Completion of a send or downlink; user_data is its id. */
static void on_send_done(int ret, void *user_data)
{
	EVENT("send id=%u result=%s", (unsigned int)(uintptr_t)user_data, result_str(ret));
}

static atomic_t next_id = ATOMIC_INIT(1);

/*
 * Commands: information
 */

static int cmd_info(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();

	ARG_UNUSED(argv);
	use_shell(sh);

	if (argc != 1) {
		return fail(sh, -EINVAL, "usage: info");
	}

	shell_print(
		sh, "roles: %s%s%s", IS_ENABLED(CONFIG_LORA_STAR_COORDINATOR) ? "coordinator" : "",
		IS_ENABLED(CONFIG_LORA_STAR_COORDINATOR) && IS_ENABLED(CONFIG_LORA_STAR_NODE) ? ","
											      : "",
		IS_ENABLED(CONFIG_LORA_STAR_NODE) ? "node" : "");
	shell_print(sh, "pairing: %s", yes_no(IS_ENABLED(CONFIG_LORA_STAR_PAIRING)));
	shell_print(sh, "uplink_frequency: %u", CONFIG_LORA_STAR_UPLINK_FREQUENCY);
	shell_print(sh, "downlink_frequency: %u", CONFIG_LORA_STAR_DOWNLINK_FREQUENCY);
	shell_print(sh, "tx_power: %d", CONFIG_LORA_STAR_TX_POWER_DBM);
	shell_print(sh, "max_payload: %u", LS_MAX_PAYLOAD_SIZE);
	shell_print(sh, "max_frame_airtime_ms: %u", ls_mac_airtime_ms(ctx, LS_MAX_FRAME_SIZE));
	shell_print(sh, "tx_max_retries: %d", CONFIG_LORA_STAR_TX_MAX_RETRIES);
	shell_print(sh, "tx_retry_backoff_ms: %d", CONFIG_LORA_STAR_TX_RETRY_BACKOFF_MS);
	shell_print(sh, "ack_guard_ms: %d", CONFIG_LORA_STAR_ACK_GUARD_MS);
	/* The longest response window of a DATA request. */
	shell_print(sh, "ack_window_ms: %u",
		    ls_resp_window_ms(ctx, LS_MAX_PAYLOAD_SIZE, LS_MAX_PAYLOAD_SIZE));
	shell_print(sh, "debug: %s", yes_no(IS_ENABLED(CONFIG_LORA_STAR_SHELL_DEBUG)));
#ifdef CONFIG_LORA_STAR_PAIRING
	shell_print(sh, "pairing_window_s: %d", CONFIG_LORA_STAR_PAIRING_WINDOW_S);
	shell_print(sh, "pairing_rssi_dbm: %d", CONFIG_LORA_STAR_PAIRING_RSSI_THRESHOLD_DBM);
#endif
#ifdef CONFIG_LORA_STAR_COORDINATOR
	shell_print(sh, "max_nodes: %d", CONFIG_LORA_STAR_MAX_NODES);
#endif
	return done(sh);
}

static int cmd_airtime(const struct shell *sh, size_t argc, char **argv)
{
	char *end;
	unsigned long len;

	use_shell(sh);

	if (argc != 2) {
		return fail(sh, -EINVAL, "usage: airtime <payload length>");
	}

	len = strtoul(argv[1], &end, 0);
	if (*end != '\0' || len > LS_MAX_PAYLOAD_SIZE) {
		return fail(sh, -EINVAL, "payload length out of range");
	}

	shell_print(sh, "airtime_ms: %u", ls_mac_airtime_ms(ls_get_ctx(), LS_FRAME_SIZE(len)));
	return done(sh);
}

#ifdef CONFIG_LORA_STAR_NODE
static int cmd_eui(const struct shell *sh, size_t argc, char **argv)
{
	uint8_t eui[LS_DEV_EUI_SIZE];
	char buf[2 * LS_DEV_EUI_SIZE + 1];
	int ret;

	ARG_UNUSED(argv);
	use_shell(sh);

	if (argc != 1) {
		return fail(sh, -EINVAL, "usage: eui");
	}

	ret = ls_get_dev_eui(eui);
	if (ret < 0) {
		return fail(sh, ret, "no device ID");
	}

	shell_print(sh, "eui: %s", eui_str(eui, buf));
	return done(sh);
}
#endif

static int cmd_state(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();
	struct ls_status st;
	struct ls_dc_info dc;
	uint8_t kcv[LS_KCV_SIZE];
	int ret;

	ARG_UNUSED(argv);
	use_shell(sh);

	if (argc != 1) {
		return fail(sh, -EINVAL, "usage: state");
	}

	ret = ls_get_status(ctx, &st);
	if (ret < 0) {
		return fail(sh, ret, "stack not initialised");
	}

	shell_print(sh, "role: %s", role_str(st.role));
	shell_print(sh, "addr: 0x%04x", st.addr);
	if (ls_network_key_kcv(ctx, kcv) == 0) {
		shell_print(sh, "netkey: %02x%02x%02x%02x", kcv[0], kcv[1], kcv[2], kcv[3]);
	} else {
		shell_print(sh, "netkey: none");
	}
	if (st.role == LS_ROLE_NODE) {
		shell_print(sh, "session: %s", yes_no(st.session_active));
	}
#ifdef CONFIG_LORA_STAR_PAIRING
	shell_print(sh, "pairing: %s", yes_no(ls_pairing_in_progress()));
#endif
	shell_print(sh, "busy: %s", yes_no(st.busy));
	shell_print(sh, "rx: %s", ctx->always_on_rx ? "on" : "off");
	shell_print(sh, "fcnt: %u", st.fcnt);
	if (st.role == LS_ROLE_COORDINATOR) {
		shell_print(sh, "nodes: %u", st.nodes);
		shell_print(sh, "sessions: %u", st.sessions);
	}
	if (ls_dc_get(ctx, &dc) == 0) {
		static const char *const levels[] = {"ok", "low", "full"};

		BUILD_ASSERT(ARRAY_SIZE(levels) == LS_DC_LEVEL_COUNT);

		shell_print(sh, "duty_used: %u", dc.used_ms);
		shell_print(sh, "duty_limit: %u", dc.limit_ms);
		shell_print(sh, "duty_level: %s", levels[dc.level]);
	}
	return done(sh);
}

static int cmd_addr(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_status st;
	int ret;

	ARG_UNUSED(argv);
	use_shell(sh);

	if (argc != 1) {
		return fail(sh, -EINVAL, "usage: addr");
	}

	ret = ls_get_status(ls_get_ctx(), &st);
	if (ret < 0) {
		return fail(sh, ret, "stack not initialised");
	}

	shell_print(sh, "addr: 0x%04x", st.addr);
	return done(sh);
}

static int cmd_role(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();
	enum ls_role role;
	int ret;

	use_shell(sh);

	if (argc == 2) {
		if (strcmp(argv[1], "node") == 0) {
			role = LS_ROLE_NODE;
		} else if (strcmp(argv[1], "coordinator") == 0) {
			role = LS_ROLE_COORDINATOR;
		} else {
			return fail(sh, -EINVAL, "role is node or coordinator");
		}

		ret = ls_set_boot_role(ctx, role);
		if (ret == -ENOTSUP) {
			return fail(sh, ret, "role not built in");
		} else if (ret < 0) {
			return fail(sh, ret, "could not save the role");
		}
	} else if (argc != 1) {
		return fail(sh, -EINVAL, "usage: role [node|coordinator]");
	}

	shell_print(sh, "role: %s", role_str(ctx->role));
	shell_print(sh, "boot_role: %s", role_str(ls_get_boot_role(ctx)));
	return done(sh);
}

static int print_kcv(const struct shell *sh, struct ls_ctx *ctx)
{
	uint8_t kcv[LS_KCV_SIZE];
	int ret;

	ret = ls_network_key_kcv(ctx, kcv);
	if (ret == -ENOENT) {
		return fail(sh, ret, "no network key");
	} else if (ret < 0) {
		return fail(sh, ret, "cannot compute the key check value");
	}

	shell_print(sh, "kcv: %02x%02x%02x%02x", kcv[0], kcv[1], kcv[2], kcv[3]);
	return done(sh);
}

#ifdef CONFIG_LORA_STAR_SHELL_DEBUG
static int netkey_debug(const struct shell *sh, struct ls_ctx *ctx, const char *arg)
{
	uint8_t key[LS_NETWORK_KEY_SIZE];
	char hex[2 * LS_NETWORK_KEY_SIZE + 1];
	int ret;

	if (strcmp(arg, "show") == 0) {
		if (!ls_is_network_key_set(ctx)) {
			return fail(sh, -ENOENT, "no network key");
		}
		bin2hex(ctx->network_key, sizeof(ctx->network_key), hex, sizeof(hex));
		shell_print(sh, "key: %s", hex);
	} else if (strcmp(arg, "generate") == 0) {
		ret = ls_network_key_generate(ctx);
		if (ret < 0) {
			return fail(sh, ret, "cannot generate the key");
		}
	} else if (strcmp(arg, "clear") == 0) {
		ret = ls_network_key_clear(ctx);
		if (ret < 0) {
			return fail(sh, ret, "cannot clear the key");
		}
		return done(sh);
	} else {
		if (strlen(arg) != 2 * LS_NETWORK_KEY_SIZE ||
		    parse_hex(arg, key, sizeof(key)) != LS_NETWORK_KEY_SIZE) {
			return fail(sh, -EINVAL, "the key is 32 hex digits");
		}
		ret = ls_network_key_update(ctx, key);
		memset(key, 0, sizeof(key));
		if (ret == -EINVAL) {
			return fail(sh, ret, "the key must not be all zeros");
		} else if (ret < 0) {
			return fail(sh, ret, "cannot set the key");
		}
	}

	return print_kcv(sh, ctx);
}
#endif

static int cmd_netkey(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();

	use_shell(sh);

#ifdef CONFIG_LORA_STAR_SHELL_DEBUG
	if (argc == 2) {
		return netkey_debug(sh, ctx, argv[1]);
	} else if (argc != 1) {
		return fail(sh, -EINVAL, "usage: netkey [show|generate|clear|<32 hex digits>]");
	}
#else
	ARG_UNUSED(argv);
	if (argc != 1) {
		return fail(sh, -EINVAL, "usage: netkey");
	}
#endif

	return print_kcv(sh, ctx);
}

static int cmd_dc(const struct shell *sh, size_t argc, char **argv)
{
	static const char *const levels[] = {"ok", "low", "full"};
	struct ls_ctx *ctx = ls_get_ctx();
	struct ls_dc_info dc;
	int ret;

	BUILD_ASSERT(ARRAY_SIZE(levels) == LS_DC_LEVEL_COUNT);
	use_shell(sh);

	if (argc > 2 || (argc == 2 && strcmp(argv[1], "reset") != 0)) {
		return fail(sh, -EINVAL, "usage: dc [reset]");
	}
	if (argc == 2) {
		if (!IS_ENABLED(CONFIG_LORA_STAR_SHELL_DEBUG)) {
			return fail(sh, -ENOTSUP, "dc reset needs CONFIG_LORA_STAR_SHELL_DEBUG");
		}
		ret = ls_dc_reset(ctx);
		if (ret < 0) {
			return fail(sh, ret, "stack not initialised");
		}
	}

	ret = ls_dc_get(ctx, &dc);
	if (ret < 0) {
		return fail(sh, ret, "stack not initialised");
	}
	shell_print(sh, "duty_used: %u", dc.used_ms);
	shell_print(sh, "duty_limit: %u", dc.limit_ms);
	shell_print(sh, "duty_level: %s", levels[dc.level]);
	shell_print(sh, "duty_enforced: %s", yes_no(IS_ENABLED(CONFIG_LORA_STAR_DUTY_CYCLE)));
	return done(sh);
}

static int cmd_stats(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();
	struct ls_stats s;

	use_shell(sh);

	if (argc == 2 && strcmp(argv[1], "reset") == 0) {
		ls_reset_stats(ctx);
		return done(sh);
	} else if (argc != 1) {
		return fail(sh, -EINVAL, "usage: stats [reset]");
	}

	ls_get_stats(ctx, &s);
	shell_print(sh, "tx_frames: %u", s.tx_frames);
	shell_print(sh, "tx_errors: %u", s.tx_errors);
	shell_print(sh, "tx_retries: %u", s.tx_retries);
	shell_print(sh, "tx_timeouts: %u", s.tx_timeouts);
	shell_print(sh, "rx_frames: %u", s.rx_frames);
	shell_print(sh, "rx_malformed: %u", s.rx_malformed);
	shell_print(sh, "rx_no_session: %u", s.rx_no_session);
	shell_print(sh, "rx_mic_errors: %u", s.rx_mic_errors);
	shell_print(sh, "rx_replays: %u", s.rx_replays);
	shell_print(sh, "rx_queue_full: %u", s.rx_queue_full);
	shell_print(sh, "rx_handler_errors: %u", s.rx_handler_errors);
	shell_print(sh, "rx_bad_version: %u", s.rx_bad_version);
	shell_print(sh, "rx_foreign_net: %u", s.rx_foreign_net);
	shell_print(sh, "rx_not_mine: %u", s.rx_not_mine);
	shell_print(sh, "rx_bad_payload: %u", s.rx_bad_payload);
	shell_print(sh, "rx_dup_reacked: %u", s.rx_dup_reacked);
	shell_print(sh, "tx_ack_late: %u", s.tx_ack_late);
	shell_print(sh, "tx_dc_refused: %u", s.tx_dc_refused);
	return done(sh);
}

#ifdef CONFIG_LORA_STAR_COORDINATOR

struct node_row {
	uint16_t addr;
	uint8_t eui[LS_DEV_EUI_SIZE];
	bool session;
};

/* Filled in the LoRa Star thread; shell commands do not run concurrently. */
static struct node_row node_rows[CONFIG_LORA_STAR_MAX_NODES];

static int nodes_sync_fn(struct ls_ctx *ctx, void *arg)
{
	struct ls_coord_ctx *coord = ls_coord_get();
	int n = 0;

	ARG_UNUSED(ctx);
	ARG_UNUSED(arg);

	for (int i = 0; i < CONFIG_LORA_STAR_MAX_NODES; i++) {
		if (!coord->nodes[i].active) {
			continue;
		}
		node_rows[n].addr = coord->nodes[i].short_addr;
		node_rows[n].session = coord->nodes[i].session.active;
		memcpy(node_rows[n].eui, coord->nodes[i].rec.dev_eui, LS_DEV_EUI_SIZE);
		n++;
	}

	return n;
}

static int nodes_list(const struct shell *sh, struct ls_ctx *ctx)
{
	char eui[2 * LS_DEV_EUI_SIZE + 1];
	int n;

	n = ls_call_sync(ctx, nodes_sync_fn, NULL);
	if (n < 0) {
		return fail(sh, n, "stack not initialised");
	}

	for (int i = 0; i < n; i++) {
		shell_print(sh, "node: addr=0x%04x eui=%s session=%s", node_rows[i].addr,
			    eui_str(node_rows[i].eui, eui), yes_no(node_rows[i].session));
	}
	shell_print(sh, "count: %d", n);
	return done(sh);
}

#ifdef CONFIG_LORA_STAR_SHELL_DEBUG
struct node_add_args {
	uint8_t eui[LS_DEV_EUI_SIZE];
	uint16_t addr;
	bool auto_addr;
};

/* Returns the assigned address, or a negative errno. */
static int node_add_sync_fn(struct ls_ctx *ctx, void *arg)
{
	struct node_add_args *a = arg;

	if (ls_coord_find_node_by_eui(a->eui) != NULL) {
		return -EEXIST;
	}
	if (a->auto_addr) {
		return ls_coord_add_node_auto(ctx, a->eui, NULL);
	}
	return ls_coord_add_node(ctx, a->eui, a->addr, NULL);
}

static int nodes_add(const struct shell *sh, struct ls_ctx *ctx, size_t argc, char **argv)
{
	struct node_add_args a = {.auto_addr = true};
	int ret;

	if (argc < 3 || argc > 4) {
		return fail(sh, -EINVAL, "usage: nodes add <eui> [<addr>]");
	}
	if (strlen(argv[2]) != 2 * LS_DEV_EUI_SIZE ||
	    parse_hex(argv[2], a.eui, sizeof(a.eui)) != LS_DEV_EUI_SIZE) {
		return fail(sh, -EINVAL, "the EUI is 16 hex digits");
	}
	if (argc == 4) {
		if (parse_addr(argv[3], &a.addr) < 0) {
			return fail(sh, -EINVAL, "bad node address");
		}
		a.auto_addr = false;
	}

	ret = ls_call_sync(ctx, node_add_sync_fn, &a);
	if (ret == -EEXIST) {
		return fail(sh, ret, "EUI or address already in the table");
	} else if (ret == -EINVAL) {
		return fail(sh, ret, "address out of range");
	} else if (ret == -ENOSPC) {
		return fail(sh, ret, "node table full");
	} else if (ret < 0) {
		return fail(sh, ret, "cannot add the node");
	}

	shell_print(sh, "addr: 0x%04x", ret);
	return done(sh);
}

static int node_del_sync_fn(struct ls_ctx *ctx, void *arg)
{
	return ls_coord_remove_node(ctx, (uint16_t)POINTER_TO_UINT(arg));
}

static int nodes_del(const struct shell *sh, struct ls_ctx *ctx, size_t argc, char **argv)
{
	uint16_t addr;
	int ret;

	if (argc != 3) {
		return fail(sh, -EINVAL, "usage: nodes del <addr>");
	}
	if (parse_addr(argv[2], &addr) < 0) {
		return fail(sh, -EINVAL, "bad node address");
	}

	ret = ls_call_sync(ctx, node_del_sync_fn, UINT_TO_POINTER(addr));
	if (ret == -ENOENT) {
		return fail(sh, ret, "unknown node");
	} else if (ret < 0) {
		return fail(sh, ret, "cannot remove the node");
	}

	return done(sh);
}
#endif /* CONFIG_LORA_STAR_SHELL_DEBUG */

static int cmd_nodes(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();

	use_shell(sh);

	if (!ls_is_coordinator(ctx)) {
		return fail(sh, -ENOTSUP, "not a coordinator");
	}
	if (argc == 1) {
		return nodes_list(sh, ctx);
	}
#ifdef CONFIG_LORA_STAR_SHELL_DEBUG
	if (strcmp(argv[1], "add") == 0) {
		return nodes_add(sh, ctx, argc, argv);
	} else if (strcmp(argv[1], "del") == 0) {
		return nodes_del(sh, ctx, argc, argv);
	}
	return fail(sh, -EINVAL, "usage: nodes [add <eui> [<addr>] | del <addr>]");
#else
	ARG_UNUSED(argv);
	return fail(sh, -EINVAL, "usage: nodes");
#endif
}

#endif /* CONFIG_LORA_STAR_COORDINATOR */

/*
 * Commands: actions
 */

#ifdef CONFIG_LORA_STAR_PAIRING

/* Runs in the LoRa Star thread, once the pairing started by cmd_pair ends. */
static void on_pair_done(struct ls_ctx *ctx, int result, const uint8_t *dev_eui, void *user_data)
{
	char eui[2 * LS_DEV_EUI_SIZE + 1];

	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);

	if (result == 0) {
		EVENT("pair result=ok eui=%s", eui_str(dev_eui, eui));
	} else {
		EVENT("pair result=%s", result_str(result));
	}
}

static int cmd_pair(const struct shell *sh, size_t argc, char **argv)
{
	int ret;

	use_shell(sh);

	if (argc == 2 && strcmp(argv[1], "stop") == 0) {
		ret = ls_pairing_cancel();
		if (ret == -EALREADY) {
			return fail(sh, ret, "no pairing in progress");
		} else if (ret < 0) {
			return fail(sh, ret, "cannot stop pairing");
		}
		return done(sh);
	} else if (argc != 1) {
		return fail(sh, -EINVAL, "usage: pair [stop]");
	}

	ret = ls_pairing_trigger(on_pair_done, NULL);
	if (ret == -EALREADY) {
		return fail(sh, ret, "pairing already in progress");
	} else if (ret < 0) {
		return fail(sh, ret, "cannot start pairing");
	}

	return done(sh);
}

#endif /* CONFIG_LORA_STAR_PAIRING */

#ifdef CONFIG_LORA_STAR_NODE
static int cmd_join(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();
	uint8_t eui[LS_DEV_EUI_SIZE];
	int ret;

	ARG_UNUSED(argv);
	use_shell(sh);

	if (argc != 1) {
		return fail(sh, -EINVAL, "usage: join");
	}
	if (ls_is_coordinator(ctx)) {
		return fail(sh, -ENOTSUP, "not a node");
	}
	if (!ls_is_network_key_set(ctx)) {
		return fail(sh, -ENOENT, "no network key");
	}

	ls_get_dev_eui(eui);
	/* The outcome is reported by the "join" event, whoever started it. */
	ret = ls_join_start(ctx, eui, NULL, NULL);
	if (ret < 0) {
		return fail(sh, ret, "cannot start the join");
	}

	return done(sh);
}
#endif

static int cmd_session(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();
	struct ls_status st;
	int ret;

	use_shell(sh);

	if (argc == 2 && strcmp(argv[1], "drop") == 0) {
		ret = ls_session_clear(ctx);
		if (ret < 0) {
			return fail(sh, ret, "cannot drop the session");
		}
		return done(sh);
	} else if (argc != 1) {
		return fail(sh, -EINVAL, "usage: session [drop]");
	}

	ret = ls_get_status(ctx, &st);
	if (ret < 0) {
		return fail(sh, ret, "stack not initialised");
	}

	if (st.role == LS_ROLE_COORDINATOR) {
		shell_print(sh, "sessions: %u", st.sessions);
	} else {
		shell_print(sh, "session: %s", yes_no(st.session_active));
	}
	return done(sh);
}

static int cmd_send(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();
	uint8_t data[LS_MAX_PAYLOAD_SIZE];
	unsigned int id;
	uint16_t dst;
	bool ack = false;
	int len, ret;

	use_shell(sh);

	if (argc == 4 && strcmp(argv[3], "ack") == 0) {
		ack = true;
	} else if (argc != 3) {
		return fail(sh, -EINVAL, "usage: send <dst> <hex data> [ack]");
	}

	if (parse_addr(argv[1], &dst) < 0) {
		return fail(sh, -EINVAL, "bad destination address");
	}
	len = parse_hex(argv[2], data, sizeof(data));
	if (len == -EMSGSIZE) {
		return fail(sh, len, "data too long");
	} else if (len < 0) {
		return fail(sh, len, "data must be an even number of hex digits");
	}

	id = (unsigned int)atomic_inc(&next_id);
	ret = ack ? ls_send_data_ack_async(ctx, dst, data, len, on_send_done, UINT_TO_POINTER(id))
		  : ls_send_data_async(ctx, dst, data, len, on_send_done, UINT_TO_POINTER(id));
	if (ret == -ENOTCONN) {
		return fail(sh, ret, "no session with the destination");
	} else if (ret < 0) {
		return fail(sh, ret, "cannot send");
	}

	shell_print(sh, "id: %u", id);
	return done(sh);
}

#ifdef CONFIG_LORA_STAR_SHELL_DEBUG
static int auto_ack_sync_fn(struct ls_ctx *ctx, void *arg)
{
	return ls_set_auto_ack(ctx, arg != NULL);
}

/* Received DATA is acknowledged by the stack; "ack off" stops it, to test timeouts. */
static int cmd_ack(const struct shell *sh, size_t argc, char **argv)
{
	bool on;

	use_shell(sh);

	if (argc != 2 || (strcmp(argv[1], "on") != 0 && strcmp(argv[1], "off") != 0)) {
		return fail(sh, -EINVAL, "usage: ack on|off");
	}
	on = strcmp(argv[1], "on") == 0;
	(void)ls_call_sync(ls_get_ctx(), auto_ack_sync_fn, on ? (void *)1 : NULL);
	shell_print(sh, "ack: %s", on ? "on" : "off");
	return done(sh);
}
#endif /* CONFIG_LORA_STAR_SHELL_DEBUG */

#ifdef CONFIG_LORA_STAR_COORDINATOR
static void on_downlink_done(int ret, void *user_data)
{
	EVENT("downlink id=%u result=%s", (unsigned int)(uintptr_t)user_data, result_str(ret));
}

static int cmd_downlink(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();
	uint8_t data[LS_MAX_DOWNLINK_SIZE];
	unsigned int id;
	uint16_t dst;
	int len, ret;

	use_shell(sh);

	if (argc != 3) {
		return fail(sh, -EINVAL, "usage: downlink <node addr> <hex data>");
	}
	if (!ls_is_coordinator(ctx)) {
		return fail(sh, -ENOTSUP, "not a coordinator");
	}
	if (parse_addr(argv[1], &dst) < 0) {
		return fail(sh, -EINVAL, "bad node address");
	}
	len = parse_hex(argv[2], data, sizeof(data));
	if (len == -EMSGSIZE) {
		return fail(sh, len, "data too long");
	} else if (len < 0) {
		return fail(sh, len, "data must be an even number of hex digits");
	}

	id = (unsigned int)atomic_inc(&next_id);
	ret = ls_coord_send(ctx, dst, data, len, on_downlink_done, UINT_TO_POINTER(id));
	if (ret == -ENOENT) {
		return fail(sh, ret, "unknown node");
	} else if (ret == -EBUSY) {
		return fail(sh, ret, "a downlink is already queued for this node");
	} else if (ret < 0) {
		return fail(sh, ret, "cannot queue the downlink");
	}

	shell_print(sh, "id: %u", id);
	return done(sh);
}
#endif

static int cmd_rx(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();
	int ret;

	use_shell(sh);

	if (argc == 2) {
		bool on;

		if (strcmp(argv[1], "on") == 0) {
			on = true;
		} else if (strcmp(argv[1], "off") == 0) {
			on = false;
		} else {
			return fail(sh, -EINVAL, "usage: rx [on|off]");
		}

		ret = ls_set_rx_always_on(ctx, on);
		if (ret == -ENOTSUP) {
			return fail(sh, ret, "a coordinator always listens");
		} else if (ret < 0) {
			return fail(sh, ret, "radio error");
		}
	} else if (argc != 1) {
		return fail(sh, -EINVAL, "usage: rx [on|off]");
	}

	shell_print(sh, "rx: %s", ctx->always_on_rx ? "on" : "off");
	return done(sh);
}

#ifdef CONFIG_LORA_STAR_SHELL_DEBUG

/* Called by the radio's receive callback, which never runs concurrently. */
static void on_raw_rx(struct ls_ctx *ctx, const uint8_t *data, size_t len, int16_t rssi, int8_t snr,
		      void *user_data)
{
	static char hex[2 * UINT8_MAX + 1];

	ARG_UNUSED(ctx);
	ARG_UNUSED(user_data);

	hex[0] = '\0';
	bin2hex(data, len, hex, sizeof(hex));
	EVENT("raw rssi=%d snr=%d len=%zu data=%s", rssi, snr, len, hex);
}

struct raw_tx_args {
	uint8_t data[UINT8_MAX];
	size_t len;
};

static int raw_tx_sync_fn(struct ls_ctx *ctx, void *arg)
{
	struct raw_tx_args *a = arg;
	struct ls_status st;
	int ret;

	/* The radio would be deaf for a while in the response window. */
	ret = ls_get_status(ctx, &st);
	if (ret < 0) {
		return ret;
	}
	if (st.busy) {
		return -EBUSY;
	}

	return ls_mac_send_raw(ctx, a->data, a->len);
}

/* Static: too big for the shell thread's stack, and commands never overlap. */
static struct raw_tx_args raw_tx_args;

static int cmd_raw(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx *ctx = ls_get_ctx();
	int len, ret;

	use_shell(sh);

	if (argc == 3 && strcmp(argv[1], "tx") == 0) {
		len = parse_hex(argv[2], raw_tx_args.data, sizeof(raw_tx_args.data));
		if (len == -EMSGSIZE) {
			return fail(sh, len, "frame too long");
		} else if (len < 0) {
			return fail(sh, len, "frame must be an even number of hex digits");
		}
		raw_tx_args.len = len;

		ret = ls_call_sync(ctx, raw_tx_sync_fn, &raw_tx_args);
		if (ret == -EBUSY) {
			return fail(sh, ret, "waiting for a response, try again");
		} else if (ret < 0) {
			return fail(sh, ret, "radio error");
		}
		return done(sh);
	}

	if (argc == 3 && strcmp(argv[1], "rx") == 0) {
		if (strcmp(argv[2], "on") == 0) {
			ret = ls_mac_monitor_start(ctx, on_raw_rx, NULL);
		} else if (strcmp(argv[2], "off") == 0) {
			ret = ls_mac_monitor_stop(ctx);
		} else {
			return fail(sh, -EINVAL, "usage: raw rx [on|off]");
		}
		/* Already in the requested state: not an error. */
		if (ret < 0 && ret != -EALREADY) {
			return fail(sh, ret, "cannot change the monitor");
		}
		shell_print(sh, "raw_rx: %s", argv[2]);
		return done(sh);
	}

	return fail(sh, -EINVAL, "usage: raw tx <hex> | raw rx on|off");
}

#endif /* CONFIG_LORA_STAR_SHELL_DEBUG */

static int cmd_factory_reset(const struct shell *sh, size_t argc, char **argv)
{
	int ret;

	ARG_UNUSED(argv);
	use_shell(sh);

	if (argc != 1) {
		return fail(sh, -EINVAL, "usage: factory_reset");
	}

	/* Reboots when CONFIG_REBOOT is enabled, so this may not return. */
	ret = ls_factory_reset();
	if (ret < 0) {
		return fail(sh, ret, "cannot erase the settings");
	}

	return done(sh);
}

#ifdef CONFIG_LORA_STAR_SHELL_DEBUG
#define NETKEY_HELP                                                                                \
	"[show|generate|clear|<hex>]: network key check value (or show, "                          \
	"generate, clear or set the key)"
#define NODES_HELP "[add <eui> [<addr>] | del <addr>]: coordinator node table (or edit it)"
#else
#define NETKEY_HELP "Network key check value"
#define NODES_HELP  "Coordinator: node table"
#endif

/* Arguments are checked by the commands, to report them as "Error" lines. */
#define LS_CMD(name, help, handler) SHELL_CMD_ARG(name, NULL, help, handler, 1, 4)
/* Leaves the entry out, handler included, when flag is not enabled. */
#define LS_COND_CMD(flag, name, help, handler)                                                     \
	COND_CODE_1(flag, (SHELL_CMD_ARG(name, NULL, help, handler, 1, 4),), ())

SHELL_STATIC_SUBCMD_SET_CREATE(
	ls_cmds, LS_CMD(info, "Build and radio parameters", cmd_info),
	LS_CMD(airtime, "<len>: airtime of a frame with <len> payload bytes (ms)", cmd_airtime),
	LS_COND_CMD(CONFIG_LORA_STAR_NODE, eui, "Device EUI", cmd_eui)
		LS_CMD(state, "Role, address, network key check value, session, ...", cmd_state),
	LS_CMD(addr, "Own short address", cmd_addr),
	LS_CMD(role, "[node|coordinator]: role, and role to boot as (set: next boot)", cmd_role),
	LS_CMD(netkey, NETKEY_HELP, cmd_netkey),
	LS_COND_CMD(CONFIG_LORA_STAR_PAIRING, pair,
		    "[stop]: start (or stop) pairing in this device's role", cmd_pair)
		LS_COND_CMD(CONFIG_LORA_STAR_NODE, join, "Node: join the coordinator", cmd_join)
			LS_CMD(session, "[drop]: session state (or drop the session(s))",
			       cmd_session),
	LS_CMD(send, "<dst> <hex> [ack]: send a DATA frame, optionally requesting an ACK",
	       cmd_send),
	LS_COND_CMD(CONFIG_LORA_STAR_SHELL_DEBUG, ack,
		    "on|off: acknowledge received DATA (default), or not", cmd_ack)
		LS_COND_CMD(CONFIG_LORA_STAR_COORDINATOR, downlink,
			    "<addr> <hex>: queue a downlink for the node's next ACK", cmd_downlink)
			LS_CMD(rx, "[on|off]: keep the radio receiving", cmd_rx),
	LS_COND_CMD(CONFIG_LORA_STAR_COORDINATOR, nodes, NODES_HELP, cmd_nodes)
		LS_CMD(stats, "[reset]: traffic counters", cmd_stats),
	LS_CMD(dc, "[reset]: duty cycle (reset: forget the airtime spent, for tests only)", cmd_dc),
	LS_COND_CMD(CONFIG_LORA_STAR_SHELL_DEBUG, raw,
		    "tx <hex> | rx on|off: send bytes as they are, print every frame received",
		    cmd_raw) LS_CMD(factory_reset,
				    "Erase all LoRa Star settings, then reboot (if CONFIG_REBOOT)",
				    cmd_factory_reset),
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(lora_star, &ls_cmds, "LoRa Star commands", NULL);
