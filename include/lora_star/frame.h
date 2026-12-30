/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file frame.h
 * @brief LoRa Star frame encoding and decoding API.
 *
 * Provides helpers to build, parse, and access fields of a LoRa Star frame.
 * A frame is laid out as:
 *
 *   VER|TYPE(1B) | NETID(2B) | SRC(2B) | DST(2B) | FCNT(4B) | FLAGS(1B) |
 *   PAYLOAD(0-112B) | MIC(4B)
 *
 * The first byte holds the protocol version (high nibble, @ref LS_VERSION)
 * and the frame type (low nibble). NETID tells LoRa Star networks sharing
 * a channel apart (see ls_crypto_netid()).
 *
 * A frame callback reads the frame it is given with the functions below.
 * The stack builds the frames it sends itself (frame_internal.h): the payload
 * of DATA and ACK frames is encrypted, then the MIC is computed over the
 * header and the encrypted payload.
 */

#ifndef LORA_STAR_LS_FRAME_H
#define LORA_STAR_LS_FRAME_H

#include <stdint.h>
#include <zephyr/sys/util.h>

/**
 * @defgroup lora_star_frame LoRa Star Frame
 * @{
 */

/* Addressing */
#define LS_BCAST_ADDR      0xFFFFU /**< Broadcast address (all nodes) */
#define LS_COORD_ADDR      0x0000U /**< Coordinator address */
#define LS_ADDR_MIN        0x0001U /**< Minimum valid node address */
#define LS_ADDR_MAX        0xFFFEU /**< Maximum valid node address */
/** Own address of a node the coordinator has not assigned one to yet. */
#define LS_ADDR_UNASSIGNED LS_BCAST_ADDR

/** Type of a frame. */
enum ls_frame_type {
	/** No type: see where it is used, e.g. @ref ls_frame_filter. */
	LS_TYPE_NONE = 0x00,
	/** Pairing request from node */
	LS_TYPE_PAIR_REQ = 0x01,
	/** Pairing response from coordinator */
	LS_TYPE_PAIR_ACCEPT = 0x02,
	/** Application data frame */
	LS_TYPE_DATA = 0x03,
	/** Acknowledgement frame */
	LS_TYPE_ACK = 0x04,
	/** Session (re)establishment request from an already-keyed node */
	LS_TYPE_JOIN_REQ = 0x05,
	/** Session (re)establishment response from coordinator */
	LS_TYPE_JOIN_ACCEPT = 0x06,
	/** Coordinator notice: DATA rejected, sender should join */
	LS_TYPE_SESSION_UNKNOWN = 0x07,
	/** Coordinator boot broadcast: all nodes should join */
	LS_TYPE_COORD_HELLO = 0x08,
};

/** Protocol version, in the high nibble of the first byte. */
#define LS_VERSION 2U

/** Bits of a frame's first byte that hold its type. */
#define LS_VT_TYPE_MASK    GENMASK(3, 0)
/** Bits of a frame's first byte that hold the protocol version. */
#define LS_VT_VERSION_MASK GENMASK(7, 4)

/** First byte of a frame of type @p type: version and type. */
#define LS_VT(type)                                                                                \
	((uint8_t)(FIELD_PREP(LS_VT_VERSION_MASK, LS_VERSION) | FIELD_PREP(LS_VT_TYPE_MASK, type)))

/** Type of a frame from its first byte. */
#define LS_VT_TYPE(vt) ((enum ls_frame_type)FIELD_GET(LS_VT_TYPE_MASK, vt))

/** Protocol version of a frame from its first byte. */
#define LS_VT_VERSION(vt) ((uint8_t)FIELD_GET(LS_VT_VERSION_MASK, vt))

/* Network IDs */
/** NETID of a frame from a device not in a network yet (PAIR_REQ). */
#define LS_NETID_NONE     0x0000U
/** Never the ID of a network: means that the ID could not be computed. */
#define LS_NETID_RESERVED 0xFFFFU

/* FLAGS bits */
#define LS_FLAG_ACK_REQ     BIT(0) /**< Sender requests an ACK */
#define LS_FLAG_ACK_PENDING BIT(1) /**< ACK carries a downlink payload */
/**
 * JOIN_REQ: the node keeps its radio receiving; the coordinator may send it
 * DATA frames at any time.
 */
#define LS_FLAG_RX_ALWAYS   BIT(2)

/**
 * Bits 2-7 of a session frame's FLAGS, DLSEQ (1..LS_DLSEQ_MAX): from the
 * coordinator, the sequence number of the downlink an ACK (with
 * @ref LS_FLAG_ACK_PENDING) or a DATA frame carries; from a node, in its
 * DATA frames, the DLSEQ of the last downlink it received (0: none), which
 * confirms it.
 */
#define LS_DLSEQ_MAX         63U
/** DLSEQ held in the FLAGS byte @p flags. */
#define LS_FLAG_DLSEQ(flags) (((flags) >> 2) & 0x3FU)
/** Bits to set in FLAGS for the DLSEQ @p seq. */
#define LS_DLSEQ_FLAGS(seq)  ((uint8_t)(((seq) & 0x3FU) << 2))

/** Fixed header size in bytes */
#define LS_HDR_SIZE         (sizeof(struct ls_frame_hdr))
/** MIC size in bytes */
#define LS_MIC_SIZE         4U
/** Bytes a frame adds to its payload: header and MIC. */
#define LS_OVERHEAD_SIZE    (LS_HDR_SIZE + LS_MIC_SIZE)
/** Maximum total frame size in bytes */
#define LS_MAX_FRAME_SIZE   128U
/** Maximum application payload size */
#define LS_MAX_PAYLOAD_SIZE (LS_MAX_FRAME_SIZE - LS_OVERHEAD_SIZE)

/**
 * Copies of a frame (a sender's retries) a receiver acknowledges again,
 * at most: bounds what replaying a frame makes it send. Senders retry at
 * most this many times (CONFIG_LORA_STAR_TX_MAX_RETRIES).
 */
#define LS_MAX_REACKS 7U

/** An ACK's payload starts with the FCNT of the frame it acknowledges (LE). */
#define LS_ACK_FCNT_SIZE     4U
/** Largest downlink an ACK carries, after the acknowledged FCNT. */
#define LS_MAX_DOWNLINK_SIZE (LS_MAX_PAYLOAD_SIZE - LS_ACK_FCNT_SIZE)

/**
 * @brief Compute the total frame size for a given payload length (compile-time macro).
 *
 * @param payload_len Length of the application payload in bytes.
 * @return Total frame size in bytes (header + payload + MIC).
 */
#define LS_FRAME_SIZE(payload_len) (LS_OVERHEAD_SIZE + (payload_len))

/** On-wire frame header (packed, no padding). */
struct ls_frame_hdr {
	uint8_t vt;     /**< Version (high nibble) and frame type (low nibble) */
	uint16_t netid; /**< Network ID (little-endian on wire) */
	uint16_t src;   /**< Source address */
	uint16_t dst;   /**< Destination address */
	uint32_t fcnt;  /**< Frame counter (little-endian on wire) */
	uint8_t flags;  /**< Flag bitmask (combination of LS_FLAG_*) */
} __packed;

/** Frame with embedded storage for the raw on-wire bytes. */
struct ls_frame {
	uint8_t buf[LS_MAX_FRAME_SIZE]; /**< Raw frame buffer */
	size_t payload_len;             /**< Application payload length in bytes */
	/** RSSI of the received frame in dBm (negative). */
	int16_t rssi;
	/** When the frame was received (k_uptime_get()), 0 if not received. */
	int64_t rx_time;
	/**
	 * Spreading factor: the one it was received at, or to send it at;
	 * 0 for CONFIG_LORA_STAR_MODEM_SF.  Not part of the frame on the air.
	 */
	uint8_t sf;
};

/**
 * @brief Get the frame type.
 * @param frame Pointer to the frame.
 * @return Frame type (LS_TYPE_*), @ref LS_TYPE_NONE if @p frame is NULL.
 */
enum ls_frame_type ls_frame_get_type(struct ls_frame *frame);

/**
 * @brief Get the source (emitter) address.
 * @param frame Pointer to the frame.
 * @return Address of the frame emitter, @ref LS_BCAST_ADDR if @p frame is NULL.
 */
uint16_t ls_frame_get_src(struct ls_frame *frame);

/**
 * @brief Get the destination address.
 * @param frame Pointer to the frame.
 * @return Destination address, @ref LS_BCAST_ADDR if @p frame is NULL.
 */
uint16_t ls_frame_get_dst(struct ls_frame *frame);

/**
 * @brief Get the network ID.
 * @param frame Pointer to the frame.
 * @return Network ID, @ref LS_NETID_RESERVED if @p frame is NULL.
 */
uint16_t ls_frame_get_netid(struct ls_frame *frame);

/**
 * @brief Get the protocol version (the high nibble of the first byte).
 * @param frame Pointer to the frame.
 * @return Version; @ref LS_VERSION for a frame of this protocol, 0 if @p frame
 *         is NULL.
 */
uint8_t ls_frame_get_version(struct ls_frame *frame);

/**
 * @brief Get the frame counter.
 * @param frame Pointer to the frame.
 * @return Frame counter value, 0 if @p frame is NULL.
 */
uint32_t ls_frame_get_fcnt(struct ls_frame *frame);

/**
 * @brief Get the frame flags.
 * @param frame Pointer to the frame.
 * @return Bitmask of flags (combination of LS_FLAG_* constants), 0 if @p frame
 *         is NULL.
 */
uint8_t ls_frame_get_flags(struct ls_frame *frame);

/**
 * @brief Get a pointer to the payload region and its length.
 *
 * Sets @p *payload to the start of the payload within the frame buffer and
 * @p *payload_len to @c frame->payload_len.  The returned pointer is valid
 * for the lifetime of the frame.
 * @param frame       Pointer to the frame.
 * @param payload     Output: set to the start of the payload in the buffer, or
 *                    to NULL if @p frame is NULL.  May be NULL.
 * @param payload_len Output: set to the payload length in bytes, 0 if @p frame
 *                    is NULL.  May be NULL.
 */
void ls_frame_get_payload(struct ls_frame *frame, uint8_t **payload, size_t *payload_len);

/** Length of the network and session keys (AES-128) in bytes. */
#define LS_NETWORK_KEY_SIZE 16U

/** @} */

#endif /* LORA_STAR_LS_FRAME_H */
