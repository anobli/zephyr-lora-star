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
 *   TYPE(1B) | SRC(2B) | DST(2B) | FCNT(4B) | FLAGS(1B) | PAYLOAD(0-114B) | MIC(4B)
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
	LS_TYPE_JOIN_REQ = 0x01,
	/** Pairing response from coordinator */
	LS_TYPE_JOIN_ACCEPT = 0x02,
	/** Application data frame */
	LS_TYPE_DATA = 0x03,
	/** Acknowledgement frame */
	LS_TYPE_ACK = 0x04,
	/** Session (re)establishment request from an already-keyed node */
	LS_TYPE_REJOIN_REQ = 0x05,
	/** Session (re)establishment response from coordinator */
	LS_TYPE_REJOIN_ACCEPT = 0x06,
	/** Coordinator notice: DATA/ACK rejected, sender should rejoin */
	LS_TYPE_SESSION_UNKNOWN = 0x07,
	/** Coordinator boot broadcast: all nodes should rejoin */
	LS_TYPE_COORD_HELLO = 0x08,
};

/* FLAGS bits */
#define LS_FLAG_ACK_REQ     BIT(0) /**< Sender requests an ACK */
#define LS_FLAG_ACK_PENDING BIT(1) /**< ACK carries a downlink payload */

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
 * @brief Compute the total frame size for a given payload length (compile-time macro).
 *
 * @param payload_len Length of the application payload in bytes.
 * @return Total frame size in bytes (header + payload + MIC).
 */
#define LS_FRAME_SIZE(payload_len) (LS_OVERHEAD_SIZE + (payload_len))

/** On-wire frame header (packed, no padding). */
struct ls_frame_hdr {
	uint8_t type;  /**< Frame type (one of LS_TYPE_*) */
	uint16_t src;  /**< Source address */
	uint16_t dst;  /**< Destination address */
	uint32_t fcnt; /**< Frame counter (little-endian on wire) */
	uint8_t flags; /**< Flag bitmask (combination of LS_FLAG_*) */
} __packed;

/** Frame with embedded storage for the raw on-wire bytes. */
struct ls_frame {
	uint8_t buf[LS_MAX_FRAME_SIZE]; /**< Raw frame buffer */
	size_t payload_len;             /**< Application payload length in bytes */
	/** RSSI of the received frame in dBm (negative). */
	int8_t rssi;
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
