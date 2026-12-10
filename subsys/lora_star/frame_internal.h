/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Build LoRa Star frames.
 */

#ifndef LS_FRAME_INTERNAL_H
#define LS_FRAME_INTERNAL_H

#include <lora_star/frame.h>

/**
 * @brief Compute the total frame size for a given payload length.
 *
 * Equivalent to the @ref LS_FRAME_SIZE macro but usable at runtime with a
 * variable length.
 * @param payload_len Length of the application payload in bytes.
 * @return Total frame size in bytes (header + payload + MIC).
 */
size_t ls_frame_size(size_t payload_len);

/**
 * @brief Initialise a frame.
 *
 * Resets @p payload_len and the header to zero (NETID @ref LS_NETID_NONE).
 * The embedded buffer is ready for use
 * immediately via the typed accessors.
 * @param frame Pointer to the frame to initialise.
 */
void ls_frame_init(struct ls_frame *frame);

/**
 * @brief Initialise a frame and write the fixed header fields in one call.
 *
 * Equivalent to calling @ref ls_frame_init followed by
 * @ref ls_frame_set_type, @ref ls_frame_set_src, @ref ls_frame_set_dst, and
 * @ref ls_frame_set_flags.  Payload must be written separately with
 * @ref ls_frame_set_payload when needed.
 *
 * @param frame Pointer to the frame.
 * @param type  Frame type (one of the @c LS_TYPE_* constants).
 * @param src   Source address.
 * @param dst   Destination address.
 * @param flags Frame flags byte (combination of @c LS_FLAG_* constants).
 */
void ls_frame_build(struct ls_frame *frame, enum ls_frame_type type, uint16_t src, uint16_t dst,
		    uint8_t flags);

/**
 * @brief Set the frame type, and the protocol version (@ref LS_VERSION).
 * @param frame Pointer to the frame.
 * @param type  Frame type (one of the @c LS_TYPE_* constants).
 */
void ls_frame_set_type(struct ls_frame *frame, enum ls_frame_type type);

/**
 * @brief Set the source (emitter) address.
 * @param frame Pointer to the frame.
 * @param src   Address of the frame emitter.
 */
void ls_frame_set_src(struct ls_frame *frame, uint16_t src);

/**
 * @brief Set the destination address.
 *
 * Use @ref LS_COORD_ADDR to address the coordinator, @ref LS_BCAST_ADDR to
 * broadcast, or any value in [@ref LS_ADDR_MIN, @ref LS_ADDR_MAX] for a
 * specific node.
 * @param frame Pointer to the frame.
 * @param dst   Destination address to write.
 */
void ls_frame_set_dst(struct ls_frame *frame, uint16_t dst);

/**
 * @brief Set the network ID.
 * @param frame Pointer to the frame.
 * @param netid Network ID.
 */
void ls_frame_set_netid(struct ls_frame *frame, uint16_t netid);

/**
 * @brief Set the frame counter.
 *
 * Each new frame of a sender takes the next value in its session; a
 * retransmission keeps the value of the first attempt.  The counter starts
 * again at every join, with a new session key (see lora_star/join.h).
 * @param frame Pointer to the frame.
 * @param fcnt  Frame counter value to write.
 */
void ls_frame_set_fcnt(struct ls_frame *frame, uint32_t fcnt);

/**
 * @brief Set the frame flags.
 *
 * Their meaning depends on the frame type:
 *  - @c LS_FLAG_ACK_REQ: DATA, the sender asks for an ACK
 *  - @c LS_FLAG_ACK_PENDING: ACK, it carries a downlink
 *  - @c LS_FLAG_RX_ALWAYS: JOIN_REQ, the node always listens
 *  - @c LS_DLSEQ_FLAGS: DATA and ACK, number of a downlink
 * @param frame Pointer to the frame.
 * @param flags Bitmask of flags to write.
 */
void ls_frame_set_flags(struct ls_frame *frame, uint8_t flags);

/**
 * @brief Write the payload into the frame buffer and record its length.
 *
 * Copies @p len bytes from @p payload into the payload region of the frame
 * and sets @c frame->payload_len.  For zero-payload frames (e.g. ACK) simply
 * omit this call; @c payload_len remains 0 after ls_frame_init().
 * @param frame   Pointer to the frame.
 * @param payload Pointer to the payload data to copy (at least @p len bytes).
 * @param len     Payload length in bytes.
 * @return 0 on success, -EINVAL if @p len exceeds @ref LS_MAX_PAYLOAD_SIZE.
 */
int ls_frame_set_payload(struct ls_frame *frame, const uint8_t *payload, size_t len);

/**
 * @brief Write the Message Integrity Code (MIC).
 *
 * The MIC must be computed over the *encrypted* payload (encrypt-then-MAC)
 * and written after encryption is complete.
 * @param frame Pointer to the frame.
 * @param mic   The MIC to write, @ref LS_MIC_SIZE bytes.
 */
void ls_frame_set_mic(struct ls_frame *frame, const uint8_t mic[LS_MIC_SIZE]);

/**
 * @brief Read the Message Integrity Code (MIC).
 * @param frame Pointer to the frame.
 * @param mic   Output buffer of at least @ref LS_MIC_SIZE bytes to receive
 *              the MIC.
 */
void ls_frame_get_mic(struct ls_frame *frame, uint8_t mic[LS_MIC_SIZE]);

/**
 * @brief Return the size of the frame content (header + payload, excluding MIC).
 *
 * This is the byte range passed to the crypto layer: the payload is encrypted
 * in-place, and the MIC is computed over the encrypted payload immediately
 * after this region.
 * @param frame Pointer to the frame.
 * @return Number of bytes from the start of the buffer up to (but not
 *         including) the MIC.
 */
size_t ls_frame_content_size(struct ls_frame *frame);

#endif /* LS_FRAME_INTERNAL_H */
