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
 * @brief Initialise a frame with an existing buffer.
 *
 * Assigns @p buf to the frame so that the typed accessors can be used.
 * The buffer must be at least ls_frame_size(payload_len) bytes.
 * @param frame    Pointer to the frame to initialise.
 * @param payload_len Length of the application payload in bytes.
 * @param buf      Buffer to use for this frame.
 * @param buf_size Size of @p buf in bytes.
 * @return 0 or -ENOMEM if buffer is too small.
 */
int ls_frame_init(struct ls_frame *frame, size_t payload_len, uint8_t *buf, size_t buf_size);

/**
 * @brief Allocate and initialise a frame on the heap.
 *
 * Allocates a frame struct and a backing buffer large enough to hold a
 * payload of @p payload_len bytes, including the fixed header and MIC.
 * The frame must be released with ls_frame_free() when no longer needed.
 * @param payload_len Length of the application payload in bytes.
 * @return Pointer to the allocated frame, or NULL on allocation failure.
 */
int ls_frame_alloc_buf(struct ls_frame *frame, size_t payload_len);

/**
 * @brief Free a frame allocated by ls_frame_alloc().
 *
 * Releases the backing buffer and the frame struct.  Passing NULL is safe
 * and has no effect.
 * @param frame Pointer to the frame to free.
 */
void ls_frame_free_buf(struct ls_frame *frame);

/**
 * @brief Set the frame type.
 *
 * Valid values are:
 *  - @ref LS_TYPE_JOIN_REQ
 *  - @ref LS_TYPE_JOIN_ACCEPT
 *  - @ref LS_TYPE_DATA
 *  - @ref LS_TYPE_ACK
 * @param frame Pointer to the frame.
 * @param type  Frame type to write.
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
 * @brief Set the frame counter.
 *
 * The frame counter must be strictly monotonic per sender and must persist
 * across reboots (add @c FCNT_REBOOT_INCREMENT after a restore) to prevent
 * replay attacks.
 * @param frame Pointer to the frame.
 * @param fcnt  Frame counter value to write.
 */
void ls_frame_set_fcnt(struct ls_frame *frame, uint32_t fcnt);

/**
 * @brief Set the frame flags.
 *
 * Accepted flag bits are:
 *  - @ref LS_FLAG_ACK_REQ    — sender requests an acknowledgement
 *  - @ref LS_FLAG_ACK_PENDING — this ACK carries a downlink payload
 * @param frame Pointer to the frame.
 * @param flags Bitmask of flags to write.
 */
void ls_frame_set_flags(struct ls_frame *frame, uint8_t flags);

/**
 * @brief Write the payload into the frame buffer.
 *
 * Copies @c frame->payload_len bytes from @p payload into the payload region
 * of the frame.  The length is fixed at initialisation time; pass a buffer of
 * at least that size.
 * @param frame   Pointer to the frame.
 * @param payload Pointer to the payload data to copy (at least @c frame->payload_len bytes).
 */
void ls_frame_set_payload(struct ls_frame *frame, const uint8_t *payload);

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
