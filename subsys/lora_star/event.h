/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Events of the LoRa Star thread.
 */

#ifndef LORA_STAR_EVENT_H
#define LORA_STAR_EVENT_H

#include <lora_star/lora_star.h>
#include <lora_star/frame.h>

/**
 * @brief Discriminant for unified protocol events.
 *
 * All protocol events flow through the same queue.  LS_EVENT_TIMEOUT is
 * posted by the ACK timer on response-window expiry; LS_EVENT_RETRY is posted
 * by the backoff timer when it is time to re-send.  The other two originate
 * from the application or the MAC receive path.
 */
enum ls_event_type {
	/** Frame received from the radio and verified by the MAC layer. */
	LS_EVENT_RX,
	/** Request to transmit a frame (payload + addressing copied into the event). */
	LS_EVENT_TX,
	/** The response window of the request in flight ended: retry, or fail. */
	LS_EVENT_TIMEOUT,
	/** The backoff before a retry ended: send the request again. */
	LS_EVENT_RETRY,
};

/**
 * @brief An event for the LoRa Star thread.
 */
struct ls_event {
	/** Kind of event: tells which member of the union is set. */
	enum ls_event_type type;
	union {
		/** LS_EVENT_RX: received frame. */
		struct ls_frame rx;

		/** LS_EVENT_TX: build and transmit a frame. */
		struct {
			/** Frame type (LS_TYPE_DATA, LS_TYPE_ACK, LS_TYPE_JOIN_REQ, etc.). */
			enum ls_frame_type frame_type;
			/** Source address written verbatim into the frame header. */
			uint16_t src;
			/** Destination address written verbatim into the frame header. */
			uint16_t dst;
			/** Frame flags byte. */
			uint8_t flags;
			/** Application payload bytes. */
			uint8_t payload[LS_MAX_PAYLOAD_SIZE];
			/** Payload length in bytes. */
			size_t payload_len;
			/** Signing/encryption key, pre-resolved at enqueue time. */
			uint8_t key[LS_NETWORK_KEY_SIZE];
			/** When true, arm the retry timer and wait for a response. */
			bool want_resp;
			/** Frame type of the expected response (LS_TYPE_*). */
			enum ls_frame_type resp_type;
			/**
			 * Source address of the expected response.
			 * Use LS_BCAST_ADDR to match any source.
			 */
			uint16_t resp_src;
			/**
			 * Response window in milliseconds.  A value of 0 falls
			 * back to the default ACK timeout computation.
			 */
			uint32_t timeout_ms;
			ls_send_cb done_cb;
			void *user_data;
		} tx;
	};
};

#endif /* LORA_STAR_EVENT_H */
