/*
 * Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Cryptography of the frames and of the handshakes (PSA Crypto).
 */

#ifndef LS_CRYPTO_H
#define LS_CRYPTO_H

#include <lora_star/frame.h>

/** AES-128 block size; CTR mode requires a full-block IV. */
#define LS_CTR_NONCE_SIZE 16U

/**
 * @brief Run AES-128-CTR over a buffer in-place.
 *
 * Encryption and decryption are the same computation in CTR mode; @p encrypt
 * selects the PSA operation.  Used for the payload of the frames
 * (@ref ls_frame_encrypt(), @ref ls_frame_decrypt()) and for the network key
 * in a PAIR_ACCEPT.
 *
 * The same key and nonce must never encrypt two different contents.
 *
 * @param buf     Buffer to encrypt or decrypt in-place.
 * @param len     Length of @p buf in bytes, up to @ref LS_MAX_PAYLOAD_SIZE.
 * @param key     16-byte key.
 * @param nonce   16-byte CTR nonce/IV block.
 * @param encrypt Non-zero for encryption, zero for decryption.
 * @return 0 or a negative number in case of error.
 */
int ls_crypto_ctr(uint8_t *buf, size_t len, const uint8_t key[LS_NETWORK_KEY_SIZE],
		  const uint8_t nonce[LS_CTR_NONCE_SIZE], int encrypt);

/**
 * @brief Derive a 16-byte key using HKDF-SHA256 (RFC 5869).
 *
 * Generic two-step (extract-then-expand) derivation shared by the pairing
 * and join handshakes to turn a secret they already both hold (an ECDH
 * shared secret, or the long-term network key) into a purpose-specific key.
 * @p salt and @p info should differ between uses so the two protocols never
 * derive colliding keys from related inputs.
 *
 * @param ikm      Input keying material (the secret being derived from).
 * @param ikm_len  Length of @p ikm in bytes.
 * @param salt     HKDF extract-step salt.
 * @param salt_len Length of @p salt in bytes.
 * @param info     HKDF expand-step context / domain-separation string.
 * @param info_len Length of @p info in bytes.
 * @param key      Output buffer, @ref LS_NETWORK_KEY_SIZE bytes.
 * @return 0 or a negative number in case of error.
 */
int ls_crypto_hkdf(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
		   const uint8_t *info, size_t info_len, uint8_t key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Compute a 4-byte MIC: the first bytes of AES-CMAC(key, buf).
 *
 * @param buf      Data to authenticate.
 * @param buf_len  Length of @p buf in bytes.
 * @param key      16-byte AES key.
 * @param mic      Receives the MIC.
 * @return 0 on success, -EIO on crypto failure.
 */
int ls_crypto_mic(const uint8_t *buf, size_t buf_len, const uint8_t key[LS_NETWORK_KEY_SIZE],
		  uint8_t mic[LS_MIC_SIZE]);

/**
 * @brief Network ID of a network key.
 *
 * NETID = first 2 bytes (little-endian) of AES-CMAC(key, "lora_star netid"),
 * @ref LS_NETID_NONE and @ref LS_NETID_RESERVED mapped to 0x0001 and
 * 0xFFFE. Derived, not stored: devices with the same network key agree.
 *
 * @param key    Network key.
 * @param netid  Receives the network ID.
 * @return 0 on success, -EIO on crypto failure.
 */
int ls_crypto_netid(const uint8_t key[LS_NETWORK_KEY_SIZE], uint16_t *netid);

/**
 * @brief Encrypt the frame payload in-place using AES-128-CTR.
 *
 * The CTR nonce is derived deterministically as FCNT (4B LE) || SRC (2B LE) || 0x00…(10B).
 * The nonce does not need to be secret; it only needs to be unique per (key, frame),
 * which FCNT guarantees: each new frame of a session gets the next value, and a
 * retransmission the same payload with the same value.  Must be called before ls_frame_sign()
 * to honour encrypt-then-MAC ordering.
 * @param frame Pointer to the frame.
 * @param key   16-byte session key.
 * @return 0 or a negative number in case of error.
 */
int ls_frame_encrypt(struct ls_frame *frame, const uint8_t key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Decrypt the frame payload in-place using AES-128-CTR.
 *
 * The CTR nonce is derived deterministically as FCNT (4B LE) || SRC (2B LE) || 0x00…(10B).
 * Must be called after ls_frame_check_signature() passes (verify-then-decrypt).
 * @param frame Pointer to the frame.
 * @param key   16-byte session key.
 * @return 0 or a negative number in case of error.
 */
int ls_frame_decrypt(struct ls_frame *frame, const uint8_t key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Compute the MIC of a frame and write it at its end.
 *
 * The MIC covers the header and the payload, already encrypted if it has to be.
 * @param frame Pointer to the frame.
 * @param key   16-byte key: the session key for DATA, ACK and JOIN_ACCEPT, the
 *              network key for JOIN_REQ and the notices, a pairing key for
 *              PAIR_REQ and PAIR_ACCEPT.
 * @return 0 or a negative number in case of error.
 */
int ls_frame_sign(struct ls_frame *frame, const uint8_t key[LS_NETWORK_KEY_SIZE]);

/**
 * @brief Compute the MIC of a received frame and compare it with its own.
 * @param frame Pointer to the frame.
 * @param key   16-byte key, as for @ref ls_frame_sign().
 * @return 0 if the MIC is valid, a negative number if it is not or on error.
 */
int ls_frame_check_signature(struct ls_frame *frame, const uint8_t key[LS_NETWORK_KEY_SIZE]);

#endif /* LS_CRYPTO_H */
