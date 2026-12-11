# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""LoRa Star frames, built and parsed on the host.

Mirrors include/lora_star/frame.h and the wire format in
subsys/lora_star/pairing_internal.h.  PairingNode plays the
node side of pairing, which proves a negative test is rejected for the
reason it targets, not because the injected bytes are wrong in some other
way.  Signing and pairing need the cryptography package (needs_crypto).
"""

import os
import struct
import time
from dataclasses import dataclass, field

# include/lora_star/frame.h
HDR = struct.Struct('<BHHHIB')  # version|type, netid, src, dst, fcnt, flags
VERSION = 2
NETID_NONE = 0x0000  # a device pairing is in no network yet
MIC_SIZE = 4
OVERHEAD = HDR.size + MIC_SIZE
MAX_FRAME = 128
MAX_PAYLOAD = MAX_FRAME - OVERHEAD

PAIR_REQ = 0x01
PAIR_ACCEPT = 0x02
DATA = 0x03
ACK = 0x04
JOIN_REQ = 0x05
JOIN_ACCEPT = 0x06
SESSION_UNKNOWN = 0x07
COORD_HELLO = 0x08

FLAG_ACK_REQ = 0x01
FLAG_ACK_PENDING = 0x02

COORD_ADDR = 0x0000
BCAST_ADDR = 0xFFFF

# subsys/lora_star/pairing_internal.h
DEV_EUI_SIZE = 8
PUBKEY_SIZE = 32
NONCE_SIZE = 4
NETWORK_KEY_SIZE = 16
PAIR_REQ_PAYLOAD = DEV_EUI_SIZE + PUBKEY_SIZE + NONCE_SIZE
# The coordinator's public key, the network key (encrypted), the time left at
# the pairing SF (ms, LE16).
PAIR_ACCEPT_PAYLOAD = PUBKEY_SIZE + NETWORK_KEY_SIZE + 2


@dataclass
class Frame:
    """A frame heard on the air, with the link quality it was sent with."""

    raw: bytes
    rssi: int = 0
    snr: int = 0
    at: float = field(default_factory=time.monotonic)

    @property
    def valid(self) -> bool:
        """Long enough for a header and a MIC, short enough for the radio."""
        return OVERHEAD <= len(self.raw) <= MAX_FRAME

    @property
    def type(self) -> int:
        return self.raw[0] & 0x0F if self.raw else -1

    @property
    def version(self) -> int:
        return self.raw[0] >> 4 if self.raw else -1

    @property
    def netid(self) -> int:
        return HDR.unpack_from(self.raw)[1]

    @property
    def src(self) -> int:
        return HDR.unpack_from(self.raw)[2]

    @property
    def dst(self) -> int:
        return HDR.unpack_from(self.raw)[3]

    @property
    def fcnt(self) -> int:
        return HDR.unpack_from(self.raw)[4]

    @property
    def payload(self) -> bytes:
        return self.raw[HDR.size : -MIC_SIZE]

    @property
    def content(self) -> bytes:
        """Header + payload: what the MIC is computed over."""
        return self.raw[:-MIC_SIZE]

    @property
    def mic(self) -> bytes:
        return self.raw[-MIC_SIZE:]

    def __repr__(self):
        return f'<Frame type={self.type:#x} len={len(self.raw)} rssi={self.rssi}>'


def build(
    ftype: int,
    src: int,
    dst: int,
    payload: bytes = b'',
    fcnt: int = 0,
    flags: int = 0,
    key: bytes | None = None,
    mic: bytes | None = None,
    netid: int = NETID_NONE,
    version: int = VERSION,
) -> bytes:
    """Encode a frame; sign it with key, or append mic as is (default: zeros).

    netid: NETID_NONE (a device pairing) by default; a network's frames
    need its ID, crypto.netid(network key).
    """
    content = HDR.pack((version << 4) | (ftype & 0x0F), netid, src, dst, fcnt, flags) + payload
    if key is not None:
        from .crypto import mic as compute_mic

        mic = compute_mic(key, content)
    return content + (mic if mic is not None else bytes(MIC_SIZE))


def pair_req_key(eui: bytes) -> bytes:
    """Key of a PAIR_REQ's MIC: the DevEUI, zero-padded to 16 bytes."""
    return eui + bytes(NETWORK_KEY_SIZE - DEV_EUI_SIZE)


class PairingNode:
    """Node side of pairing (subsys/lora_star/pairing.c), driven from Python."""

    def __init__(self, eui: bytes | str, pub_key: bytes | None = None):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        self.eui = bytes.fromhex(eui) if isinstance(eui, str) else eui
        self.nonce = os.urandom(NONCE_SIZE)
        self._priv = X25519PrivateKey.generate()
        self.pub_key = (
            pub_key
            if pub_key is not None
            else self._priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        )

    def pair_req(self) -> bytes:
        """The PAIR_REQ a node broadcasts: it has no address yet."""
        payload = self.eui + self.pub_key + self.nonce
        return build(PAIR_REQ, BCAST_ADDR, BCAST_ADDR, payload, key=pair_req_key(self.eui))

    def accept(self, frame: Frame) -> bytes | None:
        """Check a PAIR_ACCEPT; return the network key if it answers us."""
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

        from .crypto import aes_ctr, hkdf, mic

        if frame.type != PAIR_ACCEPT or len(frame.payload) != PAIR_ACCEPT_PAYLOAD:
            return None
        coord_pub = frame.payload[:PUBKEY_SIZE]
        enc = frame.payload[PUBKEY_SIZE : PUBKEY_SIZE + NETWORK_KEY_SIZE]
        shared = self._priv.exchange(X25519PublicKey.from_public_bytes(coord_pub))
        key = hkdf(shared, self.eui + self.nonce)
        if mic(key, frame.content) != frame.mic:
            return None
        return aes_ctr(key, self.nonce, enc)
