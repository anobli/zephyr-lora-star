# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""LoRa Star computations done on the host (needs the cryptography package).

They mirror subsys/lora_star/crypto.c, so a test can check a device's
output, or build frames a device accepts.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 16
MIC_SIZE = 4
KCV_INPUT = b'lora_star kcv'
NETID_INPUT = b'lora_star netid'
HKDF_INFO = b'lora_star_v1'


def cmac(key: bytes, data: bytes) -> bytes:
    """Full 16-byte AES-CMAC."""
    mac = CMAC(algorithms.AES(key))
    mac.update(data)
    return mac.finalize()


def mic(key: bytes, data: bytes) -> bytes:
    """Frame MIC: AES-CMAC truncated to 4 bytes."""
    return cmac(key, data)[:MIC_SIZE]


def hkdf(ikm: bytes, salt: bytes) -> bytes:
    """HKDF-SHA256 to a 16-byte key, with the LoRa Star info string."""
    return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=salt, info=HKDF_INFO).derive(ikm)


def aes_ctr(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """AES-CTR with the nonce zero-padded to a 16-byte counter block."""
    iv = nonce + bytes(16 - len(nonce))
    ctr = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return ctr.update(data) + ctr.finalize()


def netid(key: bytes | str) -> int:
    """Network ID of a network key (crypto.c, ls_crypto_netid())."""
    if isinstance(key, str):
        key = bytes.fromhex(key)
    nid = int.from_bytes(cmac(key, NETID_INPUT)[:2], 'little')
    return {0x0000: 0x0001, 0xFFFF: 0xFFFE}.get(nid, nid)


def kcv(key: bytes | str) -> str:
    """Key check value of a network key, as "lora_star netkey" prints it."""
    if isinstance(key, str):
        key = bytes.fromhex(key)
    return cmac(key, KCV_INPUT)[:4].hex()
