# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""LoRa Star computations done on the host (needs the cryptography package)."""

from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.cmac import CMAC

KCV_INPUT = b'lora_star kcv'


def kcv(key: bytes | str) -> str:
    """Key check value of a network key, as "lora_star netkey" prints it."""
    if isinstance(key, str):
        key = bytes.fromhex(key)
    mac = CMAC(algorithms.AES(key))
    mac.update(KCV_INPUT)
    return mac.finalize()[:4].hex()
