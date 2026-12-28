# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""Steps many tests share, through the CLI's output contract."""

from .device import CommandError, Device

ADDR = r'(0x[0-9a-f]{4})'
EUI = r'([0-9a-f]{16})'
DEFAULT_KEY = '000102030405060708090a0b0c0d0e0f'


def pair(coord: Device, node: Device, open_window: bool = True) -> str:
    """Pair through the CLI; return the address the node got on joining.

    Pairing only hands out the network key: the address comes from the join
    that follows it.
    """
    if open_window:
        coord.cmd('pair')
    node.cmd('pair')
    eui = node.event(rf'pair result=ok eui={EUI}', node.timing.pairing_s).group(1)
    addr = node.event(rf'join result=ok addr={ADDR}', node.timing.queued_request_s).group(1)
    coord.event(rf'node_join addr={addr} eui={eui}')
    # Done on the coordinator once the node's empty uplink confirms it.
    coord.event(rf'pair result=ok eui={eui}', node.timing.queued_request_s)
    return addr


def pair_fails(node: Device) -> str:
    """Wait for the node's pairing attempt to fail; return the error name."""
    return node.event(r'pair result=(?!ok)(\w+)', node.timing.pairing_s).group(1)


def provision(coord: Device, node: Device, key: str = DEFAULT_KEY) -> str:
    """Give both the same key and register the node, without pairing
    (needs_debug).  Returns the address the node got on joining.
    """
    # Registered first: once it has the key, the node may join by itself.
    eui = node.get('eui', 'eui')
    addr = coord.get(f'nodes add {eui}', 'addr')
    kcv = node.get(f'netkey {key}', 'kcv')
    # Setting a key drops every session: only when it differs.
    if coord.get('state', 'netkey') != kcv:
        coord.cmd(f'netkey {key}')
    try:
        node.cmd('join')
    except CommandError as e:
        # Already joining by itself: that one reports the same way.
        if e.name != 'EBUSY':
            raise
    assert node.event(rf'join result=ok addr={ADDR}').group(1) == addr
    coord.event(rf'node_join addr={addr} eui={eui}')
    return addr
