# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""
Pairing is proximity-gated: the coordinator only answers a PAIR_REQ heard at
its pairing threshold (info: pairing_rssi_dbm) or better.

Each node is placed at a distance with its simulated link quality: the RSSI
every other radio reports for its frames.  Boards in a lab sit next to each
other, so this needs the simulation.
"""

import pytest
from lsharness import frames as F
from lsharness.flows import pair, pair_fails
from lsharness.frames import PairingNode

pytestmark = pytest.mark.sim_only

NEAR_RSSI = -40
FAR_RSSI = -90


def threshold(coord) -> int:
    """The coordinator's pairing threshold."""
    return int(coord.info['pairing_rssi_dbm'][0])


@pytest.mark.parametrize('offset', [0, 1, 20, 'strongest'])
def test_node_close_enough_pairs(testbed, offset):
    coord = testbed.coordinator()
    rssi = 0 if offset == 'strongest' else threshold(coord) + offset
    node = testbed.node(rssi=rssi)

    assert pair(coord, node) == '0x0001'


@pytest.mark.parametrize(
    'rssi',
    [
        'threshold - 1',
        FAR_RSSI,
        -128,  # the lowest an int8_t holds
        -130,  # below it: must not wrap around into a strong signal
        -140,
    ],
)
def test_node_too_far_is_rejected(testbed, rssi):
    coord = testbed.coordinator()
    if rssi == 'threshold - 1':
        rssi = threshold(coord) - 1
    node = testbed.node(rssi=rssi)
    air = testbed.air

    coord.cmd('pair')
    node.cmd('pair')
    assert pair_fails(node) == 'ETIMEDOUT'

    attempts = 1 + node.timing.tx_max_retries
    assert len(air.of_type(F.PAIR_REQ)) == attempts, 'the node did not retry as expected'
    assert not air.of_type(F.PAIR_ACCEPT), f'the coordinator answered a node at {rssi} dBm'
    assert coord.get('state', 'pairing') == 'yes', 'a far node closed the window'
    assert not coord.seen(r'\[ls\] pair result=')


def test_rejected_node_does_not_close_window(testbed):
    """A far node's attempts leave the window open for the near one."""
    coord = testbed.coordinator()
    far = testbed.node('far', rssi=FAR_RSSI)
    near = testbed.node('near', rssi=NEAR_RSSI)

    coord.cmd('pair')
    far.cmd('pair')
    testbed.air.expect(lambda f: f.type == F.PAIR_REQ)

    assert pair(coord, near, open_window=False) == '0x0001'
    assert pair_fails(far) == 'ETIMEDOUT'


def test_far_and_near_node_pair_together(testbed):
    """Only the near node gets in when both pair at the same time."""
    coord = testbed.coordinator()
    far = testbed.node('far', rssi=FAR_RSSI)
    near = testbed.node('near', rssi=NEAR_RSSI)
    near_eui = near.get('eui', 'eui')

    coord.cmd('pair')
    far.cmd('pair')
    assert pair(coord, near, open_window=False) == '0x0001'
    assert pair_fails(far) == 'ETIMEDOUT'

    nodes = coord.cmd('nodes')
    assert nodes['count'] == ['1']
    assert f'eui={near_eui}' in nodes['node'][0]


def test_far_node_pairs_once_moved_closer(testbed):
    """After a rejection, the same node pairs from close by: the rejection
    left nothing behind on either side."""
    coord, node = testbed.coordinator(), testbed.node(rssi=FAR_RSSI)

    coord.cmd('pair')
    node.cmd('pair')
    assert pair_fails(node) == 'ETIMEDOUT'
    coord.cmd('pair stop')

    node = testbed.power_cycle(node, rssi=NEAR_RSSI)
    state = node.cmd('state')
    assert state['netkey'] == ['none'] and state['pairing'] == ['no']
    assert pair(coord, node) == '0x0001'


@pytest.mark.needs_crypto
def test_rssi_gate_checks_each_frame(testbed):
    """The same, correctly signed PAIR_REQ is ignored when heard far away and
    answered when heard close by."""
    coord = testbed.coordinator()
    air = testbed.air
    rogue = PairingNode('2000000100000000')

    coord.cmd('pair')
    air.send(rogue.pair_req(), rssi=FAR_RSSI)
    with pytest.raises(AssertionError):
        air.expect(lambda f: f.type == F.PAIR_ACCEPT, timeout=1)

    air.send(rogue.pair_req(), rssi=NEAR_RSSI)
    assert rogue.accept(air.expect(lambda f: f.type == F.PAIR_ACCEPT)) is not None
