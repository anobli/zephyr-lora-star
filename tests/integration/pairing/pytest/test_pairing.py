# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""
Pair the coordinator and node samples over the lora_udp simulated radio.

Both native_sim executables come from the same sysbuild build.  Unlike the
CLI sample, the samples act by themselves: the coordinator acknowledges
every uplink, and the node joins at boot.  Pairing is started from the
shell, as a user would with "lora_star pair".

The samples print no "[ls] ready" line: their "... ready" log line is the
one exception to reading the shell's output contract only.
"""

import pytest

ADDR = r'(0x[0-9a-f]{4})'
COORD_READY = r'Coordinator ready'
NODE_READY = r'Node ready'

pytestmark = pytest.mark.sim_only


@pytest.fixture
def network(testbed, ls_image):
    coord = testbed.device('coordinator', exe=ls_image(), ready=COORD_READY)
    node = testbed.device('node', exe=ls_image('node'), ready=NODE_READY)
    return coord, node


def pair(coord, node) -> str:
    """Pair through the shell; return the address the node got on joining."""
    coord.cmd('pair')
    node.cmd('pair')
    timeout = node.timing.pairing_s
    eui = node.event(r'pair result=ok eui=([0-9a-f]{16})', timeout).group(1)

    # Pairing only hands out the network key: the address comes from the join.
    addr = node.event(rf'join result=ok addr={ADDR}').group(1)
    coord.event(rf'node_join addr={addr} eui={eui}')
    # Done on the coordinator once the node's empty uplink confirms it.
    coord.event(rf'pair result=ok eui={eui}', node.timing.queued_request_s)
    return addr


def test_pair_coordinator_and_node(network):
    coord, node = network

    assert node.get('state', 'netkey') == 'none'
    assert pair(coord, node) == '0x0001'

    assert node.get('netkey', 'kcv') == coord.get('netkey', 'kcv'), (
        'both sides must hold the same network key'
    )
    state = node.cmd('state')
    assert state['addr'] == ['0x0001']
    assert state['session'] == ['yes']
    assert coord.get('state', 'sessions') == '1'


def test_pairing_survives_power_cycle(testbed, network):
    """After both restart, the node joins again and gets the same address."""
    coord, node = network
    addr = pair(coord, node)

    coord = testbed.power_cycle(coord)
    node = testbed.power_cycle(node)
    assert node.event(rf'join result=ok addr={ADDR}').group(1) == addr, (
        'the node was given a new address after restarting'
    )
    coord.event(rf'node_join addr={addr}')

    nodes = coord.cmd('nodes')
    assert nodes['count'] == ['1'], 'coordinator registered the known node as a new one'
    assert nodes['node'][0].startswith(f'addr={addr} ')


def test_uplink_acked_by_the_sample(network):
    coord, node = network
    addr = pair(coord, node)

    send_id = node.get('send 0x0000 cafe ack', 'id')
    coord.event(rf'rx type=data src={addr} dst=0x0000 .* ack_req=yes len=2 data=cafe')
    node.event(rf'send id={send_id} result=ok', node.timing.queued_request_s)


def test_downlink_in_the_samples_ack(network):
    coord, node = network
    addr = pair(coord, node)

    dl_id = coord.get(f'downlink {addr} beef', 'id')
    send_id = node.get('send 0x0000 01 ack', 'id')

    node.event(r'rx type=ack src=0x0000 .* len=2 data=beef', node.timing.queued_request_s)
    node.event(rf'send id={send_id} result=ok')

    # Confirmed by the node's next uplink, which echoes it.
    send_id = node.get('send 0x0000 02 ack', 'id')
    node.event(rf'send id={send_id} result=ok', node.timing.queued_request_s)
    coord.event(rf'downlink id={dl_id} result=ok')
