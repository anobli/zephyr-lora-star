# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""
LoRa Star behaviour, driven through the CLI sample on simulated devices.

Unlike the samples, the CLI never acknowledges by itself: the tests answer
with "ack", or not, which exercises timeouts and downlinks in ACKs.
"""

import re

import pytest
from lsharness.crypto import kcv

KEY = '000102030405060708090a0b0c0d0e0f'
ADDR = r'(0x[0-9a-f]{4})'


def provision(coord, node, key: str = KEY) -> str:
    """Give both the same key and register the node, without pairing.

    Returns the address the node got on joining.
    """
    kcv = node.get(f'netkey {key}', 'kcv')
    # Setting a key drops every session: only when it differs.
    if coord.get('state', 'netkey') != kcv:
        coord.cmd(f'netkey {key}')
    eui = node.get('eui', 'eui')
    addr = coord.get(f'nodes add {eui}', 'addr')
    node.cmd('join')
    assert node.event(rf'join result=ok addr={ADDR}').group(1) == addr
    coord.event(rf'node_join addr={addr} eui={eui}')
    return addr


def pair(coord, node) -> str:
    """Pair through the CLI; return the address the node got on joining."""
    coord.cmd('pair')
    node.cmd('pair')
    eui = node.event(r'pair result=ok eui=([0-9a-f]{16})').group(1)
    coord.event(rf'pair result=ok eui={eui}')
    addr = node.event(rf'join result=ok addr={ADDR}').group(1)
    coord.event(rf'node_join addr={addr} eui={eui}')
    return addr


def test_role_applies_at_next_boot(testbed):
    dev = testbed.device('dut')
    assert dev.role == 'node', 'a fresh device boots as a node'

    out = dev.cmd('role coordinator')
    assert out['role'] == ['node'] and out['boot_role'] == ['coordinator']
    assert dev.reboot() == 'coordinator'

    state = dev.cmd('state')
    assert state['role'] == ['coordinator']
    assert state['addr'] == ['0x0000']

    dev.cmd('role node')
    assert dev.reboot() == 'node'
    assert dev.get('state', 'addr') == '0xffff'


def test_pairing(testbed):
    coord, node = testbed.coordinator(), testbed.node()

    assert node.get('state', 'netkey') == 'none'
    addr = pair(coord, node)

    assert node.get('netkey', 'kcv') == coord.get('netkey', 'kcv')
    assert node.get('state', 'session') == 'yes'
    nodes = coord.cmd('nodes')
    assert nodes['count'] == ['1']
    assert nodes['node'][0].startswith(f'addr={addr} ')


@pytest.mark.needs_debug
def test_provisioning_without_pairing(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    assert node.get('netkey', 'kcv') == coord.get('netkey', 'kcv')
    assert node.get('addr', 'addr') == addr


def test_join_refused_without_key(testbed):
    node = testbed.node()
    assert node.cmd_error('join').name == 'ENOENT'


@pytest.mark.needs_debug
def test_uplink_with_explicit_ack(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    send_id = node.get('send 0x0000 cafe ack', 'id')
    coord.event(rf'rx type=data src={addr} dst=0x0000 .* ack_req=yes len=2 data=cafe')
    coord.cmd(f'ack {addr}')
    node.event(rf'send id={send_id} result=ok')


@pytest.mark.needs_debug
def test_uplink_without_ack_times_out(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)
    retries = node.timing.tx_max_retries
    node.cmd('stats reset')

    send_id = node.get('send 0x0000 cafe ack', 'id')
    for _ in range(retries + 1):
        coord.event(rf'rx type=data src={addr} .* data=cafe')
    node.event(rf'send id={send_id} result=ETIMEDOUT', timeout=node.timing.queued_request_s)

    # A coordinator HELLO heard meanwhile may add a join: count what is ours.
    stats = node.cmd('stats')
    assert stats['tx_retries'] == [str(retries)]
    assert stats['tx_timeouts'] == ['1']


@pytest.mark.needs_debug
def test_uplink_without_ack_request(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    send_id = node.get('send 0x0000 0102', 'id')
    node.event(rf'send id={send_id} result=ok')
    coord.event(rf'rx type=data src={addr} .* ack_req=no len=2 data=0102')


@pytest.mark.needs_debug
def test_downlink_in_explicit_ack(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    dl_id = coord.get(f'downlink {addr} beef', 'id')
    assert coord.cmd_error(f'downlink {addr} 00').name == 'EBUSY', 'one downlink per node at a time'

    send_id = node.get('send 0x0000 01 ack', 'id')
    coord.event(rf'rx type=data src={addr} .* ack_req=yes')
    coord.cmd(f'ack {addr}')

    node.event(r'rx type=ack src=0x0000 .* len=2 data=beef')
    node.event(rf'send id={send_id} result=ok')
    coord.event(rf'downlink id={dl_id} result=ok')


@pytest.mark.needs_debug
def test_data_to_listening_node(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    assert node.get('rx on', 'rx') == 'on'
    send_id = coord.get(f'send {addr} 0102 ack', 'id')
    node.event(r'rx type=data src=0x0000 .* ack_req=yes len=2 data=0102')
    node.cmd('ack 0x0000')
    coord.event(rf'send id={send_id} result=ok')


@pytest.mark.needs_debug
def test_two_nodes(testbed):
    coord = testbed.coordinator()
    node1, node2 = testbed.node('node1'), testbed.node('node2')

    addr1 = provision(coord, node1)
    addr2 = provision(coord, node2)
    assert node1.get('eui', 'eui') != node2.get('eui', 'eui')
    assert addr1 != addr2

    node2.get('send 0x0000 02', 'id')
    coord.event(rf'rx type=data src={addr2} .* data=02')
    node1.get('send 0x0000 01', 'id')
    coord.event(rf'rx type=data src={addr1} .* data=01')
    assert coord.get('state', 'sessions') == '2'


@pytest.mark.needs_debug
def test_node_joins_again_after_reboot(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    node.reboot()
    assert node.event(rf'join result=ok addr={ADDR}').group(1) == addr
    coord.event(rf'node_join addr={addr}')
    assert coord.get('nodes', 'count') == '1'


@pytest.mark.needs_debug
def test_new_key_drops_the_session(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    provision(coord, node)

    node.cmd('netkey generate')
    state = node.cmd('state')
    assert state['session'] == ['no']
    assert state['addr'] == ['0xffff']
    assert node.cmd_error('send 0x0000 01').name == 'ENOTCONN'

    node.cmd('join')
    node.event(r'join result=ETIMEDOUT', timeout=node.timing.queued_request_s)


@pytest.mark.needs_debug
def test_removed_node_joins_as_a_new_node(testbed):
    """Any node holding the network key is admitted: removing one only
    forgets it.  Refusing it needs the coordinator admission hook (TODO)."""
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    coord.cmd(f'nodes del {addr}')
    assert coord.get('nodes', 'count') == '0'
    assert coord.get('state', 'sessions') == '0'

    node.cmd('join')
    new_addr = node.event(rf'join result=ok addr={ADDR}').group(1)
    assert new_addr != addr, 'a removed address is not handed out again'
    assert coord.get('nodes', 'count') == '1'


@pytest.mark.needs_debug
def test_raw_frames(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    coord.cmd('raw rx on')
    coord.cmd('stats reset')

    node.cmd('raw tx 0102ff')
    coord.event(r'raw rssi=-?\d+ snr=-?\d+ len=3 data=0102ff')
    assert coord.get('stats', 'rx_malformed') == '1', 'too short to be a frame'


@pytest.mark.needs_debug
def test_factory_reset(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    provision(coord, node)

    coord.send('lora_star factory_reset')
    coord.event(r'ready role=node')
    assert coord.get('state', 'netkey') == 'none'


def test_errors_follow_the_contract(testbed):
    node = testbed.node()

    e = node.cmd_error('send 0x0000 abc')
    assert (e.errno, e.name) == (22, 'EINVAL')
    assert node.cmd_error('send 0x0000 abcd').name == 'ENOTCONN'
    assert node.cmd_error('pair stop').name == 'EALREADY'
    assert node.cmd_error('nodes').name == 'ENOTSUP'
    assert re.fullmatch(r'[0-9a-f]{16}', node.get('eui', 'eui'))


@pytest.mark.needs_debug
@pytest.mark.needs_crypto
def test_key_check_value(testbed):
    """The KCV printed is the one the protocol defines."""
    node = testbed.node()
    assert node.get(f'netkey {KEY}', 'kcv') == kcv(KEY)
    assert node.get('netkey show', 'key') == KEY
