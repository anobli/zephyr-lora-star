# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""
LoRa Star behaviour, driven through the CLI sample, simulated or on boards.

The stack acknowledges DATA sent with an ACK request by itself; "ack off"
(debug) stops it, to exercise the sender's timeouts.
"""

import re

import pytest
from lsharness.crypto import kcv
from lsharness.flows import ADDR, pair, provision
from lsharness.flows import DEFAULT_KEY as KEY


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
def test_uplink_acknowledged(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    send_id = node.get('send 0x0000 cafe ack', 'id')
    coord.event(rf'rx type=data src={addr} dst=0x0000 .* ack_req=yes len=2 data=cafe')
    node.event(rf'send id={send_id} result=ok')


@pytest.mark.needs_debug
def test_uplink_without_ack_times_out(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)
    retries = node.timing.tx_max_retries
    assert coord.get('ack off', 'ack') == 'off'
    node.cmd('stats reset')

    coord.cmd('stats reset')

    send_id = node.get('send 0x0000 cafe ack', 'id')
    coord.event(rf'rx type=data src={addr} .* data=cafe')
    node.event(rf'send id={send_id} result=ETIMEDOUT', timeout=node.timing.queued_request_s)

    # The retries keep their frame counter: delivered once, the rest duplicates.
    assert coord.cmd('stats')['rx_dup_reacked'] == [str(retries)]

    # A coordinator HELLO heard meanwhile may add a join: count what is ours.
    stats = node.cmd('stats')
    assert stats['tx_retries'] == [str(retries)]
    assert stats['tx_timeouts'] == ['1']


@pytest.mark.needs_debug
def test_uplink_without_ack_request(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    # Nothing sends it again: one is lost if the coordinator, just booted,
    # is sending a HELLO meanwhile.
    for _ in range(3):
        send_id = node.get('send 0x0000 0102', 'id')
        node.event(rf'send id={send_id} result=ok')
    coord.event(rf'rx type=data src={addr} .* ack_req=no len=2 data=0102')


@pytest.mark.needs_debug
def test_downlink_in_ack(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    dl_id = coord.get(f'downlink {addr} beef', 'id')
    assert coord.cmd_error(f'downlink {addr} 00').name == 'EBUSY', 'one downlink per node at a time'

    send_id = node.get('send 0x0000 01 ack', 'id')
    coord.event(rf'rx type=data src={addr} .* ack_req=yes')

    node.event(r'rx type=ack src=0x0000 .* len=2 data=beef')
    node.event(rf'send id={send_id} result=ok')

    # Confirmed by the node's next uplink, which echoes it.
    send_id = node.get('send 0x0000 02 ack', 'id')
    node.event(rf'send id={send_id} result=ok')
    coord.event(rf'downlink id={dl_id} result=ok')


@pytest.mark.needs_debug
def test_data_to_listening_node(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    addr = provision(coord, node)

    assert node.get('rx on', 'rx') == 'on'
    send_id = coord.get(f'send {addr} 0102 ack', 'id')
    node.event(r'rx type=data src=0x0000 .* ack_req=yes len=2 data=0102')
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

    # One may be lost: see test_uplink_without_ack_request().
    for _ in range(3):
        node.cmd('raw tx 0102ff')
    coord.event(r'raw rssi=-?\d+ snr=-?\d+ len=3 data=0102ff')
    assert coord.get('stats', 'rx_malformed') != '0', 'too short to be a frame'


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
