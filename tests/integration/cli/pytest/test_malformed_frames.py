# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""
Incorrect frames on the air during pairing, injected by a test radio.

Whatever arrives, the coordinator and the node must survive it, must not
pair because of it, and must still pair the real device afterwards.
"""

import os
import random
import threading
import time

import pytest
from lsharness import frames as F
from lsharness.flows import pair, pair_fails
from lsharness.frames import BCAST_ADDR, COORD_ADDR, PairingNode, build

pytestmark = pytest.mark.sim_only

# Time for a device to handle a frame injected on the air.
SETTLE_S = 0.5


def rand(n: int) -> bytes:
    return os.urandom(n)


# Frames no device should act on.  None of them carries a valid MIC.
GARBAGE = {
    'empty': b'',
    'one_byte': b'\x01',
    'shorter_than_overhead': bytes([F.PAIR_REQ]) + rand(F.OVERHEAD - 2),
    'header_and_mic_only': build(F.PAIR_REQ, BCAST_ADDR, BCAST_ADDR, mic=rand(4)),
    'oversized_129': bytes([F.PAIR_REQ]) + rand(128),
    'oversized_255': bytes([F.PAIR_ACCEPT]) + rand(254),
    'type_0x00': build(0x00, BCAST_ADDR, BCAST_ADDR, rand(20), mic=rand(4)),
    'type_0x09': build(0x09, BCAST_ADDR, BCAST_ADDR, rand(20), mic=rand(4)),
    'type_0xff': build(0xFF, BCAST_ADDR, BCAST_ADDR, rand(20), mic=rand(4)),
    'pair_req_bad_mic': build(
        F.PAIR_REQ, BCAST_ADDR, BCAST_ADDR, rand(F.PAIR_REQ_PAYLOAD), mic=rand(4)
    ),
    'pair_req_short_payload': build(
        F.PAIR_REQ, BCAST_ADDR, BCAST_ADDR, rand(F.PAIR_REQ_PAYLOAD - 1), mic=rand(4)
    ),
    'pair_req_long_payload': build(
        F.PAIR_REQ, BCAST_ADDR, BCAST_ADDR, rand(F.PAIR_REQ_PAYLOAD + 1), mic=rand(4)
    ),
    'pair_accept_bad_mic': build(
        F.PAIR_ACCEPT, COORD_ADDR, BCAST_ADDR, rand(F.PAIR_ACCEPT_PAYLOAD), fcnt=1, mic=rand(4)
    ),
    'pair_accept_wrong_src': build(
        F.PAIR_ACCEPT, 0x0005, BCAST_ADDR, rand(F.PAIR_ACCEPT_PAYLOAD), fcnt=1, mic=rand(4)
    ),
    'pair_accept_short_payload': build(
        F.PAIR_ACCEPT, COORD_ADDR, BCAST_ADDR, rand(F.PAIR_ACCEPT_PAYLOAD - 1), mic=rand(4)
    ),
    'data_unknown_node': build(F.DATA, 0x1234, COORD_ADDR, rand(16), fcnt=1, mic=rand(4)),
    'data_from_coord': build(F.DATA, COORD_ADDR, BCAST_ADDR, rand(16), fcnt=1, mic=rand(4)),
    'ack_unknown_node': build(F.ACK, 0x0001, COORD_ADDR, fcnt=1, mic=rand(4)),
    'join_req_bad_mic': build(F.JOIN_REQ, BCAST_ADDR, COORD_ADDR, rand(12), mic=rand(4)),
    'join_accept_bad_mic': build(
        F.JOIN_ACCEPT, COORD_ADDR, BCAST_ADDR, rand(6), fcnt=1, mic=rand(4)
    ),
    'session_unknown_bad_mic': build(F.SESSION_UNKNOWN, COORD_ADDR, 0x0001, mic=rand(4)),
    'coord_hello_bad_mic': build(F.COORD_HELLO, COORD_ADDR, BCAST_ADDR, mic=rand(4)),
}


def assert_coordinator_untouched(coord, air):
    """Still answering, still pairing, nobody let in."""
    state = coord.cmd('state')
    assert state['pairing'] == ['yes'], 'a bad frame closed the pairing window'
    assert state['nodes'] == ['0'], 'a bad frame registered a node'
    assert not coord.seen(r'\[ls\] pair result='), 'the coordinator paired on a bad frame'
    assert not air.of_type(F.PAIR_ACCEPT), 'the coordinator answered a bad frame'


# ------------------------------------------------------------------ coordinator


@pytest.mark.parametrize('frame', GARBAGE.values(), ids=GARBAGE.keys())
def test_coordinator_ignores_bad_frame(testbed, frame):
    """A bad frame during the window is dropped, and the window stays usable."""
    coord, node = testbed.coordinator(), testbed.node()
    air = testbed.air

    coord.cmd('pair')
    air.send(frame)
    time.sleep(SETTLE_S)
    assert_coordinator_untouched(coord, air)

    assert pair(coord, node, open_window=False) == '0x0001'


def test_coordinator_survives_flood(testbed):
    """Hundreds of random frames, then a normal pairing."""
    coord, node = testbed.coordinator(), testbed.node()
    air = testbed.air
    rng = random.Random(1234)

    coord.cmd('pair')
    for _ in range(300):
        frame = rng.choice(list(GARBAGE.values()))
        if rng.random() < 0.5:
            frame = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 140)))
        air.send(frame)
    time.sleep(SETTLE_S)
    assert_coordinator_untouched(coord, air)

    assert pair(coord, node, open_window=False) == '0x0001'


@pytest.mark.needs_crypto
@pytest.mark.parametrize('length', [F.PAIR_REQ_PAYLOAD - 1, F.PAIR_REQ_PAYLOAD + 1])
def test_coordinator_ignores_signed_pair_req_of_wrong_size(testbed, length):
    """Correct MIC, wrong payload size: rejected on its size."""
    coord = testbed.coordinator()
    air = testbed.air
    eui = bytes.fromhex('2000000100000000')

    coord.cmd('pair')
    payload = (eui + rand(64))[:length]
    air.send(build(F.PAIR_REQ, BCAST_ADDR, BCAST_ADDR, payload, key=F.pair_req_key(eui)))
    time.sleep(SETTLE_S)
    assert_coordinator_untouched(coord, air)


@pytest.mark.needs_crypto
def test_coordinator_answers_a_correct_pair_req(testbed):
    """The reference for the tests above: the same kind of frame, correct, is
    answered, and carries the coordinator's network key."""
    coord = testbed.coordinator()
    air = testbed.air
    rogue = PairingNode('2000000100000000')

    coord.cmd('pair')
    air.send(rogue.pair_req())
    key = rogue.accept(air.expect(lambda f: f.type == F.PAIR_ACCEPT))
    assert key is not None, 'the PAIR_ACCEPT does not answer our PAIR_REQ'

    from lsharness.crypto import kcv

    assert kcv(key) == coord.get('netkey', 'kcv')
    # It never joins: the coordinator's pairing is not done.
    assert not coord.seen(r'\[ls\] pair result=')


@pytest.mark.needs_crypto
@pytest.mark.parametrize('pub_key', [bytes(32), b'\x01' + bytes(31)], ids=['zero', 'one'])
def test_coordinator_rejects_low_order_public_key(testbed, pub_key):
    """A correctly signed PAIR_REQ carrying a low-order X25519 point (0 or 1)
    makes the shared secret all zeros, known to every listener, who could
    then decrypt the network key from the PAIR_ACCEPT.  The coordinator must
    refuse it."""
    coord, node = testbed.coordinator(), testbed.node()
    air = testbed.air
    rogue = PairingNode('2000000100000000', pub_key=pub_key)

    coord.cmd('pair')
    air.send(rogue.pair_req())
    time.sleep(SETTLE_S)
    assert_coordinator_untouched(coord, air)

    assert pair(coord, node, open_window=False) == '0x0001'


# ------------------------------------------------------------------------ node


def answer_pair_req(air, frames: list[bytes]):
    """Answer every PAIR_REQ heard with frames, right away: before the
    coordinator, which first has to run ECDH."""

    def hook(air, frame):
        if frame.valid and frame.type == F.PAIR_REQ:
            for f in frames:
                air.send(f)

    air.on_frame(hook)


@pytest.mark.parametrize('frame', GARBAGE.values(), ids=GARBAGE.keys())
def test_node_ignores_bad_frame_while_pairing(testbed, frame):
    """A bad frame arriving while the node waits for its PAIR_ACCEPT does not
    stop it from pairing with the real coordinator."""
    coord, node = testbed.coordinator(), testbed.node()
    answer_pair_req(testbed.air, [frame])

    assert pair(coord, node) == '0x0001'
    assert node.get('netkey', 'kcv') == coord.get('netkey', 'kcv')


def test_node_ignores_forged_pair_accept_burst(testbed):
    """Several forged PAIR_ACCEPTs land before the real one: the node keeps
    the coordinator's key."""
    coord, node = testbed.coordinator(), testbed.node()
    forged = [
        build(
            F.PAIR_ACCEPT, COORD_ADDR, BCAST_ADDR, rand(F.PAIR_ACCEPT_PAYLOAD), fcnt=1, mic=rand(4)
        )
        for _ in range(5)
    ]
    answer_pair_req(testbed.air, forged)

    assert pair(coord, node) == '0x0001'
    assert node.get('netkey', 'kcv') == coord.get('netkey', 'kcv')


def test_node_gives_up_despite_forged_pair_accepts(testbed):
    """With no coordinator around, a stream of forged PAIR_ACCEPTs must not
    keep the node waiting: it gives up within its usual retry budget."""
    node = testbed.node()
    air = testbed.air
    stop = threading.Event()
    # Faster than a response window.
    interval_s = node.timing.ack_window_ms / 1000 / 4

    def forge():
        while not stop.is_set():
            air.send(
                build(
                    F.PAIR_ACCEPT,
                    COORD_ADDR,
                    BCAST_ADDR,
                    rand(F.PAIR_ACCEPT_PAYLOAD),
                    fcnt=1,
                    mic=rand(4),
                )
            )
            stop.wait(interval_s)

    thread = threading.Thread(target=forge, daemon=True)
    try:
        node.cmd('pair')
        thread.start()
        assert pair_fails(node) == 'ETIMEDOUT'
    finally:
        stop.set()
        if thread.is_alive():
            thread.join()
    assert node.get('state', 'netkey') == 'none'


def test_node_ignores_pair_accept_when_not_pairing(testbed):
    """An unsolicited PAIR_ACCEPT (no pairing in progress) changes nothing."""
    node = testbed.node()

    testbed.air.send(GARBAGE['pair_accept_bad_mic'])
    time.sleep(SETTLE_S)

    state = node.cmd('state')
    assert state['netkey'] == ['none'] and state['pairing'] == ['no']
    assert not node.seen(r'\[ls\] (pair|join) ')
