# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""
Pair the coordinator and node samples over the lora_udp simulated radio.

Both native_sim executables come from the same sysbuild build. Each runs as
its own process with its own flash file, on a UDP port picked per test so
that parallel runs do not hear each other. Pairing is started from the
shell, as a user would with "lora_star pair".

The tests read the shell's output contract only: "key: value" lines ending
with "Done" or "Error ...", and "[ls] <event> key=value" lines.
"""

import queue
import random
import re
import subprocess
import threading
import time
from pathlib import Path

import pytest

ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
TIMEOUT_S = 15

# Shell output contract; a line may start with the prompt.
DONE = re.compile(r'\bDone$')
ERROR = re.compile(r'\bError \d+ \(\w+\): .*$')
KEY_VALUE = re.compile(r'\b(\w+): (.*)$')
LOG = re.compile(r'<(inf|wrn|err|dbg)>')
EVENT = re.compile(r'\[ls\] ')


class Sim:
    """One native_sim process, driven through its shell on stdin/stdout."""

    def __init__(self, name: str, exe: Path, flash: Path, port: int, log_dir: Path):
        self.name = name
        self.lines: queue.Queue[str] = queue.Queue()
        self.history: list[str] = []
        self.log = open(log_dir / f'{name}.log', 'a')
        self.proc = subprocess.Popen(
            [str(exe), f'--flash={flash}', f'--lora-udp-port={port}'],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            # Apps may log raw payload bytes.
            text=True,
            bufsize=1,
            errors='replace',
        )
        # Lines a command set aside (events), read before new ones.
        self.backlog: list[str] = []
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        for raw in self.proc.stdout:
            line = ANSI.sub('', raw).rstrip()
            self.log.write(line + '\n')
            self.log.flush()
            self.history.append(line)
            self.lines.put(line)

    def send(self, cmd: str):
        self.proc.stdin.write(cmd + '\n')
        self.proc.stdin.flush()

    def _next_line(self, timeout: float) -> str | None:
        if self.backlog:
            return self.backlog.pop(0)
        try:
            return self.lines.get(timeout=timeout)
        except queue.Empty:
            return None

    def expect(self, pattern: str, timeout: float = TIMEOUT_S) -> re.Match:
        """Wait for the next output line matching pattern."""
        regex = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            if (line := self._next_line(left)) is None:
                break
            if m := regex.search(line):
                return m
        tail = '\n'.join(self.history[-30:])
        pytest.fail(
            f'{self.name}: no line matching {pattern!r} within {timeout}s; last output:\n{tail}'
        )

    def cmd(self, command: str, timeout: float = TIMEOUT_S) -> dict[str, list[str]]:
        """Run a lora_star command; return its "key: value" lines.

        Fails the test on an "Error" line. Values are lists, since a key
        may repeat (e.g. "node" in "nodes").
        """
        self.send(f'lora_star {command}')
        out: dict[str, list[str]] = {}
        events: list[str] = []
        deadline = time.monotonic() + timeout
        try:
            return self._read_reply(command, out, events, deadline)
        finally:
            # Events printed meanwhile are still to be expected.
            self.backlog[:0] = events

    def _read_reply(
        self, command: str, out: dict[str, list[str]], events: list[str], deadline: float
    ) -> dict[str, list[str]]:
        # Only new lines: the backlog predates the command.
        while (left := deadline - time.monotonic()) > 0:
            try:
                line = self.lines.get(timeout=left)
            except queue.Empty:
                break
            if EVENT.search(line):
                events.append(line)
                continue
            if LOG.search(line):
                continue
            if DONE.search(line):
                return out
            if m := ERROR.search(line):
                pytest.fail(f'{self.name}: "lora_star {command}" failed: {m.group(0)}')
            if m := KEY_VALUE.search(line):
                out.setdefault(m.group(1), []).append(m.group(2))
        pytest.fail(f'{self.name}: "lora_star {command}" did not complete within {timeout}s')

    def event(self, pattern: str, timeout: float = TIMEOUT_S) -> re.Match:
        """Wait for an "[ls] <event> ..." line matching pattern."""
        return self.expect(r'\[ls\] ' + pattern, timeout)

    def seen(self, pattern: str) -> bool:
        """True if any line printed so far matches pattern."""
        regex = re.compile(pattern)
        return any(regex.search(line) for line in self.history)

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.log.close()


@pytest.fixture
def images(twister_harness_config) -> dict[str, Path]:
    build_dir = Path(twister_harness_config.devices[0].build_dir)
    exes = {
        'coordinator': build_dir / 'pairing' / 'zephyr' / 'zephyr.exe',
        'node': build_dir / 'node' / 'zephyr' / 'zephyr.exe',
    }
    for exe in exes.values():
        assert exe.is_file(), f'{exe} not built'
    return exes


@pytest.fixture
def network(images, tmp_path):
    """Start/stop a coordinator and a node sharing one simulated channel."""
    port = random.randint(40000, 60000)
    sims = {}

    def start():
        for role, exe in images.items():
            sims[role] = Sim(role, exe, tmp_path / f'{role}.bin', port, tmp_path)
        sims['coordinator'].expect('Coordinator ready')
        sims['node'].expect('Node ready')
        return sims['coordinator'], sims['node']

    def stop():
        for sim in sims.values():
            sim.stop()
        sims.clear()

    yield start, stop
    stop()


def pair(coord: Sim, node: Sim) -> str:
    """Pair through the shell; return the address the node got on joining."""
    coord.cmd('pair')
    node.cmd('pair')
    eui = node.event(r'pair result=ok eui=([0-9a-f]{16})').group(1)
    coord.event(rf'pair result=ok eui={eui}')

    # Pairing only hands out the network key: the address comes from the join.
    addr = node.event(r'join result=ok addr=(0x[0-9a-f]{4})').group(1)
    coord.event(rf'node_join addr={addr} eui={eui}')
    return addr


def test_pair_coordinator_and_node(network):
    start, _ = network
    coord, node = start()

    assert node.cmd('state')['netkey'] == ['none']
    assert pair(coord, node) == '0x0001'

    assert node.cmd('netkey')['kcv'] == coord.cmd('netkey')['kcv'], (
        'both sides must hold the same network key'
    )
    state = node.cmd('state')
    assert state['addr'] == ['0x0001']
    assert state['session'] == ['yes']
    assert coord.cmd('state')['sessions'] == ['1']


def test_pairing_survives_reboot(network):
    """After both reboot, the node joins again and gets the same address."""
    start, stop = network
    coord, node = start()
    addr = pair(coord, node)
    stop()

    coord, node = start()
    m = node.event(r'join result=ok addr=(0x[0-9a-f]{4})')
    assert m.group(1) == addr, (
        f'node was given a new address {m.group(1)} instead of {addr} after reboot'
    )
    coord.event(rf'node_join addr={addr}')

    nodes = coord.cmd('nodes')
    assert nodes['count'] == ['1'], 'coordinator registered the known node as a new one'
    assert nodes['node'][0].startswith(f'addr={addr} ')


def test_uplink_acked(network):
    start, _ = network
    coord, node = start()
    addr = pair(coord, node)

    send_id = node.cmd('send 0x0000 cafe ack')['id'][0]
    coord.event(rf'rx type=data src={addr} dst=0x0000 .* ack_req=yes len=2 data=cafe')
    # The coordinator sample acknowledges by itself.
    node.event(rf'send id={send_id} result=ok')


def test_downlink_in_ack(network):
    start, _ = network
    coord, node = start()
    addr = pair(coord, node)

    dl_id = coord.cmd(f'downlink {addr} beef')['id'][0]
    send_id = node.cmd('send 0x0000 01 ack')['id'][0]

    node.event(r'rx type=ack src=0x0000 .* len=2 data=beef')
    node.event(rf'send id={send_id} result=ok')
    coord.event(rf'downlink id={dl_id} result=ok')


def test_data_to_listening_node(network):
    start, _ = network
    coord, node = start()
    addr = pair(coord, node)

    assert node.cmd('rx on')['rx'] == ['on']
    send_id = coord.cmd(f'send {addr} 0102')['id'][0]
    coord.event(rf'send id={send_id} result=ok')
    node.event(r'rx type=data src=0x0000 .* ack_req=no len=2 data=0102')


def test_errors_follow_the_contract(network):
    start, _ = network
    coord, node = start()

    node.send('lora_star send 0x0000 abc')
    node.expect(r'\bError 22 \(EINVAL\): ')
    node.send('lora_star send 0x0000 abcd')
    node.expect(r'\bError \d+ \(ENOTCONN\): ')
    coord.send('lora_star pair stop')
    coord.expect(r'\bError \d+ \(EALREADY\): ')
