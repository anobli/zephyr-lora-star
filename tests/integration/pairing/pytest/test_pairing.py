# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""
Pair the coordinator and node samples over the lora_udp simulated radio.

Both native_sim executables come from the same sysbuild build. Each runs as
its own process with its own flash file, on a UDP port picked per test so
that parallel runs do not hear each other. Pairing is started from the
shell, as a user would with "lora_star pair".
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
            text=True,
            bufsize=1,
        )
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

    def expect(self, pattern: str, timeout: float = TIMEOUT_S) -> re.Match:
        """Wait for the next output line matching pattern."""
        regex = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            try:
                line = self.lines.get(timeout=left)
            except queue.Empty:
                break
            if m := regex.search(line):
                return m
        tail = '\n'.join(self.history[-30:])
        pytest.fail(
            f'{self.name}: no line matching {pattern!r} within {timeout}s; last output:\n{tail}'
        )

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
    coord.send('lora_star pair')
    coord.expect(r'Pairing window open')

    node.send('lora_star pair')
    eui = node.expect(r'Pairing succeeded: EUI=([0-9a-f]{16})').group(1)
    coord.expect(rf'Pairing succeeded: EUI={eui}')

    # Pairing only hands out the network key: the address comes from the join.
    addr = node.expect(r'Session established — ShortAddr (0x[0-9a-f]{4})').group(1)
    coord.expect(rf'Node {addr} registered')
    return addr


def test_pair_coordinator_and_node(network):
    start, _ = network
    coord, node = start()

    assert node.seen('Not paired')
    assert pair(coord, node) == '0x0001'


def test_pairing_survives_reboot(network):
    """After both reboot, the node joins again and gets the same address."""
    start, stop = network
    coord, node = start()
    addr = pair(coord, node)
    stop()

    coord, node = start()
    assert node.seen('Network key restored')
    m = node.expect(r'Session established — ShortAddr (0x[0-9a-f]{4})')

    assert m.group(1) == addr, (
        f'node was given a new address {m.group(1)} instead of {addr} after reboot'
    )
    coord.expect(rf'Node {addr} joined again')
    assert not coord.seen(r'Node 0x[0-9a-f]{4} registered'), (
        'coordinator registered the known node as a new one'
    )
