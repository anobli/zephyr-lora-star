# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""
Devices running the LoRa Star CLI sample on native_sim, over the lora_udp
simulated radio.

Every device is the same zephyr.exe, run as its own process with its own
flash file and EUI (--device_id), on a UDP port picked per test so that
parallel runs do not hear each other.  The tests read the shell's output
contract only (see subsys/lora_star/shell.c), never logs.
"""

import itertools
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

# Name of the shell command: the same CLI may be registered under another one.
COMMAND = 'lora_star'

# Shell output contract; a line may start with the prompt.
DONE = re.compile(r'\bDone$')
ERROR = re.compile(r'\bError (\d+) \((\w+)\): (.*)$')
KEY_VALUE = re.compile(r'\b(\w+): (.*)$')
EVENT = re.compile(r'\[ls\] ')
READY = r'ready role=(node|coordinator)'


class CommandError(AssertionError):
    """A command ended with an "Error" line."""

    def __init__(self, device: str, command: str, errno: int, name: str, text: str):
        super().__init__(f'{device}: "{command}" failed: Error {errno} ({name}): {text}')
        self.errno = errno
        self.name = name
        self.text = text


class Device:
    """One CLI device, driven through its shell on stdin/stdout."""

    def __init__(self, name: str, exe: Path, workdir: Path, port: int, device_id: int):
        self.name = name
        self.lines: queue.Queue[str] = queue.Queue()
        self.history: list[str] = []
        # Lines a command set aside (events), read before new ones.
        self.backlog: list[str] = []
        self.log = open(workdir / f'{name}.log', 'a')
        self.proc = subprocess.Popen(
            [
                str(exe),
                f'--flash={workdir / name}.bin',
                f'--lora-udp-port={port}',
                f'--device_id={device_id}',
                f'--seed={device_id}',
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            errors='replace',
        )
        threading.Thread(target=self._reader, daemon=True).start()
        self.role = self.event(READY).group(1)

    def _reader(self):
        for raw in self.proc.stdout:
            line = ANSI.sub('', raw).rstrip()
            self.log.write(line + '\n')
            self.log.flush()
            self.history.append(line)
            self.lines.put(line)

    def send(self, line: str):
        self.proc.stdin.write(line + '\n')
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

    def event(self, pattern: str, timeout: float = TIMEOUT_S) -> re.Match:
        """Wait for an "[ls] <event> ..." line matching pattern."""
        return self.expect(r'\[ls\] ' + pattern, timeout)

    def cmd(self, command: str, timeout: float = TIMEOUT_S) -> dict[str, list[str]]:
        """Run a CLI command; return its "key: value" lines.

        Raises CommandError on an "Error" line.  Values are lists, since a
        key may repeat (e.g. "node" in "nodes").
        """
        self.send(f'{COMMAND} {command}')
        out: dict[str, list[str]] = {}
        events: list[str] = []
        deadline = time.monotonic() + timeout
        try:
            # Only new lines: the backlog predates the command.
            while (left := deadline - time.monotonic()) > 0:
                try:
                    line = self.lines.get(timeout=left)
                except queue.Empty:
                    break
                if EVENT.search(line):
                    events.append(line)
                elif DONE.search(line):
                    return out
                elif m := ERROR.search(line):
                    raise CommandError(self.name, command, int(m.group(1)), m.group(2), m.group(3))
                elif m := KEY_VALUE.search(line):
                    out.setdefault(m.group(1), []).append(m.group(2))
        finally:
            # Events printed meanwhile are still to be expected.
            self.backlog[:0] = events
        pytest.fail(f'{self.name}: "{command}" did not complete within {timeout}s')

    def cmd_error(self, command: str) -> CommandError:
        """Run a command that must fail; return its error."""
        with pytest.raises(CommandError) as e:
            self.cmd(command)
        return e.value

    def get(self, command: str, key: str) -> str:
        """Run a command; return the single value of key."""
        return self.cmd(command)[key][0]

    def reboot(self) -> str:
        """Reboot (the process restarts in place); return the role it booted as."""
        self.send('kernel reboot cold')
        self.role = self.event(READY).group(1)
        return self.role

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.log.close()


class Testbed:
    """Devices sharing one simulated channel, stopped at the end of the test."""

    def __init__(self, exe: Path, workdir: Path):
        self.exe = exe
        self.workdir = workdir
        self.port = random.randint(40000, 60000)
        self.devices: list[Device] = []
        self._ids = itertools.count(1)

    def device(self, name: str) -> Device:
        dev = Device(name, self.exe, self.workdir, self.port, next(self._ids))
        self.devices.append(dev)
        return dev

    def coordinator(self, name: str = 'coordinator') -> Device:
        dev = self.device(name)
        if dev.role != 'coordinator':
            dev.cmd('role coordinator')
            assert dev.reboot() == 'coordinator'
        return dev

    def node(self, name: str = 'node') -> Device:
        dev = self.device(name)
        assert dev.role == 'node'
        return dev

    def stop(self):
        for dev in self.devices:
            dev.stop()
        self.devices.clear()


@pytest.fixture
def cli_exe(twister_harness_config) -> Path:
    exe = Path(twister_harness_config.devices[0].build_dir) / 'zephyr' / 'zephyr.exe'
    assert exe.is_file(), f'{exe} not built'
    return exe


@pytest.fixture
def testbed(cli_exe, tmp_path):
    bed = Testbed(cli_exe, tmp_path)
    yield bed
    bed.stop()
