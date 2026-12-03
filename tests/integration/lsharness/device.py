# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""A device under test, driven through the LoRa Star shell's output contract.

The contract (subsys/lora_star/shell.c):

 - a command prints "key: value" lines, then "Done" or
   "Error <errno> (<NAME>): <text>";
 - asynchronous events print "[ls] <event> key=value ..." lines at any time.

Tests read this contract only, never logs.
"""

import queue
import re
import time

import pytest

from .timing import Timing
from .transport import Transport

TIMEOUT_S = 15

# A line may start with the shell prompt.
DONE = re.compile(r'\bDone$')
ERROR = re.compile(r'\bError (\d+) \((\w+)\): (.*)$')
KEY_VALUE = re.compile(r'\b(\w+): (.*)$')
EVENT = re.compile(r'\[ls\] ')

# Printed by the CLI sample once it takes commands.
CLI_READY = r'\[ls\] ready role=(node|coordinator)'


class CommandError(AssertionError):
    """A command ended with an "Error" line."""

    def __init__(self, device: str, command: str, errno: int, name: str, text: str):
        super().__init__(f'{device}: "{command}" failed: Error {errno} ({name}): {text}')
        self.errno = errno
        self.name = name
        self.text = text


class Device:
    """One device under test.

    ``command`` is the name the LoRa Star shell command is registered under.
    ``ready`` matches the line printed once the device takes commands, after
    power-up or a reboot; if it has a group, that group is the role.
    """

    def __init__(
        self, name: str, transport: Transport, command: str = 'lora_star', ready: str = CLI_READY
    ):
        self.name = name
        self.transport = transport
        self.command = command
        self.ready_pattern = ready
        self.history: list[str] = []
        # Lines a command set aside (events), read before new ones.
        self.backlog: list[str] = []
        self.role: str | None = None
        self._info: dict[str, list[str]] | None = None
        self.wait_ready()

    # ---------------------------------------------------------------- lines

    def _get(self, timeout: float) -> str | None:
        try:
            line = self.transport.lines.get(timeout=timeout)
        except queue.Empty:
            return None
        self.history.append(line)
        return line

    def _next_line(self, timeout: float) -> str | None:
        if self.backlog:
            return self.backlog.pop(0)
        return self._get(timeout)

    def send(self, line: str):
        """Type a raw line into the shell."""
        self.transport.write_line(line)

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
            f'{self.name}: no line matching {pattern!r} within {timeout:.1f}s; last output:\n{tail}'
        )

    def event(self, pattern: str, timeout: float = TIMEOUT_S) -> re.Match:
        """Wait for an "[ls] <event> ..." line matching pattern."""
        return self.expect(r'\[ls\] ' + pattern, timeout)

    def seen(self, pattern: str) -> bool:
        """True if any line read so far matches pattern."""
        regex = re.compile(pattern)
        return any(regex.search(line) for line in self.history)

    # ------------------------------------------------------------- commands

    def cmd(self, command: str, timeout: float = TIMEOUT_S) -> dict[str, list[str]]:
        """Run a command (without the command name); return its "key: value" lines.

        Raises CommandError on an "Error" line.  Values are lists, since a
        key may repeat (e.g. "node" in "nodes").
        """
        self.send(f'{self.command} {command}')
        out: dict[str, list[str]] = {}
        events: list[str] = []
        deadline = time.monotonic() + timeout
        try:
            # Only new lines: the backlog predates the command.
            while (left := deadline - time.monotonic()) > 0:
                if (line := self._get(left)) is None:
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
        pytest.fail(f'{self.name}: "{command}" did not complete within {timeout:.1f}s')

    def cmd_error(self, command: str) -> CommandError:
        """Run a command that must fail; return its error."""
        with pytest.raises(CommandError) as e:
            self.cmd(command)
        return e.value

    def get(self, command: str, key: str) -> str:
        """Run a command; return the single value of key."""
        return self.cmd(command)[key][0]

    # ------------------------------------------------------------ lifecycle

    def wait_ready(self, timeout: float = TIMEOUT_S) -> str | None:
        """Wait for the ready line; return the role it gives, if any."""
        m = self.expect(self.ready_pattern, timeout)
        self.role = m.group(1) if m.re.groups else self.role
        return self.role

    def reboot(self) -> str | None:
        """Reboot through the shell; return the role it booted as."""
        self.send('kernel reboot cold')
        return self.wait_ready()

    def close(self):
        self.transport.close()

    # ---------------------------------------------------------- what it is

    @property
    def info(self) -> dict[str, list[str]]:
        """Output of "info" (build and radio parameters), read once."""
        if self._info is None:
            self._info = self.cmd('info')
        return self._info

    @property
    def timing(self) -> Timing:
        return Timing.from_info(self.info)

    @property
    def has_debug(self) -> bool:
        return self.info.get('debug') == ['yes']

    def __repr__(self):
        return f'<Device {self.name} role={self.role}>'
