# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""How the harness talks to a device's shell: lines out, lines in."""

import queue
import re
import subprocess
import threading
from pathlib import Path

ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')


class Transport:
    """A line-oriented link to a device's shell.

    Received lines, stripped of terminal escapes, are put in ``lines`` and
    written to the log file, by a reader thread the subclass starts with
    ``_start_reader()``.
    """

    def __init__(self, log_path: Path):
        self.lines: queue.Queue[str] = queue.Queue()
        self.log = open(log_path, 'a')  # noqa: SIM115 (closed with the device)

    def write_line(self, line: str):
        raise NotImplementedError

    def close(self):
        self.log.close()

    def _start_reader(self, stream):
        threading.Thread(target=self._reader, args=(stream,), daemon=True).start()

    def _reader(self, stream):
        for raw in stream:
            line = ANSI.sub('', raw).rstrip()
            if not self.log.closed:
                self.log.write(line + '\n')
                self.log.flush()
            self.lines.put(line)


class ProcessTransport(Transport):
    """A native_sim executable whose shell is on stdin/stdout.

    A reboot restarts the process in place (CONFIG_NATIVE_SIM_REBOOT), so
    the pipes, and this transport, stay valid across reboots.
    """

    def __init__(self, args: list[str], log_path: Path):
        super().__init__(log_path)
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            # Apps may log raw payload bytes.
            text=True,
            bufsize=1,
            errors='replace',
        )
        self._start_reader(self.proc.stdout)

    def write_line(self, line: str):
        self.proc.stdin.write(line + '\n')
        self.proc.stdin.flush()

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        super().close()
