# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""How the harness talks to a device's shell: lines out, lines in."""

import queue
import re
import subprocess
import threading
import time
import warnings
from collections.abc import Iterable, Iterator
from pathlib import Path

ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')

# A report of the address/undefined-behaviour sanitizers (--enable-asan,
# --enable-ubsan). UBSan only prints it and the device runs on.
SANITIZER = re.compile(r'ERROR: (Address|Leak)Sanitizer|runtime error: ')


class SanitizerError(AssertionError):
    """A device reported a memory or undefined behaviour error."""


class Transport:
    """A line-oriented link to a device's shell.

    Received lines, stripped of terminal escapes, are put in ``lines`` and
    written to the log file, by a reader thread the subclass starts with
    ``_start_reader()``.
    """

    def __init__(self, log_path: Path):
        self.lines: queue.Queue[str] = queue.Queue()
        self.log = open(log_path, 'a')  # noqa: SIM115 (closed with the device)
        self.sanitizer_reports: list[str] = []

    def write_line(self, line: str):
        raise NotImplementedError

    def drain(self, quiet_s: float = 0.2):
        """Drop what was received so far, once the device is quiet for quiet_s."""
        while True:
            try:
                self.lines.get(timeout=quiet_s)
            except queue.Empty:
                return

    def close(self):
        """Close the link; raise SanitizerError if the device reported one."""
        self.log.close()
        if self.sanitizer_reports:
            raise SanitizerError(f'{self.log.name}: ' + '; '.join(self.sanitizer_reports))

    def _start_reader(self, lines: Iterable[str]):
        threading.Thread(target=self._reader, args=(lines,), daemon=True).start()

    def _reader(self, lines: Iterable[str]):
        for raw in lines:
            line = ANSI.sub('', raw).rstrip()
            if SANITIZER.search(line):
                self.sanitizer_reports.append(line)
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
            # Killed: no exit handlers, so no coverage data from this run.
            warnings.warn(f'{self.proc.args[0]} ignored SIGTERM, killed', stacklevel=2)
            self.proc.kill()
            self.proc.wait()
        super().close()


class SerialTransport(Transport):
    """A shell on a serial port, or anything pyserial opens from a URL.

    ``url`` is a device (/dev/ttyUSB0), or a pyserial URL such as
    socket://host:port (a raw TCP bridge, e.g. ser2net or Jumpstarter's port
    forwarding) or rfc2217://host:port.

    Lines are typed in chunks of ``chunk`` bytes, ``pace_s`` apart: a UART
    shell only buffers so much while it is busy (echoing, printing).
    """

    def __init__(
        self,
        url: str,
        log_path: Path,
        baudrate: int = 115200,
        chunk: int = 32,
        pace_s: float = 0.003,
    ):
        import serial  # pyserial: only needed for boards

        super().__init__(log_path)
        self.chunk = chunk
        self.pace_s = pace_s
        self.port = serial.serial_for_url(url, baudrate=baudrate, timeout=0.1)
        self._closing = threading.Event()
        self._start_reader(self._read_lines())

    def _read_lines(self) -> Iterator[str]:
        buf = b''
        while not self._closing.is_set():
            try:
                data = self.port.read(self.port.in_waiting or 1)
            except Exception:  # port closed under us, or device gone
                if self._closing.is_set():
                    return
                raise
            buf += data
            *lines, buf = buf.split(b'\n')
            for line in lines:
                yield line.decode(errors='replace').rstrip('\r')

    def write_line(self, line: str):
        data = (line + '\r').encode()
        for i in range(0, len(data), self.chunk):
            self.port.write(data[i : i + self.chunk])
            self.port.flush()
            time.sleep(self.pace_s)

    def close(self):
        self._closing.set()
        self.port.close()
        super().close()
