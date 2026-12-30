# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""A test radio on the simulated lora_udp channel.

Air joins the multicast group and port of the native_sim devices of a
testbed: it hears every frame sent on the channel, with the RSSI/SNR its
sender was given, and injects arbitrary ones, including malformed frames
no device would send.  Simulation only (sim_only tests).
"""

import queue
import socket
import struct
import threading
import time
from collections.abc import Callable

from .frames import Frame

GROUP = '239.255.76.83'  # lora_udp's default group
UDP_HDR = struct.Struct('<hbB')  # rssi (int16), snr (int8), reserved: drivers/lora/lora_udp.c


class Air:
    """Sniffer and injector on one lora_udp channel."""

    def __init__(self, port: int, group: str = GROUP):
        self.port = port
        self.group = group
        self.frames: list[Frame] = []
        self._new: queue.Queue[Frame] = queue.Queue()
        self._hooks: list[Callable[[Air, Frame], None]] = []
        self._lock = threading.Lock()

        self._rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        self._rx.bind((group, port))
        self._rx.setsockopt(
            socket.IPPROTO_IP,
            socket.IP_ADD_MEMBERSHIP,
            socket.inet_aton(group) + socket.inet_aton('127.0.0.1'),
        )
        self._rx.settimeout(0.1)

        self._tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._tx.bind(('127.0.0.1', 0))
        self._tx.setsockopt(
            socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('127.0.0.1')
        )
        self._tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 0)
        self._tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        self._own_port = self._tx.getsockname()[1]

        self._running = True
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()

    def _reader(self):
        while self._running:
            try:
                dgram, (addr, port) = self._rx.recvfrom(4096)
            except (TimeoutError, OSError):
                continue
            if addr == '127.0.0.1' and port == self._own_port:
                continue  # our own injection
            if len(dgram) < UDP_HDR.size:
                continue
            rssi, snr, _ = UDP_HDR.unpack_from(dgram)
            frame = Frame(dgram[UDP_HDR.size :], rssi, snr)
            with self._lock:
                self.frames.append(frame)
                hooks = list(self._hooks)
            self._new.put(frame)
            for hook in hooks:
                hook(self, frame)

    def send(self, raw: bytes, rssi: int = -30, snr: int = 8):
        """Transmit raw bytes, received by every device at rssi/snr."""
        self._tx.sendto(UDP_HDR.pack(rssi, snr, 0) + raw, (self.group, self.port))

    def on_frame(self, hook: Callable[['Air', Frame], None]):
        """Call hook(air, frame) from the reader thread for every frame heard."""
        with self._lock:
            self._hooks.append(hook)

    def of_type(self, ftype: int, since: float = 0.0) -> list[Frame]:
        """Valid frames of a type heard so far (since a time.monotonic())."""
        with self._lock:
            return [f for f in self.frames if f.valid and f.type == ftype and f.at >= since]

    def expect(self, match: Callable[[Frame], bool], timeout: float = 5.0) -> Frame:
        """Wait for the next valid frame for which match(frame) is true."""
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            try:
                frame = self._new.get(timeout=left)
            except queue.Empty:
                break
            if frame.valid and match(frame):
                return frame
        raise AssertionError(f'no matching frame on the air within {timeout:.1f}s')

    def close(self):
        self._running = False
        self._thread.join(timeout=1)
        self._rx.close()
        self._tx.close()
