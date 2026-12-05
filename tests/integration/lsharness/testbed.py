# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""Sets of devices sharing a radio channel, for one test."""

import itertools
import random
from pathlib import Path

import pytest

from .air import Air
from .device import CLI_READY, Device
from .lab import Lab
from .transport import ProcessTransport


class Testbed:
    """The devices of one test, closed at its end.

    Subclasses say where devices come from; tests ask for them by role.
    """

    #: The radio is simulated: tests may rely on what only a simulation allows.
    simulated = False

    def __init__(self, command: str = 'lora_star', needs_debug: bool = False):
        self.command = command
        self.needs_debug = needs_debug
        self.devices: list[Device] = []

    def _open(self, name: str, **kwargs) -> Device:
        raise NotImplementedError

    def device(self, name: str, **kwargs) -> Device:
        dev = self._open(name, **kwargs)
        self.devices.append(dev)
        if self.needs_debug and not dev.has_debug:
            pytest.skip(f'{name} has no debug commands (CONFIG_LORA_STAR_SHELL_DEBUG)')
        return dev

    def coordinator(self, name: str = 'coordinator', **kwargs) -> Device:
        """A CLI device running as coordinator (switched over if needed)."""
        dev = self.device(name, **kwargs)
        if dev.role != 'coordinator':
            dev.cmd('role coordinator')
            assert dev.reboot() == 'coordinator', f'{name} did not boot as coordinator'
        return dev

    def node(self, name: str = 'node', **kwargs) -> Device:
        """A CLI device running as node (switched over if needed)."""
        dev = self.device(name, **kwargs)
        if dev.role != 'node':
            dev.cmd('role node')
            assert dev.reboot() == 'node', f'{name} did not boot as node'
        return dev

    def close(self):
        errors = []
        for dev in self.devices:
            try:
                dev.close()
            except AssertionError as e:
                errors.append(e)
        self.devices.clear()
        if errors:
            raise errors[0]


class SimTestbed(Testbed):
    """native_sim processes on one lora_udp channel.

    Each device gets its own flash file, EUI (--device_id) and entropy seed,
    and the channel a UDP port of its own, so tests can run in parallel.
    Closing a device and opening it again under the same name is a power
    cycle: the flash file is kept.

    ``air`` is a test radio on the channel, to watch and inject frames.
    """

    simulated = True

    def __init__(self, exe: Path, workdir: Path, **kwargs):
        super().__init__(**kwargs)
        self.exe = exe
        self.workdir = workdir
        self.port = random.randint(40000, 60000)
        self._ids = itertools.count(1)
        self._id_of: dict[str, int] = {}
        self._open_args: dict[str, dict] = {}
        self._air: Air | None = None

    def _open(
        self,
        name: str,
        exe: Path | None = None,
        ready: str = CLI_READY,
        rssi: int | None = None,
        snr: int | None = None,
        args: list[str] = (),
    ) -> Device:
        """Start a device.

        rssi/snr: link quality every other radio, the coordinator included,
        reports for this device's frames (--lora-udp-rssi/-snr): its distance.
        """
        self._open_args[name] = dict(exe=exe, ready=ready, rssi=rssi, snr=snr, args=args)
        dev_id = self._id_of.setdefault(name, next(self._ids))
        cmdline = [
            str(exe or self.exe),
            f'--flash={self.workdir / name}.bin',
            f'--lora-udp-port={self.port}',
            f'--device_id={dev_id}',
            f'--seed={dev_id}',
            *args,
        ]
        if rssi is not None:
            cmdline.append(f'--lora-udp-rssi={rssi}')
        if snr is not None:
            cmdline.append(f'--lora-udp-snr={snr}')
        transport = ProcessTransport(cmdline, self.workdir / f'{name}.log')
        return Device(name, transport, command=self.command, ready=ready)

    def power_cycle(self, dev: Device, **changes) -> Device:
        """Stop the process and start it again on the same flash.

        changes override how it was opened, e.g. rssi= to move it.
        """
        dev.close()
        self.devices.remove(dev)
        return self.device(dev.name, **{**self._open_args[dev.name], **changes})

    @property
    def air(self) -> Air:
        if self._air is None:
            self._air = Air(self.port)
        return self._air

    def close(self):
        try:
            super().close()
        finally:
            if self._air is not None:
                self._air.close()
                self._air = None


class HwTestbed(Testbed):
    """Boards of a Lab, running the CLI sample.

    Each device a test opens gets the next board of the lab.  Boards keep
    running between tests: each is first factory reset (settings erased,
    then rebooted), so every test starts from blank devices, as on native_sim.
    """

    def __init__(self, lab: Lab, workdir: Path, **kwargs):
        super().__init__(**kwargs)
        self.lab = lab
        self.workdir = workdir
        self.board_of: dict[str, str] = {}

    def _open(self, name: str, ready: str = CLI_READY, **kwargs) -> Device:
        if kwargs:
            raise TypeError(f'boards take no {", ".join(kwargs)}')
        if name not in self.board_of:
            free = [b for b in self.lab.devices if b not in self.board_of.values()]
            if not free:
                pytest.skip(
                    f'needs more than the {len(self.lab.devices)} boards of {self.lab.path}'
                )
            self.board_of[name] = free[0]
        board = self.board_of[name]
        transport = self.lab.open_transport(board, self.workdir / f'{name}-{board}.log')
        try:
            # Drop the end of a previous test's output, and any half-typed line.
            transport.drain()
            transport.write_line('')
            transport.write_line(f'{self.command} factory_reset')
            return Device(name, transport, command=self.command, ready=ready)
        except BaseException:
            transport.close()
            raise

    def power_cycle(self, dev: Device) -> Device:
        """Cut the power if the board has a power driver, else reboot it.

        Either way the board restarts from flash with an empty RAM.
        """
        if self.lab.power_cycle(self.board_of[dev.name]):
            dev.wait_ready()
        else:
            dev.reboot()
        return dev
