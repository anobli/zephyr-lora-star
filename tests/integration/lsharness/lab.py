# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""Boards under test, described in a YAML file (--ls-testbed).

Boards on serial ports of this host, or reachable over the network::

    devices:
      e5-a:
        port: /dev/serial/by-id/usb-1a86_USB_Serial-if00-port0
      e5-b:
        port: socket://lab-host:4001      # any pyserial URL (ser2net...)
        baudrate: 115200                  # the default

Boards in a Jumpstarter lab::

    jumpstarter:
      # Lease an exporter matching this selector.  Without one ("jumpstarter:"
      # alone), run pytest inside "jmp shell": its lease is used.
      selector: lab=lora-star
      client: default           # optional: the client configuration
    devices:
      e5-a:
        console: e5-a.serial    # path of a pyserial driver in the exporter
        power: e5-a.power       # optional: a power driver, for power_cycle
      e5-b:
        console: e5-b.serial
        selector: lab=lora-star,board=e5-b   # optional: another exporter

The boards are a pool, all flashed with the CLI sample: a test takes them
in this order, whatever names it gives its devices ("coordinator", "node",
...), and the testbed switches each to the role the test wants.  A test
needing more boards than listed is skipped.
"""

import os
from contextlib import ExitStack
from pathlib import Path

import yaml

from .transport import SerialTransport, Transport


class LabError(Exception):
    pass


class Lab:
    """The boards of a testbed file, for a whole pytest session."""

    def __init__(self, path: Path):
        config = yaml.safe_load(Path(path).read_text()) or {}
        self.path = path
        self.devices: dict[str, dict] = config.get('devices') or {}
        if not self.devices:
            raise LabError(f'{path}: no devices')
        for name, dev in self.devices.items():
            if not isinstance(dev, dict) or ('port' in dev) == ('console' in dev):
                raise LabError(f'{path}: device {name}: give either "port" or "console"')
        # "jumpstarter:" alone: the lease of the enclosing "jmp shell".
        self.jumpstarter = (config['jumpstarter'] or {}) if 'jumpstarter' in config else None
        if self.jumpstarter is None and any('console' in d for d in self.devices.values()):
            raise LabError(f'{path}: "console" needs a "jumpstarter" section')
        self._stack = ExitStack()
        self._clients: dict[str | None, object] = {}

    def open_transport(self, name: str, log_path: Path) -> Transport:
        dev = self.devices[name]
        baudrate = dev.get('baudrate', 115200)
        if 'port' in dev:
            return SerialTransport(dev['port'], log_path, baudrate=baudrate)
        return JumpstarterTransport(self._driver(dev, dev['console']), log_path, baudrate=baudrate)

    def power_cycle(self, name: str) -> bool:
        """Cut and restore the board's power; False if it has no power driver."""
        dev = self.devices[name]
        if 'power' not in dev:
            return False
        self._driver(dev, dev['power']).cycle()
        return True

    def close(self):
        self._stack.close()
        self._clients.clear()

    # ----------------------------------------------------------- jumpstarter

    def _driver(self, dev: dict, path: str):
        driver = self._client(dev.get('selector', self.jumpstarter.get('selector')))
        for part in path.split('.'):
            try:
                driver = driver.children[part]
            except KeyError:
                raise LabError(
                    f'{self.path}: no driver "{path}" in the exporter '
                    f'(at "{part}": {", ".join(driver.children) or "none"})'
                ) from None
        return driver

    def _client(self, selector: str | None):
        """A client for the exporter of selector, or of the enclosing "jmp shell"."""
        if selector in self._clients:
            return self._clients[selector]
        try:
            from jumpstarter.config.client import ClientConfigV1Alpha1
            from jumpstarter.utils.env import env
        except ImportError:
            raise LabError(
                'Jumpstarter boards need the jumpstarter package (pip install jumpstarter-all)'
            ) from None
        if selector is None:
            if 'JUMPSTARTER_HOST' not in os.environ:
                raise LabError(f'{self.path}: no selector: run pytest inside "jmp shell"')
            client = self._stack.enter_context(env())
        else:
            config = ClientConfigV1Alpha1.load(self.jumpstarter.get('client', 'default'))
            lease = self._stack.enter_context(config.lease(selector=selector))
            client = self._stack.enter_context(lease.connect())
        self._clients[selector] = client
        return client


class JumpstarterTransport(SerialTransport):
    """The console of a Jumpstarter pyserial driver, forwarded to a local TCP port."""

    def __init__(self, console, log_path: Path, **kwargs):
        from jumpstarter_driver_network.adapters import TcpPortforwardAdapter

        self._forward = ExitStack()
        host, port = self._forward.enter_context(TcpPortforwardAdapter(client=console))[:2]
        try:
            super().__init__(f'socket://{host}:{port}', log_path, **kwargs)
        except BaseException:
            self._forward.close()
            raise

    def close(self):
        super().close()
        self._forward.close()
