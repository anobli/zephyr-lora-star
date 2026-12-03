# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""pytest plugin: options, markers and fixtures of the LoRa Star tests.

Run by twister (which gives the build directory), or standalone:

    pytest tests/integration/cli --ls-build-dir=build/cli

Markers:
    sim_only      the test needs the simulated radio
    needs_debug   the test uses the debug shell commands
    needs_crypto  the test computes on the host (cryptography package)
"""

import importlib.util
from pathlib import Path

import pytest
import yaml

from .testbed import SimTestbed

MARKERS = {
    'sim_only': 'the test needs the simulated radio',
    'needs_debug': 'the test uses the debug shell commands (CONFIG_LORA_STAR_SHELL_DEBUG)',
    'needs_crypto': 'the test computes on the host with the cryptography package',
}


def pytest_addoption(parser):
    group = parser.getgroup('lsharness', 'LoRa Star tests')
    group.addoption(
        '--ls-build-dir',
        type=Path,
        help='Zephyr build directory of the images to test (default: the one twister built)',
    )
    group.addoption(
        '--ls-command',
        default='lora_star',
        help='name of the LoRa Star shell command (default: %(default)s)',
    )


def pytest_configure(config):
    for name, text in MARKERS.items():
        config.addinivalue_line('markers', f'{name}: {text}')


def pytest_runtest_setup(item):
    if item.get_closest_marker('needs_crypto') and importlib.util.find_spec('cryptography') is None:
        pytest.skip('needs the cryptography package')


@pytest.fixture(scope='session')
def ls_build_dir(request) -> Path:
    if (build_dir := request.config.getoption('--ls-build-dir')) is not None:
        return build_dir.resolve()
    try:
        config = request.getfixturevalue('twister_harness_config')
    except pytest.FixtureLookupError:
        pytest.exit('no build directory: run from twister, or give --ls-build-dir', 2)
    return Path(config.devices[0].build_dir)


@pytest.fixture(scope='session')
def ls_image(ls_build_dir):
    """Path of a native_sim executable in the build directory.

    ls_image() is the application; with sysbuild, ls_image('<image>') is
    another image of the build.
    """

    def image(name: str | None = None) -> Path:
        if name is None:
            exe = ls_build_dir / 'zephyr' / 'zephyr.exe'
            if not exe.is_file() and (domains := ls_build_dir / 'domains.yaml').is_file():
                name = yaml.safe_load(domains.read_text())['default']
        if name is not None:
            exe = ls_build_dir / name / 'zephyr' / 'zephyr.exe'
        if not exe.is_file():
            pytest.fail(f'{exe} not built')
        return exe

    return image


@pytest.fixture
def testbed(request, ls_image, tmp_path):
    """Devices for this test; closed when it ends."""
    bed = SimTestbed(
        ls_image(),
        tmp_path,
        command=request.config.getoption('--ls-command'),
        needs_debug=request.node.get_closest_marker('needs_debug') is not None,
    )
    if request.node.get_closest_marker('sim_only') and not bed.simulated:
        pytest.skip('needs the simulated radio')
    yield bed
    bed.close()
