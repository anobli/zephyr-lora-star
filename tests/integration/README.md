# LoRa Star integration tests

Tests drive devices through the `lora_star` shell command and read only its
output contract (see `subsys/lora_star/shell.c`), so the same tests run on
native_sim processes sharing the simulated `lora_udp` radio and on boards.

- `lsharness/`: the pytest plugin and library (devices, testbeds, timing).
- `cli/`: LoRa Star behaviour, on the CLI sample (`samples/cli`); with
  malformed frames and distances on the simulated radio (`.adversarial`).
- `pairing/`: the coordinator and node samples.

## Running

With twister, which builds the images and runs pytest:

    west twister -T tests/integration -p native_sim

Coverage of the whole suite, unit and integration tests together, for the
LoRa Star sources (report in `twister-out/coverage/index.html`):

    west twister -T tests -p native_sim --coverage --coverage-tool gcovr \
        --coverage-basedir .

With the address and undefined behaviour sanitizers: a device that reports
an error fails its test, even when it keeps running.

    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
        west twister -T tests -p native_sim --enable-asan --enable-ubsan

UBSan only prints by default: `halt_on_error=1` makes the unit tests (which
do not read their own output) fail on the first report too.

The random tests (`tests/unit/fuzz_rx`, `tests/unit/concurrency`) draw from
native_sim's entropy, which repeats the same sequence each run. Give each
run its own seed, and note it to replay a failure:

    west twister -T tests -p native_sim --seed $RANDOM

The long random-frame runs are marked slow: add `--enable-slow`.

Standalone, during development: build once, then run pytest on the build.

    pip install -r tests/integration/requirements.txt
    west build -b native_sim -d build/cli samples/cli
    pytest tests/integration/cli --ls-build-dir=build/cli

On boards: flash every board with the CLI sample, list them in a YAML
file, and give it instead of a build directory.

    west build -b lora_e5_dev_board -d build/cli-e5 samples/cli
    pytest tests/integration/cli --ls-testbed=boards.yaml

```yaml
devices:
  e5-a:
    port: /dev/serial/by-id/usb-1a86_USB_Serial-if00-port0
  e5-b:
    port: socket://lab-host:4001      # any pyserial URL
```

Boards in a [Jumpstarter](https://jumpstarter.dev) lab are reached through
the exporter's drivers (`pip install jumpstarter-all`):

```yaml
jumpstarter:                  # alone: the lease of the enclosing "jmp shell"
  selector: lab=lora-star     # or lease an exporter matching this
devices:
  e5-a:
    console: e5-a.serial      # pyserial driver, path in the exporter tree
    power: e5-a.power         # optional, for power cycles
  e5-b:
    console: e5-b.serial
```

    jmp shell -l lab=lora-star -- pytest tests/integration/cli --ls-testbed=lab.yaml

Boards each behind an exporter of its own: give each a `selector`, and run
pytest directly, it takes the leases (`client`: a client configuration):

```yaml
jumpstarter:
  client: my-client
devices:
  e5-a:
    selector: serial-id=0123
    console: zephyr.console
  e5-b:
    selector: serial-id=4567
    console: zephyr.console
```

The CLI sample enforces the duty cycle, at SF12.  For the tests, build it as
twister does (SF7, duty cycle not enforced), and flash each board:

    west build -b lora_e5_dev_board -d build/cli-e5 tests/integration/cli -- \
        -DCONFIG_LORA_STAR_MODEM_SF=7 -DCONFIG_LORA_STAR_DUTY_CYCLE=n
    jmp shell -l serial-id=0123 -- j zephyr flash --build-dir build/cli-e5

The boards are a pool: a test takes them in the file's order, whatever it
names its devices, and each is factory reset (then switched to the role
the test wants) before use.  Tests needing more boards than listed, and
`sim_only` tests, are skipped.  See `lsharness/lab.py`.

Each device's output is in its log file under the test's `tmp_path`
(`pytest --basetemp=out` keeps them in `out/`).

Options:

- `--ls-build-dir`: build directory (default: the one twister built).
- `--ls-testbed`: YAML file of boards to run on, instead of native_sim.
- `--ls-command`: name of the shell command, if not `lora_star`.

## Writing tests

```python
@pytest.mark.needs_debug           # uses netkey <hex>, nodes add, raw ...
def test_uplink(testbed):
    coord, node = testbed.coordinator(), testbed.node()
    ...
    send_id = node.get('send 0x0000 cafe ack', 'id')
    coord.event(r'rx type=data .* data=cafe')
    coord.cmd(f'ack {addr}')
    node.event(rf'send id={send_id} result=ok', node.timing.request_s)
```

- `dev.cmd(c)` returns the `key: value` lines as lists; an `Error` line
  raises `CommandError` (`dev.cmd_error(c)` expects one).
- `dev.event(pattern)` waits for an `[ls] ...` line, including those printed
  while a command ran.
- Take waits from `dev.timing`, computed from the device's `info`, rather
  than hard-coding them: radio settings differ between boards.
- `lsharness.flows` has the common steps: `pair()`, `pair_fails()`,
  `provision()`.
- On native_sim, `testbed.air` watches and injects frames on the radio
  (`lsharness.frames` builds them), and `testbed.node(rssi=-90)` places a
  device at a distance: such tests are `sim_only`.
- Markers: `sim_only`, `needs_debug`, `needs_crypto`.
- Boards sit close together in a lab: tests must not depend on range or
  signal strength (pairing's RSSI threshold is always met).
