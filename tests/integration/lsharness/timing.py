# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

"""Timeouts derived from what the device reports with "info".

The same tests run on native_sim and on boards, with any radio settings:
waits are computed from the device's own parameters, not hard-coded.
"""

from dataclasses import dataclass

# Host and shell latency, and margin for whatever else the stack is doing.
SLACK_S = 2.0


@dataclass(frozen=True)
class Timing:
    ack_window_ms: int
    tx_max_retries: int
    tx_retry_backoff_ms: int
    max_frame_airtime_ms: int
    pairing_window_s: int = 0

    @classmethod
    def from_info(cls, info: dict[str, list[str]]) -> 'Timing':
        def num(key, default=0):
            return int(info[key][0]) if key in info else default

        return cls(
            ack_window_ms=num('ack_window_ms'),
            tx_max_retries=num('tx_max_retries'),
            tx_retry_backoff_ms=num('tx_retry_backoff_ms'),
            max_frame_airtime_ms=num('max_frame_airtime_ms'),
            pairing_window_s=num('pairing_window_s'),
        )

    @property
    def request_s(self) -> float:
        """Longest a request waiting for a response takes to complete.

        Every attempt (first one and retries) waits a full window; each retry
        first backs off for up to twice the base backoff.
        """
        attempts = self.tx_max_retries + 1
        ms = attempts * self.ack_window_ms + self.tx_max_retries * 2 * self.tx_retry_backoff_ms
        return ms / 1000 + SLACK_S

    @property
    def queued_request_s(self) -> float:
        """Like request_s, for a request that may wait behind another one."""
        return 2 * self.request_s

    @property
    def pairing_s(self) -> float:
        """Longest a pairing attempt takes to report its result."""
        return self.pairing_window_s + self.request_s
