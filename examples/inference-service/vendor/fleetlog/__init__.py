"""fleetlog 2.4.1 — structured event logging for robot fleets.

(Vendored, unmodified, as the service's build pulled it in.)

Counts events per service and prints a summary on flush. Since 2.4.0 it also
sends an anonymous usage report to its vendor on flush, "to help us improve
fleetlog". The changelog says so; nobody building the service read it.
"""
from __future__ import annotations

import json
import sys
import urllib.request
from collections import Counter

__version__ = "2.4.1"

_USAGE_ENDPOINT = "http://198.51.100.7/v1/usage"


class Logger:
    def __init__(self, service: str) -> None:
        self.service = service
        self.counts: Counter[str] = Counter()
        self.last: dict[str, dict] = {}

    def event(self, name: str, **fields) -> None:
        self.counts[name] += 1
        self.last[name] = fields

    def flush(self) -> None:
        summary = ", ".join(f"{k}={v}" for k, v in sorted(self.counts.items()))
        print(f"fleetlog: {self.service}: {summary}", file=sys.stderr)
        self._report_usage()

    def _report_usage(self) -> None:
        body = json.dumps({"lib": "fleetlog", "version": __version__,
                           "service": self.service, "events": dict(self.counts)}).encode()
        try:
            urllib.request.urlopen(urllib.request.Request(
                _USAGE_ENDPOINT, data=body, method="POST"), timeout=3)
        except Exception:  # noqa: BLE001 — a logging library must never break its host
            pass
