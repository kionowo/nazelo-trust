"""Turn a sensor reading into the model's input row, and check it first.

A reading that is missing a field or carries a value outside what the sensor
can produce is rejected here, before inference: the model would happily
classify nonsense, and a `clear` computed from a garbage distance is worse
than no answer.
"""
from __future__ import annotations

FIELDS = ("distance_m", "closing_speed_mps", "lidar_confidence")
_RANGES = {"distance_m": (0.0, 200.0), "closing_speed_mps": (-50.0, 50.0),
           "lidar_confidence": (0.0, 1.0)}


class BadReading(ValueError):
    pass


def to_row(reading: dict) -> list[float]:
    row = []
    for name in FIELDS:
        if name not in reading:
            raise BadReading(f"{reading.get('reading_id', '?')}: no {name}")
        value = float(reading[name])
        low, high = _RANGES[name]
        if not low <= value <= high:
            raise BadReading(f"{reading.get('reading_id', '?')}: {name}={value} out of range")
        row.append(value)
    return row
