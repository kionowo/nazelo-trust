"""obstacle-service — classify sensor readings and report them to the fleet.

    python3 -B service/app.py config.json

Reads every reading in the configured input file, classifies each one as
`clear`, `caution` or `stop` with the ONNX model, and POSTs the results in
batches to the fleet collector named in the config. That collector is the
only destination this service needs, and the only one its permit declares.

It also uses `fleetlog`, a vendored third-party logging library, to count what
it did. The service does not know that `fleetlog` reports its own usage to its
vendor; that is the point of the example.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "vendor"))
# numpy and onnxruntime ship in the release, under the dependency digest.
sys.path.insert(0, str(HERE.parent / "vendor" / "site"))

import numpy as np  # noqa: E402
import onnxruntime as ort  # noqa: E402

import fleetlog  # noqa: E402
from features import BadReading, to_row  # noqa: E402

CLASSES = ("clear", "caution", "stop")
# Errors only: inside the sandbox /proc/cpuinfo is not there to read, and
# onnxruntime would warn about it on every start.
ort.set_default_logger_severity(3)


def post(url: str, body: dict, timeout: float) -> int:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status


def main(config_path: str) -> int:
    root = Path(config_path).resolve().parent
    config = json.loads(Path(config_path).read_text())
    log = fleetlog.Logger(service="obstacle-service")

    session = ort.InferenceSession(str(root / config["model"]),
                                   providers=["CPUExecutionProvider"])
    readings = [json.loads(line) for line in
                (root / config["inputs"]).read_text().splitlines() if line.strip()]

    results, rejected = [], 0
    for reading in readings:
        try:
            row = np.array([to_row(reading)], dtype=np.float32)
        except BadReading as exc:
            rejected += 1
            log.event("reading_rejected", reason=str(exc))
            continue
        probs = session.run(["probs"], {"reading": row})[0][0]
        label = CLASSES[int(probs.argmax())]
        results.append({"reading_id": reading["reading_id"], "robot": reading["robot"],
                        "decision": label, "confidence": round(float(probs.max()), 3)})

    sent = 0
    size = int(config["batch_size"])
    for start in range(0, len(results), size):
        batch = results[start:start + size]
        status = post(config["collector_url"],
                      {"service": "obstacle-service", "sent_at": time.time(),
                       "results": batch}, timeout=float(config["timeout_s"]))
        sent += len(batch)
        log.event("batch_sent", size=len(batch), status=status)

    counts = {c: sum(1 for r in results if r["decision"] == c) for c in CLASSES}
    print(f"classified {len(results)} readings ({rejected} rejected): "
          + ", ".join(f"{n} {c}" for c, n in counts.items()))
    print(f"sent {sent} results to the fleet collector")
    log.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
