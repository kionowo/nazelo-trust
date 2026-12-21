#!/usr/bin/env python3
"""Build vendor/model.onnx, the obstacle classifier the service runs.

Three inputs per reading — distance to the nearest object (m), closing speed
(m/s, positive when approaching) and the lidar's own confidence (0..1) — and
three classes: ``clear``, ``caution``, ``stop``. The weights are written by
hand, not trained, so the file is small, reproducible and readable; what
matters to the demo is that the service runs a real ONNX graph through
onnxruntime, and that the file it runs is one the permit names.

    uv run --no-project --with onnx --with numpy python make_model.py

The committed model.onnx is this script's output; rebuilding it changes its
digest, which is exactly what the run then checks.
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper

# One column per class: clear, caution, stop. A near, fast-closing object with
# a confident return pushes toward `stop`; a far or receding one toward `clear`.
W = np.array([
    #  clear   caution  stop
    [  0.60,   0.15,   -0.50],   # distance_m
    [ -1.00,   0.20,    1.40],   # closing_speed_mps
    [ -0.50,   0.00,    1.00],   # lidar_confidence
], dtype=np.float32)
B = np.array([-2.0, 0.3, 0.5], dtype=np.float32)


def build() -> onnx.ModelProto:
    graph = helper.make_graph(
        [helper.make_node("MatMul", ["reading", "W"], ["xw"]),
         helper.make_node("Add", ["xw", "B"], ["logits"]),
         helper.make_node("Softmax", ["logits"], ["probs"], axis=1)],
        "obstacle_classifier",
        [helper.make_tensor_value_info("reading", TensorProto.FLOAT, [None, 3])],
        [helper.make_tensor_value_info("probs", TensorProto.FLOAT, [None, 3])],
        initializer=[numpy_helper.from_array(W, "W"), numpy_helper.from_array(B, "B")],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)],
                              producer_name="nazelo-trust-example")
    model.ir_version = 8
    onnx.checker.check_model(model)
    return model


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "vendor" / "model.onnx")
    onnx.save(build(), out)
    print(f"wrote {out}")
