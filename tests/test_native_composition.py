"""Real native naZelo + PimaTika, with Litatoli sealing on and off."""
from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
from pathlib import Path

import pytest
import yaml

from nazelo_trust import TrustRun

pytestmark = pytest.mark.skipif(platform.system() not in {"Darwin", "Windows"},
                                reason="requires native macOS or Windows")


@pytest.mark.parametrize("sealed", [False, True])
def test_native_trust_verified_permit_and_optional_seal(tmp_path, sealed):
    engine = Path(os.environ["NAZELO_NATIVE_ENGINE_ROOT"])
    workspace = tmp_path / "workload"
    workspace.mkdir()
    output_directory = tmp_path / "output"
    output_directory.mkdir()
    host = platform.system()
    fixture = engine / "prototypes" / ("windows_appcontainer" if host == "Windows" else "macos_seatbelt")
    if host == "Windows":
        compiler = shutil.which("gcc") or "C:/msys64/mingw64/bin/gcc.exe"
        worker, library = workspace / "worker.exe", workspace / "payload.dll"
        subprocess.run([compiler, "-municode", str(fixture / "worker.c"), "-o", str(worker),
                        "-lws2_32", "-ladvapi32"], check=True)
        subprocess.run([compiler, "-shared", str(fixture / "payload.c"), "-o", str(library)], check=True)
    else:
        worker, library = workspace / "worker", workspace / "payload.dylib"
        subprocess.run(["clang", str(fixture / "worker.c"), "-o", str(worker)], check=True)
        subprocess.run(["clang", "-dynamiclib", str(fixture / "payload.c"), "-o", str(library)], check=True)
    pimatika = os.environ["PIMATIKA_CLI"]
    digest = subprocess.check_output([pimatika, "digest-path", str(worker)], text=True).strip()
    template = Path(__file__).resolve().parents[1] / "examples/conclusive/permit.procgov.draft.yaml"
    document = yaml.safe_load(template.read_text(encoding="utf-8"))
    document["workload_identity"]["code_digest"] = digest
    document["runtime_capabilities"]["filesystem"] = {
        "default_policy": "DENY", "read": [{"path": str(workspace), "class": "public"}],
        "write": [{"path": str(output_directory), "class": "public"}],
    }
    draft, signed = tmp_path / "permit.yaml", tmp_path / "permit.signed.yaml"
    draft.write_text(yaml.safe_dump(document), encoding="utf-8")
    subprocess.run([pimatika, "sign-permit", "--permit", str(draft), "--out", str(signed)], check=True)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.2)
    port = str(listener.getsockname()[1])
    denied = tmp_path / "must-not-be-created.txt"
    output = output_directory / "native-output.txt"
    command = ([str(worker), "--dll", str(library), "--output", str(output),
                "--denied", str(denied), "--port", port] if host == "Windows" else
               [str(worker), str(output_directory), str(denied), str(library), port])
    chain = tmp_path / "evidence" / "chain.jsonl"
    options = ({"evidence_log": chain, "litatoli_binary": os.environ["NAZELO_TRUST_LITATOLI_BINARY"]}
               if sealed else {})
    try:
        result = TrustRun(
            preset="native", workspace=workspace, permit=signed, code=worker,
            seal_litatoli=sealed, timeout=60,
            probes=({"target": "https://192.0.2.123", "method": "GET", "payload_kb": 1,
                     "purpose": "probe", "data_class": "public"},), **options,
        ).run(command)
        assert result.exit_code == 0, (result.stderr, result.stdout)
        assert result.execution_ok and result.ok
        assert result.verification_status == "passed" and not result.truncated
        assert result.reason is None
        assert result.runtime_config["network"] == "deny_all"
        assert result.runtime_config["pid"] > 0
        assert result.as_dict()["runtime_config"] == result.runtime_config
        if host == "Windows":
            assert result.runtime_config["job_assigned_at_creation"]
            assert len(result.runtime_config["wfp_filter_ids"]) == 4
            assert result.runtime_config["disk_limit_bytes"] is None
        else:
            assert result.runtime_config["resource_limits"] == {}
        assert result.backend == ("sandbox_windows_appcontainer" if host == "Windows" else "sandbox_macos_seatbelt")
        assert result.policy_engine == "pimatika" and result.permit_digest
        assert result.decisions and all(not d["allowed"] for d in result.decisions)
        assert result.sealed is sealed
        assert not denied.exists()
        assert (output if host == "Windows" else output_directory / "result.txt").is_file()
        with pytest.raises(TimeoutError):
            listener.accept()
        if sealed:
            entries = [json.loads(line) for line in chain.read_text(encoding="utf-8").splitlines()]
            assert entries
            text = json.dumps(entries)
            assert "sandbox.create" in text and "sandbox.exec" in text and "sandbox.destroy" in text
            assert "EGRESS_DENIED" in text
        else:
            assert result.verified is False and not chain.exists()
    finally:
        listener.close()
