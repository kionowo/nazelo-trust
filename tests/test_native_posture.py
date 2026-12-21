import pytest

from nazelo_trust.posture import capture_posture


@pytest.mark.parametrize("backend", ["sandbox_macos_seatbelt", "sandbox_windows_appcontainer"])
def test_native_posture_does_not_claim_a_linux_namespace(backend):
    posture = capture_posture(backend_name=backend, egress_governed=False,
                              runtime_config={"network": "deny_all"})
    assert posture.network_namespace == "host-deny-all"
    assert posture.interfaces == ()
    assert posture.host_mounts is True
    assert posture.runtime_config_digest
