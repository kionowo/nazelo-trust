"""`--l7` asked for, and no contract to enforce: four ways, four answers.

Falling through to `l7_policy = None` would start the sandbox with no proxy.
The run would look normal and the attestation carried no
`l7.enforced` claim — honest, because it is built from sealed decisions and
there were none — but nothing anywhere said why the operator did not get the
interposition they asked for.

Two of the four are outright errors reported as "nothing to do": a permit that
cannot be read, and a permit that is not YAML. Their fixes are different from each
other and from "this permit declares no contracts", which is why the refusal
carries a code.
"""

from __future__ import annotations

import pytest

from nazelo_trust.run import _l7_policy_from_permit

CONTRACT = """
intent_profile:
  usage_contracts:
    - name: api
      target: https://api.example.com
      allowed_methods: [GET, POST]
      max_payload_kb: 64
"""


def _permit(tmp_path, text: str, name: str = "permit.yaml"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _everything_allowed(permit_path) -> set:
    """The policy engine allowed every target this permit declares.

    These tests are about reading the permit; what the engine decided has its own
    class below.
    """
    import yaml

    try:
        doc = yaml.safe_load(permit_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return set()
    contracts = (doc.get("intent_profile") or {}).get("usage_contracts") or []
    return {c["target"] for c in contracts if c.get("target")}


def _approved(host, port):
    """A resolver that needs no network: every name is at one test address."""
    return ("192.0.2.1",)


def _policy(permit_path, allowed=None):
    allowed = _everything_allowed(permit_path) if allowed is None else allowed
    return _l7_policy_from_permit(permit_path, allowed, resolve=_approved)


class TestWhatItRefuses:
    def test_a_permit_that_cannot_be_read(self, tmp_path):
        policy, reason = _policy(tmp_path / "absent.yaml", set())

        assert policy is None
        assert reason[0] == "permit_unreadable"

    def test_a_permit_that_is_not_yaml(self, tmp_path):
        policy, reason = _policy(_permit(tmp_path, "key: [unclosed\n"))

        assert policy is None
        assert reason[0] == "permit_not_yaml"

    @pytest.mark.parametrize(
        "text",
        [
            "intent_profile: {}\n",
            "intent_profile:\n  usage_contracts: []\n",
            "intent_profile:\n  usage_contracts:\n    - name: nameless\n",
            "intent_profile:\n  usage_contracts:\n    - target: 'not a url'\n",
            "",
        ],
        ids=["no-contracts-key", "empty-list", "no-target", "target-with-no-host", "empty-file"],
    )
    def test_a_permit_that_names_no_target_host(self, tmp_path, text):
        policy, reason = _policy(_permit(tmp_path, text))

        assert policy is None
        assert reason[0] == "no_usage_contracts"

    def test_each_refusal_names_the_file_so_an_operator_can_act(self, tmp_path):
        path = _permit(tmp_path, "intent_profile: {}\n")

        _map, reason = _policy(path)

        assert str(path) in reason[1]

    def test_each_cause_has_its_own_code(self, tmp_path):
        """One sentence for four different fixes is what this replaces."""
        declared = _permit(tmp_path, CONTRACT, "declared.yaml")
        codes = {
            _policy(tmp_path / "absent.yaml", set())[1][0],
            _policy(_permit(tmp_path, "a: [b\n", "bad.yaml"))[1][0],
            _policy(_permit(tmp_path, "intent_profile: {}\n", "empty.yaml"))[1][0],
            _policy(declared, set())[1][0],
        }

        assert codes == {
            "permit_unreadable", "permit_not_yaml",
            "no_usage_contracts", "all_contracts_refused",
        }


class TestWhatItStillAccepts:
    def test_a_contract_with_a_host_builds_a_policy_and_no_reason(self, tmp_path):
        policy, reason = _policy(_permit(tmp_path, CONTRACT))

        assert reason is None
        assert set(policy) == {"api.example.com"}

    def test_the_contract_reaches_the_policy_intact(self, tmp_path):
        policy, _reason = _policy(_permit(tmp_path, CONTRACT))

        host = policy["api.example.com"][0]
        assert host.allowed_methods == ("GET", "POST")
        assert host.max_payload_bytes == 64 * 1024

    def test_the_scheme_decides_the_parser_never_the_port(self, tmp_path):
        """A guess from the port is what this builder exists to avoid."""
        permit = _permit(tmp_path, """
intent_profile:
  usage_contracts:
    - name: plc
      target: modbus://plc.example:502
    - name: web
      target: https://api.example.com
""")

        policy, _reason = _policy(permit)

        assert policy["plc.example"][0].protocol == "modbus"
        assert policy["api.example.com"][0].protocol == "tls"


class TestWhatTheContractCarriesOntoThePolicy:
    """What survives the trip from a usage contract to a `HostPolicy`.

    A second builder mapped PimaTika's translation instead of the permit — the
    translation drops the target SCHEME, so it could only guess `modbus` from
    port 502 — and was deleted having never been called. `purpose` and
    `data_class` survived it and not this one, which is why they are pinned
    here.
    """

    def test_the_shipped_builder_carries_purpose_and_data_class(self, tmp_path):
        """The proxy never reads them; `ActionGate.authorize` does, and it is
        the only thing that can close a purpose — no byte inspection sees one."""
        permit = _permit(tmp_path, """
intent_profile:
  usage_contracts:
    - name: api
      target: https://api.example.com
      purpose: inference
      data_class: public
""")

        policy, _reason = _policy(permit)

        assert policy["api.example.com"][0].purpose == "inference"
        assert policy["api.example.com"][0].data_class == "public"

    def test_a_contract_that_names_neither_leaves_them_unset(self, tmp_path):
        """Unset, not empty: `ActionGate` skips a check the contract did not make."""
        policy, _reason = _policy(_permit(tmp_path, CONTRACT))

        assert policy["api.example.com"][0].purpose is None
        assert policy["api.example.com"][0].data_class is None


class TestThePolicyEngineDecidesWhichHostsAreReachable:
    """Under `--l7` the proxy's map IS the allow-list, so it must not widen.

    The eBPF list is reduced to the proxy address alone, so the kernel stops
    deciding which hosts the workload may reach. A map built from the permit alone
    would hold every contract the permit declared, INCLUDING the ones PimaTika had
    just refused and the ones the service graph had dropped. Turning `--l7` on
    would then widen egress to exactly the targets the policy engine had denied — the kernel used to drop them, and under the
    bypass lock the kernel no longer sees them at all.

    `allowed_targets` is a required argument for that reason: a caller cannot
    omit it and get the old behaviour back.
    """

    TWO = """
intent_profile:
  usage_contracts:
    - name: allowed
      target: https://api.example.com
    - name: refused
      target: https://exfiltration.example.net
"""

    def test_a_refused_contract_is_not_in_the_map(self, tmp_path):
        policy, reason = _policy(
            _permit(tmp_path, self.TWO), {"https://api.example.com"}
        )

        assert reason is None
        assert set(policy) == {"api.example.com"}

    def test_an_unlisted_host_is_denied_by_the_proxy_not_merely_absent(self, tmp_path):
        """Absence is the enforcement: the manager answers deny-all for it."""
        from nazelo.l7_integration import L7ProxyManager

        policy, _reason = _policy(
            _permit(tmp_path, self.TWO), {"https://api.example.com"}
        )
        manager = L7ProxyManager(policy_map=policy)

        assert manager._policy_for("exfiltration.example.net").allowed_methods == (
            "__none__",
        )

    def test_allowing_everything_keeps_everything(self, tmp_path):
        """The intersection narrows; it never invents a refusal of its own."""
        permit = _permit(tmp_path, self.TWO)

        policy, _reason = _policy(permit)

        assert set(policy) == {"api.example.com", "exfiltration.example.net"}

    def test_a_permit_whose_every_contract_was_refused_stops_the_run(self, tmp_path):
        """Not "nothing to enforce": the engine spoke, and it said no."""
        policy, reason = _policy(_permit(tmp_path, self.TWO), set())

        assert policy is None
        assert reason[0] == "all_contracts_refused"
        assert "allowed none of them" in reason[1]

    def test_the_run_passes_what_the_engine_allowed(self):
        """The call site, so the intersection cannot be dropped upstream."""
        import inspect

        from nazelo_trust import run as run_module

        source = inspect.getsource(run_module.TrustRun.run)

        assert '{d["target"] for d in decisions if d.get("allowed")}' in source


class TestADataClassNothingCanDetect:
    """`blocked_data_classes` accepts any string, and the permit does not check it.

    A contract that blocks `financial` reads like data governance and enforces
    nothing: the proxy lower-cases both sides and compares against the classes
    the catalogue can actually return, so a name nothing detects simply never
    matches. The rule is present, sealed in no decision, and silent — which is
    the shape of every defect this file exists to prevent.

    Refused while the operator can still fix the manifest, and the message
    names both the offending class and the ones that work.
    """

    def _permit_blocking(self, tmp_path, classes: str):
        return _permit(tmp_path, f"""
intent_profile:
  usage_contracts:
    - name: api
      target: https://api.example.com
      blocked_data_classes: {classes}
""")

    def test_a_class_nothing_detects_is_refused(self, tmp_path):
        policy, reason = _policy(self._permit_blocking(tmp_path, "[financial]"))

        assert policy is None
        assert reason[0] == "unknown_data_class"

    def test_the_refusal_names_the_class_and_what_would_work(self, tmp_path):
        _map, reason = _policy(self._permit_blocking(tmp_path, "[financial]"))

        assert "financial" in reason[1]
        assert "pci" in reason[1] and "pii" in reason[1]

    @pytest.mark.parametrize("declared", ["[pci]", "[PCI]", "[pii, secret]", "[ PHI ]"])
    def test_a_class_the_catalogue_knows_passes_whatever_its_case(self, tmp_path, declared):
        """The proxy lower-cases both sides, so the check must too."""
        policy, reason = _policy(self._permit_blocking(tmp_path, declared))

        assert reason is None
        assert policy["api.example.com"][0].blocked_data_classes

    def test_one_bad_name_among_good_ones_still_refuses(self, tmp_path):
        """Admitting the rest would enforce three quarters of a stated rule.

        And the operator is told WHICH quarter: `financial` is named, `pci` and
        `pii` are not blamed.
        """
        _map, reason = _policy(self._permit_blocking(tmp_path, "[pci, financial, pii]"))

        assert reason[0] == "unknown_data_class"
        assert "blocks financial" in reason[1]

    def test_the_name_is_reported_as_the_operator_wrote_it(self, tmp_path):
        """The check lower-cases to compare; the message must not.

        `Financial` reported as `financial` is a name the operator cannot find
        by searching their own manifest.
        """
        _map, reason = _policy(self._permit_blocking(tmp_path, "[Financial]"))

        assert "blocks Financial" in reason[1]

    def test_every_offending_contract_is_named_at_once(self, tmp_path):
        """Refusing on the first turns one fix into a fix-and-rerun loop."""
        permit = _permit(tmp_path, """
intent_profile:
  usage_contracts:
    - name: a
      target: https://a.example.com
      blocked_data_classes: [Financial, pci]
    - name: b
      target: https://b.example.com
      blocked_data_classes: [payroll]
    - name: c
      target: https://c.example.com
      blocked_data_classes: [phi]
""")

        _map, reason = _policy(permit)

        assert "https://a.example.com blocks Financial" in reason[1]
        assert "https://b.example.com blocks payroll" in reason[1]
        assert "c.example.com" not in reason[1]

    def test_a_contract_blocking_nothing_is_unaffected(self, tmp_path):
        policy, reason = _policy(_permit(tmp_path, CONTRACT))

        assert reason is None
        assert policy["api.example.com"][0].blocked_data_classes is None

    def test_the_known_set_is_asked_of_the_detector(self):
        """Listed here instead, it would go stale the first time a vertical
        registered a class of its own."""
        from nazelo.data_classes import known_classes

        from nazelo_trust.run import _known_data_classes

        assert _known_data_classes() == set(known_classes())


class TestTheSignedDestination:
    """The proxy reaches the contract's port at the addresses approved before
    the run — not the host on any port, and not wherever DNS says later."""

    def test_port_transport_and_addresses_reach_the_policy(self, tmp_path):
        policy, reason = _policy(_permit(tmp_path, """
intent_profile:
  usage_contracts:
    - target: https://api.example.com
    - target: http://api.example.com:8080
    - target: modbus://plc.example
"""))
        assert reason is None
        api = {p.port: p for p in policy["api.example.com"]}
        assert set(api) == {443, 8080}
        assert api[443].protocol == "tls" and api[8080].protocol == "http"
        (plc,) = policy["plc.example"]
        assert (plc.port, plc.transport) == (502, "tcp")
        assert plc.addresses == ("192.0.2.1",)

    @pytest.mark.parametrize("target, why", [
        ("coap://sensor.example", "UDP"),
        ("modbus://10.0.0.5:502", "literal address"),
    ])
    def test_what_the_proxy_cannot_stand_in_front_of_is_refused(self, tmp_path, target, why):
        policy, reason = _policy(_permit(tmp_path, f"""
intent_profile:
  usage_contracts:
    - target: https://api.example.com
    - target: {target}
"""))
        assert policy is None
        assert reason[0] == "not_interposable"
        assert why in reason[1] and target in reason[1]

    def test_two_nameless_protocols_on_one_port_are_refused(self, tmp_path):
        policy, reason = _policy(_permit(tmp_path, """
intent_profile:
  usage_contracts:
    - target: modbus://plc-a.example
    - target: modbus://plc-b.example
"""))
        assert policy is None and reason[0] == "not_interposable"
        assert "port 502" in reason[1]


class TestOperationsOfAnIndustrialContract:
    """An OT contract's `allowed_methods` names its operations — by name or by
    code. A name the protocol does not have would match nothing, and is
    refused before the run starts."""

    def _permit_allowing(self, tmp_path, ops: str):
        return _permit(tmp_path, f"""
intent_profile:
  usage_contracts:
    - name: plc
      target: modbus://plc.example.com:502
      allowed_methods: {ops}
""")

    @pytest.mark.parametrize("ops", ["[read_holding_registers]", "[fc:3, fc:4]",
                                     "[READ_COILS, fc:0x03]"])
    def test_a_name_or_a_code_passes(self, tmp_path, ops):
        policy, reason = _policy(self._permit_allowing(tmp_path, ops))
        assert reason is None, reason
        assert policy["plc.example.com"][0].allowed_methods

    def test_an_operation_modbus_does_not_have_is_refused(self, tmp_path):
        policy, reason = _policy(self._permit_allowing(tmp_path, "[read_holding_registers, GET]"))
        assert policy is None
        assert reason[0] == "unknown_operation"
        assert "allows GET" in reason[1]


class TestHowATlsContractIsPoliced:
    """`--l7` decrypts a TLS contract by default; `--l7-tls sni` keeps the host
    alone, for a client that cannot trust the run's CA."""

    def test_terminate_is_the_default(self, tmp_path):
        from nazelo.l7_proxy import TlsMode

        permit = _permit(tmp_path, CONTRACT)
        policy, reason = _policy(permit)

        assert reason is None
        (pol,) = policy["api.example.com"]
        assert pol.protocol == "tls"
        assert pol.tls_mode is TlsMode.TERMINATE
        assert pol.allowed_methods == ("GET", "POST")

    def test_sni_is_asked_for_by_name(self, tmp_path):
        from nazelo.l7_proxy import TlsMode

        permit = _permit(tmp_path, CONTRACT)
        policy, reason = _l7_policy_from_permit(
            permit, _everything_allowed(permit), resolve=_approved, tls="sni")

        assert reason is None
        (pol,) = policy["api.example.com"]
        assert pol.tls_mode is TlsMode.SNI

    def test_the_command_offers_both_and_defaults_to_terminate(self):
        from click.testing import CliRunner

        from nazelo_trust.cli import main

        out = CliRunner().invoke(main, ["run", "--help"]).output
        assert "--l7-tls [terminate|sni]" in out
        assert "terminate (default)" in out


class TestOpcUaChannelTerms:
    """The channel terms of an OPC UA contract reach the proxy, and one nothing
    could match is refused before the run."""

    PLC = """
intent_profile:
  usage_contracts:
    - name: plc
      target: opc.tcp://plc.example:4840
      allowed_methods: [read]
      security_policies: [Basic256Sha256]
      client_thumbprints: [{client}]
"""

    def test_the_terms_reach_the_policy(self, tmp_path):
        thumb = "AB" * 20
        policy, reason = _policy(_permit(tmp_path, self.PLC.format(client=thumb)))
        assert reason is None
        (pol,) = policy["plc.example"]
        assert pol.protocol == "opcua"
        assert pol.security_policies == ("Basic256Sha256",)
        assert pol.client_thumbprints == ("ab" * 20,)

    def test_a_contract_can_ask_for_the_channel_to_be_terminated(self, tmp_path):
        text = (self.PLC.format(client="ab" * 20)
                + "      server_thumbprints: [cd" + "cd" * 19 + "]\n"
                + "      terminate_channel: true\n")
        policy, reason = _policy(_permit(tmp_path, text))
        assert reason is None
        (pol,) = policy["plc.example"]
        assert pol.opcua_terminate is True
        assert pol.server_thumbprints == ("cd" * 20,)

    def test_termination_without_a_pinned_server_is_refused(self, tmp_path):
        # The proxy opens a channel of its own to the server: with nothing
        # pinning that server's certificate there is nothing to open it to.
        text = (self.PLC.format(client="ab" * 20)
                + "      terminate_channel: true\n")
        policy, reason = _policy(_permit(tmp_path, text))
        assert policy is None and reason[0] == "unterminable_channel"
        assert "server_thumbprints" in reason[1]

    def test_termination_of_a_policy_the_proxy_does_not_open_is_refused(self, tmp_path):
        text = (self.PLC.format(client="ab" * 20).replace("Basic256Sha256", "Basic256")
                + "      server_thumbprints: [cd" + "cd" * 19 + "]\n"
                + "      terminate_channel: true\n")
        policy, reason = _policy(_permit(tmp_path, text))
        assert policy is None and reason[0] == "unterminable_channel"
        assert "does not open (Basic256)" in reason[1]
        assert "Basic256Sha256" in reason[1]            # what it can terminate

    def test_termination_asked_of_a_target_with_no_channel_is_refused(self, tmp_path):
        text = """
intent_profile:
  usage_contracts:
    - name: api
      target: https://api.example
      allowed_methods: [GET]
      terminate_channel: true
"""
        policy, reason = _policy(_permit(tmp_path, text))
        assert policy is None and reason[0] == "unterminable_channel"
        assert "no OPC UA channel to terminate" in reason[1]

    def test_a_thumbprint_or_a_policy_nothing_could_match_is_refused(self, tmp_path):
        policy, reason = _policy(_permit(tmp_path, self.PLC.format(client="not-hex")))
        assert policy is None and reason[0] == "invalid_channel_terms"
        assert "not-hex" in reason[1]
        misspelt = self.PLC.format(client="ab" * 20).replace("Basic256Sha256", "Basic265Sha256")
        policy, reason = _policy(_permit(tmp_path, misspelt, name="b.yaml"))
        assert policy is None and "Basic265Sha256" in reason[1]
