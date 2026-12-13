"""Offline tests for the actual Host configuration generator."""
from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from helpers import FakeRunner
from eternal.cli import build_parser
from eternal.common import EternalError, Result
from eternal.ingress import canonical_digest, load_manifest, validate_manifest
from eternal.ingress_host import (
    apply, build_target_evidence, key, load_target_evidence, make_gateway_binding_plan, normalize_rules,
    derive_operation_challenge, observe, render, route_collision, safe_path, validate,
    validate_target_evidence, verify_gateway_binding_plan,
    target_admission, verify_restrictions,
    systemd_active_state,
)


def ed25519(n: int) -> str:
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([n]) * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def configuration() -> dict:
    return {
        "schemaVersion": 1, "service": "chronos-graph", "gatewayAdmission": {},
        "gateway": {"logicalHostId": "home-gateway", "hostname": "gateway", "machineIdSha256": "a" * 64,
                    "address": "192.168.1.103", "operator": "operator"},
        "target": {"logicalHostId": "ai-agent-pc", "hostname": "target", "machineIdSha256": "b" * 64,
                   "address": "192.168.1.102", "operator": "operator"},
        "ssh": {"publicKey": ed25519(1), "targetHostKey": ed25519(2),
                "identityFile": "/home/operator/.ssh/eternal-forward"},
        "tls": {"mode": "existing", "fullchain": "/home/operator/tls/fullchain.pem",
                "privateKey": "/home/operator/tls/privkey.pem"},
    }


class HostPreparationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = load_manifest("chronos-graph")
        self.config = configuration()

    def test_target_restrictions(self) -> None:
        files = render(self.config, self.manifest, "target")
        config = next(v for p, v in files.items() if p.suffix == ".conf")
        auth = next(v for p, v in files.items() if p.name == "authorized_keys")
        self.assertIn('from="192.168.1.103",restrict,port-forwarding,permitopen="127.0.0.1:8765"', auth)
        for rule in ("MaxSessions 0", "AllowTcpForwarding local", "PermitListen none", "PasswordAuthentication no"):
            self.assertIn(rule, config)

    def test_gateway_bundle(self) -> None:
        files = render(self.config, self.manifest, "gateway")
        by_name = {p.name: v for p, v in files.items()}
        self.assertIn("127.0.0.1:18765:127.0.0.1:8765", by_name["eternal-chronos-graph-forward.service"])
        self.assertIn("ct state established ct direction reply", by_name["firewall.nft"])
        self.assertIn("create table inet", by_name["firewall.nft"])
        self.assertIn("Restart=no", by_name["eternal-chronos-graph-forward.service"])
        self.assertNotIn("[Install]", by_name["eternal-chronos-graph-forward.service"])
        self.assertNotIn("flush ruleset", by_name["firewall.nft"])
        self.assertIn("bind 10.254.253.1", by_name["Caddyfile"])
        self.assertIn("header_up Host 127.0.0.1:8765", by_name["Caddyfile"])
        caddy = json.loads(by_name["compose.json"])["services"]["caddy"]
        self.assertEqual(caddy["restart"], "no")
        self.assertEqual(caddy["pull_policy"], "never")
        self.assertEqual(caddy["cap_drop"], ["ALL"])
        self.assertTrue(all("noexec,nosuid,nodev" in entry and "mode=0700" in entry
                            for entry in caddy["tmpfs"]))
        self.assertIn("/home/operator/tls/privkey.pem:/etc/eternal/tls/privkey.pem:ro", caddy["volumes"])

    def test_host_collision_and_unsafe_path(self) -> None:
        for field, value in (("hostname", "gateway"), ("machineIdSha256", "a" * 64), ("address", "192.168.1.103")):
            modified = copy.deepcopy(self.config)
            modified["target"][field] = value
            with self.assertRaises(EternalError):
                validate(modified, self.manifest)
        self.config["ssh"]["identityFile"] = "/tmp/key\nExecStart=/bin/sh"
        with self.assertRaises(EternalError):
            validate(self.config, self.manifest)

    def test_manifest_host_id_is_logical_and_rejects_old_commit_identity(self) -> None:
        validate(self.config, self.manifest)
        for old_identity in ("8766fd0505d1a34a0f3fb63a4a2055243a3d9a85", "a" * 40):
            stale = copy.deepcopy(self.manifest)
            stale["service"]["hostId"] = old_identity
            with self.assertRaisesRegex(EternalError, "logical hostId"):
                validate_manifest(stale, "chronos-graph")
            with self.assertRaisesRegex(EternalError, "logical hostId"):
                validate(self.config, stale)

    def test_host_local_logical_identity_is_required_and_bound(self) -> None:
        modified = copy.deepcopy(self.config)
        modified["target"]["logicalHostId"] = "different-target"
        with self.assertRaisesRegex(EternalError, "differs from Target"):
            validate(modified, self.manifest)
        modified = copy.deepcopy(self.config)
        modified["gateway"]["logicalHostId"] = modified["target"]["logicalHostId"]
        with self.assertRaisesRegex(EternalError, "logical Host IDs must differ"):
            validate(modified, self.manifest)

    def test_observe_binds_runtime_machine_hostname_address_and_host_key(self) -> None:
        machine_id = "1" * 32
        expected_hash = hashlib.sha256(machine_id.encode()).hexdigest()
        config = copy.deepcopy(self.config)
        config["target"]["machineIdSha256"] = expected_hash
        config["gateway"]["machineIdSha256"] = "2" * 64
        files = render(config, self.manifest, "target")
        key_data = (config["ssh"]["targetHostKey"] + "\n").encode()
        runner = FakeRunner().on(
            ("/usr/sbin/ip", "-j", "address", "show"),
            Result(0, json.dumps([{"addr_info": [{"local": config["target"]["address"]}]}])),
        ).on(
            ("/usr/bin/ssh-keyscan", "-T", "5", "-p", "22", "-t", "ed25519", config["target"]["address"]),
            Result(0, f"{config['target']['address']} {config['ssh']['targetHostKey']}\n"),
        )

        def read_text(path: object, *_: object, **__: object) -> str:
            if str(path) == "/etc/machine-id":
                return machine_id
            if str(path) == "/etc/ssh/ssh_host_ed25519_key.pub":
                return config["ssh"]["targetHostKey"]
            raise AssertionError(f"unexpected local file read: {path}")

        common = (
            patch("eternal.ingress_host.Path.read_text", autospec=True, side_effect=read_text),
            patch("eternal.ingress_host.socket.gethostname", return_value=config["target"]["hostname"]),
            patch("eternal.ingress_host.account", return_value=True),
            patch("eternal.ingress_host.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=1000)),
            patch(
                "eternal.ingress_host.read_system",
                side_effect=lambda path, **kwargs: key_data
                if str(path) == "/etc/ssh/ssh_host_ed25519_key.pub" else None,
            ),
            patch("eternal.ingress_host.target_admission", return_value={"admissionDigest": "a" * 64}),
        )
        with common[0], common[1], common[2], common[3], common[4], common[5]:
            observed = observe(config, self.manifest, "target", files, runner)
        self.assertEqual(observed["host"]["machineIdSha256"], expected_hash)

        for bad_hostname, bad_address, bad_machine in (
            ("other-host", config["target"]["address"], machine_id),
            (config["target"]["hostname"], "192.168.1.199", machine_id),
            (config["target"]["hostname"], config["target"]["address"], "3" * 32),
        ):
            modified = copy.deepcopy(config)
            modified["target"]["hostname"] = bad_hostname
            modified["target"]["address"] = bad_address
            if bad_machine != machine_id:
                modified["target"]["machineIdSha256"] = hashlib.sha256(bad_machine.encode()).hexdigest()
            with (
                patch("eternal.ingress_host.Path.read_text", autospec=True, side_effect=read_text),
                patch("eternal.ingress_host.socket.gethostname", return_value=config["target"]["hostname"]),
                patch("eternal.ingress_host.account", return_value=True),
                patch("eternal.ingress_host.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=1000)),
                patch(
                    "eternal.ingress_host.read_system",
                    side_effect=lambda path, **kwargs: key_data
                    if str(path) == "/etc/ssh/ssh_host_ed25519_key.pub" else None,
                ),
            ):
                with self.assertRaises(EternalError):
                    observe(modified, self.manifest, "target", files, runner)

    def test_key_and_contract_gate(self) -> None:
        invalid_key = "command=x " + ed25519(1)
        with self.assertRaises(EternalError):
            key(invalid_key)
        nexus_manifest = load_manifest("nexus")
        with self.assertRaises(EternalError):
            validate(self.config, nexus_manifest)
        self.assertEqual(key(ed25519(1)), ed25519(1))

    def test_generated_paths_are_absolute(self) -> None:
        self.assertTrue(all(p.is_absolute() for p in render(self.config, self.manifest, "target")))

    def test_path_validation_rejects_parent_traversal(self) -> None:
        with self.assertRaisesRegex(EternalError, "noncanonical path"):
            safe_path("/etc/eternal/../shadow")

    def test_host_evidence_cli_operations_are_explicit(self) -> None:
        parser = build_parser()
        for operation in ("challenge", "evidence", "binding-plan"):
            args = parser.parse_args([
                "ingress", "host", operation,
                "--service", "chronos-graph", "--role", "gateway",
                "--host-config", "/etc/eternal/host.json",
            ])
            self.assertEqual(args.host_operation, operation)
        args = parser.parse_args([
            "ingress", "host", "binding-plan",
            "--service", "chronos-graph", "--role", "gateway",
            "--host-config", "/etc/eternal/host.json",
            "--approved-binding-plan", "a" * 64,
        ])
        self.assertEqual(args.approved_binding_plan, "a" * 64)

    def test_effective_ssh_restrictions_refuse_drift(self) -> None:
        runner = FakeRunner().on(("/usr/sbin/sshd", "-T"), Result(0, "maxsessions 1\n"))
        with self.assertRaisesRegex(EternalError, "restrictions differ"):
            verify_restrictions(self.config, self.manifest, runner)

    def test_forward_wait_is_bounded(self) -> None:
        from eternal.ingress_host import wait_forward

        with (
            patch("eternal.ingress_host.time.monotonic", side_effect=[0, 0, 31]),
            patch("eternal.ingress_host.time.sleep"),
            patch("eternal.ingress_host.forward_ready", return_value=False),
        ):
            with self.assertRaisesRegex(EternalError, "readiness timed out"):
                wait_forward()

    def test_guard_unit_order_and_stop(self) -> None:
        files = render(self.config, self.manifest, "gateway")
        unit = next(v for p, v in files.items() if p.name.endswith("-guard.service"))
        self.assertLess(unit.index("ExecStart=/usr/sbin/nft"), unit.index("ExecStart=/usr/sbin/ip"))
        self.assertIn("ExecStop=/usr/sbin/ip address del", unit)
        self.assertNotIn("delete table", unit)

    def test_nft_counters_do_not_mask_rule_drift(self) -> None:
        rule = 'ip daddr 10.254.253.1 counter drop'
        self.assertEqual(normalize_rules(rule), normalize_rules("  ip daddr 10.254.253.1 counter packets 12 bytes 50 drop"))
        self.assertNotEqual(normalize_rules(rule), normalize_rules(rule.replace("drop", "accept")))

    def test_nft_conntrack_numeric_output_is_normalized_without_masking_state_drift(self) -> None:
        named = "ct state established ct direction reply"
        numeric = "ct state 0x2 ct direction 1"
        self.assertEqual(normalize_rules(named), normalize_rules(numeric))
        self.assertNotEqual(normalize_rules(named), normalize_rules("ct state 0x4 ct direction 1"))

    def test_systemd_inactive_state_is_read_without_treating_it_as_command_failure(self) -> None:
        runner = FakeRunner()
        runner.on(
            ("/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", "example.service"),
            Result(0, "inactive\n"),
        )
        self.assertEqual(systemd_active_state(runner, "example.service"), "inactive")

    def test_route_collision(self) -> None:
        command = ("/usr/sbin/ip", "-j", "-4", "route")
        runner = FakeRunner().on(command, Result(0, '[{"dst":"default"},{"dst":"10.254.0.0/16"}]'))
        self.assertTrue(route_collision("10.254.253.1", runner))
        runner.on(command, Result(0, '[{"dst":"default"},{"dst":"192.168.1.0/24"}]'))
        self.assertFalse(route_collision("10.254.253.1", runner))

    def test_gateway_apply_keeps_forwarding_blocked_after_guard(self) -> None:
        runner = FakeRunner()
        plan = {"planId": "approved", "change": "CREATE", "identity": "identity"}
        with (
            patch("eternal.ingress_host.make_plan", return_value=plan),
            patch("eternal.ingress_host.protected_dir"),
            patch("eternal.ingress_host.read_system", return_value=None),
            patch("eternal.ingress_host.operation_lock", return_value=nullcontext()),
            patch("eternal.ingress_host.write_new"),
            patch("eternal.ingress_host.verify_docker"),
            patch("eternal.ingress_host.verify_guard") as guard,
            patch("eternal.ingress_host.wait_forward"),
        ):
            self.assertEqual(
                apply(self.config, self.manifest, "gateway", "approved", runner),
                "PREPARED_FORWARDING_BLOCKED",
            )
        commands = [args for args, _ in runner.calls]
        start_guard = ["/usr/bin/systemctl", "start", "eternal-chronos-graph-guard.service"]
        self.assertIn(start_guard, commands)
        guard.assert_called_once()
        self.assertFalse(any(cmd[:3] == ["/usr/bin/systemctl", "start", "eternal-chronos-graph-forward.service"]
                             for cmd in commands))
        self.assertFalse(any("caddy" in cmd and "up" in cmd for cmd in commands))

    def test_target_environment_and_admission_must_match_manifest(self) -> None:
        raw_env = b"ETERNAL_ENVIRONMENT_ID=eternal-synthetic\n"
        cfg = {
            "ETERNAL_SERVICE_ID": "chronos-graph",
            "ETERNAL_HOST_ID": self.config["target"]["hostname"],
            "ETERNAL_ENVIRONMENT_ID": "different-environment",
            "ETERNAL_ADMISSION_FILE": "/etc/eternal/admission.json",
            "CHRONOS_BIND_PORT": str(self.manifest["upstream"]["port"]),
        }
        with (
            patch("eternal.ingress_host.read_system", side_effect=[raw_env, b"{}"]),
            patch("eternal.ingress_host.parse_env_file", return_value=cfg),
        ):
            with self.assertRaisesRegex(EternalError, "deployment identity mismatch"):
                target_admission(self.manifest, self.config["target"], FakeRunner())

        cfg["ETERNAL_ENVIRONMENT_ID"] = self.manifest["service"]["environment"]
        with (
            patch("eternal.ingress_host.read_system", side_effect=[
                raw_env, b'{"environment":"wrong","exposure":{"mode":"cloudflare-home-gw"}}',
            ]),
            patch("eternal.ingress_host.parse_env_file", return_value=cfg),
            patch("eternal.ingress_host.require_eternal_config_path", return_value="/etc/eternal/admission.json"),
            patch("eternal.ingress_host.safe_path", return_value="/etc/eternal/admission.json"),
            patch("eternal.ingress_host.evaluate_admission", return_value=[]),
            patch("eternal.ingress_host.load_policy", return_value={}),
        ):
            with self.assertRaisesRegex(EternalError, "admission environment differs"):
                target_admission(self.manifest, self.config["target"], FakeRunner())

    def test_target_artifact_listener_mismatch_and_unobservable_identity_fail_closed(self) -> None:
        raw_env = b"target-env"
        admission = json.dumps({"environment": self.manifest["service"]["environment"],
                                "exposure": {"mode": "cloudflare-home-gw"}}).encode()
        cfg = {
            "ETERNAL_SERVICE_ID": "chronos-graph",
            "ETERNAL_HOST_ID": self.config["target"]["hostname"],
            "ETERNAL_ENVIRONMENT_ID": self.manifest["service"]["environment"],
            "ETERNAL_ADMISSION_FILE": "/etc/eternal/admission.json",
            "CHRONOS_BIND_PORT": str(self.manifest["upstream"]["port"]),
        }
        deployment = MagicMock()
        deployment.state.load.return_value = {"current": "sha256:" + "0" * 64, "artifacts": {}}
        common = (
            patch("eternal.ingress_host.read_system", side_effect=[raw_env, admission]),
            patch("eternal.ingress_host.parse_env_file", return_value=cfg),
            patch("eternal.ingress_host.require_eternal_config_path", return_value="/etc/eternal/admission.json"),
            patch("eternal.ingress_host.safe_path", return_value="/etc/eternal/admission.json"),
            patch("eternal.ingress_host.evaluate_admission", return_value=[]),
            patch("eternal.ingress_host.load_policy", return_value={}),
            patch("eternal.chronos.ChronosDeployment", return_value=deployment),
        )
        with common[0], common[1], common[2], common[3], common[4], common[5], common[6]:
            with self.assertRaisesRegex(EternalError, "selected artifact differs"):
                target_admission(self.manifest, self.config["target"], FakeRunner())

        deployment.state.load.return_value = {
            "current": self.manifest["upstream"]["artifact"].split(";image:")[-1],
            "artifacts": {self.manifest["upstream"]["artifact"].split(";image:")[-1]: {"tag": "pinned"}},
        }
        deployment.running_container.return_value = "fixture-container"
        runner = FakeRunner().on(
            ("/usr/bin/docker", "inspect", "--format", "{{.Image}}", "fixture-container"),
            Result(0, "sha256:" + "f" * 64),
        )
        with common[0], common[1], common[2], common[3], common[4], common[5], common[6]:
            with self.assertRaisesRegex(EternalError, "running target container image"):
                target_admission(self.manifest, self.config["target"], runner)

        expected_image = self.manifest["upstream"]["artifact"].split(";image:")[-1]
        runner = FakeRunner().on(
            ("/usr/bin/docker", "inspect", "--format", "{{.Image}}", "fixture-container"),
            Result(0, expected_image),
        ).on(
            ("/usr/bin/docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", "fixture-container"),
            Result(0, json.dumps({
                f"{self.manifest['upstream']['port']}/tcp": [
                    {"HostIp": "0" + ".0.0.0", "HostPort": str(self.manifest["upstream"]["port"])}
                ],
            })),
        )
        with common[0], common[1], common[2], common[3], common[4], common[5], common[6]:
            with patch("eternal.ingress_host.forward_ready", return_value=True):
                with self.assertRaisesRegex(EternalError, "not bound exclusively"):
                    target_admission(self.manifest, self.config["target"], runner)

    def test_target_admission_requires_upstream_readyz_after_runtime_identity(self) -> None:
        raw_env = b"target-env"
        admission = json.dumps({
            "environment": self.manifest["service"]["environment"],
            "exposure": {"mode": "cloudflare-home-gw"},
        }).encode()
        cfg = {
            "ETERNAL_SERVICE_ID": "chronos-graph",
            "ETERNAL_HOST_ID": self.config["target"]["hostname"],
            "ETERNAL_ENVIRONMENT_ID": self.manifest["service"]["environment"],
            "ETERNAL_ADMISSION_FILE": "/etc/eternal/admission.json",
            "CHRONOS_BIND_PORT": str(self.manifest["upstream"]["port"]),
        }
        image = self.manifest["upstream"]["artifact"].split(";image:")[-1]
        deployment = MagicMock()
        deployment.state.load.return_value = {
            "current": image,
            "artifacts": {image: {"tag": "pinned"}},
        }
        deployment.running_container.return_value = "a" * 64
        runner = FakeRunner().on(
            ("/usr/bin/docker", "inspect", "--format", "{{.Image}}", "a" * 64),
            Result(0, image),
        ).on(
            ("/usr/bin/docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", "a" * 64),
            Result(0, json.dumps({
                f"{self.manifest['upstream']['port']}/tcp": [
                    {"HostIp": "127.0.0.1", "HostPort": str(self.manifest["upstream"]["port"])},
                ],
            })),
        )
        connection = MagicMock()
        connection.getresponse.return_value.status = 200
        with (
            patch("eternal.ingress_host.read_system", side_effect=[raw_env, admission]),
            patch("eternal.ingress_host.parse_env_file", return_value=cfg),
            patch("eternal.ingress_host.require_eternal_config_path", return_value="/etc/eternal/admission.json"),
            patch("eternal.ingress_host.safe_path", return_value="/etc/eternal/admission.json"),
            patch("eternal.ingress_host.evaluate_admission", return_value=[]),
            patch("eternal.ingress_host.load_policy", return_value={}),
            patch("eternal.chronos.ChronosDeployment", return_value=deployment),
            patch("eternal.ingress_host.http.client.HTTPConnection", return_value=connection),
        ):
            runtime = target_admission(self.manifest, self.config["target"], runner)
        self.assertEqual(runtime["runtimeImageIdentity"], image)
        self.assertEqual(runtime["runtimeContainerIdentity"], "a" * 64)
        self.assertEqual(runtime["bindAddress"], "127.0.0.1")
        connection.request.assert_called_once_with(
            "GET", "/readyz", headers={"Host": self.manifest["upstream"]["hostHeader"]},
        )

        connection.getresponse.return_value.status = 503
        with (
            patch("eternal.ingress_host.read_system", side_effect=[raw_env, admission]),
            patch("eternal.ingress_host.parse_env_file", return_value=cfg),
            patch("eternal.ingress_host.require_eternal_config_path", return_value="/etc/eternal/admission.json"),
            patch("eternal.ingress_host.safe_path", return_value="/etc/eternal/admission.json"),
            patch("eternal.ingress_host.evaluate_admission", return_value=[]),
            patch("eternal.ingress_host.load_policy", return_value={}),
            patch("eternal.chronos.ChronosDeployment", return_value=deployment),
            patch("eternal.ingress_host.http.client.HTTPConnection", return_value=connection),
        ):
            with self.assertRaisesRegex(EternalError, "readiness is not successful"):
                target_admission(self.manifest, self.config["target"], runner)

    def _target_evidence(self, *, now: dt.datetime | None = None, challenge: str = "c" * 64) -> dict:
        target_plan = {
            "role": "target",
            "change": "NOOP",
            "planId": "d" * 64,
            "observed": {
                "admissionDigest": "e" * 64,
                "runtimeIdentity": {
                    "artifactIdentity": self.manifest["upstream"]["artifact"],
                    "runtimeImageIdentity": self.manifest["upstream"]["artifact"].split(";image:")[-1],
                    "runtimeContainerIdentity": "f" * 64,
                    "bindAddress": "127.0.0.1",
                    "bindPort": self.manifest["upstream"]["port"],
                    "endpointPath": self.manifest["upstream"]["path"],
                },
            },
        }
        return build_target_evidence(
            self.config, self.manifest, target_plan, challenge,
            now=now or dt.datetime(2026, 12, 13, 12, 0, tzinfo=dt.UTC),
        )

    def test_target_evidence_digest_freshness_challenge_and_host_binding(self) -> None:
        now = dt.datetime(2026, 12, 13, 12, 0, tzinfo=dt.UTC)
        nonce = "c" * 64
        challenge = derive_operation_challenge("a" * 64, nonce)
        evidence = self._target_evidence(now=now, challenge=challenge)
        digest = canonical_digest(evidence)
        self.assertEqual(
            validate_target_evidence(evidence, self.config, self.manifest, digest, challenge, now=now),
            digest,
        )
        changed_order = json.loads(json.dumps(evidence, sort_keys=True))
        self.assertEqual(canonical_digest(changed_order), digest)
        with self.assertRaisesRegex(EternalError, "digest"):
            validate_target_evidence(evidence, self.config, self.manifest, "0" * 64, challenge, now=now)
        with self.assertRaisesRegex(EternalError, "challenge"):
            validate_target_evidence(evidence, self.config, self.manifest, digest, "a" * 64, now=now)
        expired_at = now + dt.timedelta(minutes=16)
        with self.assertRaisesRegex(EternalError, "expired"):
            validate_target_evidence(
                evidence, self.config, self.manifest, digest, challenge,
                now=expired_at,
            )
        future = copy.deepcopy(evidence)
        future["observation"]["observedAt"] = "2026-12-13T12:01:00Z"
        future_digest = canonical_digest(future)
        with self.assertRaisesRegex(EternalError, "future"):
            validate_target_evidence(future, self.config, self.manifest, future_digest, challenge, now=now)
        altered = copy.deepcopy(evidence)
        altered["deployment"]["runtimeImageIdentity"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(EternalError, "deployment or listener"):
            validate_target_evidence(
                altered, self.config, self.manifest, canonical_digest(altered), challenge, now=now,
            )
        missing = copy.deepcopy(evidence)
        del missing["observation"]["targetPlanId"]
        with self.assertRaisesRegex(EternalError, "invalid Host configuration fields"):
            validate_target_evidence(
                missing, self.config, self.manifest, canonical_digest(missing), challenge, now=now,
            )
        wrong_host_key = copy.deepcopy(evidence)
        wrong_host_key["target"]["sshHostKeyFingerprint"] = "SHA256:" + "0" * 43
        with self.assertRaisesRegex(EternalError, "physical Host identity"):
            validate_target_evidence(
                wrong_host_key, self.config, self.manifest, canonical_digest(wrong_host_key), challenge, now=now,
            )
        changed_manifest = copy.deepcopy(self.manifest)
        changed_manifest["service"]["environment"] = "other-environment"
        with self.assertRaisesRegex(EternalError, "synthetic only"):
            validate_target_evidence(
                evidence, self.config, changed_manifest, digest, challenge, now=now,
            )
        self.assertNotIn("privateKey", json.dumps(evidence))
        self.assertNotIn("credential", json.dumps(evidence).lower())
        canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(load_target_evidence(canonical), evidence)
        with self.assertRaisesRegex(EternalError, "canonical JSON"):
            load_target_evidence(canonical + b"\n")
        with self.assertRaisesRegex(EternalError, "invalid or noncanonical"):
            load_target_evidence(b'{"schemaVersion":1,"schemaVersion":1}')

    def test_owner_confirmed_evidence_binds_gateway_plan_and_is_not_activation(self) -> None:
        now = dt.datetime(2026, 12, 13, 12, 0, tzinfo=dt.UTC)
        nonce = "c" * 64
        challenge = derive_operation_challenge("a" * 64, nonce)
        evidence = self._target_evidence(now=now, challenge=challenge)
        digest = canonical_digest(evidence)
        gateway_plan = {"role": "gateway", "change": "NOOP", "planId": "a" * 64}
        binding = make_gateway_binding_plan(
            self.config, self.manifest, gateway_plan, evidence, digest, nonce, now=now,
        )
        self.assertEqual(binding["binding"]["ownerConfirmedEvidenceDigest"], digest)
        self.assertEqual(binding["binding"]["gatewayHostPlanId"], gateway_plan["planId"])
        self.assertEqual(binding["forwardingActivation"], "BLOCKED_NO_TRUSTED_ISOLATION_EXECUTION_BOUNDARY")
        self.assertEqual(binding["persistentForwarding"], "BLOCKED")
        self.assertEqual(binding["unattendedForwarding"], "BLOCKED")
        with self.assertRaisesRegex(EternalError, "Owner-confirmed"):
            make_gateway_binding_plan(
                self.config, self.manifest, gateway_plan, evidence, "0" * 64, nonce, now=now,
            )
        verified = verify_gateway_binding_plan(
            self.config, self.manifest, gateway_plan, evidence, digest, nonce,
            binding["bindingPlanId"], now=now,
        )
        self.assertEqual(verified, binding)
        with self.assertRaisesRegex(EternalError, "approved Gateway binding plan changed"):
            verify_gateway_binding_plan(
                self.config, self.manifest, gateway_plan, evidence, digest, nonce,
                "0" * 64, now=now,
            )
        wrong_gateway = copy.deepcopy(self.config)
        wrong_gateway["gateway"]["machineIdSha256"] = "0" * 64
        another_gateway_plan = {"role": "gateway", "change": "NOOP", "planId": "b" * 64}
        with self.assertRaisesRegex(EternalError, "challenge"):
            make_gateway_binding_plan(
                wrong_gateway, self.manifest, another_gateway_plan, evidence, digest, nonce, now=now,
            )

    def test_gateway_guard_failure_does_not_start_forwarding(self) -> None:
        runner = FakeRunner()
        plan = {"planId": "approved", "change": "CREATE", "identity": "identity"}
        with (
            patch("eternal.ingress_host.make_plan", return_value=plan),
            patch("eternal.ingress_host.protected_dir"),
            patch("eternal.ingress_host.read_system", return_value=None),
            patch("eternal.ingress_host.operation_lock", return_value=nullcontext()),
            patch("eternal.ingress_host.write_new"),
            patch("eternal.ingress_host.verify_docker"),
            patch("eternal.ingress_host.verify_guard", side_effect=EternalError("guard differs")),
        ):
            with self.assertRaisesRegex(EternalError, "guard inputs retained"):
                apply(self.config, self.manifest, "gateway", "approved", runner)
        commands = [args for args, _ in runner.calls]
        self.assertNotIn(["/usr/bin/systemctl", "start", "eternal-chronos-graph-forward.service"], commands)
        self.assertIn(["/usr/bin/systemctl", "disable", "--now", "eternal-chronos-graph-guard.service"], commands)
        self.assertFalse(any("delete" in cmd and "table" in cmd for cmd in commands))

    def test_stale_plan_refused_before_any_write(self) -> None:
        runner = FakeRunner()
        with (
            patch("eternal.ingress_host.make_plan", return_value={"planId": "different"}),
            patch("eternal.ingress_host.protected_dir") as directory,
            patch("eternal.ingress_host.write_new") as write,
        ):
            with self.assertRaisesRegex(EternalError, "plan changed"):
                apply(self.config, self.manifest, "gateway", "approved", runner)
        directory.assert_not_called()
        write.assert_not_called()
        self.assertEqual(runner.calls, [])
