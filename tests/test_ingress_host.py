"""Offline tests for the actual Host configuration generator."""
from __future__ import annotations

import base64
import copy
import json
import unittest
from contextlib import nullcontext
from unittest.mock import MagicMock, patch

from helpers import FakeRunner
from eternal.common import EternalError, Result
from eternal.ingress import load_manifest
from eternal.ingress_host import (
    apply, key, normalize_rules, render, route_collision, safe_path, validate,
    target_admission, verify_restrictions,
)


def ed25519(n: int) -> str:
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([n]) * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def configuration() -> dict:
    return {
        "schemaVersion": 1, "service": "chronos-graph", "gatewayAdmission": {},
        "gateway": {"hostname": "gateway", "machineIdSha256": "a" * 64,
                    "address": "192.168.1.103", "operator": "operator"},
        "target": {"hostname": "target", "machineIdSha256": "b" * 64,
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
        self.manifest["service"]["host"] = self.config["target"]["machineIdSha256"]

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
