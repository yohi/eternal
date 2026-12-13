from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from helpers import REPO
from eternal import ingress as ingress_module
from eternal.common import AdmissionError, EternalError
from eternal.cli import main
from eternal.ingress import (
    adopt_fixture,
    apply_fixture,
    canonical_digest,
    credential_hash,
    load_manifest,
    plan,
    validate_manifest,
)

class IngressManifestTests(unittest.TestCase):
    def test_pilot_and_candidate_manifests_validate(self) -> None:
        for service in ("chronos-graph", "nexus"):
            with self.subTest(service=service):
                load_manifest(service, REPO / "deployments" / "ingress" / f"{service}.json")

    def test_schema_and_identity_are_strict(self) -> None:
        doc = load_manifest("chronos-graph")
        doc["extra"] = True
        with self.assertRaisesRegex(EternalError, "exactly"):
            validate_manifest(doc, "chronos-graph")

        doc = load_manifest("chronos-graph")
        doc["service"]["id"] = "nexus"
        with self.assertRaisesRegex(EternalError, "does not match"):
            validate_manifest(doc, "chronos-graph")

    def test_loopback_path_and_nexus_contract_are_enforced(self) -> None:
        doc = load_manifest("chronos-graph")
        doc["upstream"]["host"] = "192.0.2.20"
        with self.assertRaisesRegex(EternalError, "loopback"):
            validate_manifest(doc, "chronos-graph")

        doc = load_manifest("nexus")
        doc["upstream"]["path"] = "/mcp"
        with self.assertRaisesRegex(EternalError, "Nexus endpoint"):
            validate_manifest(doc, "nexus")

    def test_plan_is_read_only_and_exposes_unknown_cost(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            before = state.exists()
            result = plan(doc, state)
            self.assertEqual(result["mode"], "read-only")
            self.assertEqual(result["cost"], "BLOCKED_UNKNOWN")
            self.assertEqual(result["resourceConflict"], "UNKNOWN")
            self.assertFalse(state.exists())
            self.assertEqual(state.exists(), before)
            self.assertEqual(len(result["planId"]), 64)
            self.assertTrue(result["blockers"])

    def test_candidate_nexus_plan_is_blocked(self) -> None:
        result = plan(load_manifest("nexus"))
        self.assertTrue(any("Nexus contract" in item for item in result["blockers"]))
        with self.assertRaisesRegex(EternalError, "Nexus upstream contract excludes"):
            from eternal.ingress import refuse_live

            refuse_live("apply", "nexus")


class IngressFixtureLifecycleTests(unittest.TestCase):
    def test_approved_fixture_apply_is_idempotent_and_plan_bound(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            approved = plan(doc, state)["planId"]
            self.assertTrue(apply_fixture(doc, state, approved))
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            saved = state.read_text()
            self.assertEqual(json.loads(saved)["manifestDigest"], canonical_digest(doc))
            self.assertNotIn("cgr_", saved)
            self.assertIn(doc["authentication"]["credentialRef"], saved)
            saved_bytes = state.read_bytes()
            saved_mode = stat.S_IMODE(state.stat().st_mode)
            self.assertFalse(apply_fixture(doc, state, plan(doc, state)["planId"]))
            self.assertEqual(state.read_bytes(), saved_bytes)
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), saved_mode)
            with self.assertRaises(AdmissionError):
                apply_fixture(doc, state, approved)

    def test_drift_and_foreign_ownership_fail_closed(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            apply_fixture(doc, state, plan(doc)["planId"])
            current = json.loads(state.read_text())
            current["desired"]["origin"]["port"] = 9443
            state.write_text(json.dumps(current))
            drift_plan_id = plan(doc, state)["planId"]
            with self.assertRaisesRegex(EternalError, "drift"):
                apply_fixture(doc, state, drift_plan_id)

            current["serviceId"] = "other-service"
            state.write_text(json.dumps(current))
            foreign_plan_id = plan(doc, state)["planId"]
            with self.assertRaisesRegex(EternalError, "different service"):
                apply_fixture(doc, state, foreign_plan_id)

    def test_fixture_adopt_checks_discovered_identity_and_noop_apply(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            discovery = root / "discovery.json"
            state = root / "state.json"
            discovery.write_text(json.dumps(doc["cloudflare"]))
            discovery.chmod(0o600)
            approval = canonical_digest({
                "manifestDigest": canonical_digest(doc),
                "discoveryDigest": canonical_digest(doc["cloudflare"]),
            })
            self.assertTrue(adopt_fixture(doc, discovery, state, approval))
            self.assertFalse(apply_fixture(doc, state, plan(doc, state)["planId"]))
            with self.assertRaises(EternalError):
                adopt_fixture(doc, discovery, state, approval)
            changed = json.loads(json.dumps(doc))
            changed["authentication"]["project"] = "different-project"
            with self.assertRaises(AdmissionError):
                adopt_fixture(changed, discovery, root / "changed-manifest-state.json", approval)
            other = dict(doc["cloudflare"], tunnelId="different")
            discovery.write_text(json.dumps(other))
            discovery.chmod(0o600)
            with self.assertRaises(EternalError):
                adopt_fixture(doc, discovery, root / "other-state.json", approval)

    def test_every_manifest_section_is_bound_to_plan_and_state(self) -> None:
        original = load_manifest("chronos-graph")
        edits = (
            ("authentication", "project", "another-project"),
            ("authentication", "tools", ["memory_search"]),
            ("authentication", "credentialRef", "secret://another/credential"),
            ("tls", "renewalImage", "registry.example/certbot@sha256:" + "a" * 64),
            ("tls", "dnsTokenRef", "secret://another/dns-token"),
            ("exposure", "policyEvidenceRef", "evidence://another/policy"),
            ("cost", "ownerApprovalRef", "approval://owner/change"),
            ("cost", "billingEvidenceRef", "evidence://billing/change"),
            ("forwarding", "localPort", 18766),
            ("upstream", "artifact", "source:6f9ed86f2b157e8cfb86287934b458a36624f26f;image:sha256:" + "a" * 64),
            ("cloudflare", "routeId", "fixture-route-changed"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            approved = plan(original)["planId"]
            apply_fixture(original, state, approved)
            for section, key, changed_value in edits:
                with self.subTest(section=section, key=key):
                    changed = json.loads(json.dumps(original))
                    changed[section][key] = changed_value
                    self.assertNotEqual(plan(original)["planId"], plan(changed)["planId"])
                    self.assertEqual(plan(changed, state)["change"], "DRIFT")
                    with self.assertRaises(EternalError):
                        apply_fixture(changed, state, plan(changed, state)["planId"])
            with self.assertRaises(AdmissionError):
                apply_fixture(original, state, approved)

    def test_manifest_digest_is_stable_across_object_key_order(self) -> None:
        doc = load_manifest("chronos-graph")
        reversed_doc = dict(reversed(list(doc.items())))
        self.assertEqual(canonical_digest(doc), canonical_digest(reversed_doc))
        self.assertEqual(plan(doc)["planId"], plan(reversed_doc)["planId"])

    def test_legacy_state_without_manifest_identity_is_rejected(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "legacy.json"
            state.write_text(json.dumps({
                "schemaVersion": 1, "backend": "fixture-only", "serviceId": doc["service"]["id"],
                "desired": doc,
            }))
            state.chmod(0o600)
            with self.assertRaisesRegex(EternalError, "legacy fixture state"):
                plan(doc, state)

    def test_unknown_backend_is_rejected_without_changing_state(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "other-backend.json"
            state.write_text(json.dumps({
                "schemaVersion": 1, "backend": "unknown-service", "serviceId": doc["service"]["id"],
                "desired": {"preserve": True},
            }))
            state.chmod(0o600)
            original_bytes = state.read_bytes()
            original_mode = stat.S_IMODE(state.stat().st_mode)
            with self.assertRaisesRegex(EternalError, "unknown state backend"):
                apply_fixture(doc, state, plan(doc, state)["planId"])
            self.assertEqual(state.read_bytes(), original_bytes)
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), original_mode)

    def test_symlink_state_and_symlink_parent_are_rejected_without_touching_target(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            protected = root / "protected.json"
            protected.write_text("preserve")
            protected.chmod(0o600)
            link = root / "state.json"
            link.symlink_to(protected)
            with self.assertRaises(EternalError):
                apply_fixture(doc, link, plan(doc)["planId"])
            self.assertEqual(protected.read_text(), "preserve")
            self.assertEqual(protected.stat().st_mode & 0o777, 0o600)

            outside = root / "outside"
            outside.mkdir()
            outside.chmod(0o700)
            parent_link = root / "linked"
            parent_link.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(EternalError):
                apply_fixture(doc, parent_link / "state.json", plan(doc)["planId"])
            self.assertFalse((outside / "state.json").exists())

    def test_parent_symlink_swap_during_create_cannot_redirect_or_report_success(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parent = root / "fixture"
            parent.mkdir(mode=0o700)
            outside = root / "outside"
            outside.mkdir(mode=0o700)
            protected = outside / "preserve.txt"
            protected.write_text("preserve")
            protected.chmod(0o600)
            detached = root / "detached"
            state = parent / "state.json"
            original_writer = ingress_module._write_fixture_state

            def swap_then_write(parent_fd: int, name: str, value: dict) -> tuple[int, int]:
                parent.rename(detached)
                parent.symlink_to(outside, target_is_directory=True)
                return original_writer(parent_fd, name, value)

            with patch("eternal.ingress._write_fixture_state", side_effect=swap_then_write):
                with self.assertRaisesRegex(EternalError, "parent changed"):
                    apply_fixture(doc, state, plan(doc)["planId"])
            self.assertEqual(protected.read_text(), "preserve")
            self.assertEqual(stat.S_IMODE(protected.stat().st_mode), 0o600)
            self.assertFalse((outside / "state.json").exists())
            self.assertFalse((detached / "state.json").exists())

    def test_state_is_published_with_restrictive_mode_and_write_failure_leaves_no_state(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            approved = plan(doc)["planId"]
            self.assertTrue(apply_fixture(doc, state, approved))
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            original = state.read_bytes()
            with patch("eternal.ingress.os.link", side_effect=OSError("fixture publish failure")):
                with self.assertRaisesRegex(EternalError, "published safely"):
                    apply_fixture(doc, Path(tmp) / "other.json", approved)
            self.assertEqual(state.read_bytes(), original)
            self.assertFalse((Path(tmp) / "other.json").exists())

            real_write = os.write

            def partial_then_fail(fd: int, value: bytes | memoryview) -> int:
                real_write(fd, value[:3])
                raise OSError("partial fixture write")

            with patch("eternal.ingress.os.write", side_effect=partial_then_fail):
                with self.assertRaisesRegex(EternalError, "incomplete state was removed"):
                    apply_fixture(doc, Path(tmp) / "partial.json", approved)
            self.assertFalse((Path(tmp) / "partial.json").exists())

    def test_concurrent_apply_creates_once_and_preserves_noop(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            approved = plan(doc)["planId"]
            outcomes: list[bool | Exception] = []

            def apply() -> None:
                try:
                    outcomes.append(apply_fixture(doc, state, approved))
                except Exception as exc:  # captured for assertion in the main thread
                    outcomes.append(exc)

            threads = [threading.Thread(target=apply) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(outcomes.count(True), 1)
            errors = [outcome for outcome in outcomes if isinstance(outcome, Exception)]
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], AdmissionError)
            saved = state.read_bytes()
            self.assertEqual(json.loads(saved)["backend"], "fixture-only")
            self.assertFalse(apply_fixture(doc, state, plan(doc, state)["planId"]))
            self.assertEqual(state.read_bytes(), saved)

    def test_concurrent_apply_and_adopt_never_overwrite_or_publish_twice(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state.json"
            discovery = root / "discovery.json"
            discovery.write_text(json.dumps(doc["cloudflare"]))
            discovery.chmod(0o600)
            approval = canonical_digest({
                "manifestDigest": canonical_digest(doc),
                "discoveryDigest": canonical_digest(doc["cloudflare"]),
            })
            apply_id = plan(doc)["planId"]
            outcomes: list[bool | Exception] = []

            def apply() -> None:
                try:
                    outcomes.append(apply_fixture(doc, state, apply_id))
                except Exception as exc:
                    outcomes.append(exc)

            def adopt() -> None:
                try:
                    outcomes.append(adopt_fixture(doc, discovery, state, approval))
                except Exception as exc:
                    outcomes.append(exc)

            threads = [threading.Thread(target=apply), threading.Thread(target=adopt)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(outcomes.count(True), 1)
            self.assertEqual(len([result for result in outcomes if isinstance(result, Exception)]), 1)
            saved = json.loads(state.read_text())
            self.assertEqual(saved["manifestDigest"], canonical_digest(doc))
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)


class CredentialContractTests(unittest.TestCase):
    def test_two_line_credential_hash_is_validated_without_returning_token(self) -> None:
        token = "cgr_" + "a" * 24
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.assertEqual(credential_hash(f"token: {token}\nsha256: {digest}\n", "chronos-graph"), digest)
        for text in (
            f"{token}\n{digest}\n",
            f"token: {token}\nsha256: {'0' * 64}\n",
            f"token: {token}\nsha256: {digest}\nextra\n",
        ):
            with self.subTest(text=text[:20]), self.assertRaises(EternalError):
                credential_hash(text, "chronos-graph")

    def test_nexus_token_prefix_is_product_specific(self) -> None:
        token = "nxr_" + "b" * 24
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.assertEqual(credential_hash(f"token: {token}\nsha256: {digest}", "nexus"), digest)
        with self.assertRaises(EternalError):
            credential_hash(f"token: {token}\nsha256: {digest}", "chronos-graph")

    def test_cli_never_allows_live_apply_and_masks_token_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            output = io.StringIO()
            with redirect_stdout(output):
                code = main([
                    "ingress", "apply", "--service", "chronos-graph",
                    "--state", str(state), "--approved-plan", "0" * 64,
                ])
            self.assertNotEqual(code, 0)
            self.assertFalse(state.exists())

        token = "cgr_" + "c" * 24
        digest = hashlib.sha256(token.encode()).hexdigest()
        output = io.StringIO()
        with patch("sys.stdin", io.StringIO(f"token: {token}\nsha256: {digest}\n")), redirect_stdout(output):
            code = main(["ingress", "credential-check", "--product", "chronos-graph"])
        self.assertEqual(code, 0)
        self.assertNotIn(token, output.getvalue())
        self.assertIn(digest, output.getvalue())

    def test_cli_fixture_apply_requires_explicit_flag_and_plan_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            output = io.StringIO()
            with redirect_stdout(output):
                code = main(["ingress", "plan", "--service", "chronos-graph", "--state", str(state)])
            self.assertEqual(code, 0)
            plan_id = json.loads(output.getvalue())["planId"]
            output = io.StringIO()
            with redirect_stdout(output):
                code = main([
                    "ingress", "apply", "--service", "chronos-graph", "--fixture",
                    "--state", str(state), "--approved-plan", plan_id,
                ])
            self.assertEqual(code, 0)
            self.assertEqual(output.getvalue().strip(), "FIXTURE_APPLIED")

    def test_doctor_reports_implemented_unverified_and_blocked_capabilities(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["ingress", "doctor"]), 0)
        capabilities = json.loads(output.getvalue())
        self.assertEqual(capabilities["hostPreparation"], "IMPLEMENTED_UNVERIFIED")
        self.assertEqual(capabilities["gatewayEvidenceBinding"], "IMPLEMENTED_UNVERIFIED")
        self.assertEqual(
            capabilities["forwardingActivation"],
            "BLOCKED_NO_TRUSTED_ISOLATION_EXECUTION_BOUNDARY",
        )
        self.assertEqual(capabilities["originActivation"], "BLOCKED")
        self.assertEqual(capabilities["cloudflareDiscovery"], "READ_ONLY")
        self.assertEqual(capabilities["nexusCloudflareTunnel"], "BLOCKED_BY_UPSTREAM_CONTRACT")

    def test_status_reports_drift_when_state_manifest_digest_differs(self) -> None:
        doc = load_manifest("chronos-graph")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state.json"
            apply_fixture(doc, state, plan(doc)["planId"])
            value = json.loads(state.read_text())
            value["manifestDigest"] = "0" * 64
            state.write_text(json.dumps(value))
            state.chmod(0o600)
            output = io.StringIO()
            with redirect_stdout(output):
                result = main([
                    "ingress", "status", "--service", "chronos-graph", "--state", str(state),
                ])
            self.assertEqual(result, 3)
            self.assertIn("DRIFT", output.getvalue())


if __name__ == "__main__":
    unittest.main()
