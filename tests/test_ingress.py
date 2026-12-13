from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from helpers import REPO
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
            self.assertEqual(state.stat().st_mode & 0o777, 0o600)
            self.assertFalse(apply_fixture(doc, state, plan(doc, state)["planId"]))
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
            approval = canonical_digest(doc["cloudflare"])
            self.assertTrue(adopt_fixture(doc, discovery, state, approval))
            self.assertFalse(apply_fixture(doc, state, plan(doc, state)["planId"]))
            with self.assertRaises(EternalError):
                adopt_fixture(doc, discovery, state, approval)
            other = dict(doc["cloudflare"], tunnelId="different")
            discovery.write_text(json.dumps(other))
            with self.assertRaises(EternalError):
                adopt_fixture(doc, discovery, root / "other-state.json", canonical_digest(doc["cloudflare"]))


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


if __name__ == "__main__":
    unittest.main()
