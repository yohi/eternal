"""Cost policy, admission and host configuration parsing: fail-closed behaviour."""

from __future__ import annotations

import copy
import unittest
from pathlib import Path

from helpers import HOSTNAME, IMAGE_A, REPO, TempDirTestCase, admission_doc, write_env, write_json

from eternal.common import AdmissionError, EternalError, KeySpec, parse_env_file
from eternal.policy import (
    POLICY_PATH,
    AdmissionContext,
    evaluate_admission,
    load_policy,
    parse_policy_yaml,
    require_admission,
)

CTX = AdmissionContext(service="chronos-graph", environment="pilot-synthetic", host_id=HOSTNAME, action="start", image_id=IMAGE_A)


class PolicyTests(TempDirTestCase):
    def test_canonical_policy_is_unchanged_and_valid(self) -> None:
        policy = load_policy()
        self.assertEqual(policy["fixed_monthly_budget_usd"], 5)
        self.assertIs(policy["variable_billing_allowed"], False)
        self.assertIs(policy["automatic_paid_fallback"], False)
        self.assertIs(policy["automatic_paid_upgrade"], False)
        self.assertEqual(policy["unknown_billing_behavior"], "deny")
        self.assertEqual(policy["quota_exhaustion"], "fail_closed")
        self.assertIs(policy["fixed_subscription_requires_owner_approval"], True)
        self.assertEqual(policy["provider_candidates"]["cloudflare"]["workers_paid"], "denied")
        self.assertEqual(policy["provider_candidates"]["compute"]["fixed_price_vps"], "approval_required")

    def test_relaxed_policy_is_refused(self) -> None:
        text = POLICY_PATH.read_text().replace("variable_billing_allowed: false", "variable_billing_allowed: true")
        path = self.tmp / "policy.yaml"
        path.write_text(text)
        with self.assertRaises(AdmissionError):
            load_policy(path)

    def test_unparsable_policy_is_refused(self) -> None:
        path = self.tmp / "policy.yaml"
        path.write_text(POLICY_PATH.read_text() + "extra:\n  - list\n")
        with self.assertRaises(AdmissionError):
            load_policy(path)
        with self.assertRaises(AdmissionError):
            load_policy(self.tmp / "missing.yaml")

    def test_yaml_subset_rejects_flow_and_duplicates(self) -> None:
        with self.assertRaises(EternalError):
            parse_policy_yaml("a: [1, 2]\n")
        with self.assertRaises(EternalError):
            parse_policy_yaml("a: 1\na: 2\n")
        with self.assertRaises(EternalError):
            parse_policy_yaml("a:\n   b: 1\n")


class AdmissionTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.policy = load_policy()
        self.doc = admission_doc("chronos-graph", "pilot-synthetic")

    def failures(self, doc=None, ctx=CTX, hostname=HOSTNAME):  # noqa: ANN001, ANN201
        return evaluate_admission(doc or self.doc, ctx, self.policy, hostname=hostname)

    def test_complete_record_is_admitted(self) -> None:
        self.assertEqual(self.failures(), [])

    def test_unknown_billing_is_denied(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"][1]["billing"] = "unknown"
        self.assertTrue(any("unknown or variable billing is denied" in f for f in self.failures(doc)))

    def test_variable_billing_is_denied(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"][1]["billing"] = "usage_based"
        self.assertTrue(self.failures(doc))
        doc["dependencies"][1]["billing"] = "no_charge"
        doc["dependencies"][1]["variableCharges"] = True
        self.assertTrue(any("variableCharges=false" in f for f in self.failures(doc)))

    def test_fixed_subscription_requires_approval_and_budget(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"].append(
            {"name": "vps", "billing": "fixed_subscription", "monthlyUsd": 4, "variableCharges": False, "evidence": "quote"}
        )
        self.assertTrue(any("not Owner-approved" in f for f in self.failures(doc)))
        doc["dependencies"][-1]["ownerApproved"] = True
        self.assertEqual(self.failures(doc), [])
        doc["dependencies"][-1]["monthlyUsd"] = 5.01
        self.assertTrue(any("exceeds" in f for f in self.failures(doc)))

    def test_policy_denied_provider_is_refused(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"][1]["provider"] = "cloudflare.workers_paid"
        self.assertTrue(any("not permitted" in f for f in self.failures(doc)))
        doc["dependencies"][1]["provider"] = "compute.fixed_price_vps"
        self.assertTrue(any("requires Owner approval" in f for f in self.failures(doc)))

    def test_service_forbidden_provider(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"][1]["provider"] = "cloudflare.tunnel"
        ctx = AdmissionContext(
            service="chronos-graph",
            environment="pilot-synthetic",
            host_id=HOSTNAME,
            action="start",
            image_id=IMAGE_A,
            forbidden_providers=frozenset({"cloudflare.tunnel"}),
        )
        self.assertTrue(any("forbidden for this service" in f for f in self.failures(doc, ctx)))

    def test_identity_action_artifact_and_scope(self) -> None:
        self.assertTrue(self.failures(hostname="other-host"))
        doc = copy.deepcopy(self.doc)
        doc["ownerDecision"]["actions"] = ["build"]
        self.assertTrue(any("not approved by the Owner" in f for f in self.failures(doc)))
        doc = copy.deepcopy(self.doc)
        doc["artifact"]["approvedImageIds"] = []
        self.assertTrue(any("not an approved artifact" in f for f in self.failures(doc)))
        doc = copy.deepcopy(self.doc)
        doc["dataScope"] = "real"
        self.assertTrue(any("synthetic" in f for f in self.failures(doc)))
        doc = copy.deepcopy(self.doc)
        doc["exposure"]["funnel"] = True
        self.assertTrue(any("funnel=false" in f for f in self.failures(doc)))
        doc = copy.deepcopy(self.doc)
        doc["ownerDecision"]["approved"] = False
        self.assertTrue(self.failures(doc))

    def test_build_requires_download_approval(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["build"]["egressApproved"] = False
        ctx = AdmissionContext(service="chronos-graph", environment="pilot-synthetic", host_id=HOSTNAME, action="build")
        self.assertTrue(any("download destinations" in f for f in self.failures(doc, ctx)))

    def test_templates_deny_by_default(self) -> None:
        for service, env in (("chronos-graph", "pilot-synthetic"), ("nexus", "pilot")):
            template = REPO / "deployments" / service / "admission.template.json"
            ctx = AdmissionContext(service=service, environment=env, host_id="REPLACE-WITH-HOSTNAME", action="start")
            path = write_json(self.tmp / f"{service}.json", __import__("json").loads(template.read_text()))
            with self.assertRaises(AdmissionError):
                require_admission(path, ctx, hostname="REPLACE-WITH-HOSTNAME")

    def test_missing_record_is_denied(self) -> None:
        with self.assertRaises(AdmissionError):
            require_admission(self.tmp / "absent.json", CTX, hostname=HOSTNAME)


class EnvFileTests(TempDirTestCase):
    SCHEMA = {"A_KEY": KeySpec(pattern=r"[a-z]+"), "B_KEY": KeySpec(required=False, default="x")}

    def test_valid_file_with_defaults(self) -> None:
        path = write_env(self.tmp / "c.env", {"A_KEY": "abc"})
        self.assertEqual(parse_env_file(path, self.SCHEMA), {"A_KEY": "abc", "B_KEY": "x"})

    def test_rejections(self) -> None:
        cases = {
            "unknown": "A_KEY=abc\nNEXUS_FOO=1\n",
            "duplicate": "A_KEY=abc\nA_KEY=def\n",
            "missing": "B_KEY=y\n",
            "expansion": "A_KEY=$HOME\n",
            "pattern": "A_KEY=ABC\n",
            "syntax": "A_KEY abc\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                path = self.tmp / f"{name}.env"
                path.write_text(text)
                with self.assertRaises(EternalError):
                    parse_env_file(path, self.SCHEMA)

    def test_missing_file(self) -> None:
        with self.assertRaises(EternalError):
            parse_env_file(Path(self.tmp / "absent.env"), self.SCHEMA)


if __name__ == "__main__":
    unittest.main()
