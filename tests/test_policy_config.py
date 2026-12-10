"""Cost policy, admission and host configuration parsing: fail-closed behaviour."""

from __future__ import annotations

import copy
from decimal import Decimal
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
        with self.assertRaises(EternalError):
            parse_policy_yaml("version: 1\n  currency: USD\n")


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
        doc["dependencies"][0]["billing"] = "unknown"
        self.assertTrue(any("unknown or variable billing is denied" in f for f in self.failures(doc)))

    def test_variable_billing_is_denied(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"][0]["billing"] = "usage_based"
        self.assertTrue(self.failures(doc))
        doc["dependencies"][0]["billing"] = "no_charge"
        doc["dependencies"][0]["variableCharges"] = True
        self.assertTrue(any("variableCharges=false" in f for f in self.failures(doc)))

    def test_fixed_subscription_requires_approval_and_budget(self) -> None:
        doc = copy.deepcopy(self.doc)
        dependency = next(dep for dep in doc["dependencies"] if dep.get("id") == "host_compute")
        dependency.update({"billing": "fixed_subscription", "monthlyUsd": 4, "evidence": "fixture: VPS quote"})
        self.assertTrue(any("not Owner-approved" in f for f in self.failures(doc)))
        dependency["ownerApproved"] = True
        self.assertEqual(self.failures(doc), [])
        dependency["monthlyUsd"] = 5.01
        self.assertTrue(any("exceeds" in f for f in self.failures(doc)))

    def test_decimal_sum_equal_to_budget_is_admitted(self) -> None:
        doc = copy.deepcopy(self.doc)
        for dep_id, amount in (("host_compute", 0.10), ("chronos_build_downloads", 0.20)):
            dependency = next(dep for dep in doc["dependencies"] if dep.get("id") == dep_id)
            dependency.update(
                {
                    "billing": "fixed_subscription",
                    "monthlyUsd": amount,
                    "ownerApproved": True,
                    "evidence": "fixture: approved fixed price",
                }
            )
        admission_path = write_json(self.tmp / "admission.json", doc)
        policy_path = self.tmp / "policy.yaml"
        policy_path.write_text(POLICY_PATH.read_text().replace("fixed_monthly_budget_usd: 5", "fixed_monthly_budget_usd: 0.30"))
        build_ctx = AdmissionContext(
            service="chronos-graph",
            environment="pilot-synthetic",
            host_id=HOSTNAME,
            action="build",
        )
        require_admission(admission_path, build_ctx, policy_path=policy_path, hostname=HOSTNAME)

    def test_decimal_sum_beyond_context_precision_is_over_budget(self) -> None:
        doc = copy.deepcopy(self.doc)
        for dep_id, amount in (
            ("host_compute", Decimal("0.1")),
            ("chronos_build_downloads", Decimal("0.20000000000000000000000000001")),
        ):
            dependency = next(dep for dep in doc["dependencies"] if dep.get("id") == dep_id)
            dependency.update(
                {
                    "billing": "fixed_subscription",
                    "monthlyUsd": amount,
                    "ownerApproved": True,
                    "evidence": "fixture: approved fixed price",
                }
            )
        build_ctx = AdmissionContext(
            service="chronos-graph",
            environment="pilot-synthetic",
            host_id=HOSTNAME,
            action="build",
        )
        policy = copy.deepcopy(self.policy)
        policy["fixed_monthly_budget_usd"] = Decimal("0.30")
        failures = evaluate_admission(doc, build_ctx, policy, hostname=HOSTNAME)
        self.assertTrue(any("exceeds" in failure for failure in failures))

    def test_unhashable_owner_action_is_rejected_without_exception(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["ownerDecision"]["actions"] = ["start", {}]
        failures = self.failures(doc)
        self.assertTrue(any("actions" in failure for failure in failures))

    def test_unhashable_billing_type_is_rejected_without_exception(self) -> None:
        for billing in ([], {}):
            with self.subTest(billing=billing):
                doc = copy.deepcopy(self.doc)
                doc["dependencies"][0]["billing"] = billing
                self.assertTrue(any("billing" in failure for failure in self.failures(doc)))

    def test_nan_and_infinite_monthly_amounts_are_rejected(self) -> None:
        for amount in (float("nan"), float("inf"), float("-inf"), True):
            with self.subTest(amount=amount):
                doc = copy.deepcopy(self.doc)
                dependency = next(dep for dep in doc["dependencies"] if dep.get("id") == "host_compute")
                dependency.update({
                    "billing": "fixed_subscription",
                    "monthlyUsd": amount,
                    "ownerApproved": True,
                    "evidence": "fixture: subscription quote",
                })
                self.assertTrue(self.failures(doc))

    def test_aggregate_over_budget_and_ambiguous_evidence_are_rejected(self) -> None:
        doc = copy.deepcopy(self.doc)
        for dep_id in ("host_compute", "chronos_build_downloads"):
            dependency = next(dep for dep in doc["dependencies"] if dep.get("id") == dep_id)
            dependency.update({
                "billing": "fixed_subscription",
                "monthlyUsd": 1e308,
                "ownerApproved": True,
                "evidence": "fixture: approved quote",
            })
        build_ctx = AdmissionContext(
            service="chronos-graph",
            environment="pilot-synthetic",
            host_id=HOSTNAME,
            action="build",
        )
        self.assertTrue(any("exceeds" in failure for failure in self.failures(doc, build_ctx)))

        doc = copy.deepcopy(self.doc)
        doc["dependencies"][0]["evidence"] = "TBD"
        self.assertTrue(any("billing evidence" in failure for failure in self.failures(doc)))

    def test_required_dependencies_are_stable_and_action_specific(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"][1]["billing"] = "unknown"
        self.assertEqual(self.failures(doc), [], "unused private ingress must not block a local start")

        doc["dependencies"] = [dep for dep in doc["dependencies"] if dep.get("id") != "host_compute"]
        self.assertTrue(any("host_compute" in failure for failure in self.failures(doc)))

        build_doc = copy.deepcopy(self.doc)
        build_doc["dependencies"] = [
            dep for dep in build_doc["dependencies"] if dep.get("id") != "chronos_build_downloads"
        ]
        build_ctx = AdmissionContext(
            service="chronos-graph",
            environment="pilot-synthetic",
            host_id=HOSTNAME,
            action="build",
        )
        self.assertTrue(any("chronos_build_downloads" in failure for failure in self.failures(build_doc, build_ctx)))

    def test_network_admission_binds_repository_identity(self) -> None:
        ctx = AdmissionContext(
            service="nexus",
            environment="pilot",
            host_id=HOSTNAME,
            action="prepare",
            network_required=True,
            network_repository="https://github.com/yohi/nexus.git",
        )
        doc = admission_doc("nexus", "pilot")
        self.assertEqual(evaluate_admission(doc, ctx, self.policy, hostname=HOSTNAME), [])
        doc["network"]["approvedRepositories"] = ["https://attacker.invalid/nexus.git"]
        self.assertTrue(any("approved network destination" in failure for failure in evaluate_admission(
            doc, ctx, self.policy, hostname=HOSTNAME
        )))
        doc = admission_doc("nexus", "pilot")
        repository = next(dep for dep in doc["dependencies"] if dep.get("id") == "nexus_repository")
        repository["repository"] = "https://attacker.invalid/nexus.git"
        self.assertTrue(any("cost evidence" in failure for failure in evaluate_admission(
            doc, ctx, self.policy, hostname=HOSTNAME
        )))

    def test_duplicate_dependency_ids_are_rejected(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"].append(copy.deepcopy(doc["dependencies"][0]))
        self.assertTrue(any("duplicate dependency id" in failure for failure in self.failures(doc)))

    def test_policy_denied_provider_is_refused(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"][0]["provider"] = "cloudflare.workers_paid"
        self.assertTrue(any("not permitted" in f for f in self.failures(doc)))
        doc["dependencies"][0]["provider"] = "compute.fixed_price_vps"
        self.assertTrue(any("requires Owner approval" in f for f in self.failures(doc)))

    def test_service_forbidden_provider(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["dependencies"][0]["provider"] = "cloudflare.tunnel"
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
