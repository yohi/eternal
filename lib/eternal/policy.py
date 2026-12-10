"""Cost policy loading and deployment admission (SPEC §3.2, §6.3).

The canonical policy is ``policies/cost-policy.yaml``. It is a declaration, not
a billing control; this module only refuses operator actions whose recorded
evidence does not satisfy it. Any parse problem, unknown billing value or
missing approval denies the action.
"""

from __future__ import annotations

import re
import socket
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .common import REPO_ROOT, AdmissionError, EternalError, load_json

POLICY_PATH = REPO_ROOT / "policies" / "cost-policy.yaml"

# Invariants Eternal enforces regardless of the policy file content. If the
# file ever disagrees, admission is refused rather than silently relaxed.
REQUIRED_POLICY = {
    "version": 1,
    "currency": "USD",
    "fixed_subscription_requires_owner_approval": True,
    "variable_billing_allowed": False,
    "automatic_paid_upgrade": False,
    "automatic_paid_fallback": False,
    "unknown_billing_behavior": "deny",
    "quota_exhaustion": "fail_closed",
}

# Billing classifications accepted in admission evidence.
#   no_charge          - no charge of any kind for this dependency
#   existing_fixed     - already-paid operator asset (hardware, power); adds 0 USD
#   fixed_subscription - new fixed monthly charge; counts against the budget
ACCEPTED_BILLING = frozenset({"no_charge", "existing_fixed", "fixed_subscription"})

# Actions that change live state. Each must be explicitly listed by the Owner.
MUTATING_ACTIONS = frozenset({"build", "install", "start", "restart", "upgrade", "rollback", "restore", "credentials", "ingress"})

_SCALAR_INT = re.compile(r"^-?\d+$")
_SCALAR_FLOAT = re.compile(r"^-?\d+\.\d+$")
_LINE = re.compile(r"^(?P<indent> *)(?P<key>[A-Za-z0-9_]+):(?:\s+(?P<value>.*))?$")


def parse_policy_yaml(text: str) -> dict[str, Any]:
    """Parse the restricted YAML subset used by the cost policy.

    Supported: comments, ``key: scalar`` and nested mappings with two-space
    indentation. Lists, anchors, flow style and multi-line scalars are refused.
    """
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        match = _LINE.match(stripped)
        if not match:
            raise EternalError(f"cost policy line {lineno}: unsupported syntax")
        indent = len(match.group("indent"))
        if indent % 2:
            raise EternalError(f"cost policy line {lineno}: indentation must be two spaces")
        while stack and indent <= stack[-1][0]:
            stack.pop()
        if not stack:
            raise EternalError(f"cost policy line {lineno}: bad indentation")
        parent = stack[-1][1]
        key = match.group("key")
        if key in parent:
            raise EternalError(f"cost policy line {lineno}: duplicate key {key}")
        value = match.group("value")
        if value is None or value == "":
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
            continue
        if value[0] in "[{&*|>!\"'":
            raise EternalError(f"cost policy line {lineno}: unsupported value syntax")
        parent[key] = _scalar(value)
    return root


def _scalar(value: str) -> Any:
    if value == "true":
        return True
    if value == "false":
        return False
    if _SCALAR_INT.match(value):
        return int(value)
    if _SCALAR_FLOAT.match(value):
        return float(value)
    return value


def load_policy(path: Path = POLICY_PATH) -> dict[str, Any]:
    try:
        policy = parse_policy_yaml(path.read_text(encoding="utf-8"))
    except OSError:
        raise AdmissionError("cost policy is unreadable; admission denied") from None
    except EternalError as exc:
        raise AdmissionError(f"cost policy cannot be parsed; admission denied ({exc})") from None
    for key, expected in REQUIRED_POLICY.items():
        if policy.get(key) != expected:
            raise AdmissionError(f"cost policy {key} does not match the enforced invariant; admission denied")
    budget = policy.get("fixed_monthly_budget_usd")
    if not isinstance(budget, (int, float)) or isinstance(budget, bool) or budget < 0:
        raise AdmissionError("cost policy fixed_monthly_budget_usd is invalid; admission denied")
    if not isinstance(policy.get("provider_candidates"), dict):
        raise AdmissionError("cost policy provider_candidates is missing; admission denied")
    return policy


def provider_status(policy: Mapping[str, Any], provider_key: str) -> str | None:
    """Return the policy status for ``group.item`` (e.g. ``cloudflare.tunnel``)."""
    group, _, item = provider_key.partition(".")
    candidates = policy["provider_candidates"]
    entry = candidates.get(group)
    if not isinstance(entry, dict) or not item:
        return None
    status = entry.get(item)
    return status if isinstance(status, str) else None


@dataclass(frozen=True)
class AdmissionContext:
    service: str
    environment: str
    host_id: str
    action: str
    image_id: str | None = None  # ChronosGraph container image
    release: str | None = None  # Nexus release (full source commit)
    workspace_commit: str | None = None  # Nexus approved workspace commit
    forbidden_providers: frozenset[str] = frozenset()


def evaluate_admission(
    admission: Any,
    ctx: AdmissionContext,
    policy: Mapping[str, Any],
    *,
    hostname: str | None = None,
) -> list[str]:
    """Return the list of admission failures (empty means admitted)."""
    failures: list[str] = []
    if not isinstance(admission, dict) or admission.get("schemaVersion") != 1:
        return ["admission record is missing or has an unsupported schemaVersion"]
    if admission.get("service") != ctx.service:
        failures.append("admission service does not match")
    if admission.get("environment") != ctx.environment:
        failures.append("admission environment does not match")
    actual_host = hostname if hostname is not None else socket.gethostname()
    if admission.get("host") != ctx.host_id or ctx.host_id != actual_host:
        failures.append("admission host does not match the configured and actual host")

    decision = admission.get("ownerDecision")
    if not isinstance(decision, dict) or decision.get("approved") is not True:
        failures.append("Owner decision is not approved")
        decision = {}
    for key in ("approvedBy", "approvedAt"):
        if not isinstance(decision.get(key), str) or not decision.get(key):
            failures.append(f"Owner decision {key} is missing")
    actions = decision.get("actions")
    if not isinstance(actions, list) or ctx.action not in actions:
        failures.append(f"action '{ctx.action}' is not approved by the Owner")
    elif not set(actions) <= MUTATING_ACTIONS:
        failures.append("Owner decision lists unknown actions")

    if admission.get("dataScope") != "synthetic":
        failures.append("data scope is not 'synthetic'; real-data admission requires a separate decision")

    artifact = admission.get("artifact") if isinstance(admission.get("artifact"), dict) else {}
    if ctx.image_id is not None and ctx.image_id not in _str_list(artifact.get("approvedImageIds")):
        failures.append("image is not an approved artifact")
    if ctx.release is not None and ctx.release not in _str_list(artifact.get("approvedReleases")):
        failures.append("release is not an approved artifact")
    if ctx.workspace_commit is not None and ctx.workspace_commit not in _str_list(artifact.get("approvedWorkspaceCommits")):
        failures.append("workspace commit is not Owner-approved")

    if ctx.action == "build":
        build = admission.get("build") if isinstance(admission.get("build"), dict) else {}
        if build.get("egressApproved") is not True:
            failures.append("build-time download destinations are not approved")

    exposure = admission.get("exposure") if isinstance(admission.get("exposure"), dict) else {}
    if exposure.get("funnel") is not False or exposure.get("public") is not False:
        failures.append("exposure must record funnel=false and public=false")
    if ctx.action == "ingress" and exposure.get("approved") is not True:
        failures.append("private ingress exposure is not approved")

    failures.extend(_evaluate_dependencies(admission.get("dependencies"), policy, ctx.forbidden_providers))
    return failures


def _str_list(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _evaluate_dependencies(dependencies: Any, policy: Mapping[str, Any], forbidden: Iterable[str]) -> list[str]:
    if not isinstance(dependencies, list) or not dependencies:
        return ["no dependency billing evidence is recorded"]
    failures: list[str] = []
    total = 0.0
    forbidden_set = frozenset(forbidden)
    for index, dep in enumerate(dependencies):
        label = f"dependency #{index}"
        if not isinstance(dep, dict):
            failures.append(f"{label} is malformed")
            continue
        name = dep.get("name")
        if isinstance(name, str) and name:
            label = f"dependency '{name}'"
        billing = dep.get("billing")
        if billing not in ACCEPTED_BILLING:
            failures.append(f"{label} billing is '{billing}'; unknown or variable billing is denied")
            continue
        if not isinstance(dep.get("evidence"), str) or not dep["evidence"].strip():
            failures.append(f"{label} has no billing evidence")
        if dep.get("variableCharges") is not False:
            failures.append(f"{label} must record variableCharges=false")
        provider = dep.get("provider")
        if provider is not None:
            if not isinstance(provider, str):
                failures.append(f"{label} provider is malformed")
            elif provider in forbidden_set:
                failures.append(f"{label} provider {provider} is forbidden for this service")
            else:
                status = provider_status(policy, provider)
                if status is None or status == "denied":
                    failures.append(f"{label} provider {provider} is not permitted by the cost policy")
                elif status == "approval_required" and dep.get("ownerApproved") is not True:
                    failures.append(f"{label} provider {provider} requires Owner approval")
        monthly = dep.get("monthlyUsd")
        if not isinstance(monthly, (int, float)) or isinstance(monthly, bool) or monthly < 0:
            failures.append(f"{label} monthlyUsd is missing or invalid")
            continue
        if billing in ("no_charge", "existing_fixed") and monthly != 0:
            failures.append(f"{label} classified as {billing} must add 0 USD")
        if billing == "fixed_subscription":
            if dep.get("ownerApproved") is not True:
                failures.append(f"{label} fixed subscription is not Owner-approved")
            total += float(monthly)
    budget = float(policy["fixed_monthly_budget_usd"])
    if total > budget:
        failures.append(f"fixed subscriptions total {total:.2f} USD exceeds the {budget:.2f} USD budget")
    return failures


def require_admission(
    admission_path: Path,
    ctx: AdmissionContext,
    *,
    policy_path: Path = POLICY_PATH,
    hostname: str | None = None,
) -> None:
    policy = load_policy(policy_path)
    try:
        admission = load_json(admission_path, "admission record")
    except EternalError as exc:
        raise AdmissionError(f"{exc}; admission denied") from None
    failures = evaluate_admission(admission, ctx, policy, hostname=hostname)
    if failures:
        raise AdmissionError("admission denied: " + "; ".join(failures))
