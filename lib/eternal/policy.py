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
from decimal import Decimal, InvalidOperation, localcontext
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
MUTATING_ACTIONS = frozenset(
    {"build", "install", "prepare", "update_commit", "start", "restart", "upgrade", "rollback", "restore", "credentials", "ingress"}
)

DEPENDENCY_IDS = frozenset(
    {
        "host_compute",
        "private_ingress",
        "ollama_local",
        "chronos_build_downloads",
        "nexus_build_downloads",
        "nexus_repository",
    }
)

_SCALAR_INT = re.compile(r"^-?\d+$")
_SCALAR_FLOAT = re.compile(r"^-?\d+\.\d+$")
_LINE = re.compile(r"^(?P<indent> *)(?P<key>[A-Za-z0-9_]+):(?:\s+(?P<value>.*))?$")


def parse_policy_yaml(text: str) -> dict[str, Any]:
    """Parse the restricted YAML subset used by the cost policy.

    Supported: comments, ``key: scalar`` and nested mappings with two-space
    indentation. Lists, anchors, flow style and multi-line scalars are refused.
    """
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-2, root)]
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
        if indent != stack[-1][0] + 2:
            raise EternalError(f"cost policy line {lineno}: indentation must be two spaces below its parent")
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
        return Decimal(value)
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
    budget = _finite_nonnegative(policy.get("fixed_monthly_budget_usd"))
    if budget is None:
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
    network_required: bool = False
    network_repository: str | None = None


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
    elif any(not isinstance(action, str) for action in actions):
        failures.append("Owner decision actions must contain only strings")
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

    if ctx.network_required:
        network = admission.get("network") if isinstance(admission.get("network"), dict) else {}
        repositories = network.get("approvedRepositories")
        if network.get("egressApproved") is not True:
            failures.append("external Git communication is not Owner-approved")
        if (
            not isinstance(repositories, list)
            or any(not isinstance(repository, str) or not repository for repository in repositories)
            or len(repositories) != len(set(repositories))
        ):
            failures.append("approved Git repositories are missing, malformed, or duplicated")
        elif ctx.network_repository is None or ctx.network_repository not in repositories:
            failures.append("Git repository does not match the approved network destination")
    required = _required_dependency_ids(ctx)
    dependencies = admission.get("dependencies")
    failures.extend(_evaluate_dependencies(dependencies, policy, ctx.forbidden_providers, required))
    if ctx.network_required:
        repository_dependency = next(
            (
                dep for dep in (dependencies if isinstance(dependencies, list) else [])
                if isinstance(dep, dict) and dep.get("id") == "nexus_repository"
            ),
            None,
        )
        if not isinstance(repository_dependency, dict) or repository_dependency.get("repository") != ctx.network_repository:
            failures.append("Nexus repository cost evidence does not match the approved network destination")
    return failures


def _str_list(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _required_dependency_ids(ctx: AdmissionContext) -> frozenset[str]:
    required = {"host_compute"}
    if ctx.action == "ingress":
        required.add("private_ingress")
    if ctx.action == "build":
        build_dependency = {
            "chronos-graph": "chronos_build_downloads",
            "nexus": "nexus_build_downloads",
        }.get(ctx.service)
        if build_dependency is not None:
            required.add(build_dependency)
    if ctx.service == "nexus" and ctx.action in {"start", "restart", "upgrade", "rollback"}:
        required.add("ollama_local")
    if ctx.network_required:
        required.add("nexus_repository")
    return frozenset(required)


def _finite_nonnegative(value: Any) -> Decimal | None:
    if not isinstance(value, (int, float, Decimal)) or isinstance(value, bool):
        return None
    try:
        number = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None
    return number if number.is_finite() and number >= 0 else None


def _evaluate_dependencies(
    dependencies: Any,
    policy: Mapping[str, Any],
    forbidden: Iterable[str],
    required: Iterable[str],
) -> list[str]:
    if not isinstance(dependencies, list):
        return ["dependency billing evidence must be a list"]
    failures: list[str] = []
    provided: dict[str, dict[str, Any]] = {}
    required_set = frozenset(required)
    forbidden_set = frozenset(forbidden)
    for index, dep in enumerate(dependencies):
        label = f"dependency #{index}"
        if not isinstance(dep, dict):
            failures.append(f"{label} is malformed")
            continue
        dep_id = dep.get("id")
        if not isinstance(dep_id, str) or dep_id not in DEPENDENCY_IDS:
            failures.append(f"{label} has a missing or unknown stable dependency id")
            continue
        if dep_id in provided:
            failures.append(f"duplicate dependency id '{dep_id}'")
            continue
        provided[dep_id] = dep

    for dep_id in sorted(required_set - provided.keys()):
        failures.append(f"required dependency '{dep_id}' is missing")

    fixed_monthly_costs: list[Decimal] = []
    for dep_id in sorted(required_set & provided.keys()):
        dep = provided[dep_id]
        label = f"dependency '{dep_id}'"
        billing = dep.get("billing")
        if not isinstance(billing, str) or billing not in ACCEPTED_BILLING:
            failures.append(f"{label} billing is '{billing}'; unknown or variable billing is denied")
            continue
        evidence = dep.get("evidence")
        if (
            not isinstance(evidence, str)
            or not evidence.strip()
            or evidence.strip().casefold() in {"unknown", "tbd", "todo", "n/a", "none"}
        ):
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
        monthly = _finite_nonnegative(dep.get("monthlyUsd"))
        if monthly is None:
            failures.append(f"{label} monthlyUsd is missing or invalid")
            continue
        if billing in ("no_charge", "existing_fixed") and monthly != 0:
            failures.append(f"{label} classified as {billing} must add 0 USD")
        if billing == "fixed_subscription":
            if dep.get("ownerApproved") is not True:
                failures.append(f"{label} fixed subscription is not Owner-approved")
            fixed_monthly_costs.append(monthly)
    total = Decimal("0")
    if fixed_monthly_costs:
        nonzero_costs = [amount for amount in fixed_monthly_costs if amount]
        min_exponent = min(amount.as_tuple().exponent for amount in fixed_monthly_costs)
        max_adjusted = max((amount.adjusted() for amount in nonzero_costs), default=0)
        precision = max(28, max_adjusted - min_exponent + len(str(len(fixed_monthly_costs))) + 1)
        with localcontext() as context:
            context.prec = precision
            total = sum(fixed_monthly_costs, Decimal("0"))
    budget = _finite_nonnegative(policy.get("fixed_monthly_budget_usd"))
    if budget is None:
        failures.append("fixed monthly budget is invalid")
    elif total.is_finite() and total > budget:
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
