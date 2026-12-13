"""Fail-closed planning and fixture lifecycle for Remote MCP ingress.

Live Host and Cloudflare mutations are intentionally not implemented yet. The
fixture backend exists to exercise plan identity, ownership, adoption and
idempotency without implying live admission or provisioning.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import tempfile
from pathlib import Path
from typing import Any

from .common import AdmissionError, EternalError

MANIFEST_DIR = Path(__file__).resolve().parents[2] / "deployments" / "ingress"
SERVICE_ID = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
TOKEN_HASH = re.compile(r"^[0-9a-f]{64}$")
TOKEN_VALUE = re.compile(r"^(?:cgr|nxr)_[A-Za-z0-9_-]{16,}$")

TOP_LEVEL = {
    "schemaVersion", "service", "upstream", "origin", "forwarding",
    "authentication", "tls", "cloudflare", "exposure", "cost",
}


class IngressError(EternalError):
    """Invalid manifest, unsafe lifecycle transition, or unsupported operation."""


def _object(value: Any, name: str, keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise IngressError(f"{name} must be an object with exactly: {', '.join(sorted(keys))}")
    return value


def _port(value: Any, name: str) -> None:
    if type(value) is not int or not 1 <= value <= 65535:
        raise IngressError(f"{name} must be an integer TCP port")


def load_manifest(service_id: str, manifest_path: Path | None = None) -> dict[str, Any]:
    if not SERVICE_ID.fullmatch(service_id):
        raise IngressError("invalid service ID")
    path = manifest_path or MANIFEST_DIR / f"{service_id}.json"
    try:
        raw = path.read_text(encoding="utf-8")
        doc = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        raise IngressError("manifest is unavailable or invalid JSON") from None
    validate_manifest(doc, service_id)
    return doc


def validate_manifest(doc: Any, expected_service: str | None = None) -> None:
    _object(doc, "manifest", TOP_LEVEL)
    if doc["schemaVersion"] != 1:
        raise IngressError("unsupported manifest schemaVersion")
    _validate_service(doc["service"], expected_service)
    _validate_upstream(doc["upstream"])
    _validate_origin(doc["origin"])
    _validate_forwarding(doc["forwarding"])
    _validate_authentication(doc["authentication"], doc["upstream"]["product"])
    _validate_tls(doc["tls"])
    _validate_cloudflare(doc["cloudflare"])
    _validate_exposure_and_cost(doc["exposure"], doc["cost"])


def _validate_service(value: Any, expected_service: str | None) -> None:
    service = _object(value, "service", {"id", "environment", "host"})
    if not isinstance(service["id"], str) or not SERVICE_ID.fullmatch(service["id"]) or service["id"] != expected_service:
        raise IngressError("service ID does not match the requested service")
    if not isinstance(service["environment"], str) or not SERVICE_ID.fullmatch(service["environment"]):
        raise IngressError("invalid service environment")
    if not isinstance(service["host"], str) or not service["host"].strip():
        raise IngressError("service host identity is required")


def _validate_upstream(value: Any) -> None:
    upstream = _object(
        value, "upstream",
        {"product", "version", "artifact", "host", "port", "path", "contract", "hostHeader", "externalHost"},
    )
    if upstream["product"] not in {"chronos-graph", "nexus"}:
        raise IngressError("unsupported upstream product")
    if not all(isinstance(upstream[k], str) and upstream[k] for k in ("version", "artifact", "host", "path", "contract")):
        raise IngressError("upstream version, artifact, endpoint and contract are required")
    if upstream["host"] not in {"127.0.0.1", "::1", "localhost"}:
        raise IngressError("upstream must remain loopback-only")
    _port(upstream["port"], "upstream.port")
    if not upstream["path"].startswith("/") or "?" in upstream["path"] or "#" in upstream["path"]:
        raise IngressError("upstream.path must be an absolute path without query or fragment")
    if not isinstance(upstream["hostHeader"], str) or not upstream["hostHeader"]:
        raise IngressError("upstream Host header contract is required")
    if upstream["product"] == "nexus":
        _validate_nexus_upstream(upstream)
    else:
        _validate_chronos_upstream(upstream)


def _validate_nexus_upstream(upstream: dict[str, Any]) -> None:
    if upstream["contract"] != "cloudflare-tunnel-excluded":
        raise IngressError("Nexus v3.0.0 contract excludes Cloudflare Tunnel")
    if not re.fullmatch(r"/w/[a-z0-9][a-z0-9-]{0,62}/mcp", upstream["path"]):
        raise IngressError("Nexus endpoint must use /w/<workspace>/mcp")
    if not isinstance(upstream["externalHost"], str) or not HOSTNAME.fullmatch(upstream["externalHost"]):
        raise IngressError("Nexus externalHost must be an explicit DNS hostname")


def _validate_chronos_upstream(upstream: dict[str, Any]) -> None:
    if upstream["product"] == "chronos-graph" and upstream["externalHost"] is not None:
        raise IngressError("ChronosGraph does not define the Nexus externalHost contract")
    if upstream["product"] == "chronos-graph" and upstream["path"] != "/mcp":
        raise IngressError("ChronosGraph remote endpoint must use /mcp")

def _validate_origin(value: Any) -> None:
    origin = _object(value, "origin", {"hostname", "address", "port"})
    if not isinstance(origin["hostname"], str) or not HOSTNAME.fullmatch(origin["hostname"]):
        raise IngressError("origin.hostname must be a DNS hostname")
    try:
        address = ipaddress.ip_address(origin["address"])
    except (ValueError, TypeError):
        raise IngressError("origin.address must be a dedicated IPv4 address") from None
    if address.version != 4 or address.is_loopback or address.is_unspecified or address.is_multicast:
        raise IngressError("origin.address must be a dedicated non-loopback IPv4 address")
    _port(origin["port"], "origin.port")

def _validate_forwarding(value: Any) -> None:
    forwarding = _object(value, "forwarding", {"user", "localPort", "sourceAddress", "targetHostKeyRef"})
    if not isinstance(forwarding["user"], str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", forwarding["user"]):
        raise IngressError("invalid forwarding user")
    _port(forwarding["localPort"], "forwarding.localPort")
    try:
        ipaddress.ip_address(forwarding["sourceAddress"])
    except (ValueError, TypeError):
        raise IngressError("forwarding.sourceAddress must be an IP address") from None
    if not isinstance(forwarding["targetHostKeyRef"], str) or not forwarding["targetHostKeyRef"].startswith("hostkey://"):
        raise IngressError("forwarding requires a host-key reference")

def _validate_authentication(value: Any, product: str) -> None:
    auth = _object(value, "authentication", {"adapter", "credentialRef", "project", "tools"})
    if auth["adapter"] != product or not isinstance(auth["credentialRef"], str) or not auth["credentialRef"].startswith("secret://"):
        raise IngressError("authentication adapter or credential reference is invalid")
    if not isinstance(auth["project"], str) or not auth["project"] or not isinstance(auth["tools"], list) or not auth["tools"]:
        raise IngressError("authentication project and restricted tool list are required")
    if not all(isinstance(x, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", x) for x in auth["tools"]):
        raise IngressError("invalid tool allowlist")

def _validate_tls(value: Any) -> None:
    tls = _object(value, "tls", {"mode", "emailRef", "dnsTokenRef", "renewalImage"})
    if tls["mode"] != "dns-01" or not all(isinstance(tls[x], str) and tls[x].startswith("secret://") for x in ("emailRef", "dnsTokenRef")):
        raise IngressError("TLS requires DNS-01 and secret references")
    if not isinstance(tls["renewalImage"], str) or not tls["renewalImage"]:
        raise IngressError("TLS renewal image candidate is required")

def _validate_cloudflare(value: Any) -> None:
    cf = _object(value, "cloudflare", {"accountId", "tunnelId", "portalId", "serverId", "routeId", "policyId"})
    for key in ("accountId", "tunnelId", "portalId", "serverId"):
        if not isinstance(cf[key], str) or not cf[key]:
            raise IngressError(f"cloudflare.{key} identity is required")
    for key in ("routeId", "policyId"):
        if cf[key] is not None and (not isinstance(cf[key], str) or not cf[key]):
            raise IngressError(f"cloudflare.{key} must be null or a resource identity")

def _validate_exposure_and_cost(exposure_value: Any, cost_value: Any) -> None:
    exposure = _object(exposure_value, "exposure", {"privateOnly", "publicFallback", "dnsOverride", "policyEvidenceRef"})
    if exposure["privateOnly"] is not True or exposure["publicFallback"] is not False or exposure["dnsOverride"] is not False:
        raise IngressError("only private ingress without public fallback or DNS override is allowed")
    if not isinstance(exposure["policyEvidenceRef"], str) or not exposure["policyEvidenceRef"].startswith("evidence://"):
        raise IngressError("Gateway policy effectiveness evidence reference is required")
    cost = _object(cost_value, "cost", {"policy", "ownerApprovalRef", "billingEvidenceRef"})
    if cost["policy"] != "policies/cost-policy.yaml":
        raise IngressError("cost policy source cannot be changed")
    if cost["ownerApprovalRef"] is not None and not str(cost["ownerApprovalRef"]).startswith("approval://"):
        raise IngressError("cost owner approval must be an approval reference")
    if cost["billingEvidenceRef"] is not None and not str(cost["billingEvidenceRef"]).startswith("evidence://"):
        raise IngressError("billing evidence must be an evidence reference")


def canonical_digest(data: dict[str, Any]) -> str:
    payload = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(payload).hexdigest()


def _require_fixture_path(path: Path) -> None:
    if path.is_symlink():
        raise IngressError("fixture paths must not be symlinks")
    try:
        path.resolve().relative_to(Path(tempfile.gettempdir()).resolve())
    except ValueError:
        raise IngressError("fixture state and discovery files must be under the system temporary directory") from None


def plan(doc: dict[str, Any], state_path: Path | None = None) -> dict[str, Any]:
    desired = {
        "service": doc["service"],
        "upstream": doc["upstream"],
        "origin": doc["origin"],
        "forwarding": doc["forwarding"],
        "cloudflare": doc["cloudflare"],
    }
    state = _read_state(state_path) if state_path else None
    same = state is not None and state.get("desired") == desired
    conflict = state is not None and state.get("serviceId") != doc["service"]["id"]
    blockers = _plan_blockers(doc, state, conflict)
    if same:
        change = "NOOP"
    elif state is None:
        change = "CREATE_OR_UPDATE"
    else:
        change = "DRIFT"
    body = {
        "schemaVersion": 1,
        "serviceId": doc["service"]["id"],
        "desired": desired,
        "current": state.get("desired") if state else None,
        "change": change,
        "resourceConflict": conflict if state is not None else "UNKNOWN",
        "requiredPermissions": ["Cloudflare Zero Trust route/policy read", "Host ingress read"],
        "cost": "BLOCKED_UNKNOWN",
        "ownerApprovalRequired": True,
        "sideEffects": [],
        "rollback": "not available for live resources; fixture state is reversible",
        "blockers": blockers,
        "mode": "read-only",
    }
    body["planId"] = canonical_digest(body)
    return body


def _plan_blockers(doc: dict[str, Any], state: dict[str, Any] | None, conflict: bool) -> list[str]:
    blockers = [
        "cost entitlement and billing evidence are not verified at runtime",
        "Gateway/Access policy effectiveness for the initial resolved IP is not verified",
        "live Host and Cloudflare adapters are not implemented",
        "cross-service IP, port and Cloudflare resource conflicts are not discovered",
    ]
    blockers.extend(_upstream_blockers(doc))
    blockers.extend(_state_blockers(state, conflict))
    if not re.search(r"@sha256:[0-9a-f]{64}$", doc["tls"]["renewalImage"]):
        blockers.append("Certbot DNS-01 image digest is unresolved")
    if any(str(value).startswith("fixture-") for value in doc["cloudflare"].values() if value is not None):
        blockers.append("Cloudflare resource identities are fixture placeholders, not discovered live identities")
    return blockers


def _upstream_blockers(doc: dict[str, Any]) -> list[str]:
    if doc["upstream"]["product"] != "nexus":
        return []
    blockers = ["Nexus contract v3.0.0 explicitly excludes Cloudflare Tunnel"]
    if "owner-required.invalid" in (doc["upstream"]["externalHost"], doc["upstream"]["hostHeader"]):
        blockers.append("Nexus externalHost requires an Owner-approved value")
    return blockers


def _state_blockers(state: dict[str, Any] | None, conflict: bool) -> list[str]:
    blockers = []
    if state is not None and state.get("backend") != "fixture-only":
        blockers.append("state backend is not recognized by the fixture lifecycle")
    if conflict:
        blockers.append("state is owned by a different service")
    return blockers


def _read_state(path: Path) -> dict[str, Any] | None:
    if path.is_symlink():
        raise IngressError("state file must not be a symlink")
    try:
        if path.exists() and not path.is_file():
            raise IngressError("state path must be a regular file")
        if path.exists() and path.stat().st_mode & 0o077:
            raise IngressError("state file permissions must be 0600 or stricter")
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError):
        raise IngressError("state file is unreadable or invalid JSON") from None
    if not isinstance(value, dict) or value.get("schemaVersion") != 1:
        raise IngressError("state file schema is invalid")
    return value


def apply_fixture(doc: dict[str, Any], state_path: Path, approved_plan_id: str) -> bool:
    _require_fixture_path(state_path)
    current_plan = plan(doc, state_path)
    if current_plan["planId"] != approved_plan_id:
        raise AdmissionError("approved plan identity does not match current desired state")
    state = _read_state(state_path)
    if state and state.get("backend") != "fixture-only":
        raise IngressError("live or unknown state backend cannot be modified by fixture apply")
    if state and state.get("serviceId") != doc["service"]["id"]:
        raise IngressError("state is owned by a different service")
    desired = current_plan["desired"]
    if state and state.get("desired") == desired:
        return False
    if state and state.get("desired") != desired:
        raise IngressError("state drift requires explicit review; automatic apply refused")
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps({
        "schemaVersion": 1,
        "backend": "fixture-only",
        "serviceId": doc["service"]["id"],
        "desired": desired,
        "managedResourceIds": doc["cloudflare"],
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    state_path.chmod(0o600)
    return True


def adopt_fixture(doc: dict[str, Any], discovery_path: Path, state_path: Path, approval: str) -> bool:
    _require_fixture_path(discovery_path)
    _require_fixture_path(state_path)
    if not approval or approval != canonical_digest(doc["cloudflare"]):
        raise AdmissionError("adopt approval does not match discovered resource identities")
    if state_path.exists():
        raise IngressError("state already exists; adopt never overwrites managed state")
    try:
        discovery = json.loads(discovery_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise IngressError("discovery fixture is unavailable or invalid") from None
    if discovery != doc["cloudflare"]:
        raise IngressError("discovered resource identity differs from manifest")
    desired = plan(doc)["desired"]
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps({
        "schemaVersion": 1,
        "backend": "fixture-only",
        "serviceId": doc["service"]["id"],
        "desired": desired,
        "managedResourceIds": discovery,
        "adopted": True,
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    state_path.chmod(0o600)
    return True


def credential_hash(output: str, product: str) -> str:
    """Validate the upstream two-line token/hash contract without returning token material."""
    if product == "chronos-graph":
        expected_prefix = "cgr_"
    elif product == "nexus":
        expected_prefix = "nxr_"
    else:
        expected_prefix = None
    if expected_prefix is None:
        raise IngressError("unknown credential product")
    lines = output.splitlines()
    if len(lines) != 2 or not lines[0].startswith("token: ") or not lines[1].startswith("sha256: "):
        raise IngressError("credential generator output does not match the two-line contract")
    token = lines[0][7:]
    digest = lines[1][8:]
    if not TOKEN_VALUE.fullmatch(token) or not token.startswith(expected_prefix) or not TOKEN_HASH.fullmatch(digest):
        raise IngressError("credential generator output failed format validation")
    if hashlib.sha256(token.encode()).hexdigest() != digest:
        raise IngressError("credential generator hash did not match")
    return digest


def refuse_live(operation: str, product: str) -> None:
    if product == "nexus":
        reason = "Nexus upstream contract excludes Cloudflare Tunnel"
    else:
        reason = "live Host/Cloudflare mutation adapter and admission evidence are unavailable"
    raise IngressError(f"BLOCKED {operation}: {reason}")
