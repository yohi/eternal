"""eternalctl command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .common import EternalError
from .policy import AdmissionContext, evaluate_admission, load_policy

DEFAULT_CONFIG = {"chronos-graph": "/etc/eternal/chronos-graph.env", "nexus": "/etc/eternal/nexus.env"}


def _read_hash_from_stdin() -> str:
    if sys.stdin.isatty():
        sys.stderr.write("paste the SHA-256 hash (not the token), then Enter: ")
    value = sys.stdin.readline().strip()
    if not value:
        raise EternalError("no hash provided on stdin")
    return value


def _print_checks(checks) -> None:  # noqa: ANN001
    for item in checks.passed:
        print(f"PASS {item}")
    for item in checks.failures:
        print(f"FAIL {item}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eternalctl", description="Eternal deployment operations (fail-closed).")
    sub = parser.add_subparsers(dest="service", required=True)

    policy = sub.add_parser("policy-check", help="validate the canonical cost policy against enforced invariants")
    policy.set_defaults(func=cmd_policy_check)

    ingress = sub.add_parser("ingress", help="plan Remote MCP ingress (live mutations fail closed)")
    ingress_ops = ingress.add_subparsers(dest="ingress_command", required=True)
    doctor = ingress_ops.add_parser("doctor", help="report supported and blocked ingress capabilities")
    doctor.set_defaults(func=cmd_ingress)
    discover = ingress_ops.add_parser("discover", help="read sanitized Cloudflare inventory (never mutates)")
    for option in ("account-id", "tunnel-id", "portal-id", "server-id"):
        discover.add_argument(f"--{option}", required=True)
    discover.set_defaults(func=cmd_ingress)
    for name in ("plan", "apply", "verify", "status", "adopt", "renew", "disable", "rollback"):
        command = ingress_ops.add_parser(name)
        command.add_argument("--service", required=True, choices=("chronos-graph", "nexus"))
        command.add_argument("--manifest", type=Path, help="service manifest (default: deployments/ingress/<service>.json)")
        command.add_argument("--state", type=Path, help="host-local state path; never commit live state")
        if name == "apply":
            command.add_argument("--approved-plan", required=True, help="SHA-256 plan ID confirmed by the Owner")
            command.add_argument("--fixture", action="store_true", help="write only an isolated fixture state file")
        elif name == "adopt":
            command.add_argument("--fixture", action="store_true", help="adopt only an isolated fixture")
            command.add_argument("--discovery-file", type=Path, required=True)
            command.add_argument("--approve-identity", required=True, help="fixture identity approval digest")
        command.set_defaults(func=cmd_ingress)
    host = ingress_ops.add_parser("host", help="prepare local Host resources (no Origin activation)")
    host.add_argument(
        "host_operation",
        choices=("plan", "apply", "status", "challenge", "evidence", "binding-plan"),
    )
    host.add_argument("--service", required=True, choices=("chronos-graph", "nexus"))
    host.add_argument("--role", required=True, choices=("gateway", "target"))
    host.add_argument("--host-config", type=Path, required=True)
    host.add_argument("--approved-plan")
    host.add_argument("--challenge")
    host.add_argument("--owner-confirmed-evidence-digest")
    host.add_argument("--approved-binding-plan")
    host.set_defaults(func=cmd_ingress_host)

    credential = ingress_ops.add_parser("credential-check", help="validate credential generator stdout without displaying its token")
    credential.add_argument("--product", choices=("chronos-graph", "nexus"), required=True)
    credential.set_defaults(func=cmd_ingress)

    for service in ("chronos-graph", "nexus"):
        sp = sub.add_parser(service)
        sp.add_argument("--config", type=Path, default=Path(DEFAULT_CONFIG[service]), help="host-local configuration file")
        ops = sp.add_subparsers(dest="op", required=True)
        p = ops.add_parser("preflight", help="run fail-closed host checks without changing anything")
        if service == "chronos-graph":
            p.add_argument("--build", action="store_true", help="check build prerequisites instead of runtime")
        else:
            p.add_argument("--check-ollama", action="store_true", help="also verify the running local Ollama TLS proxy")
        admission = ops.add_parser("admission-check", help="evaluate admission for an action")
        admission.add_argument("--action", required=True)
        ops.add_parser("start")
        ops.add_parser("stop")
        ops.add_parser("restart")
        ops.add_parser("status")
        ops.add_parser("health")
        ops.add_parser("rollback")
        ing = ops.add_parser("ingress").add_subparsers(dest="ingress_op", required=True)
        ing.add_parser("plan", help="print the Tailscale Serve commands for Owner execution")
        ing.add_parser("check", help="read-only verification of the Serve mapping and Funnel state")
        if service == "chronos-graph":
            admission.add_argument("--image", help="image ID to check for start or upgrade admission")
            ops.choices["start"].add_argument("--image", help="admitted image ID (sha256:...)")
            ops.add_parser("build", help="build the pinned upstream artifact (downloads; needs build admission)")
            b = ops.add_parser("backup")
            b.add_argument("--label", default="manual")
            ops.add_parser("verify-backup").add_argument("file", type=Path)
            r = ops.add_parser("restore", help="prepare an isolated restore directory (never the live one)")
            r.add_argument("--backup", type=Path, required=True)
            r.add_argument("--target-dir", type=Path, required=True)
            rc = ops.add_parser("restore-check")
            rc.add_argument("--target-dir", type=Path, required=True)
            rc.add_argument("--image", help="admitted image ID to validate restored data against")
            ops.add_parser("upgrade").add_argument("--image", required=True)
            eg = ops.add_parser("egress-guard").add_subparsers(dest="guard_op", required=True)
            eg.add_parser("check")
            eg.add_parser("apply")
            cr = ops.add_parser("credentials").add_subparsers(dest="cred_op", required=True)
            cr.add_parser("validate")
            cr.add_parser("init").add_argument("--project", action="append", required=True)
            add = cr.add_parser("add", help="add a credential; the token SHA-256 is read from stdin")
            add.add_argument("--id", required=True)
            add.add_argument("--principal", required=True)
            add.add_argument("--project", required=True)
            add.add_argument("--tools", default="memory_save,memory_search")
            add.add_argument("--expires-at", required=True)
            cr.add_parser("revoke").add_argument("--id", required=True)
            cr.add_parser("remove").add_argument("--id", required=True)
        else:
            ops.add_parser("install-release", help="build and install the pinned release (needs build admission)")
            ops.add_parser("prepare", help="create directories, dedicated clone and witness directory")
            ops.add_parser("update-commit").add_argument("--commit", required=True)
            ops.add_parser("upgrade").add_argument("--release", required=True)
            ops.add_parser("backup")
            r = ops.add_parser("restore", help="extract an operator-state archive into an isolated directory")
            r.add_argument("--archive", type=Path, required=True)
            r.add_argument("--target-dir", type=Path, required=True)
            rd = ops.add_parser("render")
            rd.add_argument("what", choices=["unit", "remote-config", "runtime-config", "journald"])
            tk = ops.add_parser("tokens").add_subparsers(dest="tok_op", required=True)
            tk.add_parser("validate")
            add = tk.add_parser("add", help="add a token; its SHA-256 is read from stdin")
            add.add_argument("--id", required=True)
            add.add_argument("--tools")
            add.add_argument("--not-after")
            tk.add_parser("remove").add_argument("--id", required=True)
        sp.set_defaults(func=cmd_chronos if service == "chronos-graph" else cmd_nexus)
    return parser


def cmd_policy_check(args: argparse.Namespace) -> int:  # noqa: ARG001
    policy = load_policy()
    print(json.dumps({"policy": "valid", "fixedMonthlyBudgetUsd": policy["fixed_monthly_budget_usd"]}))
    return 0


def cmd_ingress_host(args: argparse.Namespace) -> int:
    from .ingress_host import execute

    return execute(args)


def cmd_ingress(args: argparse.Namespace) -> int:
    from . import ingress as remote_ingress

    operation = args.ingress_command
    if operation == "doctor":
        return _ingress_doctor()
    if operation == "discover":
        return _ingress_discover(args)
    if operation == "credential-check":
        return _ingress_credential_check(args, remote_ingress)
    return _ingress_lifecycle(args, remote_ingress)


def _ingress_doctor() -> int:
    print(json.dumps({
        "manifest": "supported",
        "plan": "read-only",
        "fixtureLifecycle": ["apply", "adopt", "idempotency"],
        "hostPreparation": "IMPLEMENTED_UNVERIFIED",
        "targetRuntimeIdentity": "IMPLEMENTED_UNVERIFIED",
        "hostIdentityBinding": "IMPLEMENTED_UNVERIFIED",
        "targetEvidence": "IMPLEMENTED_UNVERIFIED",
        "gatewayEvidenceBinding": "IMPLEMENTED_UNVERIFIED",
        "gatewayGuardAndDedicatedIp": "IMPLEMENTED_UNVERIFIED",
        "isolatedForwarding": "BLOCKED_NO_TRUSTED_ISOLATION_EXECUTION_BOUNDARY",
        "persistentForwarding": "BLOCKED",
        "unattendedForwarding": "BLOCKED",
        "forwardingActivation": "BLOCKED_NO_TRUSTED_ISOLATION_EXECUTION_BOUNDARY",
        "originActivation": "BLOCKED",
        "cloudflareDiscovery": "READ_ONLY",
        "cloudflareMutation": "BLOCKED",
        "liveAdopt": "BLOCKED",
        "liveDisable": "BLOCKED",
        "liveRollback": "BLOCKED",
        "nexusCloudflareTunnel": "BLOCKED_BY_UPSTREAM_CONTRACT",
        "tlsIssuance": "BLOCKED",
        "credentialRotation": "BLOCKED",
    }, indent=2))
    return 0


def _ingress_discover(args: argparse.Namespace) -> int:
    from .cloudflare_ingress import CloudflareReadOnly

    token = os.environ.get("ETERNAL_CLOUDFLARE_API_TOKEN")
    if not token:
        raise EternalError("ETERNAL_CLOUDFLARE_API_TOKEN is required for read-only Cloudflare discovery")
    inventory = CloudflareReadOnly(args.account_id, token).inventory(args.tunnel_id, args.portal_id, args.server_id)
    print(json.dumps(inventory, indent=2, sort_keys=True))
    return 0


def _ingress_credential_check(args: argparse.Namespace, remote_ingress: Any) -> int:
    digest = remote_ingress.credential_hash(sys.stdin.read(), args.product)
    print(f"PASS token_sha256={digest}")
    return 0


def _ingress_lifecycle(args: argparse.Namespace, remote_ingress: Any) -> int:
    manifest = remote_ingress.load_manifest(args.service, args.manifest)
    operation = args.ingress_command
    state = getattr(args, "state", None)
    if operation == "plan":
        print(json.dumps(remote_ingress.plan(manifest, state), indent=2, sort_keys=True))
        return 0
    if operation == "apply":
        return _ingress_apply(args, manifest, state, remote_ingress)
    if operation == "adopt":
        return _ingress_adopt(args, manifest, state, remote_ingress)
    if operation in {"status", "verify"}:
        return _ingress_status(args, manifest, state, remote_ingress)
    remote_ingress.refuse_live(operation, manifest["upstream"]["product"])
    return 4


def _ingress_apply(args: argparse.Namespace, manifest: dict[str, Any], state: Path | None,
                   remote_ingress: Any) -> int:
    if not args.fixture:
        remote_ingress.refuse_live("apply", manifest["upstream"]["product"])
    if state is None:
        raise EternalError("fixture apply requires --state")
    changed = remote_ingress.apply_fixture(manifest, state, args.approved_plan)
    print("FIXTURE_APPLIED" if changed else "FIXTURE_NOOP")
    return 0


def _ingress_adopt(args: argparse.Namespace, manifest: dict[str, Any], state: Path | None,
                   remote_ingress: Any) -> int:
    if not args.fixture:
        remote_ingress.refuse_live("adopt", manifest["upstream"]["product"])
    if state is None:
        raise EternalError("fixture adopt requires --state")
    changed = remote_ingress.adopt_fixture(manifest, args.discovery_file, state, args.approve_identity)
    print("FIXTURE_ADOPTED" if changed else "FIXTURE_NOOP")
    return 0


def _ingress_status(args: argparse.Namespace, manifest: dict[str, Any], state: Path | None,
                    remote_ingress: Any) -> int:
    operation = args.ingress_command
    if state is None:
        raise EternalError(f"{operation} requires a host-local --state path")
    current = remote_ingress._read_state(state)  # noqa: SLF001
    if current is None:
        print("UNKNOWN not managed")
        return 3
    if current.get("backend") != "fixture-only":
        raise EternalError("live or unknown state backend cannot be verified by this fixture-only implementation")
    if current.get("serviceId") != args.service:
        raise EternalError("state belongs to another service")
    current_plan = remote_ingress.plan(manifest, state)
    matches = (
        current.get("desired") == current_plan["desired"]
        and current.get("manifestDigest") == remote_ingress.canonical_digest(manifest)
    )
    print(("PASS" if matches else "DRIFT") + f" backend={current.get('backend', 'unknown')}")
    return 0 if matches else 3


def _admission_check(dep, action: str, image_id: str | None = None) -> int:  # noqa: ANN001
    from .common import load_json

    ctx_kwargs = {}
    if dep.__class__.__name__ == "NexusDeployment":
        network_required = action in {"prepare", "update_commit"}
        ctx_kwargs = {
            "release": dep.lock["source"]["commit"] if action == "build" else dep.cfg["NX_RELEASE"],
            "forbidden_providers": frozenset({"cloudflare.tunnel", "cloudflare.workers_paid", "cloudflare.containers"}),
            "network_required": network_required,
            "network_repository": dep.cfg["NX_REPOSITORY_URL"] if network_required else None,
        }
        if action != "build":
            ctx_kwargs["workspace_commit"] = dep.cfg["NX_APPROVED_COMMIT"]
    else:
        state = dep.state.load() if dep.state.path.exists() else {}
        if action == "rollback":
            selected_image = state.get("previous")
        elif action in {"start", "upgrade", "restore"}:
            selected_image = image_id or state.get("current")
            if not selected_image:
                print(f"DENY no image selected for {action} admission check")
                return 4
        else:
            selected_image = state.get("current")
        ctx_kwargs = {"image_id": selected_image} if selected_image else {}
    ctx = AdmissionContext(
        service=dep.cfg["ETERNAL_SERVICE_ID"],
        environment=dep.cfg["ETERNAL_ENVIRONMENT_ID"],
        host_id=dep.cfg["ETERNAL_HOST_ID"],
        action=action,
        **ctx_kwargs,
    )
    failures = evaluate_admission(
        load_json(Path(dep.cfg["ETERNAL_ADMISSION_FILE"]), "admission record"),
        ctx,
        load_policy(dep.host.policy_path),
        hostname=dep.host.hostname,
    )
    for failure in failures:
        print(f"DENY {failure}")
    if not failures:
        print(f"ADMIT {action}")
    return 0 if not failures else 4


def cmd_chronos(args: argparse.Namespace) -> int:
    from .chronos import ChronosDeployment

    dep = ChronosDeployment(args.config)
    op = args.op
    if op == "preflight":
        checks = dep.preflight(for_build=args.build)
        _print_checks(checks)
        return 0 if not checks.failures else 3
    if op == "admission-check":
        return _admission_check(dep, args.action, getattr(args, "image", None))
    if op == "build":
        dep.build()
    elif op == "start":
        dep.start(args.image)
    elif op == "stop":
        dep.stop()
    elif op == "restart":
        dep.restart()
    elif op == "status":
        print(json.dumps(dep.status(), indent=2))
    elif op == "health":
        return 0 if dep.health() else 1
    elif op == "backup":
        dep.backup(args.label)
    elif op == "verify-backup":
        print(json.dumps(dep.verify_backup(args.file), indent=2))
    elif op == "restore":
        dep.restore(args.backup, args.target_dir)
    elif op == "restore-check":
        dep.restore_check(args.target_dir, args.image)
    elif op == "upgrade":
        dep.upgrade(args.image)
    elif op == "rollback":
        dep.rollback()
    elif op == "egress-guard":
        if args.guard_op == "apply":
            dep.egress_guard_apply()
        from .common import Checks

        checks = Checks()
        dep.check_egress_guard(checks)
        _print_checks(checks)
        return 0 if not checks.failures else 3
    elif op == "ingress":
        return _ingress(dep, args.ingress_op)
    elif op == "credentials":
        return _credentials(dep, args)
    return 0


def _ingress(dep, which: str) -> int:  # noqa: ANN001
    if which == "plan":
        print("# Run only after Owner approval of private ingress exposure. Funnel stays disabled.")
        for line in dep.ingress_plan():
            print(line)
        return 0
    ok, findings = dep.ingress_check()
    for finding in findings:
        print(("PASS " if ok else "FAIL ") + finding)
    return 0 if ok else 3


def _credentials(dep, args: argparse.Namespace) -> int:  # noqa: ANN001
    from .chronos import validate_registry_doc
    from .common import load_json

    if args.cred_op == "validate":
        errors = validate_registry_doc(load_json(dep.registry, "credential registry"))
        for error in errors:
            print(f"FAIL {error}")
        if not errors:
            print("PASS registry schema valid")
        return 0 if not errors else 3
    if args.cred_op == "init":
        dep.credentials_init(args.project)
    elif args.cred_op == "add":
        dep.credentials_add(
            cred_id=args.id,
            principal=args.principal,
            project=args.project,
            tools=[t for t in args.tools.split(",") if t],
            expires_at=args.expires_at,
            token_sha256=_read_hash_from_stdin(),
        )
    elif args.cred_op == "revoke":
        dep.credentials_revoke(args.id)
    elif args.cred_op == "remove":
        dep.credentials_remove(args.id)
    return 0


def cmd_nexus(args: argparse.Namespace) -> int:
    from .nexus import NexusDeployment, validate_token_doc

    dep = NexusDeployment(args.config)
    op = args.op
    if op == "preflight":
        checks = dep.preflight(check_ollama=args.check_ollama)
        _print_checks(checks)
        return 0 if not checks.failures else 3
    if op == "admission-check":
        return _admission_check(dep, args.action)
    if op == "install-release":
        dep.install_release()
    elif op == "prepare":
        dep.prepare()
    elif op == "start":
        dep.start()
    elif op == "stop":
        dep.stop()
    elif op == "restart":
        dep.restart()
    elif op == "status":
        print(json.dumps(dep.status(), indent=2))
    elif op == "health":
        return 0 if dep.health() else 1
    elif op == "update-commit":
        dep.update_commit(args.commit)
    elif op == "upgrade":
        dep.upgrade(args.release)
    elif op == "rollback":
        dep.rollback()
    elif op == "backup":
        dep.backup()
    elif op == "restore":
        dep.restore(args.archive, args.target_dir)
    elif op == "ingress":
        return _ingress(dep, args.ingress_op)
    elif op == "render":
        if args.what == "unit":
            print(dep.render_unit(), end="")
        elif args.what == "remote-config":
            print(json.dumps(dep.render_remote_config(), indent=2))
        elif args.what == "runtime-config":
            print(json.dumps(dep.render_runtime_config(), indent=2))
        else:
            print(dep.render_journald(), end="")
    elif op == "tokens":
        if args.tok_op == "validate":
            from .common import load_json

            if not dep.token_file.is_file():
                print("FAIL token file is missing")
                return 3
            errors = validate_token_doc(load_json(dep.token_file, "token file"), dep.cfg["NX_WORKSPACE_ID"])
            print("PASS token file valid" if not errors else "\n".join(f"FAIL {e}" for e in errors))
            return 0 if not errors else 3
        if args.tok_op == "add":
            tools = [t for t in (args.tools or "").split(",") if t] or None
            dep.tokens_add(args.id, _read_hash_from_stdin(), tools, args.not_after)
        else:
            dep.tokens_remove(args.id)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except EternalError as exc:
        sys.stderr.write(f"eternalctl: {exc}\n")
        return exc.exit_code
    except KeyboardInterrupt:
        return 130
