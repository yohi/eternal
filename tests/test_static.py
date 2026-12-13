"""Static deployment-contract checks: Compose, pins, secrets, examples and documentation links."""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import argparse
import unittest
import os
from unittest import mock
from pathlib import Path
from types import SimpleNamespace

from helpers import REPO, TempDirTestCase, write_json

from eternal.chronos import CONFIG_SCHEMA as CHRONOS_SCHEMA
from eternal import cli
from eternal.common import (
    EternalError,
    atomic_write,
    is_full_sha1,
    is_image_id,
    is_sha256_hex,
    load_json,
    parse_env_file,
)
from eternal.nexus import CONFIG_SCHEMA as NEXUS_SCHEMA

CHRONOS_COMMIT = "6f9ed86f2b157e8cfb86287934b458a36624f26f"
NEXUS_COMMIT = "fc695323a1ad2e5dfe547d9dfeb1bd17f5d8a535"
CHRONOS_BASE = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
MODEL_REVISION = "18b60fb8c2b9df296fb4212bb7d23ef94e579cd3"

COMPOSE_ENV = {
    "CHRONOS_IMAGE": "eternal/chronos-graph:6f9ed86f2b15",
    "CHRONOS_REMOTE_ALLOWED_HOSTS": "127.0.0.1:*,cg.example.ts.net:8443",
    "CHRONOS_ALLOWED_ORIGINS": "",
    "CHRONOS_MAX_CONCURRENT_REQUESTS": "8",
    "CHRONOS_BIND_PORT": "8765",
    "CHRONOS_DATA_DIR": "/var/lib/eternal/chronos-graph/data",
    "CHRONOS_CREDENTIALS_DIR": "/etc/eternal/chronos-graph/credentials",
    "CHRONOS_MEM_LIMIT": "6g",
    "CHRONOS_CPUS": "4",
    "CHRONOS_PIDS_LIMIT": "512",
    "CHRONOS_LOG_MAX_SIZE": "10m",
    "CHRONOS_LOG_MAX_FILE": "5",
    "CHRONOS_BRIDGE_NAME": "br-eternal-cg",
    "CHRONOS_NETWORK_SUBNET": "172.31.250.0/29",
}


def tracked_files() -> list[Path]:
    try:
        out = subprocess.run(["git", "-C", str(REPO), "ls-files", "-co", "--exclude-standard"],
                             capture_output=True, text=True, check=True).stdout
        paths = [REPO / line for line in out.splitlines() if line and (REPO / line).is_file()]
    except (OSError, subprocess.CalledProcessError):
        paths = [p for p in REPO.rglob("*") if p.is_file() and ".git" not in p.parts]
    if not paths:
        return []
    try:
        ignored = subprocess.run(
            ["git", "-C", str(REPO), "check-ignore", "--no-index", "-z", "--stdin"],
            input="\0".join(path.relative_to(REPO).as_posix() for path in paths) + "\0",
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        raise RuntimeError("git check-ignore could not enumerate repository files") from None
    if ignored.returncode not in (0, 1):
        raise RuntimeError("git check-ignore failed while enumerating repository files")
    ignored_paths = set(ignored.stdout.split("\0"))
    return [path for path in paths if path.relative_to(REPO).as_posix() not in ignored_paths]


class TrackedFileTests(TempDirTestCase):
    def test_fallback_file_list_excludes_git_ignored_host_files(self) -> None:
        root = self.tmp
        (root / ".gitignore").write_text("*.env\n")
        (root / "deployments").mkdir()
        ignored = root / "deployments" / "operator.env"
        visible = root / "deployments" / "service.env.example"
        ignored.write_text("secret material")
        visible.write_text("public example")
        subprocess.run(["git", "-C", str(root), "init", "--quiet"], check=True)
        real_run = subprocess.run

        def fail_ls_files(args, **kwargs):  # noqa: ANN001, ARG001
            if args[3] == "ls-files":
                raise subprocess.CalledProcessError(1, args)
            return real_run(args, **kwargs)

        with (
            mock.patch(__name__ + ".REPO", root),
            mock.patch("test_static.subprocess.run", side_effect=fail_ls_files),
        ):
            files = tracked_files()
        self.assertNotIn(ignored, files)
        self.assertIn(visible, files)

    def test_git_ignore_check_failure_is_not_reported_as_empty_file_list(self) -> None:
        root = self.tmp
        (root / "tracked.py").write_text("pass\n")

        def fail_check_ignore(args, **kwargs):  # noqa: ANN001, ARG001
            if args[3] == "ls-files":
                return subprocess.CompletedProcess(args, 0, "tracked.py\n", "")
            return subprocess.CompletedProcess(args, 2, "", "git check-ignore failed")

        def raise_check_ignore(args, **kwargs):  # noqa: ANN001, ARG001
            if args[3] == "ls-files":
                return subprocess.CompletedProcess(args, 0, "tracked.py\n", "")
            raise OSError("git check-ignore unavailable")

        for failed_run in (fail_check_ignore, raise_check_ignore):
            with self.subTest(failure=failed_run.__name__):
                with (
                    mock.patch(__name__ + ".REPO", root),
                    mock.patch("test_static.subprocess.run", side_effect=failed_run),
                ):
                    with self.assertRaisesRegex(RuntimeError, "check-ignore"):
                        tracked_files()


def compose_base_environment() -> dict[str, str]:
    path = os.environ.get("PATH", "/usr/bin:/bin")
    docker = shutil.which("docker")
    if docker is not None:
        path = f"{path}:{Path(docker).parent}"
    home = os.environ.get("HOME") or str(Path.home())
    return {
        "PATH": path,
        "HOME": home,
        "DOCKER_CONFIG": os.environ.get("DOCKER_CONFIG") or str(Path(home) / ".docker"),
    }


def compose_test_environment() -> dict[str, str]:
    return {**compose_base_environment(), **COMPOSE_ENV}


def compose_available() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(
        ["docker", "compose", "version"], capture_output=True, check=False, env=compose_test_environment()
    ).returncode == 0


@unittest.skipUnless(compose_available(), "docker compose not available")
class ComposeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        proc = subprocess.run(
            ["docker", "compose", "-f", str(REPO / "deployments/chronos-graph/compose.yaml"), "config", "--format", "json"],
            capture_output=True, text=True, check=False, env=compose_test_environment(),
        )
        if proc.returncode != 0:
            raise AssertionError(proc.stderr)
        cls.cfg = json.loads(proc.stdout)
        cls.svc = cls.cfg["services"]["chronos-remote"]

    def test_runtime_identity_and_filesystem(self) -> None:
        svc = self.svc
        self.assertEqual(svc["user"], "10001:10001")
        self.assertIs(svc["read_only"], True)
        self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", svc["security_opt"])
        self.assertEqual(svc["pull_policy"], "never")
        self.assertTrue(any(t.startswith("/tmp") for t in svc["tmpfs"]))

    def test_mounts(self) -> None:
        vols = {v["target"]: v for v in self.svc["volumes"]}
        self.assertEqual(set(vols), {"/data", "/run/chronos/credentials"})
        creds = vols["/run/chronos/credentials"]
        self.assertIs(creds.get("read_only"), True)
        self.assertEqual(creds["source"], COMPOSE_ENV["CHRONOS_CREDENTIALS_DIR"])
        self.assertFalse(creds["source"].endswith(".json"), "registry must be mounted as a directory")
        for vol in vols.values():
            self.assertEqual(vol["type"], "bind")
            self.assertNotIn("docker.sock", vol["source"])
            self.assertIs(vol["bind"]["create_host_path"], False)

    def test_network_exposure(self) -> None:
        ports = self.svc["ports"]
        self.assertEqual(len(ports), 1)
        self.assertEqual(ports[0]["host_ip"], "127.0.0.1")
        self.assertEqual(str(ports[0]["target"]), "8765")
        net = self.cfg["networks"]["chronos"]
        self.assertEqual(net["driver_opts"]["com.docker.network.bridge.enable_ip_masquerade"], "false")
        self.assertEqual(net["driver_opts"]["com.docker.network.bridge.name"], "br-eternal-cg")
        self.assertNotIn("network_mode", self.svc)
        compose = (REPO / "deployments/chronos-graph/compose.yaml").read_text()
        self.assertIn("enable_ipv6: false", compose)

    def test_lifecycle_limits_and_logs(self) -> None:
        svc = self.svc
        self.assertEqual(svc["stop_grace_period"], "1m0s")
        self.assertEqual(svc["restart"], "no")
        self.assertTrue(svc["mem_limit"])
        self.assertEqual(float(svc["cpus"]), 4.0)
        self.assertEqual(svc["pids_limit"], 512)
        self.assertEqual(svc["logging"]["driver"], "json-file")
        self.assertEqual(svc["logging"]["options"], {"max-size": "10m", "max-file": "5"})
        self.assertIn("/readyz", " ".join(svc["healthcheck"]["test"]))
        env = svc["environment"]
        self.assertEqual(env["LOG_LEVEL"], "INFO")
        self.assertGreaterEqual(int(env["REMOTE_SHUTDOWN_GRACE_SECONDS"]), int(env["REMOTE_REQUEST_TIMEOUT_SECONDS"]) + 8)
        self.assertNotIn("HF_HUB_OFFLINE", env, "offline flags come from the upstream image and must not be overridden")

    def test_missing_variables_fail(self) -> None:
        env = dict(COMPOSE_ENV)
        del env["CHRONOS_DATA_DIR"]
        proc = subprocess.run(
            ["docker", "compose", "-f", str(REPO / "deployments/chronos-graph/compose.yaml"), "config"],
            capture_output=True, text=True, check=False, env={**compose_base_environment(), **env},
        )
        self.assertNotEqual(proc.returncode, 0)


class CliAdmissionTests(TempDirTestCase):
    def test_compose_environment_preserves_home_and_docker_config_only(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"HOME": "/tmp/compose-home", "DOCKER_CONFIG": "/tmp/compose-docker", "CHRONOS_PRIVATE": "must-not-leak"},
            clear=True,
        ):
            env = compose_test_environment()
        self.assertEqual(env["HOME"], "/tmp/compose-home")
        self.assertEqual(env["DOCKER_CONFIG"], "/tmp/compose-docker")
        self.assertNotIn("CHRONOS_PRIVATE", env)
        self.assertIn("CHRONOS_IMAGE", env)

    def test_admission_check_accepts_explicit_chronos_image(self) -> None:
        image_id = "sha256:" + "a" * 64
        args = cli.build_parser().parse_args(
            ["chronos-graph", "admission-check", "--action", "upgrade", "--image", image_id]
        )
        self.assertEqual(args.image, image_id)

    def test_restore_check_accepts_explicit_chronos_image(self) -> None:
        image_id = "sha256:" + "a" * 64
        args = cli.build_parser().parse_args(
            ["chronos-graph", "restore-check", "--target-dir", "/tmp/restore", "--image", image_id]
        )
        self.assertEqual(args.image, image_id)

    def test_admission_check_uses_selected_start_image(self) -> None:
        image_id = "sha256:" + "a" * 64
        admission_file = self.tmp / "admission.json"
        write_json(admission_file, {})
        dep = SimpleNamespace(
            cfg={
                "ETERNAL_SERVICE_ID": "chronos-graph",
                "ETERNAL_ENVIRONMENT_ID": "pilot-synthetic",
                "ETERNAL_HOST_ID": "fixture-host",
                "ETERNAL_ADMISSION_FILE": str(admission_file),
            },
            state=SimpleNamespace(path=self.tmp / "state.json", load=lambda: {}),
            host=SimpleNamespace(policy_path=self.tmp / "policy.yaml", hostname="fixture-host"),
        )
        with (
            mock.patch("eternal.cli.evaluate_admission", return_value=[]) as evaluate,
            mock.patch("eternal.cli.load_policy", return_value={}),
        ):
            result = cli._admission_check(dep, "start", image_id=image_id)
        self.assertEqual(result, 0)
        self.assertEqual(evaluate.call_args.args[1].image_id, image_id)

    def test_admission_check_denies_start_without_selected_image(self) -> None:
        admission_file = self.tmp / "admission.json"
        write_json(admission_file, {})
        dep = SimpleNamespace(
            cfg={
                "ETERNAL_SERVICE_ID": "chronos-graph",
                "ETERNAL_ENVIRONMENT_ID": "pilot-synthetic",
                "ETERNAL_HOST_ID": "fixture-host",
                "ETERNAL_ADMISSION_FILE": str(admission_file),
            },
            state=SimpleNamespace(path=self.tmp / "state.json", load=lambda: {}),
            host=SimpleNamespace(policy_path=self.tmp / "policy.yaml", hostname="fixture-host"),
        )
        with (
            mock.patch("eternal.cli.evaluate_admission", return_value=[]) as evaluate,
            mock.patch("eternal.cli.load_policy", return_value={}),
            mock.patch("sys.stdout", new_callable=io.StringIO) as stdout,
        ):
            result = cli._admission_check(dep, "start")
        self.assertEqual(result, 4)
        self.assertIn("DENY", stdout.getvalue())
        evaluate.assert_not_called()

    def test_rollback_admission_check_uses_previous_image(self) -> None:
        previous = "sha256:" + "b" * 64
        admission_file = self.tmp / "admission.json"
        state_path = self.tmp / "state.json"
        write_json(admission_file, {})
        write_json(state_path, {})
        dep = SimpleNamespace(
            cfg={
                "ETERNAL_SERVICE_ID": "chronos-graph",
                "ETERNAL_ENVIRONMENT_ID": "pilot-synthetic",
                "ETERNAL_HOST_ID": "fixture-host",
                "ETERNAL_ADMISSION_FILE": str(admission_file),
            },
            state=SimpleNamespace(
                path=state_path,
                load=lambda: {"current": "sha256:" + "a" * 64, "previous": previous},
            ),
            host=SimpleNamespace(policy_path=self.tmp / "policy.yaml", hostname="fixture-host"),
        )
        with (
            mock.patch("eternal.cli.evaluate_admission", return_value=[]) as evaluate,
            mock.patch("eternal.cli.load_policy", return_value={}),
        ):
            result = cli._admission_check(dep, "rollback")
        self.assertEqual(result, 0)
        self.assertEqual(evaluate.call_args.args[1].image_id, previous)

    def test_nexus_prepare_admission_matches_network_operation(self) -> None:
        admission_file = self.tmp / "admission.json"
        write_json(admission_file, {})
        dep_class = type("NexusDeployment", (), {})
        dep = dep_class()
        dep.cfg = {
            "ETERNAL_SERVICE_ID": "nexus",
            "ETERNAL_ENVIRONMENT_ID": "pilot-synthetic",
            "ETERNAL_HOST_ID": "fixture-host",
            "ETERNAL_ADMISSION_FILE": str(admission_file),
            "NX_RELEASE": "a" * 40,
            "NX_APPROVED_COMMIT": "b" * 40,
            "NX_REPOSITORY_URL": "https://example.invalid/nexus.git",
        }
        dep.host = SimpleNamespace(policy_path=self.tmp / "policy.yaml", hostname="fixture-host")
        with (
            mock.patch("eternal.cli.evaluate_admission", return_value=[]) as evaluate,
            mock.patch("eternal.cli.load_policy", return_value={}),
        ):
            result = cli._admission_check(dep, "prepare")
        context = evaluate.call_args.args[1]
        self.assertEqual(result, 0)
        self.assertTrue(context.network_required)
        self.assertEqual(context.network_repository, dep.cfg["NX_REPOSITORY_URL"])

    def test_nexus_build_admission_uses_locked_release_without_workspace_commit(self) -> None:
        admission_file = self.tmp / "admission.json"
        write_json(admission_file, {})
        dep_class = type("NexusDeployment", (), {})
        dep = dep_class()
        dep.cfg = {
            "ETERNAL_SERVICE_ID": "nexus",
            "ETERNAL_ENVIRONMENT_ID": "pilot-synthetic",
            "ETERNAL_HOST_ID": "fixture-host",
            "ETERNAL_ADMISSION_FILE": str(admission_file),
            "NX_RELEASE": "a" * 40,
            "NX_APPROVED_COMMIT": "b" * 40,
            "NX_REPOSITORY_URL": "https://example.invalid/nexus.git",
        }
        dep.lock = {"source": {"commit": "c" * 40}}
        dep.host = SimpleNamespace(policy_path=self.tmp / "policy.yaml", hostname="fixture-host")
        with (
            mock.patch("eternal.cli.evaluate_admission", return_value=[]) as evaluate,
            mock.patch("eternal.cli.load_policy", return_value={}),
        ):
            result = cli._admission_check(dep, "build")
        context = evaluate.call_args.args[1]
        self.assertEqual(result, 0)
        self.assertEqual(context.release, dep.lock["source"]["commit"])
        self.assertIsNone(context.workspace_commit)

    def test_nexus_token_validation_rejects_missing_file(self) -> None:
        dep = SimpleNamespace(
            token_file=self.tmp / "tokens.json",
            cfg={"NX_WORKSPACE_ID": "fixture"},
            _load_tokens=mock.Mock(return_value={"schemaVersion": 1, "tokens": []}),
        )
        args = argparse.Namespace(config=self.tmp / "config.env", op="tokens", tok_op="validate")
        with mock.patch("eternal.nexus.NexusDeployment", return_value=dep):
            result = cli.cmd_nexus(args)
        self.assertEqual(result, 3)
        dep._load_tokens.assert_not_called()

    def test_nexus_cli_preflight_is_static_unless_ollama_check_requested(self) -> None:
        dep = SimpleNamespace(preflight=mock.Mock(return_value=SimpleNamespace(failures=[])))
        args = cli.build_parser().parse_args(["nexus", "preflight"])
        with (
            mock.patch("eternal.nexus.NexusDeployment", return_value=dep),
            mock.patch("eternal.cli._print_checks"),
        ):
            result = cli.cmd_nexus(args)
        self.assertEqual(result, 0)
        dep.preflight.assert_called_once_with(check_ollama=False)


class PinTests(unittest.TestCase):
    def test_chronos_compose_disables_automatic_restart(self) -> None:
        compose = (REPO / "deployments/chronos-graph/compose.yaml").read_text()
        self.assertIn("restart: \"no\"", compose)

    def test_chronos_lock(self) -> None:
        lock = json.loads((REPO / "deployments/chronos-graph/artifact.lock.json").read_text())
        self.assertEqual(lock["source"]["commit"], CHRONOS_COMMIT)
        self.assertEqual(lock["source"]["tag"], "v3.3.1")
        self.assertEqual(lock["build"]["baseImage"], CHRONOS_BASE)
        self.assertEqual(lock["build"]["modelRevision"], MODEL_REVISION)
        self.assertEqual(lock["runtime"]["uid"], 10001)
        self.assertEqual(sorted(lock["runtime"]["tools"]), ["memory_save", "memory_search"])

    def test_nexus_lock_and_build(self) -> None:
        lock = json.loads((REPO / "deployments/nexus/artifact.lock.json").read_text())
        self.assertEqual(lock["source"]["commit"], NEXUS_COMMIT)
        self.assertEqual(lock["source"]["tag"], "v3.0.0")
        dockerfile = (REPO / lock["build"]["dockerfile"]).read_text()
        froms = [line.split()[1] for line in dockerfile.splitlines() if line.startswith("FROM ") and "scratch" not in line]
        self.assertEqual(froms, [lock["build"]["baseImage"]])
        self.assertRegex(lock["build"]["baseImage"], r"@sha256:[0-9a-f]{64}$")
        self.assertIn('test "$(git rev-parse HEAD)" = "$NEXUS_COMMIT"', dockerfile)
        self.assertIn("npm ci", dockerfile)
        self.assertNotIn("npm install", dockerfile)
        export_stage = dockerfile.split("FROM scratch AS export", 1)[1]
        self.assertRegex(export_stage, r"(?m)^USER \d+:\d+$")

    def test_nexus_build_only_runs_reviewed_dependency_scripts(self) -> None:
        dockerfile = (REPO / "deployments/nexus/build/Dockerfile").read_text()
        self.assertEqual(dockerfile.count("npm rebuild "), 1)
        rebuild_start = dockerfile.index("npm rebuild ")
        rebuild_command = dockerfile[rebuild_start:].split("&& npm run build", 1)[0].replace("\\\n", " ")
        rebuilt = set(rebuild_command.split()[2:])
        self.assertEqual(
            rebuilt,
            {
                "better-sqlite3",
                "esbuild",
                "tree-sitter",
                "tree-sitter-c",
                "tree-sitter-c-sharp",
                "tree-sitter-cpp",
                "tree-sitter-go",
                "tree-sitter-java",
                "tree-sitter-python",
                "tree-sitter-rust",
            },
        )
        install = dockerfile.index("npm ci --ignore-scripts")
        rebuild = rebuild_start
        build = dockerfile.index("npm run build")
        self.assertLess(install, rebuild)
        self.assertLess(rebuild, build)
        self.assertNotIn("fsevents", rebuilt)

    def test_nexus_tls_proxy_unit_is_loopback_only(self) -> None:
        unit = (REPO / "deployments/nexus/eternal-nexus-ollama-tls.service.in").read_text()
        for required in (
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "PartOf=eternal-nexus.service",
            "Before=eternal-nexus.service",
        ):
            self.assertIn(required, unit)
        self.assertNotRegex(unit, r"(?m)^\[Install\]$")

    def test_config_examples_reference_pins(self) -> None:
        text = (REPO / "deployments/nexus/service.env.example").read_text()
        self.assertIn(f"NX_RELEASE={NEXUS_COMMIT}", text)
        self.assertIn("NX_OLLAMA_URL=https://127.0.0.1:11435", text)


class ExampleConfigTests(TempDirTestCase):
    def test_chronos_example_parses(self) -> None:
        cfg = parse_env_file(REPO / "deployments/chronos-graph/service.env.example", CHRONOS_SCHEMA)
        self.assertEqual(cfg["CHRONOS_BIND_PORT"], "8765")

    def test_nexus_example_fails_closed_until_placeholders_are_replaced(self) -> None:
        with self.assertRaises(EternalError) as ctx:
            parse_env_file(REPO / "deployments/nexus/service.env.example", NEXUS_SCHEMA)
        self.assertIn("NX_APPROVED_COMMIT", str(ctx.exception))

    def test_registry_example_is_dummy_only(self) -> None:
        doc = json.loads((REPO / "deployments/chronos-graph/registry.example.json").read_text())
        self.assertTrue(all(re.fullmatch(r"(.)\1{63}", c["token_sha256"]) for c in doc["credentials"]))


class FixtureLifecycleTests(unittest.TestCase):
    def test_tempdir_fixture_restores_umask_when_setup_fails(self) -> None:
        class SetupFailureCase(TempDirTestCase):
            def runTest(self) -> None:
                pass

        original = os.umask(0o077)
        os.umask(original)
        result = unittest.TestResult()

        with mock.patch("helpers.tempfile.TemporaryDirectory", side_effect=OSError("fixture setup failed")):
            SetupFailureCase().run(result)

        observed = os.umask(original)
        os.umask(observed)
        self.assertEqual(len(result.errors), 1)
        self.assertEqual(observed, original)


class CommonSafetyTests(TempDirTestCase):
    def test_atomic_write_reports_post_replace_sync_failure(self) -> None:
        target = self.tmp / "state.json"
        fsync = mock.Mock(side_effect=[None, OSError("sync failed")])
        with mock.patch("eternal.common.os.fsync", fsync):
            with self.assertRaisesRegex(EternalError, "replaced but durability is unconfirmed"):
                atomic_write(target, '{"ok": true}\n', mode=0o600)
        self.assertEqual(target.read_text(), '{"ok": true}\n')

    def test_hash_validators_reject_trailing_newline(self) -> None:
        self.assertFalse(is_full_sha1("a" * 40 + "\n"))
        self.assertFalse(is_sha256_hex("a" * 64 + "\n"))
        self.assertFalse(is_image_id("sha256:" + "a" * 64 + "\n"))

    def test_invalid_utf8_is_reported_as_file_error_without_contents(self) -> None:
        config = self.tmp / "service.env"
        registry = self.tmp / "registry.json"
        config.write_bytes(b"\xffprivate-value")
        registry.write_bytes(b"\xffprivate-value")

        with self.assertRaisesRegex(EternalError, "configuration file unreadable") as config_error:
            parse_env_file(config, {})
        with self.assertRaisesRegex(EternalError, "credential registry is unreadable") as registry_error:
            load_json(registry, "credential registry")

        self.assertNotIn("private-value", str(config_error.exception))
        self.assertNotIn("private-value", str(registry_error.exception))


class SecretAndStateHygieneTests(unittest.TestCase):
    TOKEN = re.compile(r"\b(cgr|nxr)_[A-Za-z0-9_-]{20,}")
    PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
    HOME_PATH = re.compile(r"/home/(?!operator/)[a-z_][a-z0-9_-]*/")

    def test_no_secrets_state_or_personal_paths(self) -> None:
        for path in tracked_files():
            if path.suffix in {".db", ".lance"} or path.name == "test_static.py":
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            rel = path.relative_to(REPO)
            self.assertIsNone(self.TOKEN.search(text), f"token-like value in {rel}")
            self.assertIsNone(self.PRIVATE_KEY.search(text), f"private key in {rel}")
            self.assertIsNone(self.HOME_PATH.search(text), f"user-specific absolute path in {rel}")
            self.assertFalse(path.name.endswith((".tfstate", ".env")), f"state/env file tracked: {rel}")

    def test_no_docker_socket_or_public_exposure(self) -> None:
        deployments = REPO / "deployments"
        for path in tracked_files():
            if deployments not in path.parents or not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for line in text.splitlines():
                if "docker.sock" in line:
                    self.assertTrue(line.startswith("InaccessiblePaths="), f"docker.sock referenced in {path}")
                self.assertNotRegex(line, r"tailscale funnel (--bg|on|\d)", f"Funnel enablement in {path}")
                self.assertNotIn("cloudflared", line)
            self.assertNotRegex(text, r"0\.0\.0\.0:\$\{|\"0\.0\.0\.0:", f"wildcard publish in {path}")

    def test_gitignore_covers_host_files(self) -> None:
        ignore = (REPO / ".gitignore").read_text()
        for pattern in ("*.env", "*.admission.json", "registry.json", "tokens.json", ".env"):
            self.assertIn(pattern, ignore)


class CliWiringTests(unittest.TestCase):
    COMMANDS = [
        ["policy-check"],
        ["chronos-graph", "preflight", "--build"],
        ["chronos-graph", "start", "--image", "sha256:" + "a" * 64],
        ["chronos-graph", "backup", "--label", "daily"],
        ["chronos-graph", "restore", "--backup", "/x.db", "--target-dir", "/r"],
        ["chronos-graph", "restore-check", "--target-dir", "/r"],
        ["chronos-graph", "upgrade", "--image", "sha256:" + "b" * 64],
        ["chronos-graph", "egress-guard", "apply"],
        ["chronos-graph", "ingress", "check"],
        ["chronos-graph", "credentials", "add", "--id", "a", "--principal", "p", "--project", "x", "--expires-at", "2027-01-01T00:00:00+00:00"],
        ["chronos-graph", "admission-check", "--action", "start"],
        ["nexus", "install-release"],
        ["nexus", "prepare"],
        ["nexus", "update-commit", "--commit", "1" * 40],
        ["nexus", "upgrade", "--release", "2" * 40],
        ["nexus", "rollback"],
        ["nexus", "tokens", "add", "--id", "laptop", "--tools", "grep_search"],
        ["nexus", "render", "unit"],
        ["nexus", "restore", "--archive", "/a.tgz", "--target-dir", "/r"],
    ]

    def test_parser_accepts_documented_commands(self) -> None:
        from eternal.cli import build_parser

        parser = build_parser()
        for argv in self.COMMANDS:
            with self.subTest(argv=argv):
                self.assertTrue(callable(parser.parse_args(argv).func))

    def test_missing_config_fails_cleanly(self) -> None:
        proc = subprocess.run([str(REPO / "bin" / "eternalctl"), "nexus", "--config", "/nonexistent/nexus.env", "status"],
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("configuration file not found", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)


class DocumentationLinkTests(unittest.TestCase):
    LINK = re.compile(r"\]\((?!https?://|#|mailto:)([^)#\s]+)(#[^)]+)?\)")

    def test_relative_links_resolve(self) -> None:
        for path in tracked_files():
            if path.suffix != ".md":
                continue
            for match in self.LINK.finditer(path.read_text(encoding="utf-8")):
                target = (path.parent / match.group(1)).resolve()
                self.assertTrue(target.exists(), f"broken link {match.group(1)} in {path.relative_to(REPO)}")


if __name__ == "__main__":
    unittest.main()
