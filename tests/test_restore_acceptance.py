"""Offline acceptance tests for scripts/acceptance/chronosgraph_restore.py.

Docker is never contacted: a FakeRunner records every docker invocation and
replies like the real CLI would against the admitted image (identity, ps,
inspect health/ownership/mounts, run, exec, stop, rm). The trusted
admission and verify-backup steps are substituted with fakes; production
delegates to bin/eternalctl. The live service, its container and the real
backup directories are not touched.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from helpers import REPO, TempDirTestCase
from eternal.common import EternalError, PreflightError, operation_lock as eternal_operation_lock

MODULE_PATH = REPO / "scripts" / "acceptance" / "chronosgraph_restore.py"
IMAGE_ID = "sha256:" + "dc" * 32
TOKEN = "cgr_" + ("5c" * 20)
PROJECT = "eternal-synthetic"
MARKER = "eternal-synthetic marker d4e0815cdeadbeef"
MEMORY_ID = "752bc887-c083-4b1e-8ebb-fdab1f1df943"
CONTAINER_ID = "ab" * 32


def _load_module():
    spec = importlib.util.spec_from_file_location("chronosgraph_restore", MODULE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


restore = _load_module()


class CliPathTests(TempDirTestCase):
    def test_cli_path_must_resolve_inside_working_directory(self) -> None:
        path = Path.cwd() / "README.md"
        work = self.tmp / "work"
        work.mkdir()

        with patch("os.getcwd", return_value=str(work)):
            with self.assertRaisesRegex(restore.RestoreError, "working directory"):
                restore._check_path_arg("--evidence-file", path)

    def test_cli_path_rejects_symlink_escape(self) -> None:
        work = self.tmp / "work"
        outside = self.tmp / "outside"
        work.mkdir()
        outside.mkdir()
        (work / "escape").symlink_to(outside, target_is_directory=True)

        with patch("os.getcwd", return_value=str(work)):
            with self.assertRaisesRegex(restore.RestoreError, "working directory"):
                restore._check_path_arg("--evidence-file", work / "escape" / "evidence.json")

    def test_token_file_reader_rejects_path_outside_working_directory(self) -> None:
        work = self.tmp / "work"
        outside = self.tmp / "outside"
        work.mkdir()
        outside.mkdir()
        token_file = outside / "token"
        token_file.write_text(TOKEN, encoding="utf-8")
        token_file.chmod(0o600)

        with patch("os.getcwd", return_value=str(work)):
            with self.assertRaisesRegex(restore.RestoreError, "working directory"):
                restore._read_token_file(token_file)


class DockerArgumentTests(TempDirTestCase):
    def test_runner_rejects_non_rootful_socket(self) -> None:
        with self.assertRaisesRegex(restore.RestoreError, "fixed to unix"):
            restore.DockerRunner("unix:///run/user/1000/docker.sock")

    def test_runner_uses_trusted_rootful_docker_environment(self) -> None:
        runner = restore.DockerRunner("unix:///var/run/docker.sock")
        with patch.dict(
            os.environ,
            {
                "DOCKER_CONTEXT": "rootless",
                "DOCKER_CONFIG": "/tmp/untrusted-docker",
                "PATH": "/tmp/untrusted-bin",
                "DOCKER_HOST": "unix:///run/user/1000/docker.sock",
            },
            clear=True,
        ):
            env = runner.env()

        self.assertEqual(env["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin")
        self.assertEqual(env["DOCKER_HOST"], "unix:///var/run/docker.sock")
        self.assertNotIn("DOCKER_CONTEXT", env)
        self.assertNotIn("DOCKER_CONFIG", env)

    def test_eternalctl_subprocess_uses_trusted_rootful_environment(self) -> None:
        with (
            patch.object(restore, "eternalctl_argv", return_value=["/trusted/eternalctl"]),
            patch.object(
                restore.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["/trusted/eternalctl"], 0, b"", b""),
            ) as spawn,
            patch.dict(os.environ, {"DOCKER_CONTEXT": "rootless", "DOCKER_CONFIG": "/tmp/foreign"}, clear=True),
        ):
            restore.run_eternalctl(["chronos-graph", "status"])

        self.assertEqual(spawn.call_args.kwargs["env"], {
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/root",
            "DOCKER_HOST": "unix:///var/run/docker.sock",
        })

    def test_runner_rejects_shell_metacharacters_before_spawning_docker(self) -> None:
        runner = restore.DockerRunner("unix:///var/run/docker.sock")
        with patch.object(
            restore.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["docker", "run"], 0, b"", b""),
        ) as spawn:
            with self.assertRaisesRegex(restore.RestoreError, "unsafe docker argument"):
                runner.run(["run", "--label", "value;unexpected"])
        spawn.assert_not_called()

    def test_runner_spawns_only_canonicalized_arguments(self) -> None:
        class StringSubclass(str):
            pass

        runner = restore.DockerRunner("unix:///var/run/docker.sock")
        with patch.object(
            restore.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["docker", "run"], 0, b"", b""),
        ) as spawn:
            runner.run(["run", StringSubclass("safe-argument")])

        spawned_argv = spawn.call_args.args[0]
        self.assertEqual(spawned_argv, ["/usr/bin/docker", "run", "safe-argument"])
        self.assertIs(type(spawned_argv[-1]), str)


def _ok_pass() -> None:
    return None


def _deny(name: str):
    def fail() -> None:
        raise restore.RestoreError(f"eternalctl {name} denied or failed (exit 4)")

    return fail


class FakeRunner:
    """Records docker calls; answers like the CLI against the admitted image."""

    def __init__(
        self,
        *,
        probe_result: dict,
        fail_venv: bool = False,
        create_fails: bool = False,
        healthy: bool = True,
        info_fails: bool = False,
        rootless: bool = False,
        docker_root: str = "/var/lib/docker",
        identity_incomplete: bool = False,
        ps_fails: bool = False,
        active_container_mounts: list[str] | None = None,
        ownership_id: str | None = None,
        stop_fails: bool = False,
        remove_fails: bool = False,
        health_error: Exception | None = None,
    ) -> None:
        self.calls: list[list[str]] = []
        self.inputs: list[bytes | None] = []
        self.probe_result = probe_result
        self.fail_venv = fail_venv
        self.create_fails = create_fails
        self.healthy = healthy
        self.info_fails = info_fails
        self.rootless = rootless
        self.docker_root = docker_root
        self.identity_incomplete = identity_incomplete
        self.ps_fails = ps_fails
        self.active_container_mounts = active_container_mounts or []
        self.ownership_id = ownership_id or CONTAINER_ID
        self.stop_fails = stop_fails
        self.remove_fails = remove_fails
        self.health_error = health_error
        self.container_name: str | None = None

    def run(self, args: list[str], *, check: bool = True, capture: bool = True, input_bytes: bytes | None = None, timeout: float | None = None):
        argv = list(args)
        self.calls.append(argv)
        self.inputs.append(input_bytes)
        returncode = 0
        stdout = b""
        command = argv[0]
        if command == "info":
            if self.info_fails:
                returncode = 1
            elif self.rootless:
                stdout = f"{self.docker_root}|Debian GNU/Linux 12|[rootless]\n".encode()
            elif self.identity_incomplete:
                stdout = f"{self.docker_root}|Debian GNU/Linux 12|\n".encode()
            else:
                stdout = f"{self.docker_root}|Debian GNU/Linux 12|[seccomp,bydefault]\n".encode()
        elif command == "ps":
            if self.ps_fails:
                returncode = 1
            else:
                stdout = ("\n".join(self.active_container_mounts) + ("\n" if self.active_container_mounts else "")).encode("utf-8")
        elif command == "run":
            if self.create_fails:
                returncode = 1
            else:
                self.container_name = argv[argv.index("--name") + 1]
                stdout = (CONTAINER_ID + "\n").encode("utf-8")
        elif command == "exec":
            if "test" in argv and self.fail_venv:
                returncode = 1
            elif "/app/.venv/bin/activate" in argv:
                stdout = json.dumps(self.probe_result).encode("utf-8")
        elif command == "inspect":
            fmt = argv[2] if len(argv) > 2 else ""
            target = argv[-1]
            if "{{.State.Health.Status}}" in fmt:
                if self.health_error is not None:
                    raise self.health_error
                if self.healthy:
                    stdout = b"healthy\n"
                else:
                    returncode = 1  # unknown until the deadline
            elif "{{.Id}}" in fmt:
                if target != self.ownership_id:
                    returncode = 1
                else:
                    stdout = f"{self.ownership_id}|/{self.container_name}|{IMAGE_ID}|{IMAGE_ID}|2026-12-12T00:00:00Z\n".encode()
            elif "Mounts" in fmt:
                mounts = [
                    {"Type": "bind", "Source": source, "Destination": "/data"}
                    for source in self.active_container_mounts
                ]
                stdout = json.dumps(mounts).encode("utf-8")
        elif command == "stop" and self.stop_fails:
            returncode = 1
        elif command == "rm" and self.remove_fails:
            returncode = 1
        return subprocess.CompletedProcess(argv, returncode, stdout, b"")

    def run_invocations(self) -> list[list[str]]:
        return [argv for argv in self.calls if argv and argv[0] == "run"]

    def token_leak(self, token: str) -> bool:
        return any(token in " ".join(argv) for argv in self.calls)


class FakeDeployment:
    """Fixture deployment using eternalctl's actual service-lock helper."""

    def __init__(self, state_dir, data_dir, backup_dir, cred_dir) -> None:
        self.state_dir = state_dir
        self.data_dir = data_dir
        self.backup_dir = backup_dir
        self.cred_dir = cred_dir
        self.config_path = state_dir.parent / "chronos.env"
        self.preflight_calls = []
        self.preflight_error = None

    def _op_lock(self):
        return eternal_operation_lock(self.state_dir / ".eternalctl.lock")

    def restore_acceptance_preflight(self, target_dir, image_id, backup) -> dict:
        self.preflight_calls.append((target_dir, image_id, backup))
        if self.preflight_error is not None:
            raise self.preflight_error
        return {"schemaVersions": []}


class RestoreAcceptanceTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        # As a regular user we cannot chown to 10001:10001, so patch the
        # expected owner to the test's own identity; production defaults stay.
        restore.RESTORED_UID = os.getuid()
        restore.RESTORED_GID = os.getgid()
        self.backup = self.tmp / "backups" / "chronos-20261212-manual.db"
        self.manifest = self.backup.with_suffix(".json")
        self.restore_dir = self.tmp / "restore-d5"
        self.live_dir = self.tmp / "live-data"
        self.credentials = self.tmp / "credentials"
        self.state_dir = self.tmp / "trusted-state"
        self.d4_evidence = self.tmp / "d4" / "result.json"
        self.evidence_file = self.tmp / "d5" / "result.json"
        for directory in (
            self.backup.parent,
            self.restore_dir,
            self.live_dir,
            self.credentials,
            self.state_dir,
            self.d4_evidence.parent,
            self.evidence_file.parent,
        ):
            directory.mkdir(parents=True)
        self.deployment = FakeDeployment(self.state_dir, self.live_dir, self.backup.parent, self.credentials)
        self.restore_dir.chmod(0o700)  # as 'eternalctl chronos-graph restore' prepares the target
        self.d4_evidence.write_text(json.dumps({"marker": MARKER, "memory_id": MEMORY_ID, "project": PROJECT}), encoding="utf-8")

    def _prepare_backup(self, restored_bytes: bytes | None = None) -> None:
        payload = restored_bytes if restored_bytes is not None else b"eternal synthetic backup payload"
        self.backup.write_bytes(payload)
        self.backup.chmod(0o600)
        self.manifest.write_text(
            json.dumps(
                {
                    "file": self.backup.name,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "bytes": len(payload),
                    "schemaVersions": ["0000_system.sql", "0001_initial.sql", "0002_graph.sql", "0003_graph_sync_outbox.sql"],
                }
            ),
            encoding="utf-8",
        )
        db = self.restore_dir / "memories.db"
        db.write_bytes(payload)
        db.chmod(0o600)
        os.chown(db, restore.RESTORED_UID, restore.RESTORED_GID)

    def probe_result(self, *, memory_id: str = MEMORY_ID) -> dict:
        return {
            "initialized": True,
            "status": 200,
            "search": {"results": [{"memory_id": memory_id, "exact": True}]},
        }

    def external_checks(self, *, admission=None, verify_backup=None) -> dict:
        return {
            "admission_check": admission or _ok_pass,
            "verify_backup": verify_backup or _ok_pass,
        }

    def run_acceptance(self, runner: FakeRunner, **overrides):
        defaults = dict(
            backup=self.backup,
            manifest=self.manifest,
            restore_dir=self.restore_dir,
            live_data_dir=self.live_dir,
            backup_dir=None,
            credentials_dir=self.credentials,
            image_id=IMAGE_ID,
            token=TOKEN,
            d4_evidence=self.d4_evidence,
            evidence_file=self.evidence_file,
            docker_host="unix:///var/run/docker.sock",
            ready_timeout=5.0,
            http_timeout=5.0,
            exec_timeout=30.0,
            top_k=10,
            runner=runner,
            external_checks=self.external_checks(),
            deployment=self.deployment,
        )
        defaults.update(overrides)
        return restore.run_restore_acceptance(**defaults)

    # -- happy path ------------------------------------------------------

    def test_full_run_passes_with_isolated_container_and_clean_shutdown(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 0, json.dumps(evidence.get("results", evidence)))
        self.assertTrue(evidence["ok"])
        self.assertTrue(self.evidence_file.exists())
        # evidence file is 0600 and carries neither the token nor the marker
        self.assertEqual(os.stat(self.evidence_file).st_mode & 0o777, 0o600)
        evidence_text = self.evidence_file.read_text(encoding="utf-8")
        self.assertNotIn(TOKEN, evidence_text)
        self.assertNotIn(MARKER, evidence_text)

        run_calls = runner.run_invocations()
        self.assertEqual(len(run_calls), 1)
        run_args = run_calls[0]

        # F-103: every proven D-5 runtime flag is present.
        for flag in ("--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"):
            self.assertIn(flag, run_args)
        idx = {name: run_args.index(name) for name in ("--user", "--memory", "--memory-swap", "--cpus", "--pids-limit", "--stop-timeout")}
        self.assertEqual(run_args[idx["--user"] + 1], f"{restore.RESTORED_UID}:{restore.RESTORED_GID}")
        tmpfs_mounts = [run_args[i + 1] for i, flag in enumerate(run_args) if flag == "--tmpfs"]
        self.assertIn("/tmp:rw,nosuid,nodev,size=1g", tmpfs_mounts)
        self.assertEqual(run_args[idx["--memory"] + 1], "6g")
        self.assertEqual(run_args[idx["--memory-swap"] + 1], "6g")
        self.assertEqual(run_args[idx["--stop-timeout"] + 1], "60")
        self.assertEqual(run_args[idx["--pids-limit"] + 1], "512")
        mounts = [run_args[i + 1] for i, flag in enumerate(run_args) if flag == "--mount"]
        self.assertIn(f"type=bind,source={self.restore_dir.resolve()},target=/data", mounts)
        self.assertIn(f"type=bind,source={self.credentials.resolve()},target=/run/chronos/credentials,readonly", mounts)
        envs = [run_args[i + 1] for i, flag in enumerate(run_args) if flag == "-e"]
        self.assertIn("REMOTE_ALLOWED_HOSTS=127.0.0.1:*", envs)
        self.assertNotIn("-v", run_args)
        self.assertNotIn("-p", run_args)
        self.assertIn(IMAGE_ID, run_args)
        self.assertIn(f"{restore.CONTAINER_NAME_PREFIX}", run_args[run_args.index("--name") + 1])

        # F-105: daemon identity, trusted admission and verify-backup ran before the create.
        self.assertEqual(runner.calls[0][0], "info")
        self.assertEqual(evidence["trusted_checks"], {"tool": "eternalctl", "admission": "PASS", "verify_backup": "PASS"})
        self.assertEqual(evidence["daemon"]["docker_root"], "/var/lib/docker")
        self.assertEqual(evidence["daemon"]["operating_system"], "Debian GNU/Linux 12")

        # Ownership: the full container ID was captured and confirmed via Inspect.
        self.assertEqual(evidence["container"]["container_id"], CONTAINER_ID)
        self.assertTrue(evidence["container"]["created"])
        inspect_ownership = [argv for argv in runner.calls if argv[0] == "inspect" and "{{.Id}}" in argv[2]]
        self.assertEqual(len(inspect_ownership), 1)
        self.assertEqual(inspect_ownership[0][-1], CONTAINER_ID)

        # F-102: the in-container probe is invoked with BOTH stdin flags and the
        # token travelling over stdin only.
        exec_calls = [argv for argv in runner.calls if argv[0] == "exec" and "/app/.venv/bin/activate" in argv]
        self.assertEqual(len(exec_calls), 1)
        exec_args = exec_calls[0]
        self.assertIn("--token-stdin", exec_args)
        self.assertIn("--probe-stdin", exec_args)
        self.assertIn("--timeout", exec_args)
        self.assertNotIn(TOKEN, " ".join(exec_args))
        probe_input_index = [i for i, argv in enumerate(runner.calls) if argv == exec_calls[0]][0]
        self.assertEqual(
            runner.inputs[probe_input_index],
            f"{TOKEN}\n{json.dumps({'query': MARKER, 'project': PROJECT, 'top_k': 10})}\n".encode(),
        )
        # The client script is a read-only bind mount over the existing venv activation file.
        client_mounts = [mount for mount in mounts if "chronosgraph_mcp.py" in mount]
        self.assertEqual(
            client_mounts,
            [f"type=bind,source={(Path(restore.__file__).resolve().parent / 'chronosgraph_mcp.py').resolve()},"
             "target=/app/.venv/bin/activate,readonly"],
        )
        self.assertFalse(any(argv[0] == "cp" for argv in runner.calls))
        self.assertIn("/app/.venv/bin/activate", exec_args)

        # Cleanup: graceful stop first, then rm by captured ID (never -f, never by name).
        stop_calls = [argv for argv in runner.calls if argv[0] == "stop"]
        rm_calls = [argv for argv in runner.calls if argv[0] == "rm"]
        self.assertEqual(len(stop_calls), 1)
        self.assertEqual(stop_calls[0][-1], CONTAINER_ID)
        self.assertEqual(len(rm_calls), 1)
        self.assertEqual(rm_calls[0][-1], CONTAINER_ID)
        self.assertNotIn("-f", rm_calls[0])
        self.assertFalse(runner.token_leak(TOKEN))
        # the backup was preserved byte-for-byte
        self._assert_backup_unchanged()

    def test_admission_and_backup_checks_use_the_same_trusted_config(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        eternalctl_calls = []

        with patch.object(restore, "run_eternalctl", side_effect=lambda args, **_kwargs: eternalctl_calls.append(args)):
            code, _ = self.run_acceptance(runner, external_checks={})

        config = str(self.deployment.config_path)
        self.assertEqual(code, 0)
        self.assertEqual(eternalctl_calls[0][:3], ["chronos-graph", "--config", config])
        self.assertEqual(eternalctl_calls[1][:3], ["chronos-graph", "--config", config])
        self.assertIn("admission-check", eternalctl_calls[0])
        self.assertIn("verify-backup", eternalctl_calls[1])

    def _assert_backup_unchanged(self) -> None:
        payload = self.backup.read_bytes()
        self.assertEqual(hashlib.sha256(payload).hexdigest(), json.loads(self.manifest.read_text(encoding="utf-8"))["sha256"])

    def test_daemon_identity_rootless_refused_before_any_container(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), rootless=True)
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("rootless", str(ctx.exception))
        self.assertEqual(runner.run_invocations(), [])
        self.assertEqual([argv for argv in runner.calls if argv[0] == "rm"], [])

    def test_daemon_identity_unreadable_fail_closed(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), info_fails=True)
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("fail-closed", str(ctx.exception))
        self.assertEqual(runner.run_invocations(), [])

    def test_daemon_identity_with_unexpected_docker_root_refused(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), docker_root="/rootless/docker")
        with self.assertRaisesRegex(restore.RestoreError, "identity incomplete"):
            self.run_acceptance(runner)
        self.assertEqual(runner.run_invocations(), [])

    def test_daemon_identity_with_missing_security_options_refused(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), identity_incomplete=True)
        with self.assertRaisesRegex(restore.RestoreError, "identity incomplete"):
            self.run_acceptance(runner)
        self.assertEqual(runner.run_invocations(), [])

    def test_active_container_mounting_restore_dir_refused(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), active_container_mounts=[str(self.restore_dir.resolve())])
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("second writer", str(ctx.exception))
        self.assertEqual(runner.run_invocations(), [])

    def test_active_container_mounting_parent_of_restore_dir_refused(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(
            probe_result=self.probe_result(),
            active_container_mounts=[str(self.restore_dir.parent.resolve())],
        )
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("second writer", str(ctx.exception))
        self.assertEqual(runner.run_invocations(), [])

    def test_ps_fails_fail_closed(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), ps_fails=True)
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("fail-closed", str(ctx.exception))
        self.assertEqual(runner.run_invocations(), [])

    # -- failure and refusal paths ---------------------------------------

    def test_create_failure_records_evidence_without_cleanup(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), create_fails=True)
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 1)
        self.assertFalse(evidence["container"]["created"])
        self.assertIn("no ownership evidence", evidence["container"]["cleanup"])
        # never rm -f by name alone on a failed create
        self.assertEqual([argv for argv in runner.calls if argv[0] == "rm"], [])
        self.assertEqual([argv for argv in runner.calls if argv[0] == "stop"], [])
        self.assertTrue(self.evidence_file.exists())

    def test_create_os_error_records_safe_r01_evidence_without_cleanup(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with patch.object(restore, "run_container", side_effect=OSError("server response")):
            code, evidence = self.run_acceptance(runner)

        self.assertEqual(code, 1)
        r01 = next(item for item in evidence["results"] if item["id"] == "R01")
        self.assertEqual(r01["status"], "FAIL")
        self.assertEqual(r01["detail"], "create failed: OSError")
        self.assertEqual(evidence["container"]["error"], "OSError")
        self.assertIn("no ownership evidence", evidence["container"]["cleanup"])
        self.assertFalse(any(argv[0] in ("stop", "rm") for argv in runner.calls))

    def test_ownership_mismatch_refuses_cleanup_and_probe(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        # the Inspect answers with a different image: the ID exists but does not
        # match the recorded admission; ownership is not confirmed.
        other_image = "sha256:" + "de" * 32
        original_run = runner.run

        def run(args, **kwargs):
            if args and args[0] == "inspect" and len(args) > 2 and "{{.Id}}" in args[2]:
                self.calls = runner.calls  # keep recording via closure below
                argv = list(args)
                runner.calls.append(argv)
                stdout = f"{CONTAINER_ID}|/{runner.container_name}|{other_image}|{other_image}|2026-12-12T00:00:00Z\n".encode()
                return subprocess.CompletedProcess(argv, 0, stdout, b"")
            return original_run(args, **kwargs)

        runner.run = run  # type: ignore[method-assign]
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 1)
        self.assertIn("does not run the requested image ID", evidence["container"]["error"])
        self.assertIn("ownership not confirmed", evidence["container"]["cleanup"])
        self.assertEqual([argv for argv in runner.calls if argv[0] == "rm"], [])
        self.assertEqual([argv for argv in runner.calls if argv[0] == "stop"], [])
        results = [item for item in evidence["results"] if item["id"] == "R01"]
        self.assertEqual(results[0]["status"], "FAIL")

    def test_ownership_subprocess_error_records_safe_r01_without_cleanup(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with patch.object(restore, "verify_ownership", side_effect=subprocess.SubprocessError("server response")):
            code, evidence = self.run_acceptance(runner)

        self.assertEqual(code, 1)
        r01 = next(item for item in evidence["results"] if item["id"] == "R01")
        self.assertEqual(r01["status"], "FAIL")
        self.assertEqual(r01["detail"], "ownership not confirmed: SubprocessError")
        self.assertEqual(evidence["container"]["error"], "SubprocessError")
        self.assertEqual(evidence["container"]["cleanup"], "skipped: ownership not confirmed")
        self.assertFalse(any(argv[0] in ("stop", "rm") for argv in runner.calls))

    def test_health_never_reached_fails_and_still_cleans_up(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), healthy=False)
        with patch.object(restore.time, "sleep", lambda *_: None):
            code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 1)
        results = {item["id"]: item["status"] for item in evidence["results"]}
        self.assertEqual(results["R01"], "FAIL")
        self.assertTrue(evidence["container"]["cleanup"]["removed"])
        self.assertFalse(evidence["ok"])
        # no probe was attempted
        self.assertEqual([argv for argv in runner.calls if argv[0] == "exec" and "/app/.venv/bin/activate" in argv], [])

    def test_probe_subprocess_and_os_errors_are_safe_failures_with_cleanup_evidence(self) -> None:
        for error in (
            subprocess.SubprocessError("response secret"),
            OSError("response secret"),
        ):
            with self.subTest(error=type(error).__name__):
                self._prepare_backup()
                self.evidence_file = self.tmp / f"evidence-{type(error).__name__}.json"
                runner = FakeRunner(probe_result=self.probe_result(), health_error=error)
                code, evidence = self.run_acceptance(runner)

                self.assertEqual(code, 1)
                r01 = next(item for item in evidence["results"] if item["id"] == "R01")
                self.assertEqual(r01["status"], "FAIL")
                self.assertIn(type(error).__name__, r01["detail"])
                self.assertNotIn("response secret", r01["detail"])
                self.assertTrue(evidence["container"]["cleanup"]["stopped"])
                self.assertTrue(evidence["container"]["cleanup"]["removed"])
                saved = json.loads(self.evidence_file.read_text(encoding="utf-8"))
                self.assertEqual(saved["container"]["cleanup"], evidence["container"]["cleanup"])

    def test_evidence_file_must_not_exist(self) -> None:
        self._prepare_backup()
        self.evidence_file.write_text("{}\n", encoding="utf-8")
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("already exists", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_backup_checksum_mismatch_refused(self) -> None:
        self._prepare_backup()
        self.manifest.write_text(
            json.dumps({"file": self.backup.name, "sha256": "0" * 64, "bytes": 1, "schemaVersions": ["0000_system.sql"]}),
            encoding="utf-8",
        )
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("checksum mismatch", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_restored_db_not_byte_identical_refused(self) -> None:
        self._prepare_backup()
        db = self.restore_dir / "memories.db"
        db.write_bytes(b"tampered payload")
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("not byte-identical", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_missing_restored_db_refused(self) -> None:
        payload = b"payload"
        self.backup.write_bytes(payload)
        self.manifest.write_text(
            json.dumps({"file": self.backup.name, "sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload), "schemaVersions": []}),
            encoding="utf-8",
        )
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("no regular memories.db", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_symlinked_restored_db_refused(self) -> None:
        self._prepare_backup()
        db = self.restore_dir / "memories.db"
        backup_db = self.tmp / "elsewhere.db"
        backup_db.write_bytes(db.read_bytes())
        db.unlink()
        db.symlink_to(backup_db)
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("symlink", str(ctx.exception))
        self.assertEqual(runner.calls, [])
        db.unlink()
        db.write_bytes(self.backup.read_bytes())

    def test_hardlinked_restored_db_refused(self) -> None:
        self._prepare_backup()
        db = self.restore_dir / "memories.db"
        sibling = self.restore_dir / "copy.db"
        os.link(db, sibling)
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("hard link", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_shared_inode_with_live_db_refused(self) -> None:
        self._prepare_backup()
        db = self.restore_dir / "memories.db"
        live_db = self.live_dir / "memories.db"
        os.link(db, live_db)
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        # sharing one inode with the live database necessarily means a second link
        self.assertTrue("hard link" in str(ctx.exception) or "shares an inode" in str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_unreadable_live_database_inode_refuses_before_docker(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        original_stat = os.stat
        live_db = self.live_dir / "memories.db"

        def fail_live_stat(path, *args, **kwargs):
            if Path(path) == live_db:
                raise PermissionError("fixture denies stat")
            return original_stat(path, *args, **kwargs)

        with patch.object(restore.os, "stat", side_effect=fail_live_stat):
            with self.assertRaisesRegex(restore.RestoreError, "inode separation"):
                self.run_acceptance(runner)

        self.assertEqual(runner.calls, [])

    def test_restore_dir_symlink_or_wrong_mode_refused(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        self.restore_dir.chmod(0o755)
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("0700", str(ctx.exception))
        self.restore_dir.chmod(0o700)
        self.assertEqual(runner.calls, [])

    def test_restore_dir_overlapping_live_data_refused(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner, restore_dir=self.live_dir)
        self.assertIn("live data directory", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_restore_dir_overlapping_backup_dir_refused(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner, restore_dir=self.backup.parent, backup_dir=self.backup.parent)
        self.assertIn("backup directory", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_configured_live_directory_mismatch_refused_before_docker(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaisesRegex(restore.RestoreError, "CHRONOS_DATA_DIR"):
            self.run_acceptance(runner, live_data_dir=self.tmp / "other-live")
        self.assertEqual(runner.calls, [])

    def test_configured_backup_directory_mismatch_refused_before_docker(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaisesRegex(restore.RestoreError, "CHRONOS_BACKUP_DIR"):
            self.run_acceptance(runner, backup_dir=self.tmp / "other-backups")
        self.assertEqual(runner.calls, [])

    def test_configured_credentials_directory_mismatch_refused_before_docker(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaisesRegex(restore.RestoreError, "CHRONOS_CREDENTIALS_DIR"):
            self.run_acceptance(runner, credentials_dir=self.tmp / "other-credentials")
        self.assertEqual(runner.calls, [])

    def test_manifest_must_be_the_manifest_paired_with_backup(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        alternate = self.tmp / "alternate.json"
        alternate.write_text(self.manifest.read_text(encoding="utf-8"), encoding="utf-8")
        with self.assertRaisesRegex(restore.RestoreError, "manifest paired"):
            self.run_acceptance(runner, manifest=alternate)
        self.assertEqual(runner.calls, [])

    def test_non_full_image_id_refused_before_docker_run(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner, image_id="eternal/chronos-graph:tag")
        self.assertIn("sha256", str(ctx.exception))
        self.assertEqual(runner.run_invocations(), [])

    def test_admission_denied_refuses_before_docker(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner, external_checks=self.external_checks(admission=_deny("admission-check")))
        self.assertIn("denied or failed", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_credential_preflight_failure_is_refused_before_docker(self) -> None:
        self._prepare_backup()
        self.deployment.preflight_error = PreflightError(["credential registry invalid"])
        runner = FakeRunner(probe_result=self.probe_result())

        with self.assertRaisesRegex(restore.RestoreError, "credential registry invalid"):
            self.run_acceptance(runner)

        self.assertEqual(runner.calls, [])
        with eternal_operation_lock(self.state_dir / ".eternalctl.lock"):
            pass

    def test_verify_backup_denied_refuses_before_docker(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner, external_checks=self.external_checks(verify_backup=_deny("verify-backup")))
        self.assertIn("denied or failed", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_operation_lock_refuses_concurrent_run(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        lock_path = self.state_dir / ".eternalctl.lock"
        with eternal_operation_lock(lock_path):
            with self.assertRaises(restore.RestoreError) as ctx:
                self.run_acceptance(runner)
            self.assertIn("lock", str(ctx.exception))
            self.assertEqual(runner.calls, [])

    def test_acceptance_holds_eternalctl_lock_while_running(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        original_run = runner.run
        rejected = []

        def check_lock(args, **kwargs):
            if args and args[0] == "info":
                with self.assertRaises(EternalError):
                    with eternal_operation_lock(self.state_dir / ".eternalctl.lock"):
                        pass
                rejected.append(True)
            return original_run(args, **kwargs)

        runner.run = check_lock
        code, _ = self.run_acceptance(runner)

        self.assertEqual(code, 0)
        self.assertEqual(rejected, [True])
        with eternal_operation_lock(self.state_dir / ".eternalctl.lock"):
            pass

    def test_probe_mismatch_fails_and_still_cleans_up(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(memory_id="9" * 8))
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 1)
        result = evidence["results"][0]
        self.assertEqual(result["id"], "R01")
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("memory_id_match", result["detail"])
        cleanup = evidence["container"]["cleanup"]
        self.assertTrue(cleanup["stopped"])
        self.assertTrue(cleanup["removed"])
        rm_calls = [argv for argv in runner.calls if argv[0] == "rm"]
        self.assertEqual(len(rm_calls), 1)
        self.assertEqual(rm_calls[0][-1], CONTAINER_ID)

    def test_search_failure_records_fail_and_cleans_up(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result={"initialized": True, "status": 200, "search": {"error": "tool_error"}})
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 1)
        result = evidence["results"][0]
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("search failed", result["detail"])
        self.assertTrue(evidence["container"]["cleanup"]["removed"])

    def test_unknown_outcome_never_implied_probes_memory_id_only(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result={"initialized": True, "status": 200, "search": {"results": [{"memory_id": MEMORY_ID, "exact": True}]}})
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 0)
        # search results carry memory_id (upstream contract), never a bare "id"
        self.assertEqual(evidence["probe"]["search"]["results"][0]["memory_id"], MEMORY_ID)
        self.assertNotIn("id", evidence["probe"]["search"]["results"][0])

    def test_cleanup_failure_is_never_pass(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), remove_fails=True)
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 1)
        results = {item["id"]: item["status"] for item in evidence["results"]}
        self.assertEqual(results["R01"], "PASS")
        self.assertEqual(results["R02"], "FAIL")
        self.assertFalse(evidence["ok"])
        stop_calls = [argv for argv in runner.calls if argv[0] == "stop"]
        self.assertEqual(len(stop_calls), 1)

    def test_cleanup_exception_is_a_safe_r02_failure_saved_to_evidence(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with patch.object(restore, "attempt_cleanup", side_effect=OSError("cleanup secret")):
            code, evidence = self.run_acceptance(runner)

        self.assertEqual(code, 1)
        r02 = next(item for item in evidence["results"] if item["id"] == "R02")
        self.assertEqual(r02["status"], "FAIL")
        cleanup = evidence["container"]["cleanup"]
        self.assertEqual(cleanup["failed"], "OSError")
        self.assertNotIn("cleanup secret", json.dumps(cleanup))
        saved = json.loads(self.evidence_file.read_text(encoding="utf-8"))
        self.assertEqual(saved["container"]["cleanup"], cleanup)

    def test_stop_failure_is_never_pass(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), stop_fails=True)
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 1)
        results = {item["id"]: item["status"] for item in evidence["results"]}
        self.assertEqual(results["R02"], "FAIL")
        self.assertFalse(evidence["ok"])

    def test_venv_missing_refused_without_probe(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), fail_venv=True)
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 1)
        result = evidence["results"][0]
        self.assertEqual(result["id"], "R01")
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("virtualenv", result["detail"])
        probe_calls = [argv for argv in runner.calls if argv[0] == "exec" and "/app/.venv/bin/activate" in argv]
        self.assertEqual(probe_calls, [])
        # cleanup still performed for the container the script created
        self.assertEqual(len([argv for argv in runner.calls if argv[0] == "rm"]), 1)

    def test_exec_timeout_must_exceed_http_timeout(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner, exec_timeout=5.0, http_timeout=5.0)
        self.assertIn("must exceed", str(ctx.exception))

    def test_non_finite_timeouts_refused(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        for name, value in (("--ready-timeout", float("inf")), ("--http-timeout", float("nan")), ("--exec-timeout", 0.0)):
            with self.subTest(flag=name):
                kwargs = {
                    "ready_timeout": 300.0,
                    "http_timeout": 45.0,
                    "exec_timeout": 90.0,
                }
                key = name.removeprefix("--").replace("-", "_")
                kwargs[key] = value
                with self.assertRaises(restore.RestoreError) as ctx:
                    self.run_acceptance(runner, **kwargs)
                self.assertIn("finite positive", str(ctx.exception))

    # -- CLI-level refusals (no docker, no server) ------------------------

    def test_refuses_to_run_docker_when_evidence_exists(self) -> None:
        self._prepare_backup()
        self.evidence_file.write_text("{}\n", encoding="utf-8")
        result = subprocess.run(
            [
                "python3",
                str(MODULE_PATH),
                "--backup", str(self.backup),
                "--manifest", str(self.manifest),
                "--restore-dir", str(self.restore_dir),
                "--live-data-dir", str(self.live_dir),
                "--credentials-dir", str(self.credentials),
                "--image", IMAGE_ID,
                "--token-stdin",
                "--d4-evidence", str(self.d4_evidence),
                "--evidence-file", str(self.evidence_file),
            ],
            input=TOKEN + "\n",
            capture_output=True,
            text=True,
            timeout=30,
            cwd=self.tmp,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("REFUSED", result.stderr)

    def test_token_file_mode_refused_at_cli(self) -> None:
        self._prepare_backup()
        token_file = self.tmp / "token"
        token_file.write_text(TOKEN, encoding="utf-8")
        token_file.chmod(0o644)
        result = subprocess.run(
            [
                "python3",
                str(MODULE_PATH),
                "--backup", str(self.backup),
                "--manifest", str(self.manifest),
                "--restore-dir", str(self.restore_dir),
                "--live-data-dir", str(self.live_dir),
                "--credentials-dir", str(self.credentials),
                "--image", IMAGE_ID,
                "--token-file", str(token_file),
                "--d4-evidence", str(self.d4_evidence),
                "--evidence-file", str(self.evidence_file),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            cwd=self.tmp,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("0600", result.stderr)


if __name__ == "__main__":
    unittest.main()
