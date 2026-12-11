"""Offline acceptance tests for scripts/acceptance/chronosgraph_restore.py.

Docker is never contacted: a FakeRunner records every docker invocation and
replies like the real CLI would against the admitted image. The live service,
its container and the real backup directories are not touched.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import unittest

from helpers import REPO, TempDirTestCase

MODULE_PATH = REPO / "scripts" / "acceptance" / "chronosgraph_restore.py"
IMAGE_ID = "sha256:" + "dc" * 32
TOKEN = "cgr_" + ("5c" * 20)
PROJECT = "eternal-synthetic"
MARKER = "eternal-synthetic marker d4e0815cdeadbeef"
MEMORY_ID = "752bc887-c083-4b1e-8ebb-fdab1f1df943"


def _load_module():
    spec = importlib.util.spec_from_file_location("chronosgraph_restore", MODULE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


restore = _load_module()


class FakeRunner:
    """Records docker calls; answers like the CLI against the admitted image."""

    def __init__(self, *, probe_result: dict, fail_venv: bool = False, remove_fails: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.probe_result = probe_result
        self.fail_venv = fail_venv
        self.remove_fails = remove_fails

    def run(self, args: list[str], *, check: bool = True, capture: bool = True, input_bytes: bytes | None = None, timeout: float | None = None):
        argv = list(args)
        self.calls.append(argv)
        returncode = 0
        stdout = b""
        stderr = b""
        if argv[0] == "exec":
            if "test" in argv and self.fail_venv:
                returncode = 1
            elif any("chronosgraph_mcp.py" in arg for arg in argv):
                stdout = json.dumps(self.probe_result).encode("utf-8")
        elif argv[0] == "inspect":
            stdout = b"healthy\n"
        elif argv[0] == "rm" and self.remove_fails:
            returncode = 1
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)

    def run_invocations(self) -> list[list[str]]:
        return [argv for argv in self.calls if argv and argv[0] == "run"]

    def token_leak(self, token: str) -> bool:
        return any(token in " ".join(argv) for argv in self.calls)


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
        self.d4_evidence = self.tmp / "d4" / "result.json"
        self.evidence_file = self.tmp / "d5" / "result.json"
        for directory in (self.backup.parent, self.restore_dir, self.live_dir, self.credentials, self.d4_evidence.parent, self.evidence_file.parent):
            directory.mkdir(parents=True)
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
            "search": {"results": [{"id": memory_id, "exact": True}]},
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
            docker_host="unix:///tmp/opencode/fake-docker.sock",
            ready_timeout=5.0,
            exec_timeout=5.0,
            top_k=10,
            runner=runner,
        )
        defaults.update(overrides)
        return restore.run_restore_acceptance(**defaults)

    # -- happy path ------------------------------------------------------

    def test_full_run_passes_with_isolated_container_and_cleanup(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 0, json.dumps(evidence.get("results", evidence)))
        self.assertTrue(evidence["ok"])
        self.assertTrue(self.evidence_file.exists())

        # Exactly one docker run; the fixed image, no network, never pulled, read-only root.
        run_calls = runner.run_invocations()
        self.assertEqual(len(run_calls), 1)
        run_args = run_calls[0]
        for flag in ("--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL"):
            self.assertIn(flag, run_args)
        self.assertIn(IMAGE_ID, run_args)
        self.assertIn("eternal-restore-accepted-", run_args[run_args.index("--name") + 1])
        self.assertIn(f"{self.restore_dir.resolve()}:/data", run_args)
        self.assertIn(f"{self.credentials.resolve()}:/run/chronos/credentials:ro", run_args)

        # Cleanup removes exactly the container the script created.
        rm_calls = [argv for argv in runner.calls if argv[0] == "rm"]
        self.assertEqual(len(rm_calls), 1)
        self.assertEqual(rm_calls[0][-1], run_args[run_args.index("--name") + 1])

        # The token never appears in any recorded argv, and the evidence carries none of it.
        self.assertFalse(runner.token_leak(TOKEN))
        evidence_text = json.dumps(evidence)
        self.assertNotIn(TOKEN, evidence_text)
        self.assertNotIn(MARKER, evidence_text)

    def test_run_args_do_not_publish_ports_or_allow_pulls(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        self.run_acceptance(runner)
        run_args = runner.run_invocations()[0]
        self.assertNotIn("-p", run_args)
        self.assertNotIn("--publish", run_args)
        # no pull flag other than "never"
        pulls = [run_args[i + 1] for i, flag in enumerate(run_args) if flag == "--pull"]
        self.assertEqual(pulls, ["never"])

    # -- failure and refusal paths ---------------------------------------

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
        self.assertIn("no memories.db", str(ctx.exception))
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

    def test_non_full_image_id_refused_before_docker_run(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result())
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner, image_id="eternal/chronos-graph:tag")
        self.assertIn("sha256", str(ctx.exception))
        self.assertEqual(runner.run_invocations(), [])

    def test_probe_mismatch_fails_and_still_cleans_up(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(memory_id="9" * 8))
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 1)
        result = evidence["results"][0]
        self.assertEqual(result["id"], "R01")
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("memory_id_match", result["detail"])
        self.assertTrue(evidence["container"]["removed"])
        rm_calls = [argv for argv in runner.calls if argv[0] == "rm"]
        self.assertEqual(len(rm_calls), 1)

    def test_unknown_outcome_never_implied(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result={"initialized": True, "status": 200, "search": {"results": [{"id": MEMORY_ID, "exact": True}]}})
        code, evidence = self.run_acceptance(runner)
        self.assertEqual(code, 0)
        self.assertEqual(
            [item["status"] for item in evidence["results"]],
            ["PASS"],
        )

    def test_venv_missing_refused_without_probe(self) -> None:
        self._prepare_backup()
        runner = FakeRunner(probe_result=self.probe_result(), fail_venv=True)
        with self.assertRaises(restore.RestoreError) as ctx:
            self.run_acceptance(runner)
        self.assertIn("virtualenv", str(ctx.exception))
        probe_calls = [argv for argv in runner.calls if "-i" in argv and any("chronosgraph_mcp.py" in arg for arg in argv)]
        self.assertEqual(probe_calls, [])
        # cleanup still attempted for the container the script created
        self.assertEqual(len([argv for argv in runner.calls if argv[0] == "rm"]), 1)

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
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("REFUSED", result.stderr)


if __name__ == "__main__":
    unittest.main()
