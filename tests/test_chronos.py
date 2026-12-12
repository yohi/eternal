"""ChronosGraph deployment: preflight, lifecycle, credentials, backup/restore, rollback."""

from __future__ import annotations

import json
import os
import sqlite3
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from helpers import (
    GIB,
    HOSTNAME,
    IMAGE_A,
    IMAGE_B,
    TOKEN_HASH_B,
    FakeClock,
    FakeRunner,
    ProbeScript,
    TempDirTestCase,
    admission_doc,
    registry_doc,
    write_env,
    write_json,
    write_mountinfo,
)

from eternal import ops
from eternal.chronos import ChronosDeployment, Host, _copy_fsync, _is_guard_rule, _sqlite_backup, validate_registry_doc
from eternal.common import AdmissionError, Checks, EternalError, PreflightError, Result

GUARD = {
    "DOCKER-USER": "-A DOCKER-USER -i br-eternal-cg -m conntrack ! --ctstate RELATED,ESTABLISHED -j DROP",
    "INPUT": "-A INPUT -i br-eternal-cg -m conntrack ! --ctstate RELATED,ESTABLISHED -j DROP",
}


class CopyFsyncTests(TempDirTestCase):
    def test_copy_failure_removes_only_its_partial_destination(self) -> None:
        src = self.tmp / "source"
        dest = self.tmp / "destination"
        src.write_bytes(b"payload")
        with mock.patch("eternal.chronos.shutil.copyfileobj", side_effect=OSError("copy failed")):
            with self.assertRaisesRegex(OSError, "copy failed"):
                _copy_fsync(src, dest)
        self.assertFalse(dest.exists())

    def test_copy_failure_preserves_replacement_at_destination_path(self) -> None:
        src = self.tmp / "source"
        dest = self.tmp / "destination"
        src.write_bytes(b"payload")

        def replace_then_fail(_source, _target, _length) -> None:  # noqa: ANN001
            dest.unlink()
            dest.write_bytes(b"replacement")
            raise OSError("copy failed")

        with mock.patch("eternal.chronos.shutil.copyfileobj", side_effect=replace_then_fail):
            with self.assertRaisesRegex(OSError, "copy failed"):
                _copy_fsync(src, dest)
        self.assertEqual(dest.read_bytes(), b"replacement")


class ChronosFixture(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        t = self.tmp
        self.state = t / "state"
        self.data = self.state / "data"
        self.backups = self.state / "backups"
        self.creds = t / "credentials"
        for path, mode in ((self.state, 0o700), (self.data, 0o700), (self.backups, 0o700), (self.creds, 0o750)):
            path.mkdir(parents=True, exist_ok=True)
            os.chmod(path, mode)
        self.registry = write_json(self.creds / "registry.json", registry_doc(), mode=0o440)
        self.admission_path = write_json(t / "admission.json", admission_doc("chronos-graph", "pilot-synthetic"))
        self.mountinfo = write_mountinfo(t / "mountinfo", {"/": "ext4"})
        self.config = write_env(
            t / "chronos.env",
            {
                "ETERNAL_SERVICE_ID": "chronos-graph",
                "ETERNAL_ENVIRONMENT_ID": "pilot-synthetic",
                "ETERNAL_HOST_ID": HOSTNAME,
                "ETERNAL_ADMISSION_FILE": str(self.admission_path),
                "CHRONOS_STATE_DIR": str(self.state),
                "CHRONOS_DATA_DIR": str(self.data),
                "CHRONOS_BACKUP_DIR": str(self.backups),
                "CHRONOS_CREDENTIALS_DIR": str(self.creds),
                "CHRONOS_INGRESS_HOSTS": "cg-host.example.ts.net:8443",
            },
        )
        self.runner = FakeRunner()
        self.runner.on(
            ("iptables", "-S", "FORWARD"),
            Result(0, "-P FORWARD ACCEPT\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n"),
        )
        self.runner.on(("iptables", "-S", "DOCKER-USER"), Result(0, "-N DOCKER-USER\n" + GUARD["DOCKER-USER"] + "\n"))
        self.runner.on(("iptables", "-S", "INPUT"), Result(0, "-P INPUT ACCEPT\n" + GUARD["INPUT"] + "\n"))
        self.runner.on(("docker", "info"), Result(0, "/var/lib/docker\n"))
        self.probe = ProbeScript({"/readyz": ops.Probe(200, "{}"), "/healthz": ops.Probe(200, "{}")})
        self.free = 100 * GIB
        self.chowned: list[tuple[Path, int, int]] = []
        self.host = Host(
            runner=self.runner,
            mountinfo=self.mountinfo,
            free_fn=lambda _p: self.free,
            hostname=HOSTNAME,
            chown=lambda p, u, g: self.chowned.append((p, u, g)),
            euid=lambda: 0,
            sleep=lambda _s: None,
            clock=FakeClock(),
            probe=self.probe,
            root_uid=self.uid,
            runtime_uid=self.uid,
            runtime_gid=self.gid,
        )

    def dep(self) -> ChronosDeployment:
        return ChronosDeployment(self.config, self.host)

    def record_artifacts(self, dep: ChronosDeployment, schema_a: list[str], schema_b: list[str] | None = None) -> None:
        data = dep.state.load()
        data["artifacts"][IMAGE_A] = {"tag": "eternal/chronos-graph:aaaaaaaaaaaa", "schemaVersions": schema_a}
        if schema_b is not None:
            data["artifacts"][IMAGE_B] = {"tag": "eternal/chronos-graph:bbbbbbbbbbbb", "schemaVersions": schema_b}
        dep.state.save(data)

    def script_docker(self, image_for_tag: dict[str, str], running_image: str) -> None:
        def inspect(argv: list[str]) -> Result:
            image = image_for_tag.get(argv[-1])
            return Result(0, image + "\n") if image else Result(1, "", "no such image")

        self.runner.on(("docker", "image", "inspect"), inspect)
        self.runner.on(("docker", "inspect", "--format", "{{.Image}}"), Result(0, running_image + "\n"))
        self.runner.on(("docker", "compose"), self._compose)
        self.compose_running = False

    def _compose(self, argv: list[str]) -> Result:
        if "exec" in argv:
            # Simulates the upstream online backup command (SQLite backup API).
            out = self.data / Path(argv[argv.index("--output") + 1]).name
            src = sqlite3.connect(self.data / "memories.db")
            dst = sqlite3.connect(out)
            src.backup(dst)
            dst.close()
            src.close()
            return Result(0, "")
        if "up" in argv:
            self.compose_running = True
        if "down" in argv:
            self.compose_running = False
        if "ps" in argv:
            return Result(0, "cid123\n" if self.compose_running else "")
        return Result(0, "")

    def make_db(self, path: Path, versions: list[str]) -> None:
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMP)")
        conn.executemany("INSERT INTO schema_migrations (version) VALUES (?)", [(v,) for v in versions])
        conn.execute("CREATE TABLE memories (id TEXT, content TEXT)")
        conn.execute("INSERT INTO memories VALUES ('m1', 'synthetic-marker')")
        conn.commit()
        conn.close()
        os.chmod(path, 0o600)


class PreflightTests(ChronosFixture):
    def test_valid_fixture_passes(self) -> None:
        checks = self.dep().preflight()
        self.assertEqual(checks.failures, [])

    def assertFails(self, needle: str) -> None:  # noqa: N802
        checks = self.dep().preflight()
        self.assertTrue(any(needle in f for f in checks.failures), checks.failures)

    def test_data_dir_mode(self) -> None:
        os.chmod(self.data, 0o755)
        self.assertFails("data directory mode")

    def test_network_filesystem_refused(self) -> None:
        write_mountinfo(self.mountinfo, {"/": "ext4", str(self.data): "nfs4"})
        self.assertFails("not an approved local filesystem")

    def test_disk_capacity(self) -> None:
        self.free = 1 * GIB
        self.assertFails("below the required")

    def test_registry_permissions_and_schema(self) -> None:
        os.chmod(self.registry, 0o460)
        self.assertFails("forbidden permissions")
        os.chmod(self.registry, 0o640)
        doc = registry_doc()
        doc["credentials"][0]["tools"] = ["memory_save", "memory_delete"]
        write_json(self.registry, doc, mode=0o440)
        self.assertFails("schema invalid")

    def test_registry_directory_is_searchable_by_runtime_uid(self) -> None:
        dep = self.dep()
        dep.host.runtime_uid = self.uid + 1
        dep.host.runtime_gid = self.creds.stat().st_gid
        os.chmod(self.creds, 0o700)
        self.assertTrue(any("not searchable" in failure for failure in dep.preflight().failures))
        os.chmod(self.creds, 0o750)
        self.assertFalse(any("not searchable" in failure for failure in dep.preflight().failures))

    def test_registry_dummy_hash_and_no_active(self) -> None:
        doc = registry_doc()
        doc["credentials"][0]["token_sha256"] = "0" * 64
        write_json(self.registry, doc, mode=0o440)
        self.assertFails("dummy example hash")
        write_json(self.registry, registry_doc(revoked=True), mode=0o440)
        self.assertFails("no active credential")

    def test_egress_guard_missing(self) -> None:
        self.runner.on(("iptables", "-S", "INPUT"), Result(0, "-P INPUT ACCEPT\n"))
        self.assertFails("egress guard is missing")
        self.runner.available.discard("iptables")
        self.assertFails("iptables not found")

    def test_host_identity(self) -> None:
        self.host.hostname = "another-host"
        self.assertFails("ETERNAL_HOST_ID does not match")

    def test_build_capacity(self) -> None:
        self.free = 10 * GIB
        checks = self.dep().preflight(for_build=True)
        self.assertTrue(any("Docker root free space" in f for f in checks.failures))


class ConfigTests(ChronosFixture):
    def test_overlapping_data_and_backup_refused(self) -> None:
        text = self.config.read_text().replace(f"CHRONOS_BACKUP_DIR={self.backups}", f"CHRONOS_BACKUP_DIR={self.data}/b")
        self.config.write_text(text)
        with self.assertRaises(EternalError):
            self.dep()

    def test_state_must_contain_data_and_backups_without_aliasing(self) -> None:
        cases = (
            (f"CHRONOS_STATE_DIR={self.state}", f"CHRONOS_STATE_DIR={self.data}/state"),
            (f"CHRONOS_DATA_DIR={self.data}", f"CHRONOS_DATA_DIR={self.state}"),
        )
        for original, replacement in cases:
            with self.subTest(replacement=replacement):
                self.config.write_text(self.config.read_text().replace(original, replacement))
                with self.assertRaises(EternalError):
                    self.dep()
                self.config.write_text(self.config.read_text().replace(replacement, original))

    def test_wildcard_ingress_host_refused(self) -> None:
        self.config.write_text(self.config.read_text().replace("cg-host.example.ts.net:8443", "*:8443"))
        with self.assertRaises(EternalError):
            self.dep()

    def test_allowed_hosts_composition(self) -> None:
        self.assertEqual(self.dep().remote_allowed_hosts(), "127.0.0.1:*,cg-host.example.ts.net:8443")


class LifecycleTests(ChronosFixture):
    def test_start_verifies_image_and_waits_ready(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql"])
        self.script_docker({"eternal/chronos-graph:aaaaaaaaaaaa": IMAGE_A}, IMAGE_A)
        dep.start(IMAGE_A)
        up = [c for c in self.runner.calls if c[0][:2] == ["docker", "compose"] and "up" in c[0]]
        self.assertEqual(len(up), 1)
        argv, env = up[0]
        self.assertIn("--pull", argv)
        self.assertEqual(argv[argv.index("--pull") + 1], "never")
        self.assertEqual(env["CHRONOS_IMAGE"], "eternal/chronos-graph:aaaaaaaaaaaa")
        self.assertEqual(env["DOCKER_HOST"], "unix:///var/run/docker.sock")
        self.assertNotIn("DOCKER_CONTEXT", env)
        self.assertNotIn("DOCKER_CONFIG", env)
        self.assertEqual(env["CHRONOS_REMOTE_ALLOWED_HOSTS"], "127.0.0.1:*,cg-host.example.ts.net:8443")
        self.assertEqual(dep.state.load()["current"], IMAGE_A)

    def test_start_refuses_unapproved_image(self) -> None:
        doc = admission_doc("chronos-graph", "pilot-synthetic")
        doc["artifact"]["approvedImageIds"] = [IMAGE_B]
        write_json(self.admission_path, doc)
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql"])
        with self.assertRaises(AdmissionError):
            dep.start(IMAGE_A)
        self.assertEqual(self.runner.find("docker", "compose"), [])

    def test_start_refuses_tag_mismatch(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql"])
        self.script_docker({"eternal/chronos-graph:aaaaaaaaaaaa": IMAGE_B}, IMAGE_B)
        with self.assertRaises(EternalError):
            dep.start(IMAGE_A)
        self.assertFalse(any("up" in a for a in self.runner.find("docker", "compose")))

    def test_running_image_mismatch_stops(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql"])
        self.script_docker({"eternal/chronos-graph:aaaaaaaaaaaa": IMAGE_A}, IMAGE_B)
        with self.assertRaises(EternalError):
            dep.start(IMAGE_A)
        self.assertTrue(any("down" in a for a in self.runner.find("docker", "compose")))

    def test_running_image_mismatch_reports_failed_stop(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql"])
        self.script_docker({"eternal/chronos-graph:aaaaaaaaaaaa": IMAGE_A}, IMAGE_B)

        def compose(argv: list[str]) -> Result:
            if "down" in argv:
                return Result(1, "", "daemon unavailable")
            return self._compose(argv)

        self.runner.on(("docker", "compose"), compose)
        with self.assertRaisesRegex(EternalError, "stop failed"):
            dep.start(IMAGE_A)

    def test_start_refused_by_failed_preflight(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql"])
        os.chmod(self.data, 0o777)
        with self.assertRaises(PreflightError):
            dep.start(IMAGE_A)

    def test_restart_preflights_before_stopping_current_container(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql"])
        data = dep.state.load()
        data["current"] = IMAGE_A
        dep.state.save(data)
        os.chmod(self.data, 0o777)

        with self.assertRaises(PreflightError):
            dep.restart()

        self.assertFalse(any("down" in argv for argv in self.runner.find("docker", "compose")))

    def test_not_ready_reports_without_rollback(self) -> None:
        self.probe.responses["/readyz"] = ops.Probe(503, "{}")
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql"])
        self.script_docker({"eternal/chronos-graph:aaaaaaaaaaaa": IMAGE_A}, IMAGE_A)
        self.host.sleep = lambda _s: None
        self.config.write_text(self.config.read_text() + "CHRONOS_READY_TIMEOUT_SECONDS=10\n")
        with self.assertRaises(EternalError) as ctx:
            ChronosDeployment(self.config, self.host).start(IMAGE_A)
        self.assertIn("no automatic rollback", str(ctx.exception))
        self.assertFalse(any("down" in a for a in self.runner.find("docker", "compose")))

    def test_stop_needs_no_admission(self) -> None:
        self.admission_path.unlink()
        self.script_docker({}, IMAGE_A)
        self.dep().stop()
        self.assertTrue(any("down" in a for a in self.runner.find("docker", "compose")))

    def test_stop_serializes_with_other_lifecycle_operations(self) -> None:
        dep = self.dep()
        with dep._op_lock():
            with self.assertRaisesRegex(EternalError, "another eternalctl operation"):
                dep.stop()

    def test_container_list_failure_is_not_treated_as_stopped(self) -> None:
        self.runner.on(("docker", "compose"), Result(1, "", "daemon unavailable"))
        with self.assertRaisesRegex(EternalError, "container listing"):
            self.dep().running_container("eternal/chronos-graph:test")

    def test_health(self) -> None:
        self.assertTrue(self.dep().health())
        self.probe.responses["/readyz"] = ops.Probe(503, "")
        self.assertFalse(self.dep().health())


class CredentialTests(ChronosFixture):
    def test_credential_update_uses_operation_lock(self) -> None:
        dep = self.dep()
        with dep._op_lock():
            with self.assertRaisesRegex(EternalError, "another eternalctl operation"):
                dep.credentials_add(
                    cred_id="client-b",
                    principal="operator",
                    project="project-b",
                    tools=["memory_search"],
                    expires_at="2027-01-01T00:00:00Z",
                    token_sha256="b" * 64,
                )

    def test_registry_validator_matches_upstream_rules(self) -> None:
        self.assertEqual(validate_registry_doc(registry_doc()), [])
        bad = registry_doc()
        bad["credentials"][0]["project"] = "Other/Project"
        self.assertTrue(validate_registry_doc(bad))
        bad = registry_doc()
        bad["credentials"][0]["expires_at"] = "2027-01-01T00:00:00"
        self.assertTrue(validate_registry_doc(bad))
        bad = registry_doc()
        bad["credentials"][0]["extra"] = 1
        self.assertTrue(validate_registry_doc(bad))
        bad = registry_doc()
        bad["credentials"].append(dict(bad["credentials"][0], id="dup"))
        self.assertTrue(validate_registry_doc(bad))

    def test_registry_unhashable_identifiers_are_reported_as_validation_errors(self) -> None:
        for field in ("id", "token_sha256"):
            with self.subTest(field=field):
                bad = registry_doc()
                bad["credentials"][0][field] = []
                errors = validate_registry_doc(bad)
                self.assertTrue(errors)

    def test_add_revoke_remove_atomic(self) -> None:
        dep = self.dep()
        inode = self.registry.stat().st_ino
        dep.credentials_add(
            cred_id="client-b", principal="opencode-b", project="eternal-synthetic",
            tools=["memory_search"], expires_at="2027-03-31T00:00:00+00:00", token_sha256=TOKEN_HASH_B,
        )
        st = self.registry.stat()
        self.assertNotEqual(st.st_ino, inode, "rotation must replace the file by rename")
        self.assertEqual(st.st_mode & 0o777, 0o440)
        dep.credentials_revoke("client-a")
        doc = json.loads(self.registry.read_text())
        self.assertTrue(next(c for c in doc["credentials"] if c["id"] == "client-a")["revoked"])
        dep.credentials_remove("client-b")
        self.assertEqual([c["id"] for c in json.loads(self.registry.read_text())["credentials"]], ["client-a"])
        self.assertEqual(list(self.creds.glob(".*tmp*")), [])

    def test_raw_token_and_invalid_input_refused(self) -> None:
        dep = self.dep()
        before = self.registry.read_text()
        with self.assertRaises(EternalError):
            dep.credentials_add(cred_id="x", principal="p", project="eternal-synthetic", tools=["memory_save"],
                                expires_at="2027-01-01T00:00:00+00:00", token_sha256="cgr_rawtokenvalue")
        with self.assertRaises(EternalError):
            dep.credentials_add(cred_id="x", principal="p", project="eternal-synthetic", tools=["memory_prune"],
                                expires_at="2027-01-01T00:00:00+00:00", token_sha256=TOKEN_HASH_B)
        with self.assertRaises(EternalError):
            dep.credentials_revoke("unknown")
        self.assertEqual(self.registry.read_text(), before)

    def test_requires_root_and_admission(self) -> None:
        self.host.euid = lambda: 1000
        with self.assertRaises(EternalError):
            self.dep().credentials_revoke("client-a")
        self.host.euid = lambda: 0
        doc = admission_doc("chronos-graph", "pilot-synthetic")
        doc["ownerDecision"]["actions"] = ["start"]
        write_json(self.admission_path, doc)
        with self.assertRaises(AdmissionError):
            self.dep().credentials_revoke("client-a")


class BackupRestoreTests(ChronosFixture):
    SCHEMA = ["0000_system.sql", "0001_initial.sql"]

    def prepare_acceptance_inputs(self, dep: ChronosDeployment, target: Path, schema: list[str]) -> Path:
        self.record_artifacts(dep, schema)
        data = dep.state.load()
        data["current"] = IMAGE_A
        dep.state.save(data)
        target.mkdir(mode=0o700)
        self.make_db(target / "memories.db", schema)
        backup = self.backups / "acceptance.db"
        self.make_db(backup, schema)
        manifest = dep._verify_backup_file(backup)
        write_json(backup.with_suffix(".json"), manifest)
        return backup

    def test_restore_acceptance_preflight_reuses_artifact_schema_and_registry_checks(self) -> None:
        dep = self.dep()
        target = self.tmp / "acceptance-target"
        backup = self.prepare_acceptance_inputs(dep, target, self.SCHEMA)

        with dep._op_lock():
            artifact = dep.restore_acceptance_preflight(target, IMAGE_A, backup)

        self.assertEqual(artifact["schemaVersions"], self.SCHEMA)

    def test_restore_acceptance_preflight_rejects_unrecorded_artifact(self) -> None:
        dep = self.dep()
        target = self.tmp / "unrecorded-target"
        backup = self.prepare_acceptance_inputs(dep, target, self.SCHEMA)

        with dep._op_lock(), self.assertRaisesRegex(EternalError, "recorded local build artifact"):
            dep.restore_acceptance_preflight(target, IMAGE_B, backup)

    def test_restore_acceptance_preflight_rejects_incompatible_schema(self) -> None:
        dep = self.dep()
        target = self.tmp / "incompatible-target"
        backup = self.prepare_acceptance_inputs(dep, target, ["0000_system.sql", "0001_initial.sql", "0009_future.sql"])
        self.record_artifacts(dep, self.SCHEMA)

        with dep._op_lock(), self.assertRaisesRegex(EternalError, "schema is newer"):
            dep.restore_acceptance_preflight(target, IMAGE_A, backup)

    def test_restore_acceptance_preflight_rejects_invalid_credential_registry(self) -> None:
        dep = self.dep()
        target = self.tmp / "invalid-registry-target"
        backup = self.prepare_acceptance_inputs(dep, target, self.SCHEMA)
        self.registry.chmod(0o600)
        self.registry.write_text("{invalid", encoding="utf-8")

        with dep._op_lock(), self.assertRaisesRegex(PreflightError, "registry is unreadable or malformed"):
            dep.restore_acceptance_preflight(target, IMAGE_A, backup)

    def test_restore_acceptance_preflight_rejects_target_inside_live_data(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, self.SCHEMA)
        target = self.data / "restore"
        target.mkdir()

        with dep._op_lock(), self.assertRaisesRegex(EternalError, "live data directory"):
            dep.restore_acceptance_preflight(target, IMAGE_A)

    def test_restore_acceptance_preflight_rejects_target_overlapping_credentials(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, self.SCHEMA)

        with dep._op_lock(), self.assertRaisesRegex(EternalError, "credentials directory"):
            dep.restore_acceptance_preflight(self.creds, IMAGE_A)

    def test_offline_backup_and_verify(self) -> None:
        self.make_db(self.data / "memories.db", self.SCHEMA)
        self.script_docker({}, IMAGE_A)
        dep = self.dep()
        path = dep.backup("fixture")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        manifest = dep.verify_backup(path)
        self.assertEqual(manifest["schemaVersions"], self.SCHEMA)
        self.assertEqual(manifest["method"], "offline-sqlite-backup-api")
        with path.open("r+b") as handle:
            handle.seek(200)
            handle.write(b"tampered")
        with self.assertRaises(EternalError):
            dep.verify_backup(path)

    def test_online_backup_uses_upstream_command(self) -> None:
        self.make_db(self.data / "memories.db", self.SCHEMA)
        self.script_docker({}, IMAGE_A)
        self.compose_running = True

        def compose(argv: list[str]) -> Result:
            if "exec" in argv:
                out = argv[argv.index("--output") + 1]
                self.make_db(self.data / Path(out).name, self.SCHEMA)
                return Result(0, "")
            return self._compose(argv)

        self.runner.on(("docker", "compose"), compose)
        path = self.dep().backup()
        self.assertEqual(json.loads(path.with_suffix(".json").read_text())["method"], "online-upstream")
        self.assertEqual(list(self.data.glob(".eternal-backup-*")), [])
        exec_call = next(a for a in self.runner.find("docker", "compose") if "exec" in a)
        self.assertIn("context-store-remote", exec_call)

    def test_backup_refused_when_disk_low(self) -> None:
        self.make_db(self.data / "memories.db", self.SCHEMA)
        self.script_docker({}, IMAGE_A)
        self.free = 0
        with self.assertRaises(PreflightError):
            self.dep().backup()

    def test_same_timestamp_backup_uses_a_distinct_name(self) -> None:
        self.make_db(self.data / "memories.db", self.SCHEMA)
        self.script_docker({}, IMAGE_A)
        dep = self.dep()
        with mock.patch("eternal.chronos.ops.utc_stamp", return_value="20261211T120000Z"):
            first = dep.backup("same")
            second = dep.backup("same")
        self.assertNotEqual(first, second)
        self.assertTrue(first.is_file())
        self.assertTrue(second.is_file())

    def test_backup_retries_if_destination_is_created_after_collision_check(self) -> None:
        self.make_db(self.data / "memories.db", self.SCHEMA)
        self.script_docker({}, IMAGE_A)
        dep = self.dep()
        original_backup = _sqlite_backup
        attempts = 0

        def race_once(source: Path, destination: Path) -> None:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                destination.write_bytes(b"created concurrently")
                raise FileExistsError(destination)
            original_backup(source, destination)

        with (
            mock.patch("eternal.chronos.ops.utc_stamp", return_value="20261211T120000Z"),
            mock.patch("eternal.chronos._sqlite_backup", side_effect=race_once),
        ):
            backup = dep.backup("race")

        self.assertEqual(backup.name, "chronos-20261211T120000Z-race-1.db")
        self.assertEqual((self.backups / "chronos-20261211T120000Z-race.db").read_bytes(), b"created concurrently")

    def test_isolated_restore(self) -> None:
        self.make_db(self.data / "memories.db", self.SCHEMA)
        self.script_docker({}, IMAGE_A)
        dep = self.dep()
        self.record_artifacts(dep, self.SCHEMA)
        data = dep.state.load()
        data["current"] = IMAGE_A
        dep.state.save(data)
        backup = dep.backup()
        with self.assertRaises(EternalError):
            dep.restore(backup, self.data / "nested")
        occupied = self.tmp / "occupied"
        occupied.mkdir()
        (occupied / "x").write_text("keep")
        with self.assertRaises(EternalError):
            dep.restore(backup, occupied)
        self.assertEqual((occupied / "x").read_text(), "keep")
        target = self.tmp / "restore-1"
        dep.restore(backup, target)
        restored = target / "memories.db"
        self.assertEqual(restored.stat().st_mode & 0o777, 0o600)
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        self.assertIn((restored, self.uid, self.gid), self.chowned)
        conn = sqlite3.connect(f"{restored.as_uri()}?mode=ro", uri=True)
        self.assertEqual(conn.execute("SELECT content FROM memories").fetchone()[0], "synthetic-marker")
        conn.close()

    def test_restore_check_runs_approved_image_id_not_mutable_tag(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, self.SCHEMA)
        data = dep.state.load()
        data["current"] = IMAGE_A
        dep.state.save(data)
        target = self.tmp / "restore-check-target"
        target.mkdir(mode=0o700)
        self.make_db(target / "memories.db", self.SCHEMA)
        self.runner.on(("docker", "inspect", "--format", "{{.State.Health.Status}}"), Result(0, "healthy\n"))

        dep.restore_check(target)

        run = self.runner.find("docker", "run")[-1]
        self.assertEqual(run[-1], IMAGE_A)
        self.assertIn("--network", run)
        self.assertEqual(run[run.index("--network") + 1], "none")
        self.assertNotIn("eternal/chronos-graph:aaaaaaaaaaaa", run)

    def test_restore_check_accepts_selected_previous_image(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql", "0001_initial.sql"], ["0000_system.sql"])
        data = dep.state.load()
        data["current"] = IMAGE_B
        data["previous"] = IMAGE_A
        dep.state.save(data)
        target = self.tmp / "restore-check-previous"
        target.mkdir(mode=0o700)
        self.make_db(target / "memories.db", ["0000_system.sql", "0001_initial.sql"])
        self.runner.on(("docker", "inspect", "--format", "{{.State.Health.Status}}"), Result(0, "healthy\n"))

        dep.restore_check(target, IMAGE_A)

        self.assertEqual(self.runner.find("docker", "run")[-1][-1], IMAGE_A)

    def test_restore_check_rejects_data_schema_newer_than_selected_image(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, ["0000_system.sql"], ["0000_system.sql", "0001_initial.sql"])
        data = dep.state.load()
        data["current"] = IMAGE_B
        dep.state.save(data)
        target = self.tmp / "restore-check-incompatible-schema"
        target.mkdir(mode=0o700)
        self.make_db(target / "memories.db", ["0000_system.sql", "0001_initial.sql"])

        with self.assertRaisesRegex(EternalError, "schema is newer"):
            dep.restore_check(target, IMAGE_A)

        self.assertEqual(self.runner.find("docker", "run"), [])

    def test_restore_check_reports_container_stop_failure(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, self.SCHEMA)
        data = dep.state.load()
        data["current"] = IMAGE_A
        dep.state.save(data)
        target = self.tmp / "restore-check-stop-failure"
        target.mkdir(mode=0o700)
        self.make_db(target / "memories.db", self.SCHEMA)
        self.runner.on(("docker", "inspect", "--format", "{{.State.Health.Status}}"), Result(0, "healthy\n"))
        self.runner.on(("docker", "stop"), Result(1, "", "stop failed"))

        with self.assertRaisesRegex(EternalError, "stop"):
            dep.restore_check(target)

    def test_restore_check_reports_cleanup_failure_after_readiness_exception(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, self.SCHEMA)
        data = dep.state.load()
        data["current"] = IMAGE_A
        dep.state.save(data)
        target = self.tmp / "restore-check-readiness-exception"
        target.mkdir(mode=0o700)
        self.make_db(target / "memories.db", self.SCHEMA)

        def fail_inspect(_argv: list[str]) -> Result:
            raise EternalError("inspect failed")

        self.runner.on(
            ("docker", "inspect", "--format", "{{.State.Health.Status}}"),
            fail_inspect,
        )
        self.runner.on(("docker", "stop"), Result(1, "", "stop failed"))

        with self.assertRaisesRegex(EternalError, "inspect failed.*cleanup failed"):
            dep.restore_check(target)

    def test_restore_check_bounds_docker_inspect_and_stop(self) -> None:
        dep = self.dep()
        self.record_artifacts(dep, self.SCHEMA)
        data = dep.state.load()
        data["current"] = IMAGE_A
        dep.state.save(data)
        target = self.tmp / "restore-check-timeouts"
        target.mkdir(mode=0o700)
        self.make_db(target / "memories.db", self.SCHEMA)
        self.runner.on(("docker", "inspect", "--format", "{{.State.Health.Status}}"), Result(0, "healthy\n"))

        dep.restore_check(target)

        inspect_timeout = next(timeout for argv, timeout in self.runner.timeouts if argv[:2] == ["docker", "inspect"])
        stop_timeout = next(timeout for argv, timeout in self.runner.timeouts if argv[:2] == ["docker", "stop"])
        self.assertGreater(inspect_timeout, 0)
        self.assertLessEqual(inspect_timeout, float(dep.cfg["CHRONOS_READY_TIMEOUT_SECONDS"]))
        self.assertGreater(stop_timeout, 0)

    def test_restore_refuses_newer_schema(self) -> None:
        self.make_db(self.data / "memories.db", [*self.SCHEMA, "0009_future.sql"])
        self.script_docker({}, IMAGE_A)
        dep = self.dep()
        self.record_artifacts(dep, self.SCHEMA)
        data = dep.state.load()
        data["current"] = IMAGE_A
        dep.state.save(data)
        backup = dep.backup()
        with self.assertRaises(EternalError):
            dep.restore(backup, self.tmp / "restore-2")


class UpgradeRollbackTests(ChronosFixture):
    def prepare(self, schema_a: list[str], schema_b: list[str], db: list[str]) -> ChronosDeployment:
        self.make_db(self.data / "memories.db", db)
        dep = self.dep()
        self.record_artifacts(dep, schema_a, schema_b)
        data = dep.state.load()
        data["current"] = IMAGE_A
        dep.state.save(data)
        tags = {"eternal/chronos-graph:aaaaaaaaaaaa": IMAGE_A, "eternal/chronos-graph:bbbbbbbbbbbb": IMAGE_B}
        self.script_docker(tags, IMAGE_B)
        return dep

    def test_upgrade_takes_pre_upgrade_backup(self) -> None:
        schema = ["0000_system.sql"]
        dep = self.prepare(schema, schema, schema)
        dep.upgrade(IMAGE_B)
        data = dep.state.load()
        self.assertEqual((data["current"], data["previous"]), (IMAGE_B, IMAGE_A))
        self.assertTrue(data["preUpgradeBackup"].endswith("pre-upgrade.db"))
        self.assertTrue((self.backups / data["preUpgradeBackup"]).exists())

    def test_failed_upgrade_keeps_attempt_metadata_without_switching_current(self) -> None:
        schema = ["0000_system.sql"]
        dep = self.prepare(schema, schema, schema)
        with mock.patch.object(dep, "_start_locked", side_effect=EternalError("start failed")):
            with self.assertRaisesRegex(EternalError, "start failed"):
                dep.upgrade(IMAGE_B)
        data = dep.state.load()
        self.assertEqual(data["current"], IMAGE_A)
        self.assertTrue(data["preUpgradeBackup"])
        attempt = data["history"][-1]
        self.assertEqual(attempt["event"], "upgrade-attempt")
        self.assertEqual(attempt["fromImage"], IMAGE_A)
        self.assertEqual(attempt["toImage"], IMAGE_B)
        self.assertEqual(attempt["backup"], data["preUpgradeBackup"])

    def test_upgrade_preflights_target_before_stopping_current_container(self) -> None:
        schema = ["0000_system.sql"]
        dep = self.prepare(schema, schema, schema)
        self.runner.on(("docker", "image", "inspect"), Result(1, "", "target image missing"))

        with self.assertRaises(EternalError):
            dep.upgrade(IMAGE_B)

        self.assertFalse(any("down" in argv for argv in self.runner.find("docker", "compose")))

    def test_rollback_preflights_target_before_stopping_current_container(self) -> None:
        schema = ["0000_system.sql"]
        dep = self.prepare(schema, schema, schema)
        data = dep.state.load()
        data["previous"] = IMAGE_B
        dep.state.save(data)
        self.runner.on(("docker", "image", "inspect"), Result(1, "", "target image missing"))

        with self.assertRaises(EternalError):
            dep.rollback()

        self.assertFalse(any("down" in argv for argv in self.runner.find("docker", "compose")))

    def test_rollback_with_same_schema(self) -> None:
        schema = ["0000_system.sql"]
        dep = self.prepare(schema, schema, schema)
        dep.upgrade(IMAGE_B)
        self.runner.on(("docker", "inspect", "--format", "{{.Image}}"), Result(0, IMAGE_A + "\n"))
        dep.rollback()
        data = dep.state.load()
        self.assertEqual((data["current"], data["previous"]), (IMAGE_A, IMAGE_B))

    def test_rollback_refused_after_forward_migration(self) -> None:
        dep = self.prepare(["0000_system.sql"], ["0000_system.sql", "0004_new.sql"], ["0000_system.sql"])
        dep.upgrade(IMAGE_B)
        # The new artifact migrated the schema forward.
        conn = sqlite3.connect(self.data / "memories.db")
        conn.execute("INSERT INTO schema_migrations (version) VALUES ('0004_new.sql')")
        conn.commit()
        conn.close()
        ups_before = len([a for a in self.runner.find("docker", "compose") if "up" in a])
        with self.assertRaises(EternalError) as ctx:
            dep.rollback()
        self.assertIn("forward-only", str(ctx.exception))
        self.assertEqual(len([a for a in self.runner.find("docker", "compose") if "up" in a]), ups_before)
        self.assertEqual(dep.state.load()["current"], IMAGE_B)


class GuardAndIngressTests(ChronosFixture):
    def configure_firewall(self, rules: dict[str, list[str]]) -> None:
        def iptables(argv: list[str]) -> Result:
            operation, chain = argv[1], argv[2]
            if operation == "-S":
                if chain not in rules:
                    return Result(1, "")
                return Result(0, "\n".join(rules[chain]) + "\n")
            if operation == "-D":
                if len(argv) == 4 and argv[3].isdigit():
                    rules[chain].pop(int(argv[3]) - 1)
                else:
                    rule = f"-A {chain} {' '.join(argv[3:])}"
                    rules[chain].remove(rule)
                return Result(0)
            if operation == "-I":
                position = int(argv[3]) - 1
                rules[chain].insert(position, f"-A {chain} {' '.join(argv[4:])}")
                return Result(0)
            return Result(1, "")

        self.runner.on(("iptables",), iptables)

    def valid_firewall_rules(self) -> dict[str, list[str]]:
        return {
            "DOCKER-USER": [GUARD["DOCKER-USER"], "-A DOCKER-USER -j RETURN"],
            "INPUT": [GUARD["INPUT"]],
            "FORWARD": ["-A FORWARD -j DOCKER-USER", "-A FORWARD -j DOCKER-FORWARD"],
        }

    def test_guard_rule_parser(self) -> None:
        self.assertTrue(_is_guard_rule(GUARD["DOCKER-USER"], "DOCKER-USER", "br-eternal-cg"))
        self.assertFalse(_is_guard_rule(GUARD["DOCKER-USER"].replace(" !", ""), "DOCKER-USER", "br-eternal-cg"))
        self.assertFalse(_is_guard_rule(GUARD["DOCKER-USER"].replace("DROP", "ACCEPT"), "DOCKER-USER", "br-eternal-cg"))
        self.assertFalse(_is_guard_rule(GUARD["DOCKER-USER"], "DOCKER-USER", "br-other"))

    def test_guard_apply_inserts_missing_rules(self) -> None:
        rules = {"DOCKER-USER": [], "INPUT": [], "FORWARD": ["-A FORWARD -j DOCKER-USER"]}
        self.configure_firewall(rules)
        self.dep().egress_guard_apply()
        inserts = self.runner.find("iptables", "-I")
        self.assertEqual({a[2] for a in inserts}, {"DOCKER-USER", "INPUT"})

    def test_guard_apply_validates_all_chains_before_mutating(self) -> None:
        unknown = GUARD["INPUT"] + " -m comment --comment modified"
        rules = {
            "DOCKER-USER": [],
            "INPUT": [unknown],
            "FORWARD": ["-A FORWARD -j DOCKER-USER"],
        }
        self.configure_firewall(rules)
        with self.assertRaisesRegex(EternalError, "unrecognized"):
            self.dep().egress_guard_apply()
        self.assertEqual(self.runner.find("iptables", "-I"), [])
        self.assertEqual(self.runner.find("iptables", "-D"), [])

    def test_guard_check_accepts_effective_order(self) -> None:
        self.configure_firewall(self.valid_firewall_rules())
        checks = Checks()
        self.dep().check_egress_guard(checks)
        self.assertEqual(checks.failures, [])

    def test_guard_check_rejects_preempting_or_unknown_rules(self) -> None:
        cases = {
            "accept before drop": {
                **self.valid_firewall_rules(),
                "INPUT": ["-A INPUT -j ACCEPT", GUARD["INPUT"]],
            },
            "return before drop": {
                **self.valid_firewall_rules(),
                "DOCKER-USER": ["-A DOCKER-USER -j RETURN", GUARD["DOCKER-USER"]],
            },
            "forward bypass": {
                **self.valid_firewall_rules(),
                "FORWARD": ["-A FORWARD -j DOCKER-FORWARD", "-A FORWARD -j DOCKER-USER"],
            },
            "unknown forward chain": {
                "DOCKER-USER": [GUARD["DOCKER-USER"]],
                "INPUT": [GUARD["INPUT"]],
            },
            "other bridge": {
                **self.valid_firewall_rules(),
                "INPUT": [GUARD["INPUT"].replace("br-eternal-cg", "br-other")],
            },
        }
        for label, rules in cases.items():
            with self.subTest(label=label):
                self.configure_firewall(rules)
                checks = Checks()
                self.dep().check_egress_guard(checks)
                self.assertTrue(checks.failures)

    def test_guard_apply_moves_managed_rules_first_and_is_idempotent(self) -> None:
        rules = self.valid_firewall_rules()
        rules["DOCKER-USER"].insert(0, "-A DOCKER-USER -j RETURN")
        rules["INPUT"].insert(0, "-A INPUT -j ACCEPT")
        self.configure_firewall(rules)
        self.dep().egress_guard_apply()
        self.assertEqual(rules["DOCKER-USER"][0], GUARD["DOCKER-USER"])
        self.assertEqual(rules["INPUT"][0], GUARD["INPUT"])
        self.assertIn("-A DOCKER-USER -j RETURN", rules["DOCKER-USER"])
        self.assertIn("-A INPUT -j ACCEPT", rules["INPUT"])
        inserts = len(self.runner.find("iptables", "-I"))
        deletes = len(self.runner.find("iptables", "-D"))

        self.dep().egress_guard_apply()
        self.assertEqual(len(self.runner.find("iptables", "-I")), inserts)
        self.assertEqual(len(self.runner.find("iptables", "-D")), deletes)

    def test_guard_apply_preserves_existing_rule_if_reinsertion_fails(self) -> None:
        rules = self.valid_firewall_rules()
        rules["DOCKER-USER"].append(GUARD["DOCKER-USER"])
        rules["DOCKER-USER"].insert(0, "-A DOCKER-USER -j RETURN")
        self.configure_firewall(rules)
        original_run = self.runner.run

        def fail_guard_insert(argv: list[str], **kwargs: Any) -> Result:
            if argv[:3] == ["iptables", "-I", "DOCKER-USER"]:
                raise EternalError("injected insert failure")
            return original_run(argv, **kwargs)

        with mock.patch.object(self.runner, "run", side_effect=fail_guard_insert):
            with self.assertRaisesRegex(EternalError, "injected insert failure"):
                self.dep().egress_guard_apply()

        self.assertIn(GUARD["DOCKER-USER"], rules["DOCKER-USER"])

    def test_ingress_check(self) -> None:
        dep = self.dep()
        good = {
            "TCP": {"8443": {"HTTPS": True}},
            "Web": {"cg-host.example.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8765"}}}},
        }
        self.runner.on(("tailscale", "serve", "status"), Result(0, json.dumps(good)))
        self.assertTrue(dep.ingress_check()[0])
        wrong_host = {
            "TCP": {"8443": {"HTTPS": True}},
            "Web": {"other-host.example.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8765"}}}},
        }
        self.runner.on(("tailscale", "serve", "status"), Result(0, json.dumps(wrong_host)))
        ok, findings = dep.ingress_check()
        self.assertFalse(ok)
        self.assertTrue(any("configured host" in finding for finding in findings))
        funnel = dict(good, AllowFunnel={"cg-host.example.ts.net:8443": True})
        self.runner.on(("tailscale", "serve", "status"), Result(0, json.dumps(funnel)))
        self.assertFalse(dep.ingress_check()[0])
        public = {"Web": {"x:8443": {"Handlers": {"/": {"Proxy": "http://10.0.0.5:8765"}}}}}
        self.runner.on(("tailscale", "serve", "status"), Result(0, json.dumps(public)))
        self.assertFalse(dep.ingress_check()[0])
        self.runner.available.discard("tailscale")
        ok, findings = dep.ingress_check()
        self.assertFalse(ok)
        self.assertIn("UNKNOWN", findings[0])

    def test_ingress_plan_is_loopback_only(self) -> None:
        plan = self.dep().ingress_plan()
        self.assertIn("tailscale serve --bg --https=8443 http://127.0.0.1:8765", plan)
        self.assertFalse(any("funnel --bg" in line or line.startswith("tailscale funnel 8") for line in plan))


if __name__ == "__main__":
    unittest.main()
