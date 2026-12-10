"""Root-only fixture tests: real ownership, permission and service-user checks.

Skipped unless running as root with ETERNAL_ROOT_TESTS=1. Run them only in a
disposable container, never on a deployment host, for example:

    docker run --rm --network none -e ETERNAL_ROOT_TESTS=1 \
      -v "$PWD:/src:ro" python:3.12-slim \
      sh -c 'cp -r /src /w && cd /w/tests && python3 -m unittest test_root_mode -v'
"""

from __future__ import annotations

import json
import os
import pwd
import sqlite3
import subprocess
import unittest
from pathlib import Path

from helpers import (
    GIB,
    HOSTNAME,
    IMAGE_A,
    TOKEN_HASH_A,
    FakeClock,
    ProbeScript,
    TempDirTestCase,
    admission_doc,
    generate_test_tls_material,
    write_env,
    write_json,
    write_mountinfo,
)

from eternal import chronos, nexus, ops
from eternal.common import Result, Runner

ENABLED = os.geteuid() == 0 and os.environ.get("ETERNAL_ROOT_TESTS") == "1"


class GuardOnlyRunner(Runner):
    """Real commands, except iptables/docker which are answered from fixtures."""

    def run(self, argv, **kwargs):  # noqa: ANN001, ANN003, ANN201
        if argv[0] == "iptables":
            chain = argv[2]
            if chain == "FORWARD":
                return Result(0, "-A FORWARD -j DOCKER-USER\n")
            return Result(0, f"-A {chain} -i br-eternal-cg -m conntrack ! --ctstate RELATED,ESTABLISHED -j DROP\n")
        if argv[0] == "docker":
            return Result(0, "")
        return super().run(argv, **kwargs)

    def which(self, name: str) -> str | None:
        return f"/usr/bin/{name}" if name in ("docker", "iptables", "stunnel", "systemctl") else super().which(name)


class NexusBuildRunner(GuardOnlyRunner):
    """Simulate only the Docker export while keeping installation filesystem operations real."""

    def run(self, argv, **kwargs):  # noqa: ANN001, ANN003, ANN201
        if argv[:2] == ["docker", "build"]:
            commit = next(arg.split("=", 1)[1] for arg in argv if arg.startswith("NEXUS_COMMIT="))
            output = next(arg.split("dest=", 1)[1] for arg in argv if arg.startswith("type=local,dest="))
            staging = Path(output)
            (staging / "node" / "bin").mkdir(parents=True)
            node = staging / "node" / "bin" / "node"
            node.write_text("#!/bin/sh\n")
            node.chmod(0o755)
            (staging / "ETERNAL_BUILDINFO.json").write_text(json.dumps({"commit": commit, "node": "v24.24.0"}))
            return Result(0, "")
        return super().run(argv, **kwargs)


@unittest.skipUnless(ENABLED, "root-mode fixture tests disabled")
class ChronosRootTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        t = self.tmp
        os.chmod(t, 0o755)
        self.state, self.creds = t / "state", t / "credentials"
        self.data, self.backups = self.state / "data", self.state / "backups"
        self.config = write_env(t / "chronos.env", {
            "ETERNAL_SERVICE_ID": "chronos-graph", "ETERNAL_ENVIRONMENT_ID": "pilot-synthetic",
            "ETERNAL_HOST_ID": HOSTNAME,
            "ETERNAL_ADMISSION_FILE": str(write_json(t / "admission.json", admission_doc("chronos-graph", "pilot-synthetic"))),
            "CHRONOS_STATE_DIR": str(self.state), "CHRONOS_DATA_DIR": str(self.data),
            "CHRONOS_BACKUP_DIR": str(self.backups), "CHRONOS_CREDENTIALS_DIR": str(self.creds),
        })
        self.host = chronos.Host(
            runner=GuardOnlyRunner(), mountinfo=write_mountinfo(t / "mountinfo", {"/": "ext4"}),
            free_fn=lambda _p: 100 * GIB, hostname=HOSTNAME, sleep=lambda _s: None, clock=FakeClock(),
            probe=ProbeScript({"/readyz": ops.Probe(200, "")}),
        )

    def test_layout_credentials_preflight_and_restore_with_real_ids(self) -> None:
        from eternal.common import ensure_dir

        ensure_dir(self.state, mode=0o700, uid=0, gid=0)
        ensure_dir(self.backups, mode=0o700, uid=0, gid=0)
        ensure_dir(self.data, mode=0o700, uid=10001, gid=10001)
        dep = chronos.ChronosDeployment(self.config, self.host)
        dep.credentials_init(["eternal-synthetic"])
        dep.credentials_add(cred_id="client-a", principal="a", project="eternal-synthetic",
                            tools=["memory_save", "memory_search"], expires_at="2027-03-31T00:00:00+00:00",
                            token_sha256=TOKEN_HASH_A)
        st = (self.creds / "registry.json").stat()
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (0, 10001, 0o440))
        self.assertEqual(self.creds.stat().st_mode & 0o777, 0o750)
        # UID 10001 can read the registry through the group, cannot write it.
        self.assertEqual(subprocess.run(["setpriv", "--reuid=10001", "--regid=10001", "--clear-groups",
                                         "cat", str(self.creds / "registry.json")], capture_output=True).returncode, 0)
        checks = dep.preflight()
        self.assertEqual(checks.failures, [])

        db = self.data / "memories.db"
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMP)")
        conn.execute("INSERT INTO schema_migrations (version) VALUES ('0000_system.sql')")
        conn.commit()
        conn.close()
        os.chown(db, 10001, 10001)
        backup = dep.backup()
        self.assertEqual((backup.stat().st_uid, backup.stat().st_mode & 0o777), (0, 0o600))
        data = dep.state.load()
        data["artifacts"][IMAGE_A] = {"tag": "t", "schemaVersions": ["0000_system.sql"]}
        data["current"] = IMAGE_A
        dep.state.save(data)
        target = self.tmp / "restore"
        dep.restore(backup, target)
        rst = (target / "memories.db").stat()
        self.assertEqual((rst.st_uid, rst.st_gid, rst.st_mode & 0o777), (10001, 10001, 0o600))
        self.assertEqual((target.stat().st_uid, target.stat().st_mode & 0o777), (10001, 0o700))


@unittest.skipUnless(ENABLED, "root-mode fixture tests disabled")
class NexusRootTests(TempDirTestCase):
    USER = "eternal-nexus-test"
    PROXY_USER = "eternal-nexus-proxy"

    def setUp(self) -> None:
        super().setUp()
        os.chmod(self.tmp, 0o755)
        home = Path("/var/lib") / self.USER
        try:
            pwd.getpwnam(self.USER)
        except KeyError:
            subprocess.run(["useradd", "--system", "--home-dir", str(home), "--create-home",
                            "--shell", "/usr/sbin/nologin", self.USER], check=True)
        os.chmod(home, 0o700)
        self.account = pwd.getpwnam(self.USER)
        proxy_home = Path("/var/lib") / self.PROXY_USER
        try:
            pwd.getpwnam(self.PROXY_USER)
        except KeyError:
            subprocess.run(
                [
                    "useradd",
                    "--system",
                    "--user-group",
                    "--home-dir",
                    str(proxy_home),
                    "--create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    self.PROXY_USER,
                ],
                check=True,
            )
        self.proxy_account = pwd.getpwnam(self.PROXY_USER)
        self.base = self.tmp / "base"
        doc = admission_doc("nexus", "pilot")
        doc["artifact"] = {"approvedReleases": ["f" * 40], "approvedWorkspaceCommits": ["1" * 40]}
        self.config = write_env(self.tmp / "nexus.env", {
            "ETERNAL_SERVICE_ID": "nexus", "ETERNAL_ENVIRONMENT_ID": "pilot", "ETERNAL_HOST_ID": HOSTNAME,
            "ETERNAL_ADMISSION_FILE": str(write_json(self.tmp / "admission.json", doc)),
            "NX_BASE_DIR": str(self.base), "NX_SERVICE_USER": self.USER, "NX_CLONE_OWNER": "root",
            "NX_WORKSPACE_ID": "fixture-ws", "NX_REPOSITORY_URL": "https://example.invalid/r.git",
            "NX_APPROVED_COMMIT": "1" * 40, "NX_RELEASE": "f" * 40, "NX_EXTERNAL_HOST": "nx.example.ts.net",
        })

        def tls_probe(port: int, path: str, *, ca_file: Path, timeout: float = 4.0) -> ops.Probe:
            self.assertEqual((port, path, ca_file, timeout), (11435, "/api/tags", self.base / "config" / "ollama-ca.pem", 4.0))
            return ops.Probe(200, json.dumps({"models": [{"name": "nomic-embed-text:latest"}]}))

        self.host = nexus.Host(
            runner=GuardOnlyRunner(), mountinfo=write_mountinfo(self.tmp / "mountinfo", {"/": "ext4"}),
            free_fn=lambda _p: 100 * GIB, hostname=HOSTNAME, sleep=lambda _s: None, clock=FakeClock(),
            probe=ProbeScript({"/api/tags": ops.Probe(200, json.dumps({"models": [{"name": "nomic-embed-text:latest"}]}))}),
            tls_probe=tls_probe,
            unit_path=self.tmp / "unit.service", journald_conf=self.tmp / "journald.conf",
            tls_unit_path=self.tmp / "ollama-tls.service",
        )

    def install_tls_material(self, dep: nexus.NexusDeployment) -> None:
        from eternal.common import ensure_dir

        ensure_dir(dep.config_dir, mode=0o750, uid=0, gid=self.account.pw_gid)
        ensure_dir(dep.proxy_dir, mode=0o750, uid=0, gid=self.proxy_account.pw_gid)
        ca_file = dep.config_dir / "ollama-ca.pem"
        server_file = dep.proxy_dir / "ollama-server.pem"
        test_ca, test_server = generate_test_tls_material(self.tmp / "tls-material")
        ca_file.write_bytes(test_ca.read_bytes())
        server_file.write_bytes(test_server.read_bytes())
        os.chown(ca_file, 0, self.account.pw_gid)
        os.chmod(ca_file, 0o440)
        os.chown(server_file, 0, self.proxy_account.pw_gid)
        os.chmod(server_file, 0o640)

    def test_ollama_tls_material_is_group_scoped(self) -> None:
        dep = nexus.NexusDeployment(self.config, self.host)
        self.install_tls_material(dep)
        service_gid = self.account.pw_gid
        proxy_gid = self.proxy_account.pw_gid
        ca_file = dep.config_dir / "ollama-ca.pem"
        server_file = dep.proxy_dir / "ollama-server.pem"

        self.assertEqual(
            subprocess.run(
                ["setpriv", f"--reuid={self.account.pw_uid}", f"--regid={service_gid}", "--clear-groups", "cat", str(ca_file)],
                capture_output=True,
                check=False,
            ).returncode,
            0,
        )
        self.assertNotEqual(
            subprocess.run(
                ["setpriv", f"--reuid={self.account.pw_uid}", f"--regid={service_gid}", "--clear-groups", "cat", str(server_file)],
                capture_output=True,
                check=False,
            ).returncode,
            0,
        )
        self.assertEqual(
            subprocess.run(
                ["setpriv", f"--reuid={self.proxy_account.pw_uid}", f"--regid={proxy_gid}", "--clear-groups", "cat", str(server_file)],
                capture_output=True,
                check=False,
            ).returncode,
            0,
        )

    def test_permission_model_with_real_service_user(self) -> None:
        dep = nexus.NexusDeployment(self.config, self.host)
        uid, gid = self.account.pw_uid, self.account.pw_gid
        from eternal.common import ensure_dir

        for path, mode, g in ((self.base, 0o755, 0), (dep.state_dir, 0o700, 0), (dep.backup_dir, 0o700, 0),
                              (dep.storage_parent, 0o755, 0), (dep.config_dir, 0o750, gid), (dep.secrets_dir, 0o750, gid)):
            ensure_dir(path, mode=mode, uid=0, gid=g)
        self.install_tls_material(dep)
        # Clone without git metadata: root-owned tracked files plus the service-owned witness.
        dep.clone.mkdir()
        (dep.clone / "src.txt").write_text("approved\n")
        dep._finalize_clone(uid, 0, 0)  # noqa: SLF001
        clone = dep.clone.stat()
        self.assertEqual((clone.st_uid, clone.st_gid, clone.st_mode & 0o777), (0, gid, 0o750))
        self.assertEqual(
            subprocess.run(
                ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "cat", str(dep.clone / "src.txt")],
                capture_output=True,
                text=True,
                check=False,
            ).stdout,
            "approved\n",
        )
        nobody = pwd.getpwnam("nobody")
        self.assertNotEqual(
            subprocess.run(
                [
                    "setpriv",
                    f"--reuid={nobody.pw_uid}",
                    f"--regid={nobody.pw_gid}",
                    "--clear-groups",
                    "test",
                    "-x",
                    str(dep.clone),
                ],
                check=False,
            ).returncode,
            0,
        )
        dep.tokens_add("laptop", TOKEN_HASH_A, None, None)
        self.assertEqual((dep.token_file.stat().st_uid, dep.token_file.stat().st_mode & 0o777), (uid, 0o600))
        dep._write_configs(dep.storage_dir())  # noqa: SLF001
        dep._ensure_storage(dep.storage_dir())  # noqa: SLF001
        st = dep.remote_config.stat()
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (0, gid, 0o640))

        checks = dep.preflight()
        joined = "\n".join(checks.failures)
        # Real kernel permission checks as the service user.
        for needle in ("clone must not be writable", ".nexus must be writable", "/usr/bin must not be writable",
                       "is readable by the service user", "service HOME"):
            self.assertNotIn(needle, joined)
        self.assertIn(f"{dep.clone} not writable by service user", checks.passed)
        self.assertIn(f"{dep.witness} writable by service user", checks.passed)
        self.assertIn("/etc/shadow unreadable by service", checks.passed)
        # Expected remaining failures: no installed release and no Git metadata in this fixture.
        for failure in checks.failures:
            self.assertRegex(failure, r"release|\.git|git not found|object format|HEAD|status|forbidden keys|systemctl|excluded|/usr/bin/git")

    def test_installed_release_is_readable_only_by_service_group(self) -> None:
        from eternal.common import ensure_dir

        dep = nexus.NexusDeployment(self.config, self.host)
        uid, gid = self.account.pw_uid, self.account.pw_gid
        ensure_dir(dep.base, mode=0o755, uid=0, gid=0)
        ensure_dir(dep.state_dir, mode=0o700, uid=0, gid=0)
        release = dep.lock["source"]["commit"]
        admission_path = Path(dep.cfg["ETERNAL_ADMISSION_FILE"])
        admission = json.loads(admission_path.read_text())
        admission["artifact"]["approvedReleases"].append(release)
        write_json(admission_path, admission)
        dep.host.runner = NexusBuildRunner()

        self.assertEqual(dep.install_release(), release)

        installed = dep.release_dir(release)
        root = installed.stat()
        checksum = (installed / "ETERNAL_TREE.sha256").stat()
        self.assertEqual((root.st_uid, root.st_gid, root.st_mode & 0o777), (0, gid, 0o750))
        self.assertEqual((checksum.st_uid, checksum.st_gid, checksum.st_mode & 0o777), (0, gid, 0o440))
        node = installed / "node" / "bin" / "node"
        self.assertEqual(
            subprocess.run(
                ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "test", "-x", str(node)],
                check=False,
            ).returncode,
            0,
        )
        self.assertEqual(
            subprocess.run(
                ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "cat", str(installed / "ETERNAL_TREE.sha256")],
                capture_output=True,
                check=False,
            ).returncode,
            0,
        )
        nobody = pwd.getpwnam("nobody")
        self.assertNotEqual(
            subprocess.run(
                [
                    "setpriv",
                    f"--reuid={nobody.pw_uid}",
                    f"--regid={nobody.pw_gid}",
                    "--clear-groups",
                    "test",
                    "-x",
                    str(installed),
                ],
                check=False,
            ).returncode,
            0,
        )


if __name__ == "__main__":
    unittest.main()
