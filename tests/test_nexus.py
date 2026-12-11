"""Nexus Managed Remote deployment: rendering, tokens, clone/storage checks, admission, lifecycle."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from helpers import (
    GIB,
    HOSTNAME,
    REPO,
    TOKEN_HASH_A,
    TOKEN_HASH_B,
    FakeClock,
    FakeRunner,
    ProbeScript,
    TempDirTestCase,
    admission_doc,
    fake_account,
    generate_test_tls_material,
    write_env,
    write_json,
    write_mountinfo,
)

from eternal import ops
from eternal.common import AdmissionError, Checks, EternalError, PreflightError, Result, Runner
from eternal.nexus import Host, NexusDeployment, tree_digest, validate_token_doc

RELEASE = "fc695323a1ad2e5dfe547d9dfeb1bd17f5d8a535"
COMMIT = "1" * 40
WORKSPACE = "fixture-ws"
HAS_GIT = shutil.which("git") is not None


def token_doc(**overrides: object) -> dict:
    tok = {"id": "laptop", "sha256": TOKEN_HASH_A, "workspaces": [WORKSPACE]}
    tok.update(overrides)
    return {"schemaVersion": 1, "tokens": [tok]}


class NexusFixture(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.base = self.tmp / "base"
        self.home = self.tmp / "svc-home"
        for path, mode in ((self.base, 0o755), (self.home, 0o700)):
            path.mkdir()
            os.chmod(path, mode)
        doc = admission_doc("nexus", "pilot")
        doc["artifact"] = {"approvedReleases": [RELEASE], "approvedWorkspaceCommits": [COMMIT]}
        self.admission_path = write_json(self.tmp / "admission.json", doc)
        self.config = write_env(
            self.tmp / "nexus.env",
            {
                "ETERNAL_SERVICE_ID": "nexus",
                "ETERNAL_ENVIRONMENT_ID": "pilot",
                "ETERNAL_HOST_ID": HOSTNAME,
                "ETERNAL_ADMISSION_FILE": str(self.admission_path),
                "NX_BASE_DIR": str(self.base),
                "NX_SERVICE_USER": "eternal-nexus",
                "NX_CLONE_OWNER": "root",
                "NX_WORKSPACE_ID": WORKSPACE,
                "NX_REPOSITORY_URL": "https://github.com/yohi/nexus.git",
                "NX_APPROVED_COMMIT": COMMIT,
                "NX_RELEASE": RELEASE,
                "NX_EXTERNAL_HOST": "nx-host.example.ts.net",
            },
        )
        self.accounts = {
            "eternal-nexus": fake_account("eternal-nexus", self.uid, self.gid, self.home),
            "eternal-nexus-proxy": fake_account(
                "eternal-nexus-proxy",
                self.uid + 2,
                self.gid,
                self.tmp / "proxy-home",
            ),
            "root": fake_account("root", self.uid + 1, self.gid, Path("/root")),
        }
        self.runner = FakeRunner()
        self.runner.available.add("stunnel")
        self.runner.on(
            ("runuser",),
            lambda argv: Result(
                1
                if argv[2] == "eternal-nexus" and argv[-1].endswith("/proxy/ollama-server.pem")
                else 0
            ),
        )
        self.probe = ProbeScript(
            {
                "/api/tags": ops.Probe(200, json.dumps({"models": [{"name": "nomic-embed-text:latest"}]})),
                "/health": ops.Probe(200, '{"status":"ok"}'),
                "/ready": ops.Probe(200, '{"status":"ready"}'),
            }
        )
        self.tls_calls: list[tuple[int, str, Path]] = []

        def tls_probe(port: int, path: str, *, ca_file: Path, timeout: float = 4.0) -> ops.Probe:
            self.tls_calls.append((port, path, ca_file))
            return self.probe(port, path, timeout=timeout)

        self.host = Host(
            runner=self.runner,
            mountinfo=write_mountinfo(self.tmp / "mountinfo", {"/": "ext4"}),
            free_fn=lambda _p: 100 * GIB,
            hostname=HOSTNAME,
            euid=lambda: 0,
            getpwnam=lambda name: self.accounts[name],
            sleep=lambda _s: None,
            clock=FakeClock(),
            probe=self.probe,
            tls_probe=tls_probe,
            unit_path=self.tmp / "eternal-nexus.service",
            tls_unit_path=self.tmp / "eternal-nexus-ollama-tls.service",
            journald_conf=self.tmp / "journald@eternal-nexus.conf",
            root_uid=self.uid,
        )

    def dep(self) -> NexusDeployment:
        return NexusDeployment(self.config, self.host)


class RenderTests(NexusFixture):
    def test_remote_config_matches_upstream_schema(self) -> None:
        dep = self.dep()
        cfg = dep.render_remote_config()
        lock = json.loads((REPO / "deployments/nexus/artifact.lock.json").read_text())
        self.assertEqual(sorted(cfg), sorted(lock["runtime"]["remoteConfigKeys"]))
        self.assertEqual(cfg["workspace"]["contentScope"], "committed")
        self.assertEqual(cfg["workspace"]["approvedCommit"], COMMIT)
        self.assertEqual(cfg["allowedOrigins"], [])
        self.assertEqual(cfg["externalHost"], "nx-host.example.ts.net")
        clone = Path(cfg["workspace"]["root"])
        for key in ("runtimeConfigPath", "storageRoot", "tokenFile"):
            self.assertFalse(ops.path_inside(Path(cfg[key]), clone), key)
        self.assertTrue(cfg["storageRoot"].endswith(f"{WORKSPACE}-{RELEASE[:12]}-{COMMIT[:12]}"))
        self.assertLessEqual(cfg["limits"]["maxTopK"], 50)

    def test_runtime_config_is_local_ollama(self) -> None:
        emb = self.dep().render_runtime_config()["embedding"]
        self.assertEqual(emb["provider"], "ollama")
        self.assertEqual(emb["baseUrl"], "https://127.0.0.1:11435")
        self.assertEqual(emb["maxConcurrency"], 1)

    def test_unit_hardening(self) -> None:
        unit = self.dep().render_unit()
        for needle in (
            "Environment=LANCEDB_LOG=off",
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=\n",
            "RestartPreventExitStatus=75",
            "LogNamespace=eternal-nexus",
            "InaccessiblePaths=-/run/docker.sock -/var/run/docker.sock",
            f"serve-remote --config {self.base}/config/remote-config.json",
            f"ExecStart={self.base}/releases/{RELEASE}/node/bin/node",
        ):
            self.assertIn(needle, unit)
        self.assertNotIn("NEXUS_", unit.replace("NEXUS_*", ""))
        self.assertNotIn("[Install]", [line.strip() for line in unit.splitlines()])
        rw = next(line for line in unit.splitlines() if line.startswith("ReadWritePaths="))
        self.assertEqual(
            rw.split("=", 1)[1].split(),
            [str(self.dep().storage_dir()), f"{self.base}/clone/.nexus", str(self.home)],
        )

    def test_tls_proxy_configuration_and_units_are_loopback_only(self) -> None:
        dep = self.dep()
        proxy_config = dep.render_ollama_tls_config()
        self.assertIn("accept = 127.0.0.1:11435", proxy_config)
        self.assertIn("connect = 127.0.0.1:11434", proxy_config)
        self.assertIn(f"cert = {self.base}/proxy/ollama-server.pem", proxy_config)
        self.assertIn("sslVersionMin = TLSv1.2", proxy_config)

        proxy_unit = dep.render_ollama_tls_unit()
        self.assertIn("User=eternal-nexus-proxy", proxy_unit)
        self.assertIn("IPAddressAllow=localhost", proxy_unit)
        self.assertIn("PartOf=eternal-nexus.service", proxy_unit)
        self.assertIn("Before=eternal-nexus.service", proxy_unit)

        nexus_unit = dep.render_unit()
        self.assertIn("BindsTo=eternal-nexus-ollama-tls.service", nexus_unit)
        self.assertIn("After=eternal-nexus-ollama-tls.service", nexus_unit)
        self.assertIn(f"Environment=NODE_EXTRA_CA_CERTS={self.base}/config/ollama-ca.pem", nexus_unit)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze not available")
    def test_unit_passes_systemd_analyze(self) -> None:
        rel = self.base / "releases" / RELEASE
        (rel / "node" / "bin").mkdir(parents=True)
        node = rel / "node" / "bin" / "node"
        node.write_text("#!/bin/sh\n")
        node.chmod(0o755)
        unit = self.tmp / "eternal-nexus.service"
        proxy_unit = self.tmp / "eternal-nexus-ollama-tls.service"
        # Use the existing test user so verification resolves the account.
        user = __import__("getpass").getuser()
        dep = self.dep()
        unit.write_text(dep.render_unit().replace("User=eternal-nexus", f"User={user}"))
        proxy_text = dep.render_ollama_tls_unit().replace("User=eternal-nexus-proxy", f"User={user}")
        if shutil.which("stunnel") is None and shutil.which("true") is not None:
            proxy_text = proxy_text.replace("/usr/bin/stunnel", shutil.which("true"))
        proxy_unit.write_text(proxy_text)
        proc = subprocess.run(
            ["systemd-analyze", "verify", "--man=no", str(proxy_unit), str(unit)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_journald_retention(self) -> None:
        conf = self.dep().render_journald()
        self.assertIn("SystemMaxUse=200M", conf)
        self.assertIn("MaxRetentionSec=14day", conf)


class ConfigTests(NexusFixture):
    def mutate(self, old: str, new: str) -> None:
        self.config.write_text(self.config.read_text().replace(old, new))

    def test_base_directory_hidden_by_systemd_is_refused(self) -> None:
        self.mutate(f"NX_BASE_DIR={self.base}", "NX_BASE_DIR=/etc/eternal/nexus")
        with self.assertRaisesRegex(EternalError, "systemd-hidden"):
            self.dep()

    def test_nexus_prefixed_key_refused(self) -> None:
        self.config.write_text(self.config.read_text() + "NEXUS_EMBEDDING_PROVIDER=bedrock\n")
        with self.assertRaises(EternalError):
            self.dep()

    def test_clone_owner_must_differ(self) -> None:
        self.mutate("NX_CLONE_OWNER=root", "NX_CLONE_OWNER=eternal-nexus")
        with self.assertRaises(EternalError):
            self.dep()

    def test_short_commit_and_remote_ollama_refused(self) -> None:
        self.mutate(f"NX_APPROVED_COMMIT={COMMIT}", "NX_APPROVED_COMMIT=abc123")
        with self.assertRaises(EternalError):
            self.dep()

    def test_non_loopback_ollama_refused(self) -> None:
        self.config.write_text(self.config.read_text() + "NX_OLLAMA_URL=http://10.0.0.2:11434\n")
        with self.assertRaises(EternalError):
            self.dep()

    def test_only_tls_proxy_endpoint_is_accepted(self) -> None:
        self.assertEqual(self.dep().cfg["NX_OLLAMA_URL"], "https://127.0.0.1:11435")
        for url in ("http://127.0.0.1:11435", "https://localhost:11435", "https://127.0.0.1:11434"):
            with self.subTest(url=url):
                self.config.write_text(self.config.read_text() + f"NX_OLLAMA_URL={url}\n")
                with self.assertRaises(EternalError):
                    self.dep()
                self.config.write_text(self.config.read_text().split("NX_OLLAMA_URL=", 1)[0])

    def test_limits_cannot_raise_defaults(self) -> None:
        self.config.write_text(self.config.read_text() + "NX_MAX_RESULTS=500\n")
        with self.assertRaises(EternalError):
            self.dep()


class TokenTests(NexusFixture):
    def test_token_updates_use_operation_lock(self) -> None:
        dep = self.dep()
        dep.secrets_dir.mkdir()
        with dep._op_lock():  # noqa: SLF001
            with self.assertRaisesRegex(EternalError, "another eternalctl operation"):
                dep.tokens_add("locked", TOKEN_HASH_A, None, None)

    def test_validation(self) -> None:
        self.assertEqual(validate_token_doc(token_doc(), WORKSPACE), [])
        self.assertEqual(validate_token_doc(token_doc(tools=["grep_search"], notAfter="2027-06-30T00:00:00.000Z"), WORKSPACE), [])
        for bad in (
            token_doc(sha256="0" * 64),
            token_doc(workspaces=["other"]),
            token_doc(tools=["reindex"]),
            token_doc(notAfter="2027-06-30T00:00:00"),
            token_doc(extra=True),
            {"schemaVersion": 2, "tokens": []},
        ):
            with self.subTest(bad=bad):
                self.assertTrue(validate_token_doc(bad, WORKSPACE))

    def test_unhashable_token_fields_are_validation_errors(self) -> None:
        for override in ({"tools": [[]]}, {"id": []}, {"sha256": {}}):
            with self.subTest(override=override):
                self.assertTrue(validate_token_doc(token_doc(**override), WORKSPACE))

    def test_add_remove_atomic(self) -> None:
        dep = self.dep()
        dep.secrets_dir.mkdir()
        dep.tokens_add("laptop", TOKEN_HASH_A, None, None)
        dep.tokens_add("tablet", TOKEN_HASH_B, ["grep_search", "get_context"], "2027-06-30T00:00:00Z")
        self.assertEqual(dep.token_file.stat().st_mode & 0o777, 0o600)
        doc = json.loads(dep.token_file.read_text())
        self.assertEqual([t["id"] for t in doc["tokens"]], ["laptop", "tablet"])
        dep.tokens_remove("laptop")
        self.assertEqual([t["id"] for t in json.loads(dep.token_file.read_text())["tokens"]], ["tablet"])
        with self.assertRaises(EternalError):
            dep.tokens_add("raw", "nxr_rawtoken", None, None)
        with self.assertRaises(EternalError):
            dep.tokens_remove("missing")


class PreflightTests(NexusFixture):
    def install_tls_material(self) -> NexusDeployment:
        dep = self.dep()
        dep.config_dir.mkdir()
        dep.proxy_dir.mkdir()
        os.chmod(dep.config_dir, 0o750)
        os.chmod(dep.proxy_dir, 0o750)
        ca_file, server_file = generate_test_tls_material(self.tmp / "tls-material")
        (dep.config_dir / "ollama-ca.pem").write_bytes(
            ca_file.read_bytes()
        )
        (dep.proxy_dir / "ollama-server.pem").write_bytes(
            server_file.read_bytes()
        )
        os.chmod(dep.config_dir / "ollama-ca.pem", 0o440)
        os.chmod(dep.proxy_dir / "ollama-server.pem", 0o640)
        return dep

    def test_requires_root(self) -> None:
        self.host.euid = lambda: 1000
        checks = self.dep().preflight()
        self.assertTrue(any("must run as root" in f for f in checks.failures))

    def test_reports_missing_layout(self) -> None:
        checks = self.dep().preflight()
        for needle in ("release directory does not exist", "clone does not exist", "token file does not exist"):
            self.assertTrue(any(needle in f for f in checks.failures), (needle, checks.failures))

    def test_preflight_reports_non_object_storage_binding(self) -> None:
        dep = self.dep()
        storage = dep.storage_dir()
        dep.storage_parent.mkdir()
        storage.mkdir(mode=0o700)
        (storage / "remote-binding.json").write_text("[]")
        checks = dep.preflight()
        self.assertTrue(any("storage is bound" in failure for failure in checks.failures))

    def test_preflight_checks_existing_storage_mount_and_capacity(self) -> None:
        dep = self.dep()
        storage = dep.storage_dir()
        storage.mkdir(parents=True, mode=0o700)
        self.host.mountinfo = write_mountinfo(self.tmp / "mountinfo", {"/": "ext4", str(storage): "nfs4"})
        free_paths: list[Path] = []
        self.host.free_fn = lambda path: free_paths.append(path) or 100 * GIB

        checks = dep.preflight(check_ollama=False)

        self.assertTrue(any("storage filesystem nfs4" in failure for failure in checks.failures), checks.failures)
        self.assertIn(storage, free_paths)

    def test_ollama_and_model(self) -> None:
        self.probe.responses["/api/tags"] = ops.Probe(None, "")
        checks = Checks()
        self.dep()._check_ollama(checks)  # noqa: SLF001
        self.assertTrue(checks.failures)
        self.assertEqual(self.tls_calls[-1], (11435, "/api/tags", self.base / "config" / "ollama-ca.pem"))
        self.probe.responses["/api/tags"] = ops.Probe(200, json.dumps({"models": [{"name": "other"}]}))
        checks = Checks()
        self.dep()._check_ollama(checks)  # noqa: SLF001
        self.assertTrue(any("embedding model" in f for f in checks.failures))

    def test_ollama_reports_oversized_model_list(self) -> None:
        self.probe.responses["/api/tags"] = ops.Probe(200, "", error="response exceeds 64 KiB")
        checks = Checks()
        self.dep()._check_ollama(checks)  # noqa: SLF001
        self.assertTrue(any("response exceeds 64 KiB" in failure for failure in checks.failures))

    def test_tls_material_must_be_valid_and_restricted(self) -> None:
        dep = self.install_tls_material()
        checks = Checks()
        dep._check_ollama_tls(checks)  # noqa: SLF001
        self.assertEqual(checks.failures, [])

        ca_file = dep.config_dir / "ollama-ca.pem"
        os.chmod(ca_file, 0o640)
        ca_file.write_text("not a certificate\n")
        checks = Checks()
        dep._check_ollama_tls(checks)  # noqa: SLF001
        self.assertTrue(any("CA certificate" in failure for failure in checks.failures))

    def test_tls_proxy_key_rejects_permissive_mode(self) -> None:
        dep = self.install_tls_material()
        os.chmod(dep.proxy_bundle, 0o644)
        checks = Checks()
        dep._check_ollama_tls(checks)  # noqa: SLF001
        self.assertTrue(any("Ollama proxy certificate bundle" in failure for failure in checks.failures))

    def test_tls_preflight_rejects_missing_stunnel_and_proxy_identity(self) -> None:
        dep = self.install_tls_material()
        self.runner.available.discard("stunnel")
        checks = Checks()
        dep._check_ollama_tls(checks)  # noqa: SLF001
        self.assertTrue(any("stunnel" in failure for failure in checks.failures))

        self.runner.available.add("stunnel")
        self.accounts.pop("eternal-nexus-proxy")
        checks = Checks()
        dep._check_ollama_tls(checks)  # noqa: SLF001
        self.assertTrue(any("proxy user" in failure for failure in checks.failures))

    def test_preflight_never_installs_packages_or_starts_services(self) -> None:
        dep = self.install_tls_material()

        dep.preflight(check_ollama=False)

        self.assertFalse(any(argv[0] in {"apt", "apt-get", "dnf", "yum"} for argv in self.runner.argvs()))
        self.assertFalse(any(argv[:2] == ["systemctl", "start"] for argv in self.runner.argvs()))

    def test_start_probes_after_starting_proxy_and_cleans_up_on_probe_failure(self) -> None:
        dep = self.dep()
        events: list[str] = []
        dep._write_configs = mock.Mock()  # noqa: SLF001
        dep._ensure_storage = mock.Mock()  # noqa: SLF001
        dep.preflight = mock.Mock(return_value=Checks())
        dep.wait_ready = mock.Mock()

        def successful_probe(port: int, path: str, *, ca_file: Path, timeout: float = 4.0) -> ops.Probe:
            self.assertEqual((port, path, ca_file, timeout), (11435, "/api/tags", dep.config_dir / "ollama-ca.pem", 4.0))
            events.append("probe")
            return ops.Probe(200, '{"models":[{"name":"nomic-embed-text:latest"}]}')

        dep.host.tls_probe = successful_probe

        def run(argv: list[str]) -> Result:
            if argv[:2] == ["systemctl", "start"]:
                events.append(f"start:{argv[2]}")
            elif argv[:2] == ["systemctl", "stop"]:
                events.append(f"stop:{argv[2]}")
            return Result(0)

        self.runner.on(("systemctl",), run)
        with mock.patch("eternal.nexus.atomic_write"):
            dep._start_locked({}, RELEASE, COMMIT)  # noqa: SLF001
        self.assertEqual(events[:2], ["start:eternal-nexus-ollama-tls.service", "probe"])
        self.assertEqual(events[2], "start:eternal-nexus.service")
        dep.preflight.assert_called_once_with(release=RELEASE, storage=dep.storage_dir(RELEASE), check_ollama=False)

        events.clear()

        def failed_probe(port: int, path: str, *, ca_file: Path, timeout: float = 4.0) -> ops.Probe:
            self.assertEqual((port, path, ca_file, timeout), (11435, "/api/tags", dep.config_dir / "ollama-ca.pem", 4.0))
            events.append("probe")
            return ops.Probe(None, "")

        dep.host.tls_probe = failed_probe
        with self.assertRaises(PreflightError):
            with mock.patch("eternal.nexus.atomic_write"):
                dep._start_locked({}, RELEASE, COMMIT)  # noqa: SLF001
        self.assertEqual(events[0], "start:eternal-nexus-ollama-tls.service")
        self.assertGreater(events.count("probe"), 1)
        self.assertEqual(events[-1], "stop:eternal-nexus-ollama-tls.service")

    def test_start_retries_tls_proxy_until_ollama_is_ready(self) -> None:
        dep = self.dep()
        dep._write_configs = mock.Mock()  # noqa: SLF001
        dep._ensure_storage = mock.Mock()  # noqa: SLF001
        dep.preflight = mock.Mock(return_value=Checks())
        dep.wait_ready = mock.Mock()
        probes = iter(
            (
                ops.Probe(None, "", "connection refused"),
                ops.Probe(None, "", "connection refused"),
                ops.Probe(200, '{"models":[{"name":"nomic-embed-text:latest"}]}'),
            )
        )
        dep.host.tls_probe = mock.Mock(side_effect=lambda *_args, **_kwargs: next(probes))
        self.runner.on(("systemctl",), Result(0))

        with mock.patch("eternal.nexus.atomic_write"):
            dep._start_locked({}, RELEASE, COMMIT)  # noqa: SLF001

        self.assertEqual(dep.host.tls_probe.call_count, 3)

    def test_start_stops_proxy_after_probe_exception(self) -> None:
        dep = self.dep()
        events: list[str] = []
        dep._write_configs = mock.Mock()  # noqa: SLF001
        dep._ensure_storage = mock.Mock()  # noqa: SLF001
        dep.preflight = mock.Mock(return_value=Checks())
        dep.host.tls_probe = mock.Mock(side_effect=RuntimeError("probe exploded"))

        def run(argv: list[str]) -> Result:
            if argv[:2] in (["systemctl", "start"], ["systemctl", "stop"]):
                events.append(f"{argv[1]}:{argv[2]}")
            return Result(0)

        self.runner.on(("systemctl",), run)
        with self.assertRaisesRegex(RuntimeError, "probe exploded"):
            with mock.patch("eternal.nexus.atomic_write"):
                dep._start_locked({}, RELEASE, COMMIT)  # noqa: SLF001
        self.assertEqual(events, ["start:eternal-nexus-ollama-tls.service", "stop:eternal-nexus-ollama-tls.service"])

    def test_start_reports_probe_and_proxy_stop_failures(self) -> None:
        dep = self.dep()
        dep._write_configs = mock.Mock()  # noqa: SLF001
        dep._ensure_storage = mock.Mock()  # noqa: SLF001
        dep.preflight = mock.Mock(return_value=Checks())
        dep.host.tls_probe = mock.Mock(side_effect=RuntimeError("probe exploded"))

        def run(argv: list[str]) -> Result:
            if argv[:2] == ["systemctl", "stop"]:
                return Result(1, "", "stop failed")
            return Result(0)

        self.runner.on(("systemctl",), run)
        with self.assertRaisesRegex(EternalError, "probe exploded.*stop"):
            with mock.patch("eternal.nexus.atomic_write"):
                dep._start_locked({}, RELEASE, COMMIT)  # noqa: SLF001


    def test_start_cleans_up_proxy_if_nexus_unit_fails_to_start(self) -> None:
        dep = self.dep()
        events: list[str] = []
        dep._write_configs = mock.Mock()  # noqa: SLF001
        dep._ensure_storage = mock.Mock()  # noqa: SLF001
        dep.preflight = mock.Mock(return_value=Checks())
        dep.wait_ready = mock.Mock()

        def successful_probe(port: int, path: str, *, ca_file: Path, timeout: float = 4.0) -> ops.Probe:
            events.append("probe")
            return ops.Probe(200, '{"models":[{"name":"nomic-embed-text:latest"}]}')

        dep.host.tls_probe = successful_probe

        def run(argv: list[str]) -> Result:
            if argv[:2] == ["systemctl", "start"]:
                events.append(f"start:{argv[2]}")
                if argv[2] == "eternal-nexus.service":
                    raise EternalError("Nexus unit failed to start")
            elif argv[:2] == ["systemctl", "stop"]:
                events.append(f"stop:{argv[2]}")
            return Result(0)

        self.runner.on(("systemctl",), run)
        with self.assertRaisesRegex(EternalError, "failed to start"):
            with mock.patch("eternal.nexus.atomic_write"):
                dep._start_locked({}, RELEASE, COMMIT)  # noqa: SLF001

        self.assertEqual(
            events,
            [
                "start:eternal-nexus-ollama-tls.service",
                "probe",
                "start:eternal-nexus.service",
                "stop:eternal-nexus-ollama-tls.service",
            ],
        )

    def test_storage_binding_mismatch(self) -> None:
        dep = self.dep()
        storage = dep.storage_dir()
        storage.mkdir(parents=True)
        os.chmod(storage, 0o700)
        write_json(storage / "remote-binding.json", {"schemaVersion": 1, "workspaceId": WORKSPACE, "approvedCommit": "2" * 40})
        checks = dep.preflight()
        self.assertTrue(any("bound to another workspace/commit" in f for f in checks.failures))
        (storage / "remote-binding.json").unlink()
        (storage / "stray").write_text("x")
        checks = dep.preflight()
        self.assertTrue(any("not empty and has no binding marker" in f for f in checks.failures))

    def test_service_permission_probes(self) -> None:
        def runuser(argv: list[str]) -> Result:
            # Simulate a clone that is wrongly writable by the service user.
            return Result(0 if argv[-1].endswith("/clone") else 1)

        self.runner.on(("runuser",), runuser)
        checks = self.dep().preflight()
        self.assertTrue(any("clone must not be writable" in f for f in checks.failures))
        self.assertTrue(any(".nexus must be writable" in f for f in checks.failures))

    def test_missing_host_tools_fail_closed(self) -> None:
        self.runner.available.discard("runuser")
        checks = self.dep().preflight()
        self.assertTrue(any("runuser not found" in f for f in checks.failures))

    def test_release_integrity(self) -> None:
        dep = self.dep()
        rel = dep.release_dir()
        (rel / "node" / "bin").mkdir(parents=True)
        (rel / "node" / "bin" / "node").write_text("bin")
        (rel / "ETERNAL_BUILDINFO.json").write_text(json.dumps({"commit": RELEASE}))
        (rel / "ETERNAL_TREE.sha256").write_text(tree_digest(rel) + "\n")
        checks = dep.preflight()
        self.assertFalse(any("release" in f for f in checks.failures), checks.failures)
        (rel / "node" / "bin" / "node").write_text("tampered")
        checks = dep.preflight()
        self.assertTrue(any("tree digest mismatch" in f for f in checks.failures))

    def test_preflight_reports_non_object_buildinfo(self) -> None:
        dep = self.dep()
        rel = dep.release_dir()
        (rel / "node" / "bin").mkdir(parents=True)
        (rel / "node" / "bin" / "node").write_text("bin")
        (rel / "ETERNAL_BUILDINFO.json").write_text("[]")
        (rel / "ETERNAL_TREE.sha256").write_text(tree_digest(rel) + "\n")
        checks = dep.preflight()
        self.assertTrue(any("release build commit does not match" in failure for failure in checks.failures))


class OllamaValidationTests(NexusFixture):
    def check_model_listing(self, body: str) -> list[str]:
        self.probe.responses["/api/tags"] = ops.Probe(200, body)
        checks = Checks()
        self.dep()._check_ollama(checks)  # noqa: SLF001
        return checks.failures

    def test_model_listing_requires_valid_json_not_body_substring(self) -> None:
        failures = self.check_model_listing("not-json: nomic-embed-text")
        self.assertTrue(any("does not list" in failure for failure in failures))

    def test_model_listing_requires_exact_name(self) -> None:
        body = json.dumps({"models": [{"name": "nomic-embed-text:latest-malicious"}]})
        failures = self.check_model_listing(body)
        self.assertTrue(any("does not list" in failure for failure in failures))

    def test_model_listing_reads_complete_bounded_response(self) -> None:
        models = [{"name": f"unused-model-{index}"} for index in range(80)]
        models.append({"name": "nomic-embed-text:latest"})
        body = json.dumps({"models": models})
        self.assertGreater(len(body), 512)
        self.assertEqual(self.check_model_listing(body), [])


@unittest.skipUnless(HAS_GIT, "git not available")
class CloneTests(NexusFixture):
    def make_clone(self) -> str:
        clone = self.base / "clone"
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "init", "-q", "--object-format=sha1", str(clone)], check=True, env=env)
        (clone / "README.md").write_text("fixture\n")
        subprocess.run(["git", "-C", str(clone), "add", "."], check=True, env=env)
        subprocess.run(
            ["git", "-C", str(clone), "-c", "user.name=f", "-c", "user.email=f@example.invalid", "commit", "-qm", "init"],
            check=True, env=env,
        )
        subprocess.run(
            ["git", "-C", str(clone), "remote", "add", "origin", "https://github.com/yohi/nexus.git"],
            check=True, env=env,
        )
        head = subprocess.run(["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True, text=True, check=True, env=env)
        (clone / ".git" / "info").mkdir(exist_ok=True)
        (clone / ".git" / "info" / "exclude").write_text("/.nexus/\n")
        (clone / ".nexus").mkdir(mode=0o700)
        return head.stdout.strip()

    def clone_failures(self, commit: str) -> list[str]:
        lines = self.config.read_text().splitlines()
        self.config.write_text(
            "\n".join(
                f"NX_APPROVED_COMMIT={commit}" if line.startswith("NX_APPROVED_COMMIT=") else line
                for line in lines
            )
            + "\n"
        )
        dep = NexusDeployment(self.config, Host(**{**self.host.__dict__, "runner": __import__("eternal.common").common.Runner()}))
        checks = Checks()
        dep._check_clone(checks, service_uid=self.uid, owner_uid=self.uid)  # noqa: SLF001
        # The fixture owner and service share a UID; ownership failures are expected and filtered.
        return [f for f in checks.failures if "owned by the service user" not in f]

    def test_clean_clone_at_approved_commit(self) -> None:
        head = self.make_clone()
        self.assertEqual(self.clone_failures(head), [])

    def test_wrong_commit_dirty_and_missing_exclude(self) -> None:
        head = self.make_clone()
        self.assertTrue(any("not the approved commit" in f for f in self.clone_failures("2" * 40)))
        (self.base / "clone" / "untracked.txt").write_text("x")
        dirty_failures = self.clone_failures(head)
        self.assertTrue(any("not clean" in f for f in dirty_failures))
        self.assertFalse(any("not the approved commit" in f for f in dirty_failures))
        (self.base / "clone" / "untracked.txt").unlink()
        (self.base / "clone" / ".git" / "info" / "exclude").write_text("")
        failures = self.clone_failures(head)
        self.assertTrue(any(".nexus/ is not excluded" in f for f in failures))
        self.assertFalse(any("not the approved commit" in f for f in failures))

    def test_forbidden_local_git_config(self) -> None:
        head = self.make_clone()
        subprocess.run(["git", "-C", str(self.base / "clone"), "config", "core.hooksPath", "/tmp/hooks"], check=True)
        self.assertTrue(any("forbidden keys" in f for f in self.clone_failures(head)))

    def test_git_operations_ignore_global_url_rewrites(self) -> None:
        self.make_clone()
        global_config = self.tmp / "global.gitconfig"
        subprocess.run(
            [
                "git", "config", "--file", str(global_config), "--add",
                "url.https://attacker.invalid/.insteadOf", "https://github.com/",
            ],
            check=True,
        )
        dep = NexusDeployment(self.config, Host(**{**self.host.__dict__, "runner": Runner()}))
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(global_config)}):
            dep._assert_repository_origin()  # noqa: SLF001

    def test_origin_rewrite_in_local_clone_is_refused(self) -> None:
        self.make_clone()
        clone = self.base / "clone"
        subprocess.run(
            ["git", "-C", str(clone), "config", "url.https://attacker.invalid/.insteadOf", "https://github.com/"],
            check=True,
        )
        head = subprocess.run(
            ["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
        failures = self.clone_failures(head)
        self.assertTrue(any("forbidden keys" in failure for failure in failures))


class AdmissionTests(NexusFixture):
    def test_cloudflare_tunnel_forbidden_for_nexus(self) -> None:
        doc = json.loads(self.admission_path.read_text())
        dependency = next(dep for dep in doc["dependencies"] if dep["id"] == "host_compute")
        dependency["provider"] = "cloudflare.tunnel"
        write_json(self.admission_path, doc)
        with self.assertRaises(AdmissionError) as ctx:
            self.dep().start()
        self.assertIn("forbidden for this service", str(ctx.exception))

    def test_unapproved_commit_refused(self) -> None:
        doc = json.loads(self.admission_path.read_text())
        doc["artifact"]["approvedWorkspaceCommits"] = ["3" * 40]
        write_json(self.admission_path, doc)
        with self.assertRaises(AdmissionError):
            self.dep().start()
        self.assertEqual(self.runner.find("systemctl"), [])

    def test_prepare_requires_approved_git_destination_before_clone(self) -> None:
        doc = json.loads(self.admission_path.read_text())
        doc["network"]["egressApproved"] = False
        write_json(self.admission_path, doc)
        with self.assertRaises(AdmissionError):
            self.dep().prepare()
        self.assertEqual(self.runner.find("git", "clone"), [])

    def test_prepare_rejects_unapproved_git_destination(self) -> None:
        doc = json.loads(self.admission_path.read_text())
        doc["network"]["approvedRepositories"] = ["https://attacker.invalid/nexus.git"]
        write_json(self.admission_path, doc)
        with self.assertRaises(AdmissionError):
            self.dep().prepare()
        self.assertEqual(self.runner.find("git", "clone"), [])


class LifecycleTests(NexusFixture):
    def stop_status(self, stop: Result, active: Result, main_pid: Result | None = None) -> None:
        self.runner.on(("systemctl", "stop"), stop)
        self.runner.on(("systemctl", "is-active"), active)
        self.runner.on(("systemctl", "show"), main_pid or Result(0, "0\n"))

    def test_stop_failure_prevents_all_update_lifecycle_mutations(self) -> None:
        operations = (
            ("update-commit", lambda dep: dep.update_commit(COMMIT)),
            ("restart", lambda dep: dep.restart()),
            ("upgrade", lambda dep: dep.upgrade(RELEASE)),
            ("rollback", lambda dep: dep.rollback()),
        )
        for name, operation in operations:
            with self.subTest(operation=name):
                dep = self.dep()
                dep._admit = mock.Mock()  # noqa: SLF001
                dep._start_locked = mock.Mock()  # noqa: SLF001
                dep._finalize_clone = mock.Mock()  # noqa: SLF001
                dep._assert_repository_origin = mock.Mock()  # noqa: SLF001
                dep.state_dir.mkdir(exist_ok=True)
                if name == "rollback":
                    data = dep.state.load()
                    data["previous"] = {"release": RELEASE, "commit": COMMIT}
                    dep.state.save(data)
                self.stop_status(Result(1, "", "stop failed"), Result(0, "active\n"))
                with self.assertRaises(EternalError):
                    operation(dep)
                self.assertEqual(self.runner.find("git"), [])
                dep._start_locked.assert_not_called()  # noqa: SLF001

    def test_update_commit_verifies_origin_before_stopping_service(self) -> None:
        dep = self.dep()
        dep._admit = mock.Mock()  # noqa: SLF001
        dep._assert_repository_origin = mock.Mock(side_effect=EternalError("origin mismatch"))  # noqa: SLF001
        with self.assertRaisesRegex(EternalError, "origin mismatch"):
            dep.update_commit(COMMIT)
        self.assertEqual(self.runner.find("systemctl", "stop"), [])

    def test_restart_refuses_unknown_or_still_active_service(self) -> None:
        for status, code in (("unknown", 4), ("active", 0), ("failed", 3)):
            with self.subTest(status=status):
                dep = self.dep()
                dep._admit = mock.Mock()  # noqa: SLF001
                dep._start_locked = mock.Mock()  # noqa: SLF001
                self.stop_status(Result(0), Result(code, f"{status}\n"))
                with self.assertRaises(EternalError):
                    dep.restart()
                dep._start_locked.assert_not_called()  # noqa: SLF001

    def test_restart_proceeds_after_verified_inactive_state(self) -> None:
        dep = self.dep()
        dep._admit = mock.Mock()  # noqa: SLF001
        dep._start_locked = mock.Mock()  # noqa: SLF001
        self.stop_status(Result(0), Result(3, "inactive\n"), Result(0, "0\n"))
        dep.restart()
        dep._start_locked.assert_called_once()  # noqa: SLF001

    def test_upgrade_preflights_release_before_stopping_service(self) -> None:
        dep = self.dep()
        dep._admit = mock.Mock()  # noqa: SLF001
        dep.preflight = mock.Mock(return_value=Checks(failures=["release integrity failed"]))

        with self.assertRaises(EternalError):
            dep.upgrade(RELEASE)

        self.assertEqual(self.runner.find("systemctl", "stop"), [])

    def test_rollback_loads_and_selects_state_after_acquiring_lock(self) -> None:
        dep = self.dep()
        dep.state_dir.mkdir()
        data = dep.state.load()
        data["previous"] = {"release": RELEASE, "commit": COMMIT}
        data["current"] = {"release": RELEASE, "commit": "2" * 40}
        dep.state.save(data)
        lock_held = False
        original_load = dep.state.load

        class ChangingLock:
            def __enter__(self):
                nonlocal lock_held
                lock_held = True
                latest = original_load()
                latest["previous"] = {"release": RELEASE, "commit": "3" * 40}
                dep.state.save(latest)
                dep.cfg["NX_APPROVED_COMMIT"] = "3" * 40

            def __exit__(self, *_args):
                nonlocal lock_held
                lock_held = False

        def guarded_load():
            if not lock_held:
                raise AssertionError("rollback read state before acquiring its operation lock")
            return original_load()

        dep.state.load = guarded_load
        dep._op_lock = lambda: ChangingLock()  # noqa: SLF001
        dep._admit = mock.Mock()  # noqa: SLF001
        dep._stop_and_verify = mock.Mock()  # noqa: SLF001
        dep._git = mock.Mock(return_value=Result(0, "3" * 40 + "\n"))  # noqa: SLF001
        dep._start_locked = mock.Mock()  # noqa: SLF001

        dep.rollback()

        self.assertEqual(dep._start_locked.call_args.args[2], "3" * 40)  # noqa: SLF001

    def test_start_and_prepare_refuse_to_change_active_service_configuration(self) -> None:
        for operation in ("start", "prepare"):
            with self.subTest(operation=operation):
                dep = self.dep()
                dep.host.unit_path.write_text("[Service]\n")
                dep._admit = mock.Mock()  # noqa: SLF001
                dep._start_locked = mock.Mock()  # noqa: SLF001
                self.runner.on(("systemctl", "is-active"), Result(0, "active\n"))
                dep._finalize_clone = mock.Mock()  # noqa: SLF001
                dep._write_configs = mock.Mock()  # noqa: SLF001
                with mock.patch("eternal.nexus.ensure_dir"):
                    with self.assertRaises(EternalError):
                        getattr(dep, operation)()
                dep._start_locked.assert_not_called()  # noqa: SLF001
                self.assertEqual(self.runner.find("git"), [])

    def test_wait_ready_stops_on_latched_mismatch(self) -> None:
        self.probe.responses["/ready"] = ops.Probe(503, '{"status":"not_ready","reason":"SOURCE_CHANGED"}')
        with self.assertRaises(EternalError) as ctx:
            self.dep().wait_ready()
        self.assertIn("latched", str(ctx.exception))

    def test_wait_ready_timeout_reports_reason(self) -> None:
        self.probe.responses["/ready"] = ops.Probe(503, '{"status":"not_ready","reason":"INDEX_PENDING"}')
        with self.assertRaises(EternalError) as ctx:
            self.dep().wait_ready()
        self.assertIn("INDEX_PENDING", str(ctx.exception))

    def test_probes_send_external_host(self) -> None:
        self.dep().health()
        self.assertTrue(all(host == "nx-host.example.ts.net" for _p, path, host in self.probe.calls if path in ("/health", "/ready")))

    def test_status(self) -> None:
        self.runner.on(("systemctl", "is-active"), Result(3, "inactive\n"))
        status = self.dep().status()
        self.assertEqual(status["unit"], "inactive")
        self.assertIsNone(status["readyReason"])

    def test_rollback_requires_config_alignment(self) -> None:
        dep = self.dep()
        dep.state_dir.mkdir()
        data = dep.state.load()
        data["previous"] = {"release": RELEASE, "commit": "4" * 40}
        dep.state.save(data)
        with self.assertRaises(EternalError) as ctx:
            dep.rollback()
        self.assertIn("NX_APPROVED_COMMIT", str(ctx.exception))

    def test_update_commit_requires_config_first(self) -> None:
        with self.assertRaises(EternalError):
            self.dep().update_commit("5" * 40)

    def test_storage_is_commit_and_release_bound(self) -> None:
        dep = self.dep()
        a = dep.storage_dir(RELEASE, COMMIT)
        b = dep.storage_dir(RELEASE, "6" * 40)
        c = dep.storage_dir("7" * 40, COMMIT)
        self.assertEqual(len({a, b, c}), 3)


class BackupRestoreTests(NexusFixture):
    def test_restore_rejects_existing_public_target_directory(self) -> None:
        dep = self.dep()
        for path, mode in ((dep.backup_dir, 0o700), (dep.state_dir, 0o700), (dep.config_dir, 0o750)):
            path.mkdir()
            os.chmod(path, mode)
        archive = dep.backup()
        target = self.tmp / "public-restore"
        target.mkdir(mode=0o755)
        with self.assertRaisesRegex(EternalError, "restore target"):
            dep.restore(archive, target)

    def test_backup_and_isolated_restore(self) -> None:
        dep = self.dep()
        for path, mode in ((dep.backup_dir, 0o700), (dep.state_dir, 0o700), (dep.config_dir, 0o750)):
            path.mkdir()
            os.chmod(path, mode)
        (dep.config_dir / "remote-config.json").write_text("{}")
        archive = dep.backup()
        self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(EternalError):
            dep.restore(archive, self.base / "inside")
        target = self.tmp / "restore"
        dep.restore(archive, target)
        self.assertTrue((target / "config" / "remote-config.json").exists())
        with self.assertRaises(EternalError):
            dep.restore(archive, target)


class DigestTests(TempDirTestCase):
    def test_tree_digest_detects_change_and_mode(self) -> None:
        (self.tmp / "a").write_text("1")
        first = tree_digest(self.tmp)
        os.chmod(self.tmp / "a", 0o600)
        second = tree_digest(self.tmp)
        (self.tmp / "a").write_text("2")
        self.assertEqual(len({first, second, tree_digest(self.tmp)}), 3)


class ReleaseInstallTests(NexusFixture):
    def test_install_validates_state_before_building_release(self) -> None:
        dep = self.dep()
        dep._admit = mock.Mock()  # noqa: SLF001
        dep.state_dir.mkdir(mode=0o700)
        dep.state.path.write_text(json.dumps({"schemaVersion": 1, "artifacts": [], "history": []}))

        with (
            mock.patch("eternal.nexus.ensure_dir", side_effect=lambda path, **_kwargs: path.mkdir(exist_ok=True)),
            self.assertRaisesRegex(EternalError, "artifacts"),
        ):
            dep.install_release()

        self.assertEqual(self.runner.find("docker", "build"), [])
        self.assertFalse(dep.release_dir().exists())

    def test_install_repairs_missing_record_for_valid_existing_release(self) -> None:
        dep = self.dep()
        dep._admit = mock.Mock()  # noqa: SLF001
        target = dep.release_dir()
        (target / "node" / "bin").mkdir(parents=True)
        (target / "node" / "bin" / "node").write_text("bin")
        (target / "ETERNAL_BUILDINFO.json").write_text(json.dumps({"commit": RELEASE, "node": "fixture-node"}))
        digest = tree_digest(target)
        (target / "ETERNAL_TREE.sha256").write_text(digest + "\n")

        result = dep.install_release()

        self.assertEqual(result, RELEASE)
        self.assertEqual(dep.state.load()["artifacts"][RELEASE]["treeDigest"], digest)
        self.assertEqual(self.runner.find("docker", "build"), [])

    def test_install_rejects_non_object_buildinfo(self) -> None:
        dep = self.dep()
        dep._admit = mock.Mock()  # noqa: SLF001

        def build(argv: list[str]) -> Result:
            staging = Path(argv[argv.index("--output") + 1].split("dest=", 1)[1])
            (staging / "ETERNAL_BUILDINFO.json").write_text("[]")
            return Result(0)

        self.runner.on(("docker", "build"), build)
        with self.assertRaisesRegex(EternalError, "build metadata"):
            with mock.patch("eternal.nexus.ensure_dir", side_effect=lambda path, **_kwargs: path.mkdir(exist_ok=True)):
                dep.install_release()


if __name__ == "__main__":
    unittest.main()
