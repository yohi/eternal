"""Create-only Host preparation for the measured private ChronosGraph topology.

No public ingress, Cloudflare mutation, Origin start or existing-resource import.
The gateway installs its bundle and dedicated guard/IP but leaves SSH forwarding
inactive. Owner-mediated Target Evidence can be bound to a read-only Gateway
plan; no trusted isolated execution boundary currently authorizes activation.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import grp
import hashlib
import http.client
import ipaddress
import json
import os
import pwd
import re
import socket
import stat
import time
from pathlib import Path
from typing import Any

from .common import AdmissionError, EternalError, Runner, operation_lock, parse_env_file
from .ingress import canonical_digest, load_manifest
from .policy import AdmissionContext, evaluate_admission, load_policy

BASE = Path("/etc/eternal/ingress-host")
LOCK = BASE / ".lock"
ETERNAL_CONFIG_DIR = Path("/etc/eternal")
HOST_CONFIG_FILE = ETERNAL_CONFIG_DIR / "host.json"
SYSTEMD_DIR = Path("/etc/systemd/system")
SSHD_BIN = "/usr/sbin/sshd"
SSH_KEYSCAN_BIN = "/usr/bin/ssh-keyscan"
IP_BIN = "/usr/sbin/ip"
NFT_BIN = "/usr/sbin/nft"
SYSTEMCTL_BIN = "/usr/bin/systemctl"
OPENSSL_BIN = "/usr/bin/openssl"
FORWARD_READY_PORT = 18765
TARGET_READY_PORT = 8765
# Numeric network addresses preserve the exact RFC 1918 allowlist across Python versions.
RFC1918_NETWORKS = (
    ipaddress.IPv4Network((0x0A000000, 8)),
    ipaddress.IPv4Network((0xAC100000, 12)),
    ipaddress.IPv4Network((0xC0A80000, 16)),
)
IMAGE = "caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
PATH_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C"}
USER = re.compile(r"[a-z_][a-z0-9_-]{0,30}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}")
SAFE_PATH = re.compile(r"/[A-Za-z0-9_./-]+")
SHA = re.compile(r"[0-9a-f]{64}")
LOGICAL_HOST_ID = re.compile(r"[a-z][a-z0-9-]{0,62}")
CHALLENGE = SHA
EVIDENCE_LIFETIME = dt.timedelta(minutes=15)
EVIDENCE_CLOCK_SKEW = dt.timedelta(seconds=30)


def require(ok: bool, message: str) -> None:
    if not ok:
        raise EternalError(message)


def fields(value: Any, names: set[str]) -> None:
    require(isinstance(value, dict) and set(value) == names, "invalid Host configuration fields")


def ipv4(value: Any) -> str:
    require(isinstance(value, str), "IPv4 address required")
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise EternalError("invalid IPv4 address") from None
    require(any(address in network for network in RFC1918_NETWORKS), "RFC1918 IPv4 required")
    return str(address)


def key(value: Any) -> str:
    """Accept only a canonical OpenSSH Ed25519 public key, without options."""
    require(isinstance(value, str), "public key required")
    parts = value.split()
    require(len(parts) == 2 and parts[0] == "ssh-ed25519", "bare Ed25519 public key required")
    try:
        data = base64.b64decode(parts[1], validate=True)
    except ValueError:
        raise EternalError("invalid public key") from None
    prefix = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    require(data.startswith(prefix) and len(data) == len(prefix) + 32, "invalid Ed25519 key structure")
    require(base64.b64encode(data).decode() == parts[1], "noncanonical public key")
    return " ".join(parts)


def safe_path(value: Any) -> Path:
    require(isinstance(value, str) and bool(SAFE_PATH.fullmatch(value)), "unsafe absolute path")
    path = Path(value)
    require(str(path) == value and not {".", ".."}.intersection(path.parts) and path != Path("/"),
            "noncanonical path")
    return path


def require_eternal_config_path(path: Path) -> Path:
    require(path.parent == ETERNAL_CONFIG_DIR and path.name.endswith(".json"),
            "admission and Host configuration files must be directly under /etc/eternal")
    return path


def validate(config: Any, manifest: dict[str, Any]) -> None:
    fields(config, {"schemaVersion", "service", "gateway", "target", "ssh", "tls", "gatewayAdmission"})
    require(isinstance(config["gatewayAdmission"], dict), "gateway admission record required")
    require(type(config["schemaVersion"]) is int and config["schemaVersion"] == 1, "unsupported Host schema")
    require(config["service"] == manifest["service"]["id"] == "chronos-graph",
            "only ChronosGraph Host preparation is admitted; Nexus contract excludes Cloudflare")
    require(manifest["service"]["environment"] == "eternal-synthetic", "synthetic only")
    for role in ("gateway", "target"):
        h = config[role]
        fields(h, {"logicalHostId", "hostname", "machineIdSha256", "address", "operator"})
        require(isinstance(h["logicalHostId"], str) and bool(LOGICAL_HOST_ID.fullmatch(h["logicalHostId"]))
                and not re.fullmatch(r"[0-9a-f]{40}", h["logicalHostId"]),
                "logical Host ID must be a stable non-physical identifier")
        require(isinstance(h["hostname"], str) and bool(NAME.fullmatch(h["hostname"])), "invalid Host name")
        require(isinstance(h["machineIdSha256"], str) and bool(SHA.fullmatch(h["machineIdSha256"])),
                "Host identity hash required")
        require(isinstance(h["operator"], str) and bool(USER.fullmatch(h["operator"]))
                and h["operator"] != "root", "non-root operator required")
        ipv4(h["address"])
    g, t = config["gateway"], config["target"]
    require(t["logicalHostId"] == manifest["service"]["hostId"],
            "manifest logical hostId differs from Target Host configuration")
    require(g["logicalHostId"] != t["logicalHostId"], "gateway and target logical Host IDs must differ")
    for name in ("hostname", "machineIdSha256", "address"):
        require(g[name] != t[name], "gateway and target must be distinct")
    require(g["address"] == manifest["forwarding"]["sourceAddress"], "source address mismatch")
    origin = ipv4(manifest["origin"]["address"])
    require(origin not in {g["address"], t["address"]}, "Origin address conflicts with Host")
    require(manifest["origin"]["port"] >= 1024 and manifest["forwarding"]["localPort"] >= 1024,
            "unprivileged Origin and forwarding ports required")
    require(manifest["forwarding"]["localPort"] == FORWARD_READY_PORT,
            "forwarding port differs from the measured loopback readiness endpoint")
    require(manifest["upstream"]["host"] == "127.0.0.1" and manifest["upstream"]["path"] == "/mcp",
            "unsupported upstream endpoint")
    require(manifest["upstream"]["port"] == TARGET_READY_PORT,
            "unsupported ChronosGraph readiness port")
    require(manifest["upstream"]["hostHeader"] == f"127.0.0.1:{manifest['upstream']['port']}",
            "unexpected upstream Host header")
    require(manifest["forwarding"]["user"] not in {t["operator"], g["operator"], "root"}, "forward user collision")
    ssh = config["ssh"]
    fields(ssh, {"publicKey", "targetHostKey", "identityFile"})
    key(ssh["publicKey"])
    key(ssh["targetHostKey"])
    safe_path(ssh["identityFile"])
    tls = config["tls"]
    fields(tls, {"mode", "fullchain", "privateKey"})
    require(tls["mode"] == "existing", "only existing certificate mode is supported")
    require(safe_path(tls["fullchain"]) != safe_path(tls["privateKey"]), "certificate and private key must differ")


def render(config: dict[str, Any], manifest: dict[str, Any], role: str) -> dict[Path, str]:
    validate(config, manifest)
    sid = config["service"]
    base = BASE / sid
    forwarding = manifest["forwarding"]
    user, source = forwarding["user"], forwarding["sourceAddress"]
    port = manifest["upstream"]["port"]
    local = forwarding["localPort"]
    target = config["target"]["address"]
    origin, https = manifest["origin"]["address"], manifest["origin"]["port"]
    hostname = manifest["origin"]["hostname"]
    auth = Path("/etc/ssh") / f"eternal-{sid}" / "authorized_keys"
    if role == "target":
        return {
            auth: f'from="{source}",restrict,port-forwarding,permitopen="127.0.0.1:{port}" {key(config["ssh"]["publicKey"])}\n',
            Path("/etc/ssh/sshd_config.d") / f"90-eternal-{sid}.conf": (
                f"Match User {user}\n"
                "    AuthenticationMethods publickey\n"
                "    PubkeyAuthentication yes\n"
                "    PasswordAuthentication no\n"
                "    KbdInteractiveAuthentication no\n"
                f"    AuthorizedKeysFile {auth}\n"
                "    AuthorizedKeysCommand none\n"
                "    TrustedUserCAKeys none\n"
                "    AllowTcpForwarding local\n"
                f"    PermitOpen 127.0.0.1:{port}\n"
                "    PermitListen none\n"
                "    AllowStreamLocalForwarding no\n"
                "    AllowAgentForwarding no\n"
                "    X11Forwarding no\n"
                "    PermitTTY no\n"
                "    PermitTunnel no\n"
                "    PermitUserRC no\n"
                "    GatewayPorts no\n"
                "    MaxSessions 0\n"
                "Match all\n"
            ),
        }
    require(role == "gateway", "unknown Host role")
    table = "eternal_" + sid.replace("-", "_") + "_origin"
    known = base / "known_hosts"
    operator = config["gateway"]["operator"]
    identity = config["ssh"]["identityFile"]
    unit = (
        "[Unit]\nDescription=Eternal restricted MCP forwarding\nAfter=network-online.target\n"
        "Wants=network-online.target\nStartLimitIntervalSec=120\nStartLimitBurst=5\n"
        f"[Service]\nUser={operator}\nType=simple\n"
        "ExecStart=/usr/bin/ssh -F /dev/null -NT -o BatchMode=yes -o StrictHostKeyChecking=yes "
        f"-o UserKnownHostsFile={known} -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 "
        "-o UpdateHostKeys=no -o IdentitiesOnly=yes -o IdentityAgent=none -o ConnectTimeout=5 "
        "-o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 "
        f"-i {identity} -b {source} -L 127.0.0.1:{local}:127.0.0.1:{port} {user}@{target}\n"
        "Restart=no\nNoNewPrivileges=yes\nPrivateTmp=yes\n"
        "ProtectSystem=strict\nProtectHome=read-only\n"
    )
    # create rather than add: do not silently append to a foreign existing table.
    nft = (
        f"create table inet {table}\n"
        f"add chain inet {table} input {{ type filter hook input priority mangle; policy accept; }}\n"
        f'add rule inet {table} input iifname "lo" ip saddr {origin} ip daddr {origin} '
        f"tcp sport {https} ct state established ct direction reply counter accept\n"
        f'add rule inet {table} input ip daddr {origin} iifname "lo" tcp dport {https} counter accept\n'
        f"add rule inet {table} input ip daddr {origin} counter drop\n"
        f"add chain inet {table} output {{ type filter hook output priority mangle; policy accept; }}\n"
        f'add rule inet {table} output ip daddr {origin} oifname != "lo" counter drop\n'
    )
    guard_unit = (
        "[Unit]\nDescription=Eternal dedicated MCP Origin guard\n"
        "After=local-fs.target\nBefore=network.target\n"
        "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
        f"ExecStartPre={NFT_BIN} -c -f {base}/firewall.nft\n"
        f"ExecStart={NFT_BIN} -f {base}/firewall.nft\n"
        f"ExecStart={IP_BIN} address add {origin}/32 dev lo\n"
        f"ExecStop={IP_BIN} address del {origin}/32 dev lo\n"
        "# Keep the drop table after stop; never remove protection implicitly.\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    caddy = (
        "{\n    admin off\n    auto_https off\n    servers {\n        protocols h1 h2\n    }\n}\n"
        f"https://:{https} {{\n    bind {origin}\n"
        "    tls /etc/eternal/tls/fullchain.pem /etc/eternal/tls/privkey.pem\n"
        f"    @wrong_host not host {hostname}\n    @mcp path /mcp\n"
        "    route {\n        respond @wrong_host 421\n"
        f"        reverse_proxy @mcp 127.0.0.1:{local} {{\n"
        f"            header_up Host 127.0.0.1:{port}\n"
        "            lb_retries 0\n            lb_try_duration 0s\n"
        "            transport http {\n                dial_timeout 3s\n"
        "                response_header_timeout 40s\n                keepalive off\n"
        "            }\n        }\n        respond 404\n    }\n}\n"
    )
    compose = {"services": {"caddy": {
        "image": IMAGE, "pull_policy": "never", "network_mode": "host", "restart": "no",
        "entrypoint": ["/usr/bin/caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
        "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "volumes": [
            f"{base}/Caddyfile:/etc/caddy/Caddyfile:ro",
            f"{config['tls']['fullchain']}:/etc/eternal/tls/fullchain.pem:ro",
            f"{config['tls']['privateKey']}:/etc/eternal/tls/privkey.pem:ro",
        ],
        "tmpfs": [
            "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=0700",
            "/data:rw,noexec,nosuid,nodev,size=16m,mode=0700",
            "/config:rw,noexec,nosuid,nodev,size=1m,mode=0700",
        ],
        "mem_limit": "256m", "cpus": 1,
        "pids_limit": 128, "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}},
    }}}
    return {
        known: f"{target} {key(config['ssh']['targetHostKey'])}\n",
        base / "firewall.nft": nft,
        base / "hosts.entry": f"{origin} {hostname} # eternal-{sid}-origin\n",
        base / "Caddyfile": caddy,
        base / "compose.json": json.dumps(compose, indent=2) + "\n",
            SYSTEMD_DIR / f"eternal-{sid}-forward.service": unit,
            SYSTEMD_DIR / f"eternal-{sid}-guard.service": guard_unit,
    }


def open_trusted_directory(path: Path, *, create: bool = False) -> int | None:
    """Open an absolute root-owned directory chain without following symlinks."""
    require(path.is_absolute() and not {".", ".."}.intersection(path.parts), "unsafe system directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        root = os.fstat(fd)
        require(stat.S_ISDIR(root.st_mode) and root.st_uid == 0, "unsafe filesystem root")
        for component in path.parts[1:]:
            try:
                next_fd = os.open(component, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    os.close(fd)
                    return None
                os.mkdir(component, 0o755, dir_fd=fd)
                next_fd = os.open(component, flags, dir_fd=fd)
            try:
                info = os.fstat(next_fd)
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                        "unsafe system directory")
            except BaseException:
                os.close(next_fd)
                raise
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def protected_dir(path: Path, *, create: bool = False) -> None:
    fd = open_trusted_directory(path, create=create)
    if fd is not None:
        os.close(fd)


def read_system(path: Path, *, private: bool = False) -> bytes | None:
    require(path.is_absolute() and not {".", ".."}.intersection(path.parts), "unsafe system file path")
    parent_fd = open_trusted_directory(path.parent)
    if parent_fd is None:
        return None
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    except FileNotFoundError:
        os.close(parent_fd)
        return None
    os.close(parent_fd)
    with os.fdopen(fd, "rb") as stream:
        mode = os.fstat(stream.fileno())
        require(stat.S_ISREG(mode.st_mode) and mode.st_uid == 0 and mode.st_nlink == 1
                and not mode.st_mode & (0o077 if private else 0o022), "unsafe system file")
        return stream.read(1024 * 1024 + 1)


def write_new(path: Path, value: str, mode: int = 0o644) -> None:
    require(path.is_absolute() and not {".", ".."}.intersection(path.parts), "unsafe system file path")
    parent_fd = open_trusted_directory(path.parent, create=True)
    require(parent_fd is not None, "unsafe system file parent")
    try:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     mode, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(runner: Runner, *args: str) -> str:
    return runner.run(args, env=PATH_ENV, timeout=30).stdout


def account(name: str) -> bool:
    try:
        pwd.getpwnam(name)
    except KeyError:
        return False
    return True


def group_exists(name: str) -> bool:
    try:
        grp.getgrnam(name)
    except KeyError:
        return False
    return True


def observe(config: dict[str, Any], manifest: dict[str, Any], role: str,
            files: dict[Path, str], runner: Runner) -> dict[str, Any]:
    host = config[role]
    machine = Path("/etc/machine-id").read_text(encoding="ascii").strip()
    require(bool(re.fullmatch(r"[0-9a-f]{32}", machine)), "invalid machine identity")
    require(socket.gethostname() == host["hostname"] and sha(machine.encode()) == host["machineIdSha256"],
            "local Host identity mismatch")
    addresses = json.loads(run(runner, IP_BIN, "-j", "address", "show"))
    require(any(info.get("local") == host["address"] for item in addresses
                for info in item.get("addr_info", [])), "configured Host address not present")
    require(account(host["operator"]) and pwd.getpwnam(host["operator"]).pw_uid > 0, "non-root operator account required")
    current = {}
    for path in files:
        data = read_system(path)
        current[str(path)] = None if data is None else sha(data)
    observed = {"host": host, "files": current}
    if role == "target":
        pub = read_system(Path("/etc/ssh/ssh_host_ed25519_key.pub"))
        require(pub is not None, "target SSH Host Key file is unavailable")
        pub_parts = pub.decode("ascii", errors="strict").split()
        require(key(" ".join(pub_parts[:2])) == key(config["ssh"]["targetHostKey"]),
                "target Host key file differs from Host-local pin")
        runtime = target_admission(manifest, host, runner)
        observed["admissionDigest"] = runtime["admissionDigest"]
        observed["runtimeIdentity"] = runtime
        observed["forwardUserExists"] = account(manifest["forwarding"]["user"])
        observed["forwardGroupExists"] = group_exists(manifest["forwarding"]["user"])
        run(runner, SSHD_BIN, "-t")
        scanned = run(runner, SSH_KEYSCAN_BIN, "-T", "5", "-p", "22", "-t", "ed25519", host["address"])
        keys = [
            line.split() for line in scanned.splitlines()
            if line.strip() and not line.startswith("#")
        ]
        matches = [
            key(" ".join(parts[1:3]))
            for parts in keys
            if len(parts) >= 3 and parts[0] == host["address"] and parts[1] == "ssh-ed25519"
        ]
        require(matches == [key(config["ssh"]["targetHostKey"])],
                "running SSH Server Host Key differs from Host-local pin")
        observed["operatorEffective"] = sha(effective(config, manifest, runner, operator=True).encode())
    else:
        operator = pwd.getpwnam(host["operator"])
        private = safe_path(config["ssh"]["identityFile"])
        require(private.is_relative_to(Path(operator.pw_dir) / ".ssh"), "identity must be in operator .ssh")
        mode = private.lstat()
        require(stat.S_ISREG(mode.st_mode) and mode.st_uid == operator.pw_uid
                and not mode.st_mode & 0o077, "unsafe forwarding private key")
        # Run key parsing as the unprivileged owner, never as root.
        public = run(runner, "/usr/sbin/runuser", "-u", host["operator"], "--",
                     "/usr/bin/ssh-keygen", "-y", "-P", "", "-f", str(private))
        require(key(" ".join(public.split()[:2])) == key(config["ssh"]["publicKey"]), "forwarding key mismatch")
        gateway_admission(config, manifest)
        observed["certificateFingerprint"] = verify_tls(config, manifest, runner)
        verify_docker(config, runner)
        unit = unit_name(config)
        guard = guard_name(config)
        observed["guardFragment"] = run(runner, SYSTEMCTL_BIN, "show", "-p", "FragmentPath", "--value", guard).strip()
        observed["tablePresent"] = table_exists(config, runner)
        observed["routeCollision"] = route_collision(manifest["origin"]["address"], runner)
        observed["unitFragment"] = run(runner, SYSTEMCTL_BIN, "show", "-p", "FragmentPath", "--value", unit).strip()
        observed["forwardListening"] = bool(run(
            runner, "/usr/bin/ss", "-H", "-ltn", "sport", "=", f":{manifest['forwarding']['localPort']}"
        ).strip())
        observed["originAddressInUse"] = any(
            info.get("local") == manifest["origin"]["address"]
            for item in addresses for info in item.get("addr_info", [])
        )
        # Never take over a live or pre-existing configuration.
        observed["hostsCollision"] = any(
            manifest["origin"]["hostname"] in line.split("#", 1)[0].split()
            or manifest["origin"]["address"] in line.split("#", 1)[0].split()
            for line in Path("/etc/hosts").read_text().splitlines()
        )
    return observed


def pinned_image(manifest: dict[str, Any]) -> str:
    image = manifest["upstream"]["artifact"].split(";image:")[-1]
    require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}", image)), "pinned image identity required")
    return image


def gateway_admission(config: dict[str, Any], manifest: dict[str, Any]) -> None:
    host = config["gateway"]["hostname"]
    context = AdmissionContext(service="chronos-graph", environment=manifest["service"]["environment"],
                               host_id=host, action="ingress", image_id=pinned_image(manifest))
    record = config["gatewayAdmission"]
    require(not evaluate_admission(record, context, load_policy(), hostname=host), "gateway ingress admission denied")
    require(record.get("exposure", {}).get("mode") == "cloudflare-home-gw", "Home GW exposure must be approved")


def target_admission(manifest: dict[str, Any], host: dict[str, Any], runner: Runner) -> dict[str, Any]:
    from .chronos import CONFIG_SCHEMA, ChronosDeployment, Host as ChronosHost

    path = Path("/etc/eternal/chronos-graph.env")
    raw = read_system(path, private=True)
    require(raw is not None, "target deployment configuration required")
    cfg = parse_env_file(path, CONFIG_SCHEMA)
    require(cfg["ETERNAL_SERVICE_ID"] == "chronos-graph" and cfg["ETERNAL_HOST_ID"] == host["hostname"]
            and cfg["ETERNAL_ENVIRONMENT_ID"] == manifest["service"]["environment"]
            and manifest["service"]["hostId"] == host["logicalHostId"]
            and manifest["upstream"]["host"] == "127.0.0.1"
            and int(cfg["CHRONOS_BIND_PORT"]) == manifest["upstream"]["port"],
            "target deployment identity mismatch")
    admission_path = require_eternal_config_path(safe_path(cfg["ETERNAL_ADMISSION_FILE"]))
    record = read_system(admission_path, private=True)
    require(record is not None, "target admission record required")
    context = AdmissionContext(service="chronos-graph", environment=manifest["service"]["environment"],
                               host_id=host["hostname"], action="ingress", image_id=pinned_image(manifest))
    try:
        admission = json.loads(record)
    except (TypeError, ValueError):
        raise AdmissionError("invalid target admission record") from None
    require(not evaluate_admission(admission, context, load_policy(), hostname=host["hostname"]),
            "target ingress admission denied")
    require(admission.get("exposure", {}).get("mode") == "cloudflare-home-gw", "Home GW exposure must be approved")
    require(admission.get("environment") == manifest["service"]["environment"],
            "target admission environment differs from manifest")

    deployment = ChronosDeployment(path, ChronosHost(runner=runner))
    artifact_id = pinned_image(manifest)
    state = deployment.state.load()
    require(state.get("current") == artifact_id, "target selected artifact differs from ingress manifest")
    artifact = state.get("artifacts", {}).get(artifact_id)
    require(isinstance(artifact, dict) and isinstance(artifact.get("tag"), str),
            "target artifact is not recorded by ChronosGraph deployment state")
    container_id = deployment.running_container(artifact["tag"])
    require(bool(container_id), "target ChronosGraph container is not running")
    inspected_image = run(runner, "/usr/bin/docker", "inspect", "--format", "{{.Image}}", container_id).strip()
    require(inspected_image == artifact_id, "running target container image differs from approved artifact")
    port_json = run(runner, "/usr/bin/docker", "inspect", "--format",
                    "{{json .NetworkSettings.Ports}}", container_id).strip()
    try:
        ports = json.loads(port_json)
    except (TypeError, ValueError):
        raise AdmissionError("target listener mapping is not observable") from None
    bindings = ports.get(f"{manifest['upstream']['port']}/tcp") if isinstance(ports, dict) else None
    require(isinstance(bindings, list) and len(bindings) == 1
            and bindings[0] == {"HostIp": "127.0.0.1", "HostPort": str(manifest["upstream"]["port"])},
            "target listener is not bound exclusively to the approved loopback endpoint")
    connection = http.client.HTTPConnection("127.0.0.1", TARGET_READY_PORT, timeout=5)
    try:
        connection.request("GET", "/readyz", headers={"Host": manifest["upstream"]["hostHeader"]})
        response = connection.getresponse()
        response.read(4096)
        require(response.status == 200, "target ChronosGraph readiness is not successful")
    except (OSError, http.client.HTTPException):
        raise EternalError("target ChronosGraph readiness is not observable") from None
    finally:
        connection.close()
    identity = canonical_digest({
        "service": manifest["service"]["id"],
        "environment": manifest["service"]["environment"],
        "host": host["hostname"],
        "bindAddress": "127.0.0.1",
        "bindPort": manifest["upstream"]["port"],
        "artifactId": artifact_id,
        "containerId": container_id,
        "portBindings": bindings,
    })
    return {
        "admissionDigest": sha(raw + b"\x00" + record + b"\x00" + identity.encode()),
        "artifactIdentity": manifest["upstream"]["artifact"],
        "runtimeImageIdentity": inspected_image,
        "runtimeContainerIdentity": container_id,
        "bindAddress": "127.0.0.1",
        "bindPort": manifest["upstream"]["port"],
        "endpointPath": manifest["upstream"]["path"],
    }


def ssh_fingerprint(public_key: str) -> str:
    encoded = key(public_key).split()[1]
    decoded = base64.b64decode(encoded, validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(decoded).digest()).decode().rstrip("=")


def derive_operation_challenge(gateway_host_plan_id: str, nonce: str) -> str:
    require(bool(SHA.fullmatch(gateway_host_plan_id)) and bool(CHALLENGE.fullmatch(nonce)),
            "Gateway Host plan digest and 256-bit challenge nonce are required")
    payload = f"eternal-target-binding-v1\x00{gateway_host_plan_id}\x00{nonce}".encode()
    return sha(payload)


def eternal_revision() -> str:
    package = Path(__file__).resolve().parent
    files = {
        path.name: sha(path.read_bytes())
        for path in sorted(package.glob("*.py"))
        if path.is_file()
    }
    return "tree-sha256:" + canonical_digest(files)


def _timestamp(value: dt.datetime) -> str:
    return value.astimezone(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_timestamp(value: Any, field: str) -> dt.datetime:
    require(isinstance(value, str) and value.endswith("Z"), f"invalid Evidence {field}")
    try:
        parsed = dt.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise EternalError(f"invalid Evidence {field}") from None
    require(parsed.tzinfo == dt.UTC, f"invalid Evidence {field}")
    return parsed


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate JSON key")
        result[name] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant {value}")


def load_target_evidence(raw: bytes) -> dict[str, Any]:
    try:
        evidence = json.loads(
            raw,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except ValueError:
        raise EternalError("Target Evidence is invalid or noncanonical JSON") from None
    require(isinstance(evidence, dict), "Target Evidence must be a JSON object")
    canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    require(raw == canonical, "Target Evidence must use canonical JSON encoding")
    return evidence


def build_target_evidence(
    config: dict[str, Any],
    manifest: dict[str, Any],
    target_plan: dict[str, Any],
    challenge: str,
    *,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Build a short-lived, unsigned Target observation for Owner-mediated transfer."""
    validate(config, manifest)
    require(bool(CHALLENGE.fullmatch(challenge)), "a 256-bit operation challenge is required")
    require(target_plan.get("role") == "target" and target_plan.get("change") == "NOOP",
            "Target Evidence requires a prepared Target Host plan")
    observed = target_plan.get("observed")
    runtime = observed.get("runtimeIdentity") if isinstance(observed, dict) else None
    require(isinstance(runtime, dict), "Target runtime identity is unavailable")
    require(runtime.get("bindAddress") == "127.0.0.1"
            and runtime.get("bindPort") == manifest["upstream"]["port"]
            and runtime.get("endpointPath") == manifest["upstream"]["path"],
            "Target listener identity differs from the manifest")
    current = now or dt.datetime.now(dt.UTC)
    require(current.tzinfo is not None, "timezone-aware observation clock required")
    evidence = {
        "schemaVersion": 1,
        "evidenceType": "target-runtime-identity",
        "serviceId": manifest["service"]["id"],
        "environment": manifest["service"]["environment"],
        "logicalHostId": config["target"]["logicalHostId"],
        "target": {
            "hostname": config["target"]["hostname"],
            "machineIdSha256": config["target"]["machineIdSha256"],
            "address": config["target"]["address"],
            "sshHostKeyFingerprint": ssh_fingerprint(config["ssh"]["targetHostKey"]),
        },
        "deployment": {
            "manifestDigest": canonical_digest(manifest),
            "eternalRevision": eternal_revision(),
            "admissionDigest": observed["admissionDigest"],
            "artifactIdentity": runtime["artifactIdentity"],
            "runtimeImageIdentity": runtime["runtimeImageIdentity"],
            "runtimeContainerIdentity": runtime["runtimeContainerIdentity"],
            "bindAddress": runtime["bindAddress"],
            "bindPort": runtime["bindPort"],
            "endpointPath": runtime["endpointPath"],
        },
        "observation": {
            "observedAt": _timestamp(current),
            "expiresAt": _timestamp(current + EVIDENCE_LIFETIME),
            "targetPlanId": target_plan["planId"],
            "challenge": challenge,
        },
    }
    return evidence


def validate_target_evidence(
    evidence: Any,
    config: dict[str, Any],
    manifest: dict[str, Any],
    expected_digest: str,
    challenge: str,
    *,
    now: dt.datetime | None = None,
) -> str:
    """Validate a Target Evidence object against Owner-supplied digest and challenge."""
    validate(config, manifest)
    require(bool(SHA.fullmatch(expected_digest)), "Owner-confirmed Evidence digest is required")
    require(bool(CHALLENGE.fullmatch(challenge)), "operation challenge is required")
    fields(evidence, {
        "schemaVersion", "evidenceType", "serviceId", "environment", "logicalHostId",
        "target", "deployment", "observation",
    })
    require(type(evidence["schemaVersion"]) is int and evidence["schemaVersion"] == 1
            and evidence["evidenceType"] == "target-runtime-identity",
            "unsupported Target Evidence schema")
    require(evidence["serviceId"] == manifest["service"]["id"]
            and evidence["environment"] == manifest["service"]["environment"]
            and evidence["logicalHostId"] == config["target"]["logicalHostId"],
            "Target Evidence service or logical Host identity differs")
    target = evidence["target"]
    fields(target, {"hostname", "machineIdSha256", "address", "sshHostKeyFingerprint"})
    require(target == {
        "hostname": config["target"]["hostname"],
        "machineIdSha256": config["target"]["machineIdSha256"],
        "address": config["target"]["address"],
        "sshHostKeyFingerprint": ssh_fingerprint(config["ssh"]["targetHostKey"]),
    }, "Target Evidence physical Host identity differs")
    deployment = evidence["deployment"]
    fields(deployment, {
        "manifestDigest", "eternalRevision", "admissionDigest", "artifactIdentity",
        "runtimeImageIdentity", "runtimeContainerIdentity", "bindAddress", "bindPort", "endpointPath",
    })
    require(deployment["manifestDigest"] == canonical_digest(manifest)
            and isinstance(deployment["eternalRevision"], str)
            and re.fullmatch(r"tree-sha256:[0-9a-f]{64}", deployment["eternalRevision"])
            and bool(SHA.fullmatch(deployment["admissionDigest"]))
            and deployment["artifactIdentity"] == manifest["upstream"]["artifact"]
            and deployment["runtimeImageIdentity"] == pinned_image(manifest)
            and isinstance(deployment["runtimeContainerIdentity"], str)
            and bool(re.fullmatch(r"[0-9a-f]{12,64}", deployment["runtimeContainerIdentity"]))
            and deployment["bindAddress"] == "127.0.0.1"
            and deployment["bindPort"] == manifest["upstream"]["port"]
            and deployment["endpointPath"] == manifest["upstream"]["path"],
            "Target Evidence deployment or listener identity differs")
    observation = evidence["observation"]
    fields(observation, {"observedAt", "expiresAt", "targetPlanId", "challenge"})
    observed_at = _parse_timestamp(observation["observedAt"], "observedAt")
    expires_at = _parse_timestamp(observation["expiresAt"], "expiresAt")
    current = now or dt.datetime.now(dt.UTC)
    require(current.tzinfo is not None, "timezone-aware validation clock required")
    require(observed_at <= current + EVIDENCE_CLOCK_SKEW,
            "Target Evidence observedAt is in the future")
    require(expires_at > current
            and expires_at > observed_at
            and expires_at - observed_at <= EVIDENCE_LIFETIME,
            "Target Evidence is expired or has invalid freshness")
    require(bool(SHA.fullmatch(observation["targetPlanId"]))
            and observation["challenge"] == challenge,
            "Target Evidence plan or challenge binding differs")
    digest = canonical_digest(evidence)
    require(digest == expected_digest, "Target Evidence digest differs from Owner-confirmed digest")
    return digest


def make_gateway_binding_plan(
    config: dict[str, Any],
    manifest: dict[str, Any],
    gateway_plan: dict[str, Any],
    evidence: Any,
    owner_confirmed_digest: str,
    challenge_nonce: str,
    *,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    require(gateway_plan.get("role") == "gateway"
            and gateway_plan.get("change") == "NOOP"
            and isinstance(gateway_plan.get("planId"), str)
            and bool(SHA.fullmatch(gateway_plan["planId"])),
            "a prepared, current Gateway Host plan identity is required")
    challenge = derive_operation_challenge(gateway_plan["planId"], challenge_nonce)
    digest = validate_target_evidence(
        evidence, config, manifest, owner_confirmed_digest, challenge, now=now,
    )
    target = evidence["target"]
    deployment = evidence["deployment"]
    observation = evidence["observation"]
    binding = {
        "serviceId": manifest["service"]["id"],
        "environment": manifest["service"]["environment"],
        "manifestDigest": canonical_digest(manifest),
        "gateway": config["gateway"],
        "gatewayHostPlanId": gateway_plan["planId"],
        "targetLogicalHostId": config["target"]["logicalHostId"],
        "target": target,
        "runtimeArtifactIdentity": deployment["artifactIdentity"],
        "runtimeImageIdentity": deployment["runtimeImageIdentity"],
        "runtimeContainerIdentity": deployment["runtimeContainerIdentity"],
        "forwarding": {
            "address": "127.0.0.1",
            "port": manifest["upstream"]["port"],
            "endpointPath": manifest["upstream"]["path"],
            "targetAddress": config["target"]["address"],
            "localAddress": "127.0.0.1",
            "localPort": manifest["forwarding"]["localPort"],
        },
        "targetPlanId": observation["targetPlanId"],
        "ownerConfirmedEvidenceDigest": digest,
        "challenge": challenge,
        "evidenceExpiresAt": observation["expiresAt"],
    }
    plan = {
        "binding": binding,
        "bindingPlanId": canonical_digest(binding),
        "forwardingActivation": "BLOCKED_NO_TRUSTED_ISOLATION_EXECUTION_BOUNDARY",
        "persistentForwarding": "BLOCKED",
        "unattendedForwarding": "BLOCKED",
        "blockers": [
            "Owner-mediated Evidence is a point-in-time observation, not continuous runtime attestation",
            "no trusted isolated execution boundary is available to authorize temporary forwarding",
        ],
    }
    return plan


def verify_gateway_binding_plan(
    config: dict[str, Any],
    manifest: dict[str, Any],
    gateway_plan: dict[str, Any],
    evidence: Any,
    owner_confirmed_digest: str,
    challenge_nonce: str,
    approved_binding_plan_id: str,
    *,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    plan = make_gateway_binding_plan(
        config, manifest, gateway_plan, evidence, owner_confirmed_digest, challenge_nonce, now=now,
    )
    require(bool(SHA.fullmatch(approved_binding_plan_id))
            and plan["bindingPlanId"] == approved_binding_plan_id,
            "approved Gateway binding plan changed")
    return plan


def as_operator(runner: Runner, config: dict[str, Any], *args: str) -> str:
    return run(runner, "/usr/sbin/runuser", "-u", config["gateway"]["operator"], "--", *args)


def verify_tls(config: dict[str, Any], manifest: dict[str, Any], runner: Runner) -> str:
    tls = config["tls"]
    uid = pwd.getpwnam(config["gateway"]["operator"]).pw_uid
    for name in ("fullchain", "privateKey"):
        info = safe_path(tls[name]).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == uid, "TLS input must be an operator-owned regular file")
        require(not info.st_mode & (0o077 if name == "privateKey" else 0o022), "unsafe TLS input mode")
        as_operator(runner, config, OPENSSL_BIN, "verify", "-purpose", "sslserver",
                "-verify_hostname", manifest["origin"]["hostname"], "-untrusted", tls["fullchain"], tls["fullchain"])
    public = as_operator(runner, config, OPENSSL_BIN, "x509", "-in", tls["fullchain"], "-pubkey", "-noout")
    private_public = as_operator(runner, config, OPENSSL_BIN, "pkey", "-in", tls["privateKey"],
                                 "-passin", "pass:", "-pubout")
    require(public.strip() == private_public.strip(), "TLS certificate and key mismatch")
    return as_operator(runner, config, OPENSSL_BIN, "x509", "-in", tls["fullchain"],
                       "-noout", "-fingerprint", "-sha256").strip()


def unit_name(config: dict[str, Any]) -> str:
    return f"eternal-{config['service']}-forward.service"


def guard_name(config: dict[str, Any]) -> str:
    return f"eternal-{config['service']}-guard.service"


def table_name(config: dict[str, Any]) -> str:
    return "eternal_" + config["service"].replace("-", "_") + "_origin"


def table_exists(config: dict[str, Any], runner: Runner) -> bool:
    inventory = json.loads(run(runner, NFT_BIN, "-j", "list", "tables"))
    require(isinstance(inventory, dict) and isinstance(inventory.get("nftables"), list), "invalid nft table inventory")
    return any(item.get("table", {}).get("family") == "inet"
               and item.get("table", {}).get("name") == table_name(config) for item in inventory["nftables"])


def route_collision(address: str, runner: Runner) -> bool:
    routes = json.loads(run(runner, IP_BIN, "-j", "-4", "route", "show", "table", "all"))
    require(isinstance(routes, list), "invalid route inventory")
    for route in routes:
        destination = route.get("dst")
        if destination == "default":
            continue
        require(isinstance(destination, str), "unknown IPv4 route destination")
        try:
            network = ipaddress.IPv4Network(destination, strict=False)
        except ValueError:
            raise EternalError("unknown IPv4 route destination") from None
        if network.prefixlen != 0 and ipaddress.IPv4Address(address) in network:
            return True
    return False


def normalize_rules(value: str) -> list[str]:
    result = []
    for line in value.splitlines():
        line = re.sub(r"counter packets \d+ bytes \d+", "counter", line)
        line = re.sub(r"priority (?:mangle|-150);", "priority -150;", line)
        line = re.sub(r"\bct state 0x2\b", "ct state established", line)
        line = re.sub(r"\bct direction 1\b", "ct direction reply", line)
        line = " ".join(line.split())
        if line:
            result.append(line)
    return result


def verify_guard(config: dict[str, Any], manifest: dict[str, Any], runner: Runner) -> None:
    table = table_name(config)
    address, port = manifest["origin"]["address"], manifest["origin"]["port"]
    # Compare the complete dedicated table, not merely the existence of a DROP
    # rule. An extra allow rule, chain, or changed hook must refuse activation.
    expected = (
        f"table inet {table} {{\nchain input {{\n"
        "type filter hook input priority -150; policy accept;\n"
        f'iifname "lo" ip saddr {address} ip daddr {address} tcp sport {port} '
        "ct state established ct direction reply counter accept\n"
        f'ip daddr {address} iifname "lo" tcp dport {port} counter accept\n'
        f"ip daddr {address} counter drop\n}}\nchain output {{\n"
        "type filter hook output priority -150; policy accept;\n"
        f'ip daddr {address} oifname != "lo" counter drop\n}}\n}}\n'
    )
    observed = run(runner, NFT_BIN, "-nn", "list", "table", "inet", table)
    require(normalize_rules(observed) == normalize_rules(expected), "dedicated Firewall readback differs")
    addresses = json.loads(run(runner, IP_BIN, "-j", "-4", "address", "show"))
    bindings = [(item.get("ifname"), info.get("prefixlen")) for item in addresses
                for info in item.get("addr_info", []) if info.get("local") == address]
    require(bindings == [("lo", 32)], "dedicated IP is not exclusively bound to lo/32")


def docker_operator(runner: Runner, config: dict[str, Any], *args: str) -> str:
    operator = pwd.getpwnam(config["gateway"]["operator"])
    runtime = f"/run/user/{operator.pw_uid}"
    sock = Path(runtime) / "docker.sock"
    mode = sock.lstat()
    require(stat.S_ISSOCK(mode.st_mode) and mode.st_uid == operator.pw_uid, "operator Rootless Docker socket required")
    return as_operator(runner, config, "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                       f"HOME={operator.pw_dir}", f"XDG_RUNTIME_DIR={runtime}",
                       f"DOCKER_HOST=unix://{sock}", "/usr/bin/docker", *args)


def verify_docker(config: dict[str, Any], runner: Runner, *, check_config: bool = False) -> None:
    security = json.loads(docker_operator(runner, config, "info", "--format", "{{json .SecurityOptions}}"))
    require(isinstance(security, list) and "name=rootless" in security, "Rootless Docker required")
    digest = json.loads(docker_operator(runner, config, "image", "inspect", IMAGE, "--format", "{{json .RepoDigests}}"))
    require(isinstance(digest, list) and any(isinstance(item, str) and item.endswith(IMAGE.split("@")[1])
                                           for item in digest), "pinned Caddy image is not available locally")
    project = f"eternal-{config['service']}-origin"
    require(not docker_operator(runner, config, "ps", "-aq", "--filter",
                                f"label=com.docker.compose.project={project}").strip(), "existing Origin Compose project")
    if check_config:
        base = BASE / config["service"]
        docker_operator(runner, config, "compose", "--project-name", project, "--project-directory", str(base),
                        "-f", str(base / "compose.json"), "config", "--quiet")
        # A temporary, networkless, read-only validation container, never an
        # Origin listener. The pinned image must already be cached.
        docker_operator(runner, config, "run", "--rm", "--network", "none", "--pull", "never",
                        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                         "--log-driver", "none",
                         "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=0700",
                         "--tmpfs", "/data:rw,noexec,nosuid,nodev,size=16m,mode=0700",
                         "--tmpfs", "/config:rw,noexec,nosuid,nodev,size=1m,mode=0700",
                        "-v", f"{base}/Caddyfile:/etc/caddy/Caddyfile:ro",
                        "-v", f"{config['tls']['fullchain']}:/etc/eternal/tls/fullchain.pem:ro",
                        "-v", f"{config['tls']['privateKey']}:/etc/eternal/tls/privkey.pem:ro",
                        "--entrypoint", "/usr/bin/caddy", IMAGE, "validate", "--config", "/etc/caddy/Caddyfile",
                        "--adapter", "caddyfile")


def forward_ready() -> bool:
    conn = http.client.HTTPConnection("127.0.0.1", FORWARD_READY_PORT, timeout=2)
    try:
        conn.request("GET", "/readyz", headers={"Host": "127.0.0.1"})
        response = conn.getresponse()
        return response.status == 200 and json.loads(response.read(1024)) == {"status": "ready"}
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def wait_forward() -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if forward_ready():
            return
        time.sleep(1)
    raise EternalError("forwarding readiness timed out")


def effective(config: dict[str, Any], manifest: dict[str, Any], runner: Runner,
              *, operator: bool = False) -> str:
    user = config["target"]["operator"] if operator else manifest["forwarding"]["user"]
    address = config["gateway"]["address"]
    return run(runner, SSHD_BIN, "-T", "-C",
               f"user={user},host={config['gateway']['hostname']},addr={address},"
               f"laddr={config['target']['address']},lport=22")


def systemd_active_state(runner: Runner, unit: str) -> str:
    return run(runner, SYSTEMCTL_BIN, "show", "-p", "ActiveState", "--value", unit).strip()


def verify_restrictions(config: dict[str, Any], manifest: dict[str, Any], runner: Runner) -> None:
    values = {}
    for line in effective(config, manifest, runner).splitlines():
        if " " in line:
            option, value = line.split(" ", 1)
            values[option] = value
    expected = {
        "authenticationmethods": "publickey", "pubkeyauthentication": "yes",
        "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
        "authorizedkeysfile": f"/etc/ssh/eternal-{config['service']}/authorized_keys",
        "authorizedkeyscommand": "none", "trustedusercakeys": "none",
        "allowtcpforwarding": "local", "permitopen": f"127.0.0.1:{manifest['upstream']['port']}",
        "permitlisten": "none", "allowstreamlocalforwarding": "no", "allowagentforwarding": "no",
        "x11forwarding": "no", "permittty": "no", "permittunnel": "no", "permituserrc": "no",
        "gatewayports": "no", "maxsessions": "0",
    }
    require(all(values.get(k) == v for k, v in expected.items()), "effective sshd restrictions differ")


def make_plan(config: dict[str, Any], manifest: dict[str, Any], role: str, runner: Runner) -> dict[str, Any]:
    files = render(config, manifest, role)
    observed = observe(config, manifest, role, files, runner)
    receipt = read_system(BASE / config["service"] / f"{role}.receipt.json", private=True)
    desired = {str(path): sha(value.encode()) for path, value in files.items()}
    identity = canonical_digest({"config": config, "manifest": manifest, "role": role, "desired": desired})
    if receipt is not None:
        require(receipt.decode() == identity + "\n" and observed["files"] == desired,
                "managed state drift or incomplete previous operation")
        if role == "target":
            require(observed["forwardUserExists"] and observed["forwardGroupExists"], "managed SSH account/group missing")
            verify_account(manifest, runner)
            verify_restrictions(config, manifest, runner)
        if role == "gateway":
            require(not observed["hostsCollision"], "unmanaged hosts entry conflict")
            require(observed["unitFragment"] == str(SYSTEMD_DIR / unit_name(config)),
                    "managed forwarding unit identity differs")
            require(observed["guardFragment"] == str(SYSTEMD_DIR / guard_name(config)),
                    "managed guard unit identity differs")
            require(observed["tablePresent"], "managed dedicated table missing")
            verify_guard(config, manifest, runner)
            require(run(runner, SYSTEMCTL_BIN, "is-active", guard_name(config)).strip() == "active"
                    and run(runner, SYSTEMCTL_BIN, "is-enabled", guard_name(config)).strip() == "enabled",
                    "managed guard unit is not active and enabled")
            require(not observed["forwardListening"],
                    "forwarding is active while target/gateway identity binding is blocked")
            require(systemd_active_state(runner, unit_name(config)) != "active"
                    and run(runner, SYSTEMCTL_BIN, "is-enabled", unit_name(config)).strip() != "enabled",
                    "forwarding unit is active while target/gateway identity binding is blocked")
        change = "NOOP"
    else:
        require(all(value is None for value in observed["files"].values()), "existing resource: adopt not supported")
        require(not observed.get("forwardUserExists") and not observed.get("forwardGroupExists")
                and not observed.get("originAddressInUse")
                and not observed.get("hostsCollision") and not observed.get("unitFragment")
                and not observed.get("forwardListening") and not observed.get("guardFragment")
                and not observed.get("tablePresent") and not observed.get("routeCollision"), "existing resource conflict")
        change = "CREATE"
    result = {"service": config["service"], "role": role, "identity": identity, "change": change,
              "observed": observed, "desired": desired, "originActivation": "BLOCKED",
               "forwardingActivation": ("BLOCKED_NO_TRUSTED_ISOLATION_EXECUTION_BOUNDARY"
                                        if role == "gateway" else "NOT_APPLICABLE"),
               "blockers": (["forwarding requires a trusted isolated execution boundary and fresh Owner-confirmed Target Evidence"]
                            if role == "gateway" else []),
              "scope": ("target SSH setup" if role == "target"
                        else "gateway guard, dedicated IP and inactive forwarding/proxy configuration")}
    result["planId"] = canonical_digest(result)
    return result


def verify_account(manifest: dict[str, Any], runner: Runner) -> None:
    user = manifest["forwarding"]["user"]
    entry = pwd.getpwnam(user)
    require(entry.pw_uid > 0 and entry.pw_dir == "/nonexistent" and entry.pw_shell == "/usr/sbin/nologin",
            "forwarding account differs")
    # Never report the shadow entry or password hash.
    shadow = run(runner, "/usr/bin/getent", "shadow", user).split(":")
    require(len(shadow) >= 2 and shadow[0] == user and shadow[1].startswith(("!", "*")),
            "forwarding account must have a locked password")
    require(run(runner, "/usr/bin/id", "-Gn", user).split() == [user], "forwarding account groups differ")


def apply(config: dict[str, Any], manifest: dict[str, Any], role: str, approved: str, runner: Runner) -> str:
    if make_plan(config, manifest, role, runner)["planId"] != approved:
        raise AdmissionError("approved Host plan changed")
    protected_dir(BASE, create=True)
    read_system(LOCK, private=True)
    with operation_lock(LOCK):
        plan = make_plan(config, manifest, role, runner)
        if plan["planId"] != approved:
            raise AdmissionError("approved Host plan changed")
        if plan["change"] == "NOOP":
            return "NOOP"
        files = render(config, manifest, role)
        created: list[Path] = []
        progress = {"forwarding": False, "guard": False}
        try:
            for path, value in files.items():
                write_new(path, value)
                created.append(path)
            if role == "target":
                _activate_target(config, manifest, plan, runner)
            else:
                _activate_gateway(config, manifest, runner, progress)
            write_new(BASE / config["service"] / f"{role}.receipt.json", plan["identity"] + "\n", 0o600)
        except BaseException:
            _recover_failed_apply(config, role, runner, created, files, progress)
            raise
        return "PREPARED_FORWARDING_BLOCKED" if role == "gateway" else "PREPARED"


def _activate_target(
    config: dict[str, Any], manifest: dict[str, Any], plan: dict[str, Any], runner: Runner,
) -> None:
    # No password, home or shell; do not adopt an existing account.
    run(runner, "/usr/sbin/useradd", "--system", "--no-create-home", "--user-group",
        "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", manifest["forwarding"]["user"])
    verify_account(manifest, runner)
    run(runner, SSHD_BIN, "-t")
    verify_restrictions(config, manifest, runner)
    before = plan["observed"]["operatorEffective"]
    after = sha(effective(config, manifest, runner, operator=True).encode())
    require(after == before, "existing operator SSH configuration changed")
    run(runner, SYSTEMCTL_BIN, "reload", "ssh.service")


def _activate_gateway(
    config: dict[str, Any], manifest: dict[str, Any], runner: Runner, progress: dict[str, bool],
) -> None:
    forward_unit = SYSTEMD_DIR / unit_name(config)
    guard_unit = SYSTEMD_DIR / guard_name(config)
    run(runner, "/usr/bin/systemd-analyze", "verify", str(forward_unit))
    run(runner, "/usr/bin/systemd-analyze", "verify", str(guard_unit))
    run(runner, NFT_BIN, "-c", "-f", str(BASE / config["service"] / "firewall.nft"))
    verify_docker(config, runner, check_config=True)
    run(runner, SYSTEMCTL_BIN, "daemon-reload")
    # The guard unit installs nftables before assigning the dedicated IP.
    progress["guard"] = True
    run(runner, SYSTEMCTL_BIN, "start", guard_name(config))
    verify_guard(config, manifest, runner)
    run(runner, SYSTEMCTL_BIN, "enable", guard_name(config))
    # The restricted SSH channel cannot return trusted target runtime evidence.
    # Leave forwarding inactive until a separately approved binding exists.


def _recover_failed_apply(
    config: dict[str, Any],
    role: str,
    runner: Runner,
    created: list[Path],
    files: dict[Path, str],
    progress: dict[str, bool],
) -> None:
    if progress["forwarding"]:
        run(runner, SYSTEMCTL_BIN, "disable", "--now", unit_name(config))
    if progress["guard"]:
        run(runner, SYSTEMCTL_BIN, "disable", "--now", guard_name(config))
        raise EternalError("partial Host apply: guard inputs retained; Owner reconciliation required") from None
    if role == "gateway" and table_exists(config, runner):
        raise EternalError("partial Host apply: dedicated guard retained; Owner reconciliation required") from None
    for path in reversed(created):
        if read_system(path) == files[path].encode():
            path.unlink()
    if role == "target":
        check = runner.run((SSHD_BIN, "-t"), env=PATH_ENV, check=False, timeout=30)
        if check.returncode == 0:
            run(runner, SYSTEMCTL_BIN, "reload", "ssh.service")
    else:
        run(runner, SYSTEMCTL_BIN, "daemon-reload")


def execute(args: argparse.Namespace) -> int:
    require(os.geteuid() == 0, "Host preparation requires the local root operator")
    # The caller must run a trusted root-owned Eternal installation, never a user-writable checkout.
    load_policy()
    manifest = load_manifest(args.service)
    host_config = safe_path(str(args.host_config))
    require(host_config == HOST_CONFIG_FILE, "Host configuration path must be /etc/eternal/host.json")
    raw = read_system(host_config, private=True)
    require(raw is not None and len(raw) <= 1024 * 1024, "Host configuration missing or oversized")
    try:
        config = json.loads(raw)
    except (TypeError, ValueError):
        raise EternalError("invalid Host configuration JSON") from None
    validate(config, manifest)
    runner = Runner()
    handlers = {
        "apply": _execute_apply,
        "challenge": _execute_challenge,
        "evidence": _execute_evidence,
        "binding-plan": _execute_binding_plan,
        "plan": _execute_plan,
        "status": _execute_plan,
    }
    try:
        handler = handlers.get(args.host_operation)
        require(handler is not None, "unsupported Host operation")
        handler(args, config, manifest, runner)
    except (OSError, ValueError, KeyError):
        raise EternalError("Host preparation could not establish required resource identity or state") from None
    return 0


def _execute_apply(
    args: argparse.Namespace, config: dict[str, Any], manifest: dict[str, Any], runner: Runner,
) -> None:
    require(isinstance(args.approved_plan, str) and bool(SHA.fullmatch(args.approved_plan)),
            "explicit approved Host plan digest required")
    print(apply(config, manifest, args.role, args.approved_plan, runner))


def _execute_challenge(
    args: argparse.Namespace, config: dict[str, Any], manifest: dict[str, Any], runner: Runner,
) -> None:
    require(args.role == "gateway", "binding challenges are generated against the Gateway Host plan")
    nonce = args.challenge
    require(isinstance(nonce, str) and bool(CHALLENGE.fullmatch(nonce)),
            "a 256-bit operation challenge nonce is required")
    gateway_plan = make_plan(config, manifest, "gateway", runner)
    require(gateway_plan["change"] == "NOOP",
            "Gateway must be prepared before generating a binding challenge")
    print(json.dumps({
        "gatewayHostPlanId": gateway_plan["planId"],
        "challenge": derive_operation_challenge(gateway_plan["planId"], nonce),
    }, sort_keys=True))


def _execute_evidence(
    args: argparse.Namespace, config: dict[str, Any], manifest: dict[str, Any], runner: Runner,
) -> None:
    require(args.role == "target", "Target Evidence can only be generated on the Target Host")
    challenge = args.challenge
    require(isinstance(challenge, str) and bool(CHALLENGE.fullmatch(challenge)),
            "a 256-bit operation challenge is required")
    target_plan = make_plan(config, manifest, "target", runner)
    evidence = build_target_evidence(config, manifest, target_plan, challenge)
    path = BASE / config["service"] / f"target-evidence-{challenge}.json"
    write_new(path, json.dumps(evidence, sort_keys=True, separators=(",", ":")), 0o600)
    print(json.dumps({
        "evidencePath": str(path),
        "evidenceDigest": canonical_digest(evidence),
        "expiresAt": evidence["observation"]["expiresAt"],
    }, sort_keys=True))


def _execute_binding_plan(
    args: argparse.Namespace, config: dict[str, Any], manifest: dict[str, Any], runner: Runner,
) -> None:
    require(args.role == "gateway", "Gateway binding plans can only be made on the Gateway Host")
    challenge_nonce = args.challenge
    evidence_digest = args.owner_confirmed_evidence_digest
    require(isinstance(challenge_nonce, str) and bool(CHALLENGE.fullmatch(challenge_nonce)),
            "256-bit operation challenge nonce is required")
    require(isinstance(evidence_digest, str) and bool(SHA.fullmatch(evidence_digest)),
            "Owner-confirmed Evidence digest is required")
    gateway_plan = make_plan(config, manifest, "gateway", runner)
    challenge = derive_operation_challenge(gateway_plan["planId"], challenge_nonce)
    path = BASE / config["service"] / f"target-evidence-{challenge}.json"
    raw_evidence = read_system(path, private=True)
    require(raw_evidence is not None and len(raw_evidence) <= 64 * 1024,
            "protected Target Evidence file is unavailable or oversized")
    evidence = load_target_evidence(raw_evidence)
    if args.approved_binding_plan is not None:
        plan = verify_gateway_binding_plan(
            config, manifest, gateway_plan, evidence, evidence_digest, challenge_nonce,
            args.approved_binding_plan,
        )
    else:
        plan = make_gateway_binding_plan(
            config, manifest, gateway_plan, evidence, evidence_digest, challenge_nonce,
        )
    print(json.dumps(plan, indent=2, sort_keys=True))


def _execute_plan(
    args: argparse.Namespace, config: dict[str, Any], manifest: dict[str, Any], runner: Runner,
) -> None:
    print(json.dumps(make_plan(config, manifest, args.role, runner), indent=2, sort_keys=True))
