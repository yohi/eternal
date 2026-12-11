# ChronosGraph Host Setup (Rootful Docker Coexistence)

Supplement to the [ChronosGraph operations runbook](chronos-graph.md) for hosts that already run a rootless Docker environment. It documents how the Local Pilot (see the [evidence record](../evidence/chronosgraph-local-pilot-2026-12-12.md)) prepared the host: preserve the existing rootless environment, install a separate rootful Docker, and verify the composition before a build or start.

> [!IMPORTANT]
> Every step below requires its own Owner authorization on the target host. Host-specific values in this document (`bip`, address pools, subnets, sockets, paths) are examples from the pilot host and must be re-derived for every environment. Do not paste them into automated provisioning.

## 1. Capture the baseline first

Before any change, capture the existing Docker environment into a host-local evidence directory outside Git (the pilot used `$HOME/eternal-docker-baseline-<suffix>/` with `0600` files):

```bash
# Rootless (do this as the rootless user; do not touch its configuration)
env DOCKER_HOST=unix:///run/user/1000/docker.sock docker info
env DOCKER_HOST=unix:///run/user/1000/docker.sock docker ps --no-trunc
env DOCKER_HOST=unix:///run/user/1000/docker.sock docker network ls
sysctl net.ipv4.ip_forward
ip rule show; ip route show; ip -6 route show

# Firewall both before and after each change (keep libvirt's rules visible)
sudo iptables-save; sudo ip6tables-save; sudo nft list ruleset
ss -lntup
```

Record container identity and restart state with `StartedAt` and `RestartCount` so any unintended restart is detectable afterwards. Keep the directory private; it contains no secrets but is operator-only evidence.

## 2. Keep rootful and rootless separate

| Concern | Rootless (existing) | Rootful (new) |
| --- | --- | --- |
| Docker CLI routing | default user environment, `DOCKER_HOST` to the user socket | explicit `DOCKER_HOST=unix:///var/run/docker.sock` |
| Data root | `$HOME/.local/share/docker` | `/var/lib/docker` |
| Autostart | unchanged | disabled for this pilot |
| Cleanup | unchanged | never prune either side from the other's context |

Every rootful operation must run in a hardened invocation that cannot silently fall back to another daemon or an untrusted binary:

```bash
sudo -H env \
  -u DOCKER_CONTEXT \
  -u DOCKER_CONFIG \
  PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  DOCKER_HOST=unix:///var/run/docker.sock \
  /usr/bin/docker info
```

Expect `DockerRootDir /var/lib/docker` and no `rootless` entry in `SecurityOptions`. Never run user-owned Docker binaries (for example Homebrew or `$HOME` paths) under `sudo`. Do not change the global `DOCKER_HOST`, Docker context or rootless configuration.

## 3. Install rootful Docker without disturbing rootless

- Install Docker CE, `containerd.io`, Compose and buildx from the official APT repository. The rootless installation remains separate; do not "upgrade" or re-configure it.
- Write `/etc/docker/daemon.json` **before starting the daemon**. Example (pilot host; re-derive for other hosts):

```json
{
  "firewall-backend": "iptables",
  "iptables": true,
  "ip6tables": true,
  "ip-forward-no-drop": true,
  "bip": "10.240.0.1/24",
  "default-address-pools": [
    { "base": "10.241.0.0/16", "size": 24 }
  ]
}
```

- Check subnet/pool conflicts with existing networks (libvirt, rootless networks, Tailscale, LAN) before choosing values. The ChronosGraph bridge subnet comes from `CHRONOS_NETWORK_SUBNET` (example: `172.31.250.0/29`) and must not overlap.
- Enable the IPv4 forwarding requirement (`net.ipv4.ip_forward`) without weakening existing rules.
- Do not add a TCP listener on the Docker API; only the local socket is expected.
- Disable boot autostart for the pilot (`systemctl disable docker containerd docker.socket`), unless the Owner has separately decided otherwise. Host-restart recovery is unproven and is not part of this setup.

## 4. Verify the composition before building

```bash
# Daemon answers on the rootful socket with the expected root
sudo -H env -u DOCKER_CONTEXT -u DOCKER_CONFIG PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  DOCKER_HOST=unix:///var/run/docker.sock /usr/bin/docker info \
  --format '{{.DockerRootDir}} {{json .SecurityOptions}}'
sudo -H env -u DOCKER_CONTEXT -u DOCKER_CONFIG PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  DOCKER_HOST=unix:///var/run/docker.sock /usr/bin/docker system df
df -h /var/lib/docker

# Firewall: DOCKER-USER is the first FORWARD jump; libvirt rules preserved
sudo iptables -S FORWARD
```

The ChronosGraph build preflight requires ≥ 25 GiB free in the Docker root and ≥ 1 GiB in the operator state directory (`CHRONOS_MIN_FREE_GIB_BUILD`); the pilot consumed ~33 GiB building a ~10.4 GB (uncompressed) image.

Re-run the rootless capture diff afterwards: rootless container counts, identities, `StartedAt` and `RestartCount` must be unchanged. The pilot captured these into `$HOME/eternal-d1-<suffix>/` and diffed before/after.

## 5. Controlled management copy of Eternal for root execution

`bin/eternalctl` imports `lib/` from its checkout, so root execution must not run a user-writable working tree. Create a copy from the pinned eternal commit outside the tree, root-owned, and run that copy (the pilot placed one for the build):

```bash
# Owner-approved, minimal: copy the pinned commit into root management
sudo git clone --no-checkout <repository-url> /usr/local/lib/eternal-managed   # or an approved alternative placement
sudo git -C /usr/local/lib/eternal-managed checkout <pinned-eternal-commit>
sudo chown -R root:root /usr/local/lib/eternal-managed
sudo chmod -R go-w /usr/local/lib/eternal-managed
```

Then run the CLI copy with the same hardened rootful environment as §2:

```bash
sudo -H env -u DOCKER_CONTEXT -u DOCKER_CONFIG PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  DOCKER_HOST=unix:///var/run/docker.sock \
  /usr/bin/python3 /usr/local/lib/eternal-managed/bin/eternalctl \
  chronos-graph --config /etc/eternal/chronos-graph.env <operation>
```

Keep using the user checkout for development and offline tests; only rootful operations use the managed copy.

## 6. Egress guard and firewall coexistence

- `eternalctl chronos-graph egress-guard apply` inserts `DOCKER-USER` and `INPUT` drop rules for new connections from the dedicated bridge. They are not persistent and must be re-applied after every reboot.
- Verify `DOCKER-USER` remains the first `FORWARD` jump and existing libvirt chains still exist after any daemon start.
- Egress-guard effect observed in the pilot covered IPv4 TCP (`INPUT` and `DOCKER-USER` DROP counters). DNS/UDP/IPv6 paths were not separately exercised; treat full egress isolation as not proven until each path is tested.
- Do not replace or weaken iptables during troubleshooting; remove or re-apply rules only through `eternalctl` or an approved recovery procedure.

## 7. Known limits of this setup

- Host restart: automatic recovery of the rootful daemon, the egress guard and the service is not proven; the daemon and autostart are disabled by pilot decision.
- The rootful daemon and the rootless daemon coexist but are managed independently; a mistake in socket selection can operate the wrong daemon. Always check `docker info` first.
- Off-host backup retention is not part of this setup; see the [recovery runbook](chronos-graph-recovery.md) for interruption handling.
