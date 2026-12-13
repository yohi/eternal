# Host preparation (limited, create-only)

This is an implemented but Host-unverified first increment of #13, not full
ingress provisioning. It is intentionally **not** suitable for adopting the
already-running #12 configuration. The Nexus Cloudflare contract gate stays
closed.

On each Host install the same trusted Eternal revision in a root-owned
non-user-writable installation. Copy the host-preparation example to a
root-owned mode 0600 JSON file. Set stable logical IDs (`home-gateway` and
`ai-agent-pc`) separately from physical identities. The Manifest `service.hostId`
must match the Target `logicalHostId`; physical machine-id SHA-256, actual
hostnames, addresses, and bare Ed25519 public keys stay in this Host-local
file. Never copy a Git commit SHA into a physical Host identity field.
The forwarding private key stays on the gateway. Generate it separately
as the gateway operator if necessary; do not regenerate an existing key.
The target host public key must be obtained independently and verified.
The gatewayAdmission record must contain actual Owner-approved synthetic
scope, pinned artifact and dependency billing evidence. The example is denied.

With separately approved live Host changes, run on the corresponding
Host (target first, gateway second):

```bash
sudo /usr/bin/python3 -I /trusted/eternal/bin/eternalctl ingress host plan \
  --service chronos-graph --role target --host-config /etc/eternal/host.json
sudo /usr/bin/python3 -I /trusted/eternal/bin/eternalctl ingress host apply \
  --service chronos-graph --role target --host-config /etc/eternal/host.json \
  --approved-plan OWNER_CONFIRMED_PLAN_ID
```

For the gateway use the same commands with `--role gateway`. Target apply
creates the restricted account and installs the SSH drop-in, validates
effective settings and reloads ssh.service. Gateway apply installs the
pinned known_hosts, systemd forwarding unit, nftables rule file, hosts
fragment, Caddyfile and Compose JSON; it checks the unit and nft syntax.
It validates the existing certificate and pinned Rootless Docker image,
including a temporary networkless Caddy validation container. It installs
and starts a dedicated guard unit (nftables first, then lo/32), verifies
the full dedicated table and IP, then enables the guard. The restricted SSH
forward remains inactive and disabled. Its generated unit has no install
target and sets `Restart=no`. Target admission requires matching
manifest/deployment/approval environments and checks the selected artifact,
running container image, exact loopback port mapping and `/readyz` readiness;
these results are bound into the Target Host Plan identity. Owner-mediated
Target Evidence can be bound to a read-only Gateway Plan, but no trusted
isolated execution boundary or forwarding Apply path integrating revalidation exists, so
forwarding activation remains blocked. Readiness cannot replace
artifact/listener identity checks. The guard is configured to start on boot,
but boot recovery is not yet verified. The operation deliberately does **not**
modify the real hosts file or start the Caddy Origin. It never issues
certificates, contacts Cloudflare or pulls images.
Target apply also requires the existing root-only ChronosGraph ingress
admission (matching environment, synthetic scope, approved image and
cloudflare-home-gw exposure).

After the target is prepared and only with separate Owner authorization, the
[Owner-mediated Evidence runbook](remote-ingress.md#owner-mediated-target-evidence-offlineread-only-binding)
describes the read-only challenge, Evidence export and Gateway Binding Plan.
The Evidence is unsigned, Host-specific and expires within 15 minutes. Its
digest does not prove its sender; the Owner must inspect it and transfer the
exact file over a trusted channel. Evidence is point-in-time and does not
authorize Apply.

Only fresh resources are supported; a conflict is an error, not an
implicit adoption. A successful receipt binds both Host definitions,
manifest and generated file digests. Reapply requires a fresh plan and
reports no-op for matching managed files and the guard; forwarding remains
blocked. A receipt
is not proof of full ingress readiness or Gateway policy effectiveness. On partial failure
do not blindly retry; inspect the account, files and SSH service with
the Owner. The stop path removes the newly managed IP but intentionally
retains the protective nftables table if the operation is uncertain. Do not remove
that table while an Origin could be listening. No automatic account
deletion or full rollback is provided.

Remaining work: a trusted isolated execution boundary and Apply-time fresh
Evidence revalidation before any temporary forwarding, persistent hosts handling, Caddy start with continuous
guard-loss protection, stronger cross-resource collision checks,
adopt, disable, rollback and isolated integration tests. The
existing broad ingress apply continues to reject live mutations.
