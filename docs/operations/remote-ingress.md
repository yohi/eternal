# Remote MCP Ingress Provisioning

This runbook documents the Remote MCP provisioning CLI and its current safety
boundary. The manifests are candidates, not evidence that resources exist or
that a live deployment is authorized.

## Current implementation boundary

Implemented:

- strict JSON manifest validation for ChronosGraph v3.3.1 and Nexus v3.0.0;
- read-only plan generation with a stable SHA-256 plan identity;
- fixture-only apply, idempotency and non-destructive adopt checks;
- sanitized, read-only Cloudflare discovery for hostname routes, Gateway rules,
  MCP Portals and MCP Servers, with bounded pagination and secret redaction;
- credential generator output parsing and SHA-256 verification without
  returning the bearer token;
- create-only Host preparation code and target-side checks for matching
  environment/admission identity, recorded and running image identity, and the
  exact loopback port binding. This capability is implemented but has not been
  verified on a Host;
- logical `service.hostId` binding to Host-local logical IDs (physical machine
  identity remains Host-local), short-lived Target Runtime Evidence, and a
  read-only Gateway Binding Plan requiring an Owner-confirmed canonical digest;
- fixture state with full-manifest digest binding and exclusive, mode-0600
  creation; legacy fixture state without that digest is rejected.
- explicit Nexus v3.0.0 Cloudflare Tunnel contract rejection.

Blocked:

- isolated Gateway forwarding activation: there is no trusted execution
  boundary to constrain it to a separately approved isolated demonstration.
  Persistent and unattended forwarding remain blocked;
- Caddy Origin activation, live Host lifecycle/adopt/disable/rollback;
- Cloudflare API mutation, effective-policy verification and Personal Portal
  changes;
- Certbot certificate issue/renewal and live credential registration/rotation;
- runtime status/verification of the complete ingress lifecycle.

`ingress doctor` distinguishes implemented-but-unverified Host preparation
and Owner-mediated evidence binding from blocked isolated forwarding and
Origin activation. `ingress plan` is read-only.
Missing billing evidence, unverified policy effectiveness, placeholder
Cloudflare identities and an unresolved TLS image digest are blockers. Passing
manifest validation or a fixture test is not live admission.

## Candidate manifests

- [`deployments/ingress/chronos-graph.json`](../../deployments/ingress/chronos-graph.json)
  records the #12 ChronosGraph endpoints and upstream artifact identities.
- [`deployments/ingress/nexus.json`](../../deployments/ingress/nexus.json)
  is a candidate only. Its route shape reflects the upstream
  `/w/<workspace>/mcp` contract; its `owner-required` logical Host ID is a
  placeholder, and the current Nexus contract explicitly excludes Cloudflare
  Tunnel.

Secret values are not accepted in manifests. Credential, DNS token, host key,
approval and evidence values are references only. The Cloudflare identifiers
in the sample files are explicitly fixture placeholders and must not be
adopted as live identities.

## Read-only inspection

```bash
bin/eternalctl ingress doctor
bin/eternalctl ingress plan --service chronos-graph
bin/eternalctl ingress plan --service nexus
```

The plan reports its identity, desired/current state, required permissions,
side effects, cost status, blockers and rollback status. Cross-service resource
collisions are `UNKNOWN`; this offline planner does not discover them. It does
not contact Cloudflare or a Host. Nexus plan output is blocked by its upstream
contract.

Cloudflare discovery is an explicit read-only API operation. It requires
operator-supplied stable IDs and a token in `ETERNAL_CLOUDFLARE_API_TOKEN`;
fixture placeholder account/tunnel IDs are rejected. The token is never passed
as an argument or printed. Required permissions are Cloudflare One Networks
Read, Zero Trust Read, and MCP Portals Read. No Host data is discovered by this
command.

```bash
bin/eternalctl ingress discover \
  --account-id <32-hex-account-id> \
  --tunnel-id <32-hex-tunnel-id> \
  --portal-id <portal-id> \
  --server-id <server-id>
```

The output is a sanitized inventory, not proof of effective Gateway/Access
policy, cost eligibility, ownership or authorization. Discovery does not apply
changes and does not authorize a later mutation.

## Isolated fixture lifecycle

Only tests and disposable fixture data may use `--fixture`. Never place live
host state or secrets in a fixture file.

```bash
bin/eternalctl ingress plan --service chronos-graph
bin/eternalctl ingress apply --service chronos-graph \
  --fixture --state /tmp/chronos-fixture-state.json \
  --approved-plan <plan-id>
```

Fixture state is mode `0600`. Apply validates the exact plan ID and refuses
drift or foreign ownership, writes the complete manifest digest, and uses
exclusive creation under a per-state lock. A repeat with the newly generated
no-op plan is reported as `FIXTURE_NOOP`. Adopt approval binds both the
canonical manifest and discovery identities. This simulates lifecycle logic
only; it does not authorize or execute live changes.

## Credential output validation

Pipe the exact two-line output from an already-authorized upstream fixture
generator into the validator; do not pass token contents as command arguments:

```bash
bin/eternalctl ingress credential-check --product chronos-graph
```

The validator prints only the verified SHA-256. It does not create, register,
rotate or revoke a credential. Do not use this command with a live token as
part of this implementation task.

## Owner-mediated Target Evidence (offline/read-only binding)

`service.hostId` is a stable logical placement name, not a Git commit, hostname,
machine-id hash, or SSH key. The target Host-local config maps that logical ID
to the observed hostname, machine-id SHA-256, address, and pinned SSH Host Key.
The Git-managed manifests use `ai-agent-pc`; an Owner must confirm that logical
name still describes the intended target before any Host operation. The
Eternal code identity in Evidence is a SHA-256 of the installed Python package
tree, not a placement identity or a claim of a Git commit.

The following workflow is a read-only implementation protocol, not Apply
authorization. Both Target and Gateway Host preparation must already have been
completed with separate Owner approvals; the Gateway plan must be `NOOP` before
the challenge is created, otherwise its plan identity would change:

1. On the Gateway, generate a fresh 256-bit nonce and run `host challenge`.
   It reads the current Gateway Host plan identity and derives a challenge that
   is specific to that plan. Keep the nonce with the Owner.
2. Transfer only the derived challenge through the Owner's trusted channel to
   the Target. On the already-prepared Target, `host evidence` rechecks Host
   identity, approved Admission, artifact, running image/container, loopback
   port mapping, `/readyz`, and the running SSH Host Key. It writes one
   root-owned mode-0600 canonical JSON file under
   `/etc/eternal/ingress-host/chronos-graph/`; it will not overwrite an
   existing challenge file.
3. The Owner inspects the Target identity/runtime values and transfers the
   Evidence file to the Gateway using a trusted Owner-managed channel. Preserve
   root ownership and mode 0600 at the corresponding protected path. Verify
   the reported digest independently against the canonical JSON bytes before
   confirming it.
4. On the Gateway, run `host binding-plan` with the same nonce and the
   independently confirmed digest. It revalidates the current Gateway plan,
   exact Evidence digest, Manifest/Host identities, challenge and 15-minute
   Evidence expiry. The result is a read-only binding plan; it does not start
   SSH or enable a unit. Supplying `--approved-binding-plan <binding-plan-id>`
   repeats that validation against the approved binding ID. This is a
   read-only revalidation primitive; it is not connected to an activation path.

```bash
NONCE="$(openssl rand -hex 32)"
sudo /usr/bin/python3 -I /trusted/eternal/bin/eternalctl ingress host challenge \
  --service chronos-graph --role gateway --host-config /etc/eternal/host.json \
  --challenge "$NONCE"
# Transfer the returned derived challenge to the Target through the Owner channel.
sudo /usr/bin/python3 -I /trusted/eternal/bin/eternalctl ingress host evidence \
  --service chronos-graph --role target --host-config /etc/eternal/host.json \
  --challenge <derived-challenge>
# Transfer the returned protected file by an Owner-managed trusted channel.
sudo /usr/bin/python3 -I /trusted/eternal/bin/eternalctl ingress host binding-plan \
  --service chronos-graph --role gateway --host-config /etc/eternal/host.json \
  --challenge "$NONCE" --owner-confirmed-evidence-digest <confirmed-sha256>
```

Evidence contains Host-specific identity and must never enter Git, logs, tickets,
or an unprotected transfer. A digest proves content equality only; it does not
authenticate the sender. Trust comes from the Owner inspecting the Target
observation and transferring the exact bytes over a trusted channel. Binding
Plan identity also includes the current Gateway Host Plan, so the same
challenge/Evidence cannot be rebound to a changed Gateway Plan. Evidence is
unsigned, single-operation, and valid for at most 15 minutes; no Agent, PKI,
or attestation server is introduced.

This is a point-in-time observation. Target runtime can change after Evidence
creation, SSH Host Key pinning authenticates the Host rather than its current
listener/container, and the transfer-to-use window is not eliminated. The
read-only revalidation primitive is not integrated into a forwarding Apply
path, and no trusted isolated execution boundary exists yet.
Therefore this feature does **not** enable isolated, persistent, unattended,
or automatic forwarding. Do not use it as authorization to perform a live
Host change.

## Live-operation decision gate

Do not enable gateway forwarding or attempt broader live provisioning until a
later Owner-approved implementation adds and verifies all of the following:

1. scoped Host and Cloudflare adapters with read-after-write, stable resource
   ownership and safe compensation;
2. current entitlement/billing evidence and explicit approval tied to the
   exact plan identity;
3. effective user/policy validation for Cloudflare's initial resolved IP,
   rather than destination-IP policy presence alone;
4. a trusted isolated execution boundary, revalidation of short-lived
   Owner-confirmed Target Evidence immediately before forwarding, plus
   nftables guard, Origin ordering and persistence verification;
5. pinned TLS renewal image, protected secret injection and safe certificate
   replacement;
6. integration tests against isolated Host and Cloudflare fixtures.

Cloudflare MCP Portal APIs can update a Portal's server list and routing
settings. Do not replace the existing Portal configuration using a
whole-resource update until the adapter can preserve unrelated servers,
policies and ordering. No live Cloudflare or Host action is implemented by
this repository revision.
