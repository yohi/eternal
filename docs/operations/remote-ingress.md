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
- fixture state with full-manifest digest binding and exclusive, mode-0600
  creation; legacy fixture state without that digest is rejected.
- explicit Nexus v3.0.0 Cloudflare Tunnel contract rejection.

Blocked:

- gateway SSH forwarding activation: target runtime evidence cannot be securely
  bound to the gateway destination through the restricted SSH channel;
- Caddy Origin activation, live Host lifecycle/adopt/disable/rollback;
- Cloudflare API mutation, effective-policy verification and Personal Portal
  changes;
- Certbot certificate issue/renewal and live credential registration/rotation;
- runtime status/verification of the complete ingress lifecycle.

`ingress doctor` distinguishes implemented-but-unverified Host preparation
from blocked forwarding and Origin activation. `ingress plan` is read-only.
Missing billing evidence, unverified policy effectiveness, placeholder
Cloudflare identities and an unresolved TLS image digest are blockers. Passing
manifest validation or a fixture test is not live admission.

## Candidate manifests

- [`deployments/ingress/chronos-graph.json`](../../deployments/ingress/chronos-graph.json)
  records the #12 ChronosGraph endpoints and upstream artifact identities.
- [`deployments/ingress/nexus.json`](../../deployments/ingress/nexus.json)
  is a candidate only. Its route shape reflects the upstream
  `/w/<workspace>/mcp` contract; the current Nexus contract explicitly excludes
  Cloudflare Tunnel.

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

## Live-operation decision gate

Do not enable gateway forwarding or attempt broader live provisioning until a
later Owner-approved implementation adds and verifies all of the following:

1. scoped Host and Cloudflare adapters with read-after-write, stable resource
   ownership and safe compensation;
2. current entitlement/billing evidence and explicit approval tied to the
   exact plan identity;
3. effective user/policy validation for Cloudflare's initial resolved IP,
   rather than destination-IP policy presence alone;
4. a secure binding from verified target artifact/listener identity to the
   gateway's restricted forwarding destination, plus nftables guard, Origin
   ordering and persistence verification;
5. pinned TLS renewal image, protected secret injection and safe certificate
   replacement;
6. integration tests against isolated Host and Cloudflare fixtures.

Cloudflare MCP Portal APIs can update a Portal's server list and routing
settings. Do not replace the existing Portal configuration using a
whole-resource update until the adapter can preserve unrelated servers,
policies and ordering. No live Cloudflare or Host action is implemented by
this repository revision.
