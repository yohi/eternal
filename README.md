# Eternal

[日本語](README.ja.md)

Shared infrastructure and deployment management for AI agent services.

Eternal manages the operator-owned deployment environment independently of the product repositories. It aims to combine self-hosted compute with selectively adopted cloud services without variable billing.

> [!IMPORTANT]
> Deployment definitions for ChronosGraph v3.3.1 and Nexus v3.0.0 are implemented. Remote ingress supports strict manifests, read-only plans, sanitized read-only Cloudflare discovery and isolated fixture lifecycle checks. Create-only Host preparation, logical-to-physical Host mapping, short-lived Owner-mediated Target Evidence and a read-only Gateway Binding Plan are implemented but Host-unverified. Forwarding remains blocked because no trusted isolated execution boundary or forwarding Apply path integrating Evidence revalidation exists; persistent and unattended forwarding are also blocked. Cloudflare mutation, Origin activation, TLS operations and live lifecycle actions remain blocked. Verification is commit-specific; see the [verification record](docs/verification.md). No service is deployed, no artifact has been built, no cloud resources are managed and no CI is enabled. Every live action requires separate Owner authorization.

## How to Use This Repository

Start with the [architecture](docs/architecture.md) and [cost policy](policies/cost-policy.yaml). Operators use `bin/eternalctl` with a host-local configuration and admission record; see [operations](docs/operations.md).

| Service | Runtime | Status | Runbook |
| --- | --- | --- | --- |
| ChronosGraph v3.3.1 (first pilot) | Docker Compose, local build of the pinned commit | Selected offline checks recorded, not deployed | [ChronosGraph](docs/operations/chronos-graph.md) |
| Nexus v3.0.0 | systemd unit, pinned release built with `npm ci` | Selected offline checks recorded, not deployed; #392 checks pending | [Nexus](docs/operations/nexus.md) |

```bash
bin/eternalctl policy-check
bin/eternalctl chronos-graph --config /etc/eternal/chronos-graph.env preflight
make test   # offline fixture and contract tests
```

## Documentation

| Purpose | Source |
| --- | --- |
| Technical boundaries and invariants | [SPEC.md](SPEC.md) |
| Architecture and repository responsibilities | [Architecture](docs/architecture.md) |
| Cost policy | [Cost policy](policies/cost-policy.yaml) |
| Operations and runbooks | [Operations](docs/operations.md) |
| Verification record | [Verification](docs/verification.md) |
| Agent instructions | [AGENTS.md](AGENTS.md) |
| Infrastructure definitions | [terraform/](terraform/) |
| Service deployment definitions | [deployments/](deployments/) |

## Development

Requires Python 3.12+ (stdlib only) and Docker Compose for the static Compose checks. `make test-root` requires a running Docker daemon and the configured test image pre-cached locally (`--pull never`). `make lint` requires `uvx` and `npx`. Run `make test`, `make test-root` and `make lint`. Use a feature branch and follow the [yohi documentation standard](https://github.com/yohi/.github/blob/master/docs/documentation-architecture.md). Shared CI/CD adoption follows the [central adoption guide](https://github.com/yohi/.github/blob/master/docs/shared-ci-cd-adoption.md); no shared workflow has been enabled yet.

## License

See [LICENSE](LICENSE).
