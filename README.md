# Eternal

[日本語](README.ja.md)

Shared infrastructure and deployment management for AI agent services.

Eternal manages the operator-owned deployment environment independently of the product repositories. It aims to combine self-hosted compute with selectively adopted cloud services without variable billing.

> [!IMPORTANT]
> Initial scaffold only. No service is deployed, no cloud resources are managed, and no cost enforcement or CI is implemented yet.

## How to Use This Repository

Start with the [architecture](docs/architecture.md) and [cost policy](policies/cost-policy.yaml). For a concrete service, identify its upstream release, target environment, authorization boundary, persistence needs, and billing terms before adding any deployment configuration.

ChronosGraph remains the first deployment candidate. Nexus v3.0.0 provides a released Managed Remote pilot and a versioned [Eternal integration contract](https://github.com/yohi/nexus/blob/v3.0.0/docs/remote/eternal-integration-contract.md); Eternal has not yet deployed or verified it. See [Nexus integration](docs/architecture.md#nexus-integration).

## Documentation

| Purpose | Source |
| --- | --- |
| Technical boundaries and invariants | [SPEC.md](SPEC.md) |
| Architecture and repository responsibilities | [Architecture](docs/architecture.md) |
| Cost policy | [Cost policy](policies/cost-policy.yaml) |
| Agent instructions | [AGENTS.md](AGENTS.md) |
| Infrastructure definitions | [terraform/](terraform/) |
| Service deployment definitions | [deployments/](deployments/) |

## Development

Use a feature branch and follow the [yohi documentation standard](https://github.com/yohi/.github/blob/master/docs/documentation-architecture.md). Shared CI/CD adoption follows the [central adoption guide](https://github.com/yohi/.github/blob/master/docs/shared-ci-cd-adoption.md); no shared workflow has been enabled yet.

## License

See [LICENSE](LICENSE).
