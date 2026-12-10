# Eternal

[日本語](README.ja.md)

Shared infrastructure and deployment management for AI agent services.

Eternal manages the operator-owned deployment environment independently of the product repositories. It aims to combine self-hosted compute with selectively adopted cloud services without variable billing.

> [!IMPORTANT]
> Initial scaffold only. No service is deployed, no cloud resources are managed, and no cost enforcement or CI is implemented yet.

## How to Use This Repository

Start with the [architecture](docs/architecture.md) and [cost policy](policies/cost-policy.yaml). For a concrete service, identify its upstream release, target environment, authorization boundary, persistence needs, and billing terms before adding any deployment configuration.

ChronosGraph v3.3.1 and Nexus v3.0.0 provide released remote MCP pilots and versioned upstream deployment contracts. ChronosGraph remains the first deployment candidate. Eternal has not yet admitted or deployed either service. See the [ChronosGraph pilot](docs/architecture.md#first-pilot-chronosgraph) and [Nexus integration](docs/architecture.md#nexus-integration).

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
