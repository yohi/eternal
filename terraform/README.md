# Terraform

Reserved for approved infrastructure definitions. No providers, backends, state or resources are configured.

The ChronosGraph and Nexus deployments run on an operator-owned host with Docker Compose and systemd and manage no cloud resources, so Terraform is intentionally not used ([SPEC §5.1](../SPEC.md#51-structure)). Add a module or environment only for a concrete managed resource. Follow the [technical contract](../SPEC.md) and [cost policy](../policies/cost-policy.yaml). Do not initialize a live backend, plan against live services or apply until separately authorized.
