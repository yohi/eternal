# Terraform

Reserved for approved infrastructure definitions. No providers, backends, state or resources are configured.

ChronosGraph and Nexus are designed to run on an operator-owned host using Docker Compose and systemd; they are not currently deployed and manage no cloud resources. Terraform is intentionally not used ([SPEC §5.1](../SPEC.md#51-structure)). Add a module or environment only when a concrete managed resource is identified. Follow the [technical contract](../SPEC.md) and [cost policy](../policies/cost-policy.yaml). Do not initialize a live backend, plan against live services or apply until separately authorized.
