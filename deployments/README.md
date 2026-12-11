# Deployments

Service-specific deployment definitions. Each directory pins an upstream artifact and contains only non-secret definitions and examples; host values, credentials, admission records and state stay on the target host.

| Directory | Contents | Status |
| --- | --- | --- |
| [chronos-graph/](chronos-graph/) | `compose.yaml`, `artifact.lock.json`, `service.env.example`, `admission.template.json`, `registry.example.json` (dummy hash) | Offline-verified; not deployed |
| [nexus/](nexus/) | `eternal-nexus.service.in`, `eternal-nexus-ollama-tls.service.in`, `build/Dockerfile`, `artifact.lock.json`, `service.env.example`, `admission.template.json` | Offline-verified; not deployed |

Operate them only through `bin/eternalctl`, which applies admission and preflight first. See [operations](../docs/operations.md) and [SPEC §5](../SPEC.md#5-deployment-implementation).

The Nexus TLS proxy requires host-installed `stunnel` and a separate non-root `eternal-nexus-proxy` account. Its CA certificate and server certificate/private-key bundle are host-provided runtime files and are intentionally not included here; see the [Nexus runbook](../docs/operations/nexus.md#local-ollama-tls-proxy) for their trust, placement and permission requirements.
