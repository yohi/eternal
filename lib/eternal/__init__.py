"""Eternal operator tooling (stdlib only).

Eternal manages deployment composition and operational lifecycle for
upstream AI agent services. Product behaviour stays upstream; this package
only validates operator-side preconditions, renders deployment definitions
and drives the host runtime (Docker Compose or systemd).
"""

__all__ = ["__version__"]
__version__ = "0.1.0"
