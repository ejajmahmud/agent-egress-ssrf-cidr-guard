"""Agent Egress SSRF CIDR Guard: URL differential, IP obfuscation, and CIDR policy validator."""
from .core import (
    EgressDecision,
    EgressGuard,
    EgressPolicy,
    SsrfBlockedError,
    parse_obfuscated_ip,
)

__version__ = "0.1.0"
__all__ = [
    "EgressDecision",
    "EgressGuard",
    "EgressPolicy",
    "SsrfBlockedError",
    "parse_obfuscated_ip",
]
