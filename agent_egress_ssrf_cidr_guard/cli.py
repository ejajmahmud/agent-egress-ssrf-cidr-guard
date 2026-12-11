"""CLI for Agent Egress SSRF CIDR Guard."""
import argparse
import json
from typing import List, Optional
from .core import EgressGuard, EgressPolicy

_DEMO_URLS = [
    "https://api.github.com/repos/openai/openai-python",
    "http://169.254.169.254/latest/meta-data/",
    "http://2130706433/admin",
    "http://[::ffff:127.0.0.1]/health",
]


def _demo_resolver(host: str) -> List[str]:
    if host == "api.github.com":
        return ["140.82.121.6"]
    return ["93.184.216.34"]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Validate agent outbound URLs against SSRF and CIDR rules")
    parser.add_argument("--url", action="append", help="URL to validate (repeatable)")
    parser.add_argument("--no-dns", action="store_true", help="Skip DNS resolution")
    parser.add_argument("--allow-domain", action="append", default=[], help="Allowlist domain pattern")
    args = parser.parse_args(argv)

    policy = EgressPolicy(allowed_domains=tuple(args.allow_domain))
    guard = EgressGuard(policy=policy, dns_resolver=None if args.url else _demo_resolver)
    targets = args.url if args.url else _DEMO_URLS
    decisions = [guard.validate_url(u, resolve_dns=not args.no_dns) for u in targets]

    print(json.dumps([
        {
            "url": d.url,
            "allowed": d.allowed,
            "reasonCode": d.reason_code,
            "host": d.host,
            "port": d.port,
            "resolvedIps": list(d.resolved_ips),
            "message": d.message,
        }
        for d in decisions
    ], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
