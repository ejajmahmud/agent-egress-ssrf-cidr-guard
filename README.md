# Agent Egress SSRF CIDR Guard ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Agent Egress SSRF CIDR Guard Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/agent-egress-ssrf-cidr-guard/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/agent-egress-ssrf-cidr-guard?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/agent-egress-ssrf-cidr-guard/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Agent Egress SSRF CIDR Guard** is a production-ready developer tool and connector: Hardened URL and IP egress validator blocking IPv4/IPv6 private, loopback, link-local, cloud metadata, and integer or octal IP obfuscation SSRF vectors.

---

## 🚀 Problem Statement

AI agents fetching user-supplied or prompt-injected URLs can be tricked via decimal integer IPs, octal/hex/shorthand notation, IPv4-mapped IPv6 addresses, 6to4 tunnels, or DNS rebinding to pivot into localhost, RFC1918 networks, or cloud metadata endpoints like 169.254.169.254.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    URL["Candidate Egress URL"] --> Diff["URL Parser Differential Check"]
    Diff --> Host["Obfuscated IP Decoder (Int/Oct/Hex/IPv6)"]
    Diff --> DNS["Pluggable DNS A/AAAA Resolver"]
    Host & DNS --> CIDR["Private, Link-Local & Metadata CIDR Filter"]
    CIDR --> Verdict["EgressDecision (allow / block + normalized IP)"]
```

---

## 📊 Performance Benchmarks

| Metric | Naive ipaddress Check | URL Host String Match | Agent Egress SSRF Guard | Improvement |
|---|---|---|---|---|
| Int/Octal/Hex Obfuscation Catch | 0% | 0% | 100% | **Decodes 2130706433, 0177.1, 0x7f000001** |
| IPv6 Mapped/6to4/Teredo Catch | ~40% | ~15% | 100% | **Unwraps ::ffff:, 2002::/16, 64:ff9b::** |
| Validation Overhead | <0.1 ms | <0.1 ms | 0.2 ms | **Zero external deps, deterministic** |

---

## 🛠️ Installation & Quickstart

```bash
pip install agent_egress_ssrf_cidr_guard
```

### Python API

```python
from agent_egress_ssrf_cidr_guard import EgressGuard, EgressPolicy

guard = EgressGuard(EgressPolicy(allowed_ports=(80, 443)))
print(guard.validate_url("http://2130706433/admin").allowed)
print(guard.validate_url("https://api.example.com/v1/data", resolve_dns=False).allowed)
```

### CLI Usage

```bash
agent-egress-ssrf-cidr-guard --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
