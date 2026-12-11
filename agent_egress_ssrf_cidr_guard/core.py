"""Hardened SSRF URL & IP egress validator with obfuscation decoding and CIDR filtering."""
import fnmatch
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

IPAddr = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
DnsResolver = Callable[[str], Sequence[str]]

_BLOCKED_IPV4_NETS: Tuple[Tuple[ipaddress.IPv4Network, str], ...] = (
    (ipaddress.ip_network("0.0.0.0/8"), "UNSPECIFIED_IPV4"),
    (ipaddress.ip_network("10.0.0.0/8"), "RFC1918_PRIVATE"),
    (ipaddress.ip_network("100.64.0.0/10"), "CGNAT_SHARED"),
    (ipaddress.ip_network("127.0.0.0/8"), "LOOPBACK_IPV4"),
    (ipaddress.ip_network("169.254.0.0/16"), "LINK_LOCAL_METADATA"),
    (ipaddress.ip_network("172.16.0.0/12"), "RFC1918_PRIVATE"),
    (ipaddress.ip_network("192.0.0.0/24"), "IETF_PROTOCOL"),
    (ipaddress.ip_network("192.0.2.0/24"), "TEST_NET_1"),
    (ipaddress.ip_network("192.168.0.0/16"), "RFC1918_PRIVATE"),
    (ipaddress.ip_network("198.18.0.0/15"), "BENCHMARK_NET"),
    (ipaddress.ip_network("198.51.100.0/24"), "TEST_NET_2"),
    (ipaddress.ip_network("203.0.113.0/24"), "TEST_NET_3"),
    (ipaddress.ip_network("224.0.0.0/4"), "MULTICAST_IPV4"),
    (ipaddress.ip_network("240.0.0.0/4"), "RESERVED_IPV4"),
)

_BLOCKED_IPV6_NETS: Tuple[Tuple[ipaddress.IPv6Network, str], ...] = (
    (ipaddress.ip_network("::/128"), "UNSPECIFIED_IPV6"),
    (ipaddress.ip_network("::1/128"), "LOOPBACK_IPV6"),
    (ipaddress.ip_network("fc00::/7"), "ULA_PRIVATE_IPV6"),
    (ipaddress.ip_network("fe80::/10"), "LINK_LOCAL_IPV6"),
    (ipaddress.ip_network("ff00::/8"), "MULTICAST_IPV6"),
    (ipaddress.ip_network("100::/64"), "DISCARD_IPV6"),
    (ipaddress.ip_network("2001:db8::/32"), "DOCUMENTATION_IPV6"),
    (ipaddress.ip_network("fd00:ec2::254/128"), "AWS_IPV6_METADATA"),
)

_BLOCKED_HOSTNAMES: Tuple[str, ...] = (
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "instance-data",
)

_CLOUD_METADATA_IPS = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"}
_IPV4_PART_RE = re.compile(r"^(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")


class SsrfBlockedError(ValueError):
    """Raised when strict validation blocks an unsafe egress target."""


def _parse_c_int_token(token: str) -> Optional[int]:
    if not _IPV4_PART_RE.match(token):
        return None
    try:
        if token.lower().startswith("0x"):
            return int(token, 16)
        if token.startswith("0") and len(token) > 1:
            return int(token, 8)
        return int(token, 10)
    except ValueError:
        return None


def parse_obfuscated_ip(host: str) -> Optional[IPAddr]:
    """Parses standard, integer, hex, octal, shorthand IPv4, and bracketed/zoned IPv6 literals."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    if not cleaned:
        return None

    # Direct IPv4 / IPv6 attempt
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    # inet_aton style 1..4 part IPv4 with decimal, octal (0...), or hex (0x...)
    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4:
        nums: List[int] = []
        for p in parts:
            val = _parse_c_int_token(p)
            if val is None or val < 0:
                nums = []
                break
            nums.append(val)
        if nums:
            n = len(nums)
            ip_int: Optional[int] = None
            if n == 1 and nums[0] <= 0xFFFFFFFF:
                ip_int = nums[0]
            elif n == 2 and nums[0] <= 0xFF and nums[1] <= 0xFFFFFF:
                ip_int = (nums[0] << 24) | nums[1]
            elif n == 3 and nums[0] <= 0xFF and nums[1] <= 0xFF and nums[2] <= 0xFFFF:
                ip_int = (nums[0] << 24) | (nums[1] << 16) | nums[2]
            elif n == 4 and all(x <= 0xFF for x in nums):
                ip_int = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
            if ip_int is not None:
                return ipaddress.IPv4Address(ip_int)

    return None


def _unwrap_embedded_ipv4(ip_obj: IPAddr) -> List[IPAddr]:
    """Extracts embedded IPv4 addresses from IPv4-mapped, 6to4, NAT64, or Teredo IPv6."""
    results: List[IPAddr] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            results.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            results.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            results.extend([ip_obj.teredo[0], ip_obj.teredo[1]])
        packed = ip_obj.packed
        # IPv4-compatible ::a.b.c.d
        if packed[:12] == b"\x00" * 12 and packed[12:] != b"\x00\x00\x00\x00":
            results.append(ipaddress.IPv4Address(packed[12:]))
        # NAT64 64:ff9b::/96
        if packed[:12] == b"\x00\x64\xff\x9b" + b"\x00" * 8:
            results.append(ipaddress.IPv4Address(packed[12:]))
    return results


@dataclass(frozen=True)
class EgressPolicy:
    allowed_schemes: Tuple[str, ...] = ("http", "https")
    allowed_ports: Tuple[int, ...] = (80, 443)
    allow_non_standard_ports: bool = False
    allowed_domains: Tuple[str, ...] = ()
    blocked_domains: Tuple[str, ...] = ()
    allow_credentials_in_url: bool = False
    extra_blocked_cidrs: Tuple[str, ...] = ()
    resolve_dns_by_default: bool = True


@dataclass(frozen=True)
class EgressDecision:
    url: str
    allowed: bool
    reason_code: str
    message: str
    host: str = ""
    port: Optional[int] = None
    resolved_ips: Tuple[str, ...] = ()


def _system_dns_resolver(host: str) -> List[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    ips: List[str] = []
    for info in infos:
        addr = info[4][0]
        if "%" in addr:
            addr = addr.split("%", 1)[0]
        if addr not in ips:
            ips.append(addr)
    return ips


class EgressGuard:
    """Validates outbound agent HTTP/HTTPS requests against SSRF and CIDR policies."""

    def __init__(
        self,
        policy: Optional[EgressPolicy] = None,
        dns_resolver: Optional[DnsResolver] = None,
    ) -> None:
        self.policy = policy or EgressPolicy()
        self.dns_resolver = dns_resolver or _system_dns_resolver
        self._extra_nets = [ipaddress.ip_network(c, strict=False) for c in self.policy.extra_blocked_cidrs]

    def validate_ip(self, ip_literal: str) -> Tuple[bool, str, str]:
        ip_obj = parse_obfuscated_ip(ip_literal)
        if ip_obj is None:
            return False, "INVALID_IP_LITERAL", f"Could not parse IP address '{ip_literal}'"

        for candidate in _unwrap_embedded_ipv4(ip_obj):
            if str(candidate) in _CLOUD_METADATA_IPS:
                return False, "CLOUD_METADATA_IP", f"Blocked cloud metadata IP {candidate}"
            for net in self._extra_nets:
                if candidate.version == net.version and candidate in net:
                    return False, "CUSTOM_BLOCKED_CIDR", f"IP {candidate} matched policy CIDR {net}"
            if isinstance(candidate, ipaddress.IPv4Address):
                for net, code in _BLOCKED_IPV4_NETS:
                    if candidate in net:
                        return False, code, f"IPv4 {candidate} blocked by {net} ({code})"
                if not candidate.is_global:
                    return False, "NON_GLOBAL_IPV4", f"IPv4 {candidate} is not globally routable"
            else:
                for net, code in _BLOCKED_IPV6_NETS:
                    if candidate in net:
                        return False, code, f"IPv6 {candidate} blocked by {net} ({code})"
                if not candidate.is_global:
                    return False, "NON_GLOBAL_IPV6", f"IPv6 {candidate} is not globally routable"
        return True, "ALLOWED_PUBLIC_IP", f"IP {ip_obj} is globally routable"

    def validate_url(
        self,
        url: str,
        resolve_dns: Optional[bool] = None,
        strict: bool = False,
    ) -> EgressDecision:
        if not isinstance(url, str) or not url.strip():
            return self._finish(EgressDecision(url=str(url), allowed=False, reason_code="EMPTY_URL", message="URL must be a non-empty string"), strict)

        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in url):
            return self._finish(EgressDecision(url=url, allowed=False, reason_code="CONTROL_CHARS_IN_URL", message="Control characters forbidden in URL"), strict)

        if "\\" in url.split("?", 1)[0].split("#", 1)[0]:
            return self._finish(EgressDecision(url=url, allowed=False, reason_code="BACKSLASH_PARSER_CONFUSION", message="Backslash in authority/path rejected to prevent parser differential"), strict)

        parsed = urlparse(url.strip())
        scheme = parsed.scheme.lower()
        if scheme not in self.policy.allowed_schemes:
            return self._finish(EgressDecision(url=url, allowed=False, reason_code="DISALLOWED_SCHEME", message=f"Scheme '{scheme}' not in {self.policy.allowed_schemes}"), strict)

        if not self.policy.allow_credentials_in_url and (parsed.username is not None or parsed.password is not None):
            return self._finish(EgressDecision(url=url, allowed=False, reason_code="CREDENTIALS_IN_URL", message="Userinfo credentials in URL rejected"), strict)

        raw_netloc = parsed.netloc
        host = parsed.hostname
        if not host:
            return self._finish(EgressDecision(url=url, allowed=False, reason_code="MISSING_HOST", message="URL missing valid hostname"), strict)

        try:
            port = parsed.port
        except ValueError:
            return self._finish(EgressDecision(url=url, allowed=False, reason_code="INVALID_PORT", message=f"Invalid port in '{raw_netloc}'"), strict)

        effective_port = port if port is not None else (443 if scheme == "https" else 80)
        if not self.policy.allow_non_standard_ports and effective_port not in self.policy.allowed_ports:
            return self._finish(EgressDecision(url=url, allowed=False, reason_code="DISALLOWED_PORT", message=f"Port {effective_port} not in {self.policy.allowed_ports}", host=host, port=effective_port), strict)

        norm_host = host.rstrip(".").lower()
        if norm_host in _BLOCKED_HOSTNAMES or norm_host.endswith((".local", ".internal", ".localhost")):
            return self._finish(EgressDecision(url=url, allowed=False, reason_code="INTERNAL_HOSTNAME", message=f"Blocked internal hostname '{norm_host}'", host=norm_host, port=effective_port), strict)

        for pat in self.policy.blocked_domains:
            if fnmatch.fnmatch(norm_host, pat.lower()):
                return self._finish(EgressDecision(url=url, allowed=False, reason_code="BLOCKED_DOMAIN", message=f"Host '{norm_host}' matched blocked pattern '{pat}'", host=norm_host, port=effective_port), strict)

        if self.policy.allowed_domains:
            if not any(fnmatch.fnmatch(norm_host, pat.lower()) for pat in self.policy.allowed_domains):
                return self._finish(EgressDecision(url=url, allowed=False, reason_code="NOT_IN_ALLOWLIST", message=f"Host '{norm_host}' not in allowed_domains", host=norm_host, port=effective_port), strict)

        # Direct or obfuscated IP literal check
        ip_literal = parse_obfuscated_ip(norm_host)
        if ip_literal is not None:
            ok, code, msg = self.validate_ip(str(ip_literal))
            return self._finish(
                EgressDecision(
                    url=url,
                    allowed=ok,
                    reason_code=code,
                    message=msg,
                    host=str(ip_literal),
                    port=effective_port,
                    resolved_ips=(str(ip_literal),),
                ),
                strict,
            )

        # DNS resolution check (catches DNS rebinding / internal A/AAAA records)
        should_resolve = self.policy.resolve_dns_by_default if resolve_dns is None else resolve_dns
        if should_resolve:
            try:
                ips = tuple(self.dns_resolver(norm_host))
            except Exception as exc:
                return self._finish(EgressDecision(url=url, allowed=False, reason_code="DNS_RESOLUTION_FAILED", message=f"DNS resolution failed for '{norm_host}': {exc}", host=norm_host, port=effective_port), strict)
            if not ips:
                return self._finish(EgressDecision(url=url, allowed=False, reason_code="DNS_EMPTY_RESPONSE", message=f"DNS returned no records for '{norm_host}'", host=norm_host, port=effective_port), strict)
            for ip_str in ips:
                ok, code, msg = self.validate_ip(ip_str)
                if not ok:
                    return self._finish(EgressDecision(url=url, allowed=False, reason_code=f"DNS_{code}", message=f"Resolved IP {ip_str} rejected: {msg}", host=norm_host, port=effective_port, resolved_ips=ips), strict)
            return EgressDecision(url=url, allowed=True, reason_code="ALLOWED", message="Host and all resolved IPs passed egress policy", host=norm_host, port=effective_port, resolved_ips=ips)

        return EgressDecision(url=url, allowed=True, reason_code="ALLOWED_UNRESOLVED", message="URL syntax and domain policy passed (DNS skipped)", host=norm_host, port=effective_port)

    def validate_redirect_chain(self, urls: Sequence[str], resolve_dns: Optional[bool] = None) -> List[EgressDecision]:
        return [self.validate_url(u, resolve_dns=resolve_dns) for u in urls]

    def _finish(self, decision: EgressDecision, strict: bool) -> EgressDecision:
        if strict and not decision.allowed:
            raise SsrfBlockedError(f"[{decision.reason_code}] {decision.message}")
        return decision
