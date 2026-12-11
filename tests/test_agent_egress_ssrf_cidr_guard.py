import contextlib
import io
import json
import unittest
from agent_egress_ssrf_cidr_guard import (
    EgressGuard,
    EgressPolicy,
    SsrfBlockedError,
    parse_obfuscated_ip,
)
from agent_egress_ssrf_cidr_guard.cli import main


class TestAgentEgressSsrfCidrGuard(unittest.TestCase):
    def setUp(self):
        self.dns_map = {
            "api.example.com": ["93.184.216.34"],
            "rebind.evil.com": ["93.184.216.34", "10.0.0.5"],
        }
        self.guard = EgressGuard(dns_resolver=lambda h: self.dns_map[h])

    def test_public_url_allowed(self):
        d = self.guard.validate_url("https://api.example.com/v1/items")
        self.assertTrue(d.allowed)
        self.assertEqual(d.resolved_ips, ("93.184.216.34",))

    def test_obfuscated_ipv4_vectors_blocked(self):
        vectors = [
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://0x7f.0.0.1/",
            "http://2852039166/latest/meta-data/",
        ]
        for url in vectors:
            d = self.guard.validate_url(url)
            self.assertFalse(d.allowed, f"Expected block for {url}")

    def test_ipv6_mapped_6to4_and_metadata_blocked(self):
        self.assertEqual(str(parse_obfuscated_ip("0177.0.0.1")), "127.0.0.1")
        for url in [
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[2002:7f00:0001::]/",
            "http://[64:ff9b::10.0.0.1]/",
            "http://[fd00:ec2::254]/latest/",
        ]:
            d = self.guard.validate_url(url)
            self.assertFalse(d.allowed, f"Expected IPv6 block for {url}")

    def test_dns_rebinding_mixed_records_blocked(self):
        d = self.guard.validate_url("https://rebind.evil.com/fetch")
        self.assertFalse(d.allowed)
        self.assertIn("RFC1918", d.reason_code)

    def test_parser_differential_and_scheme_checks(self):
        self.assertFalse(self.guard.validate_url("file:///etc/passwd").allowed)
        self.assertFalse(self.guard.validate_url("https://user:pass@api.example.com/").allowed)
        self.assertFalse(self.guard.validate_url("https://api.example.com\\@127.0.0.1/").allowed)
        self.assertFalse(self.guard.validate_url("https://api.example.com:8443/").allowed)

    def test_strict_mode_and_domain_allowlist(self):
        guard = EgressGuard(
            EgressPolicy(allowed_domains=("*.example.com",)),
            dns_resolver=lambda h: ["93.184.216.34"],
        )
        self.assertTrue(guard.validate_url("https://api.example.com/ok").allowed)
        with self.assertRaises(SsrfBlockedError):
            guard.validate_url("https://other.org/bad", strict=True)

    def test_cli_demo_and_url_flag(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        res = json.loads(buf.getvalue())
        self.assertEqual(len(res), 4)
        self.assertTrue(res[0]["allowed"])
        self.assertFalse(res[1]["allowed"])
        self.assertFalse(res[2]["allowed"])
        self.assertFalse(res[3]["allowed"])
