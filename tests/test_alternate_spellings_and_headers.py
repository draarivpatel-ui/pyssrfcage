"""Bare 0x hosts, IPv6 metadata addresses, leading spaces and key headers."""

from __future__ import annotations

import unittest

from pyssrfcage import GuardPolicy, scan_tool_arguments
from pyssrfcage.redirect import strip_sensitive_headers

from _support import GuardTestCase


class BareHexTests(GuardTestCase):
    def test_bare_hex_prefix_is_zero(self):
        for host in ("0x", "0X", "0x.0x.0x.0x", "127.0x.0x.1", "127.0.0.0x", "10.0.0.0x"):
            with self.subTest(host=host):
                self.assertBlocked("https://" + host + "/", "ip_blocked")

    def test_names_that_only_start_like_hex_pass(self):
        for host in ("0x.org", "0xdeadbeef.example.com"):
            with self.subTest(host=host):
                self.assertAllowed("https://" + host + "/")


class MetadataTests(GuardTestCase):
    def test_metadata_stays_blocked_when_private_networks_are_allowed(self):
        policy = GuardPolicy(allow_http=True, allow_private_networks=True)
        for host in (
            "[fd00:ec2::254]",
            "[fd00:ec2::23]",
            "[fd00:ec2::123]",
            "[fd00:ec2::253]",
            "[fd20:ce::254]",
            "[fd00:c1::a9fe:a9fe]",
            "169.254.170.23",
        ):
            with self.subTest(host=host):
                self.assertBlocked("http://" + host + "/", "metadata_blocked", policy)
        self.assertAllowed("http://[fd00:1234::1]/", policy=policy)


class LeadingSpaceTests(unittest.TestCase):
    def test_leading_unicode_space_does_not_hide_a_url(self):
        for space in ("\u00a0", "\u3000", "\u2003", "\x85", "\ufeff", " \u00a0\n"):
            with self.subTest(space=ascii(space)):
                url = space + "http://127.0.0.1/admin"
                self.assertFalse(scan_tool_arguments({"url": url}).ok)
                self.assertFalse(scan_tool_arguments([url]).ok)
                self.assertFalse(scan_tool_arguments({"url": space + "//127.0.0.1/"}).ok)

    def test_ordinary_text_after_unicode_space_passes(self):
        self.assertTrue(scan_tool_arguments({"note": "\u00a0hello", "url": "\u3000docs/page"}).ok)


class KeyHeaderTests(unittest.TestCase):
    def test_api_key_headers_are_stripped(self):
        secret = {
            name: "secret"
            for name in (
                "Api-Key",
                "apikey",
                "X-Goog-Api-Key",
                "X-API-Key",
                "X-Vendor-Api-Key",
                "Ocp-Apim-Subscription-Key",
                "X-Functions-Key",
                "PRIVATE-TOKEN",
                "X-Access-Token",
            )
        }
        harmless = {"Accept": "x", "X-Api-Key-Id-Format": "y"}
        self.assertEqual(strip_sensitive_headers({**secret, **harmless}, True), harmless)
        self.assertEqual(strip_sensitive_headers(secret, False), secret)


if __name__ == "__main__":
    unittest.main()
