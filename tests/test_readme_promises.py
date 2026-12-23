"""Behaviour the README and SECURITY.md promise, checked end to end."""

import unittest

from _support import GuardTestCase

from pyssrfcage import (
    GuardPolicy,
    SsrfCageError,
    audit_ip,
    audit_url,
    classify_hostname,
    resolve_and_validate,
)


class CloudAndInternalNames(GuardTestCase):
    def test_azure_platform_address_is_a_metadata_endpoint(self):
        for spelling in ("168.63.129.16", "2822734096", "[::ffff:168.63.129.16]"):
            self.assertBlocked("https://%s/" % spelling, "metadata_blocked")
        with self.assertRaises(SsrfCageError) as caught:
            resolve_and_validate("https://example.com/", None, lambda host: ["168.63.129.16"])
        self.assertEqual(caught.exception.code, "metadata_blocked")
        for neighbour in ("168.63.129.15", "168.63.129.17"):
            self.assertTrue(audit_ip(neighbour)["ok"])

    def test_azure_metadata_hostname_is_blocked(self):
        self.assertBlocked("https://metadata.azure.com/", "metadata_blocked")

    def test_local_and_internal_names_are_reserved(self):
        for host in (
            "kubernetes.default",
            "kubernetes.default.svc",
            "home.arpa",
            "example.onion",
            "1.0.0.127.in-addr.arpa",
            "1.0.ip6.arpa",
        ):
            self.assertBlocked("https://%s/" % host, "host_blocked")
            self.assertEqual(classify_hostname(host)[0], "reserved")

    def test_similar_public_names_still_pass(self):
        for host in ("onion.example.com", "kubernetes.io", "azure.com", "arpa.example.org"):
            self.assertTrue(audit_url("https://%s/" % host)["ok"], host)


class BlockedHosts(GuardTestCase):
    def test_mapped_spelling_cannot_bypass_a_blocked_address(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"8.8.8.8"}))
        for spelling in ("8.8.8.8", "134744072", "[::ffff:8.8.8.8]", "[::ffff:808:808]"):
            self.assertBlocked("https://%s/" % spelling, "host_blocked", policy)
        self.assertTrue(audit_url("https://[::ffff:8.8.4.4]/", policy)["ok"])

    def test_mapped_entry_blocks_the_plain_address(self):
        policy = GuardPolicy(blocked_hosts=frozenset({"::ffff:8.8.8.8"}))
        self.assertBlocked("https://8.8.8.8/", "host_blocked", policy)
        self.assertBlocked("https://[::ffff:8.8.8.8]/", "host_blocked", policy)


if __name__ == "__main__":
    unittest.main()
