"""Behaviour the README and SECURITY.md promise, checked end to end."""

import contextlib
import io
import json
import unittest
from unittest import mock

from _support import GuardTestCase

from pyssrfcage import (
    GuardPolicy,
    SsrfCageError,
    audit_ip,
    audit_url,
    classify_hostname,
    resolve_and_validate,
    scan_tool_arguments,
)
from pyssrfcage.cli import main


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


class Scanner(unittest.TestCase):
    def test_an_incomplete_scan_is_never_ok(self):
        deep = ["https://127.0.0.1/"]
        for _ in range(20):
            deep = [deep]
        by_depth = scan_tool_arguments(deep)
        self.assertTrue(by_depth.truncated)
        self.assertFalse(by_depth.ok)
        by_nodes = scan_tool_arguments(["a"] * 20 + ["https://127.0.0.1/"], max_nodes=5)
        self.assertTrue(by_nodes.truncated)
        self.assertFalse(by_nodes.ok)
        self.assertTrue(scan_tool_arguments([["https://example.com/"]]).ok)

    def test_urls_behind_characters_that_parsers_drop_are_found(self):
        hidden = (
            " https://127.0.0.1/",
            "\nhttps://127.0.0.1/",
            "\x00https://127.0.0.1/",
            "ht\ttps://127.0.0.1/",
            "https:\n//127.0.0.1/",
            "https:127.0.0.1",
            "https:/127.0.0.1/",
        )
        for value in hidden:
            for item in (value, [value], {"url": value}, {"note": value}):
                result = scan_tool_arguments(item)
                self.assertFalse(result.ok, item)
                self.assertEqual(result.rejected, 1)
        for value in (" //127.0.0.1/", "\\\\127.0.0.1\\x", "/\\127.0.0.1/"):
            self.assertFalse(scan_tool_arguments({"url": value}).ok, value)

    def test_a_url_key_is_read_as_a_browser_would_read_it(self):
        split = [
            "java\nscript:alert(1)",
            "custom\tscheme:probe",
            "custom\nscheme://127.0.0.1/",
            "/\n/127.0.0.1/",
            "\\\t\\127.0.0.1/",
            "customscheme\n://127.0.0.1/",
            " \n/\r\t\\127.0.0.1/",
        ]
        for plain in ("javascript:alert(1)", "custom://127.0.0.1/", "https:127.0.0.1", "//127.0.0.1/", "/\\127.0.0.1/"):
            for at in range(len(plain) + 1):
                split.extend(plain[:at] + dropped + plain[at:] for dropped in ("\t", "\n", "\r", "\r\n"))
        for value in split:
            result = scan_tool_arguments({"url": value})
            self.assertFalse(result.ok, repr(value))
            self.assertEqual((result.scanned, result.rejected), (1, 1), repr(value))

    def test_ordinary_text_is_left_alone(self):
        plain = [
            "hello",
            " indented note",
            "Docs\nhttps is good",
            "see\nhttps://example.com/ for more",
            "see\ncustom://host for more",
            "default:\n// nothing to do",
            "Steps\nfirst: open the lid",
            "a\tb\tc: d",
            "note: hello",
            "a // comment",
            "/local/path",
            "",
        ]
        paths = {
            "next": "/local/path",
            "target": "main\nbranch",
            "link": "see the docs\nnote: later",
            "src": "/a\n/b",
            "href": "#top",
        }
        result = scan_tool_arguments({"plain": plain, "text": plain[3], **paths})
        self.assertTrue(result.ok)
        self.assertEqual(result.scanned, 0)


class CommandLine(unittest.TestCase):
    def run_cli(self, *argv, answers):
        out = io.StringIO()
        with mock.patch("pyssrfcage.resolver.system_resolver", side_effect=lambda host: answers[host]):
            with contextlib.redirect_stdout(out):
                status = main(["check", *argv, "--json"])
        return status, json.loads(out.getvalue())

    def test_resolve_checks_the_start_url_of_a_redirect_chain(self):
        answers = {"start.example.com": ("10.0.0.5",), "end.example.com": ("93.184.216.34",)}
        status, payload = self.run_cli(
            "https://start.example.com/", "--redirect", "https://end.example.com/", "--resolve",
            answers=answers,
        )
        self.assertEqual(status, 1)
        self.assertEqual(payload["error"]["code"], "ip_blocked")

    def test_resolve_accepts_a_public_chain(self):
        answers = {"start.example.com": ("1.1.1.1",), "end.example.com": ("93.184.216.34",)}
        status, payload = self.run_cli(
            "https://start.example.com/", "--redirect", "https://end.example.com/", "--resolve",
            answers=answers,
        )
        self.assertEqual(status, 0)
        self.assertEqual(payload["pinnedIp"], "93.184.216.34")


if __name__ == "__main__":
    unittest.main()
