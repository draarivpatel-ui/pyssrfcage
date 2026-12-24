"""Block lists that must block, addresses read as an HTTP client reads them, and masked passwords."""

import time
import unittest

from _support import GuardTestCase

from pyssrfcage import (
    GuardPolicy,
    SsrfCageError,
    check_ip,
    check_redirect,
    redact_input,
    resolve_and_validate,
    scan_tool_arguments,
    validate_url,
)


class BlockListTests(GuardTestCase):
    def test_blocked_cidrs_from_any_iterable(self):
        for cidrs in (iter(["8.8.8.0/24"]), ["8.8.8.0/24"], {"8.8.8.0/24"}, "8.8.8.0/24"):
            with self.subTest(cidrs=cidrs):
                policy = GuardPolicy(blocked_cidrs=cidrs)
                self.assertBlocked("https://8.8.8.8/", "cidr_blocked", policy)
                self.assertBlocked("https://8.8.8.8/", "cidr_blocked", policy.with_overrides(allow_http=True))

    def test_one_host_given_as_a_string(self):
        self.assertBlocked("https://a.example/", "host_blocked", GuardPolicy(blocked_hosts="a.example"))
        self.assertAllowed("https://a.example/", GuardPolicy(allowed_hosts="a.example"))
        self.assertBlocked("https://b.example/", "host_not_allowed", GuardPolicy(allowed_hosts="a.example"))

    def test_star_blocks_every_host(self):
        policy = GuardPolicy(blocked_hosts={"*"})
        for url in ("https://example.com/", "https://8.8.8.8/"):
            self.assertBlocked(url, "host_blocked", policy)

    def test_blocked_cidr_wins_over_allowed_metadata_in_dns_answers(self):
        policy = GuardPolicy(allow_metadata_endpoints=True, blocked_cidrs=("100.100.100.200/32",))
        self.assertBlocked("https://100.100.100.200/", "cidr_blocked", policy)
        with self.assertRaises(SsrfCageError) as caught:
            resolve_and_validate("https://example.com/", policy, lambda host: ["100.100.100.200"])
        self.assertEqual(caught.exception.code, "cidr_blocked")
        self.assertEqual(str(check_ip("169.254.169.254", policy)), "169.254.169.254")


class AuthorityTests(GuardTestCase):
    def test_text_around_brackets_is_refused(self):
        for url in ("https://evil.example[2606:4700::1]/", "https://[2606:4700::1]evil.example/", "https://[2606:4700::1]:443x/"):
            self.assertBlocked(url)
        self.assertAllowed("https://[2606:4700::1]:443/")

    def test_port_is_ascii_digits(self):
        for port in ("+443", "4_43", "\uff14\uff14\uff13", "-0", "443:443"):
            self.assertBlocked("https://example.com:" + port + "/", "port_invalid")
        for port in ("", "443", "0443"):
            self.assertAllowed("https://example.com:" + port + "/")

    def test_redirect_with_an_empty_authority(self):
        # Browsers and other WHATWG clients go to evil.example here.
        for location in ("///evil.example/x", "////evil.example/x"):
            with self.subTest(location=location):
                with self.assertRaises(SsrfCageError) as caught:
                    check_redirect("https://example.com/", location)
                self.assertEqual(caught.exception.code, "redirect_invalid")
        self.assertTrue(check_redirect("https://example.com/", "//other.example/x").origin_changed)
        self.assertFalse(check_redirect("https://example.com/", "/a//b").origin_changed)


class MaskingTests(unittest.TestCase):
    SPELLINGS = (
        "https://bob:hunter2@h/",
        "//bob:hunter2@h/",
        "https:bob:hunter2@h/",
        "https:/bob:hunter2@h/",
        "https:\\\\bob:hunter2@h/",
        " https://bob:hunter2@h/",
        "https://bob:hun\nter2@h/",
        "ht\ntps://bob:hunter2@h/",
        "https:/\n/bob:hunter2@h/",
        "bob.smith:hunter2@h/",
        "see https://bob:hunter2@h/",
        "https://bob:x@hunter2@h/",
        "https://bob:a\\hunter2@h/",
    )

    def test_password_never_reaches_errors_or_findings(self):
        for url in self.SPELLINGS:
            with self.subTest(url=url):
                with self.assertRaises(SsrfCageError) as caught:
                    validate_url(url)
                shown = repr((caught.exception.url, str(caught.exception), scan_tool_arguments({"url": url})))
                self.assertNotIn("ter2", shown)

    def test_other_text_is_unchanged(self):
        for text in ("https://h/?q=a@b", "https://h/@me", "/a/b@c", "plain", ""):
            self.assertEqual(redact_input(text), text)
        self.assertEqual(redact_input("https://u:p@h/x"), "https://[redacted]@h/x")

    def test_masking_is_linear(self):
        for text in ("a" * 30000 + "\\", "\\" * 30000, "a:" * 15000, " " * 30000, "a://" * 7500):
            start = time.perf_counter()
            redact_input(text)
            self.assertLess(time.perf_counter() - start, 1)


class ScanTests(unittest.TestCase):
    def test_list_under_a_url_key(self):
        for value in (["//127.0.0.1/"], [["gopher:x"]], ("javascript:alert(1)",)):
            with self.subTest(value=value):
                self.assertFalse(scan_tool_arguments({"url": value}).ok)
        self.assertTrue(scan_tool_arguments({"note": ["//127.0.0.1/", "re: lunch"]}).ok)
        self.assertEqual(scan_tool_arguments({"url": ["https://a.example/"]}).findings[0].path, "$.url[0]")


class EmptyListTests(GuardTestCase):
    def test_none_and_empty_text_mean_no_entries(self):
        for empty in (None, "", (), []):
            with self.subTest(empty=empty):
                policy = GuardPolicy(blocked_hosts=empty, blocked_cidrs=empty)
                self.assertAllowed("https://8.8.8.8/", policy)
        for empty in ("", (), []):
            with self.subTest(empty=empty):
                self.assertBlocked("https://a.example/", "host_not_allowed", GuardPolicy(allowed_hosts=empty))
                self.assertBlocked("https://a.example/", "port_not_allowed", GuardPolicy(allowed_ports=empty))
        with self.assertRaises(ValueError):
            GuardPolicy(blocked_hosts=[""])

    def test_star_in_the_allow_list_does_not_open_everything(self):
        for hosts in ("*", {"*"}, ["*", "a.example"]):
            with self.subTest(hosts=hosts):
                self.assertBlocked("https://b.example/", "host_not_allowed", GuardPolicy(allowed_hosts=hosts))
        self.assertAllowed("https://a.example/", GuardPolicy(allowed_hosts=["*", "a.example"]))

    def test_allowed_ports_from_a_generator(self):
        policy = GuardPolicy(allowed_ports=(port for port in [8443]))
        self.assertAllowed("https://a.example:8443/", policy)


class ErrorTests(unittest.TestCase):
    def test_redirect_that_python_cannot_parse(self):
        for location in ("//[", "https://u:SECRET@exa\uff03mple.com/", "https://[/", "//a]b/"):
            with self.subTest(location=location):
                with self.assertRaises(SsrfCageError) as caught:
                    check_redirect("https://good.example/", location)
                self.assertNotIn("SECRET", str(caught.exception))

    def test_password_in_other_spellings(self):
        for url in (
            "https://bob:SECRET@exa\uff03mple.com/",
            "\x01https:bob:SECRET@h/",
            "\ufeffhttps:bob:SECRET@h/",
            "john_doe:SECRET@h.example",
            "1bob:SECRET@h.example",
            ":SECRET@h.example",
            "bob@corp.com:SECRET@h.example",
            "HTTP ://bob:SECRET@h/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(SsrfCageError) as caught:
                    validate_url(url)
                error = caught.exception
                shown = repr((error.url, error.reason, str(error), scan_tool_arguments({"url": url})))
                self.assertNotIn("SECRET", shown)


if __name__ == "__main__":
    unittest.main()
