"""Port policy, canonicalisation, and raw string hygiene."""

from pyssrfcage import GuardPolicy, SsrfCageError, validate_url

from _support import GuardTestCase


class PortPolicyTests(GuardTestCase):
    def test_default_port_is_443(self):
        result = self.assertAllowed("https://example.com/")
        self.assertEqual(result.port, 443)
        self.assertFalse(result.explicit_port)

    def test_explicit_443_is_allowed(self):
        self.assertAllowed("https://example.com:443/x", expected="https://example.com:443/x")

    def test_explicit_80_on_https_is_rejected(self):
        self.assertBlocked("https://example.com:80/", "port_not_allowed")

    def test_alternate_https_port_is_rejected(self):
        self.assertBlocked("https://example.com:8443/", "port_not_allowed")

    def test_allowed_ports_override_permits_custom_port(self):
        policy = GuardPolicy(allowed_ports=frozenset({8443}))
        self.assertAllowed("https://example.com:8443/", policy)

    def test_allowed_ports_override_excludes_default_port(self):
        policy = GuardPolicy(allowed_ports=frozenset({8443}))
        self.assertBlocked("https://example.com/", "port_not_allowed", policy)

    def test_http_default_port_requires_opt_in(self):
        policy = GuardPolicy(allow_http=True)
        result = self.assertAllowed("http://example.com/", policy)
        self.assertEqual(result.port, 80)

    def test_http_custom_port_requires_listing(self):
        policy = GuardPolicy(allow_http=True)
        self.assertBlocked("http://example.com:8080/", "port_not_allowed", policy)

    def test_http_custom_port_allowed_when_listed(self):
        policy = GuardPolicy(allow_http=True, allowed_ports=frozenset({8080}))
        self.assertAllowed("http://example.com:8080/", policy)

    def test_port_zero_is_rejected(self):
        self.assertBlocked("https://example.com:0/", "port_not_allowed")

    def test_maximum_port_is_rejected_when_not_allowed(self):
        self.assertBlocked("https://example.com:65535/", "port_not_allowed")

    def test_port_above_range_is_invalid(self):
        self.assertBlocked("https://example.com:65536/", "port_invalid")

    def test_negative_port_is_invalid(self):
        self.assertBlocked("https://example.com:-1/", "port_invalid")

    def test_non_numeric_port_is_invalid(self):
        self.assertBlocked("https://example.com:abc/", "port_invalid")

    def test_empty_port_falls_back_to_default(self):
        result = self.assertAllowed("https://example.com:/x", expected="https://example.com/x")
        self.assertEqual(result.port, 443)


class CanonicalisationTests(GuardTestCase):
    def test_empty_path_becomes_slash(self):
        self.assertAllowed("https://example.com", expected="https://example.com/")

    def test_dot_segments_are_collapsed(self):
        self.assertAllowed("https://example.com/a/../b", expected="https://example.com/b")

    def test_single_dot_segment_is_collapsed(self):
        self.assertAllowed("https://example.com/a/./b", expected="https://example.com/a/b")

    def test_duplicate_slashes_are_kept(self):
        self.assertAllowed("https://example.com//a//b", expected="https://example.com//a//b")
        archived = "https://web.archive.org/web/2024/https://example.com/"
        self.assertAllowed(archived, expected=archived)
        for path, expected in (("/a/.", "/a/"), ("/a/b/..", "/a/"), ("/a//../b", "/a/b"), ("/..", "/"), ("", "/")):
            self.assertAllowed("https://example.com" + path, expected="https://example.com" + expected)

    def test_query_string_is_preserved(self):
        self.assertAllowed("https://example.com/x?y=1&z=2", expected="https://example.com/x?y=1&z=2")

    def test_fragment_is_dropped(self):
        self.assertAllowed("https://example.com/x#section", expected="https://example.com/x")

    def test_percent_escapes_in_path_are_preserved(self):
        self.assertAllowed("https://example.com/a%20b", expected="https://example.com/a%20b")

    def test_unicode_path_is_preserved(self):
        self.assertAllowed("https://example.com/über")

    def test_ipv6_host_is_bracketed_in_canonical_url(self):
        result = self.assertAllowed("https://[2606:4700:4700::1111]/x")
        self.assertEqual(result.url, "https://[2606:4700:4700::1111]/x")

    def test_path_property_is_normalised(self):
        result = self.assertAllowed("https://example.com/a/../b/")
        self.assertEqual(result.path, "/b/")


class RawStringHygieneTests(GuardTestCase):
    def test_null_byte_is_rejected(self):
        self.assertBlocked("https://example.com/\x00", "null_byte")

    def test_newline_is_rejected(self):
        self.assertBlocked("https://example.com/\n", "control_char")

    def test_carriage_return_is_rejected(self):
        self.assertBlocked("https://example.com/\r", "control_char")

    def test_tab_is_rejected(self):
        self.assertBlocked("https://example.com/\t", "control_char")

    def test_unit_separator_is_rejected(self):
        self.assertBlocked("https://example.com/\x1f", "control_char")

    def test_delete_character_is_rejected(self):
        self.assertBlocked("https://example.com/\x7f", "control_char")

    def test_space_is_rejected(self):
        self.assertBlocked("https://example.com/a b", "whitespace")

    def test_backslash_is_rejected(self):
        self.assertBlocked("https://example.com\\@127.0.0.1/", "backslash")

    def test_empty_string_is_rejected(self):
        self.assertBlocked("", "empty_url")

    def test_whitespace_only_is_rejected(self):
        self.assertBlocked("   ", "empty_url")

    def test_none_is_rejected(self):
        self.assertBlocked(None, "empty_url")

    def test_bytes_are_rejected(self):
        self.assertBlocked(b"https://example.com/", "empty_url")

    def test_integer_is_rejected(self):
        self.assertBlocked(12345, "empty_url")

    def test_url_over_default_limit_is_rejected(self):
        url = "https://example.com/" + "a" * 9000
        self.assertBlocked(url, "url_too_long")

    def test_url_limit_can_be_raised(self):
        policy = GuardPolicy(max_url_length=20000)
        url = "https://example.com/" + "a" * 9000
        self.assertAllowed(url, policy)

    def test_url_limit_can_be_lowered(self):
        policy = GuardPolicy(max_url_length=30)
        self.assertBlocked("https://example.com/" + "a" * 30, "url_too_long", policy)

    def test_error_carries_the_offending_url(self):
        error = self.assertBlocked("https://127.0.0.1/x", "ip_blocked")
        self.assertEqual(error.url, "https://127.0.0.1/x")
        self.assertEqual(error.to_dict()["code"], "ip_blocked")

    def test_error_string_includes_code(self):
        with self.assertRaises(SsrfCageError) as caught:
            validate_url("https://127.0.0.1/")
        self.assertTrue(str(caught.exception).startswith("ip_blocked:"))
