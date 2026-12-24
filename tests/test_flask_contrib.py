"""Tests for the Flask redirect helper."""

from __future__ import annotations

import importlib.util
import types
import unittest
from unittest import mock

from _support import GuardTestCase
from pyssrfcage import GuardPolicy, SsrfCageError
from pyssrfcage.contrib.flask import safe_redirect

_HAS_FLASK = importlib.util.find_spec("flask") is not None
_POLICY = GuardPolicy.allowlist(["app.example.com"])
_CURRENT = "https://app.example.com/account/login"


class FlaskContribTests(GuardTestCase):
    def _redirect(self, location, policy=_POLICY, current_url=_CURRENT, **kwargs):
        """Call the helper with a stand-in for Flask, and return what it was given."""
        fake = types.ModuleType("flask")
        fake.redirect = mock.Mock(side_effect=lambda url, code: (url, code))
        with mock.patch.dict("sys.modules", {"flask": fake}):
            return safe_redirect(current_url, location, policy, **kwargs)

    def _assert_refused(self, location, code, policy=_POLICY, current_url=_CURRENT):
        # A None entry makes "import flask" fail, so these also show that a
        # refusal does not need Flask.
        with mock.patch.dict("sys.modules", {"flask": None}):
            with self.assertRaises(SsrfCageError, msg=repr(location)) as caught:
                safe_redirect(current_url, location, policy)
        self.assertEqual(caught.exception.code, code, repr(location))

    def test_same_origin_locations_are_accepted(self):
        for location, expected in (
            ("/dashboard?tab=1", "https://app.example.com/dashboard?tab=1"),
            ("settings", "https://app.example.com/account/settings"),
            ("https://app.example.com/home", "https://app.example.com/home"),
        ):
            self.assertEqual(self._redirect(location), (expected, 302), location)

    def test_target_is_canonical(self):
        self.assertEqual(
            self._redirect("https://APP.Example.COM./a/../b"),
            ("https://app.example.com/b", 302),
        )

    def test_status_code_is_passed_on(self):
        self.assertEqual(self._redirect("/new", code=303)[1], 303)

    def test_other_hosts_are_refused_under_an_allowlist(self):
        for location in ("//evil.example", "https://evil.example", "https://app.example.com.evil.example/"):
            self._assert_refused(location, "host_not_allowed")

    def test_ambiguous_locations_are_refused(self):
        for location in ("/ok\r\nSet-Cookie: a=b", "/ok\n", "/\\evil.example", "\\\\evil.example", "///evil.example/", ""):
            with self.subTest(location=location):
                with mock.patch.dict("sys.modules", {"flask": None}):
                    with self.assertRaises(SsrfCageError):
                        safe_redirect(_CURRENT, location, _POLICY)

    def test_locations_that_are_not_https_are_refused(self):
        for location in ("http://app.example.com/", "javascript:alert(1)", "data:text/html,x"):
            self._assert_refused(location, "scheme_not_allowed")

    def test_current_url_is_validated_too(self):
        self._assert_refused("/ok", "host_not_allowed", current_url="https://evil.example/")

    def test_flask_is_imported_only_for_an_accepted_location(self):
        with mock.patch.dict("sys.modules", {"flask": None}):
            with self.assertRaises(ImportError):
                safe_redirect(_CURRENT, "/ok", _POLICY)

    @unittest.skipUnless(_HAS_FLASK, "flask is not installed")
    def test_flask_response(self):
        from flask import Flask

        app = Flask(__name__)

        @app.get("/go")
        def go():
            return safe_redirect(_CURRENT, "/dashboard", _POLICY, code=303)

        response = app.test_client().get("/go")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["Location"], "https://app.example.com/dashboard")
