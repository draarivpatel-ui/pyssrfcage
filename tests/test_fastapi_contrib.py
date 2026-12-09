"""Tests for the FastAPI guarded URL dependency."""

from __future__ import annotations

import importlib.util
import unittest

from pyssrfcage import GuardPolicy, SsrfCageError, ValidatedUrl
from pyssrfcage.contrib.fastapi import guarded_url_error, make_guarded_url

_HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None


class FastApiContribTests(unittest.TestCase):
    def test_valid_url_keeps_canonical_form(self) -> None:
        guarded = make_guarded_url()
        result = guarded("https://Example.COM/v1/items")
        self.assertIsInstance(result, ValidatedUrl)
        self.assertEqual(result.url, "https://example.com/v1/items")

    def test_metadata_url_raises_ssrf_cage_error(self) -> None:
        guarded = make_guarded_url()
        with self.assertRaises(SsrfCageError) as ctx:
            guarded("https://169.254.169.254/latest/meta-data/")
        self.assertEqual(ctx.exception.code, "metadata_blocked")

    def test_policy_is_applied(self) -> None:
        policy = GuardPolicy.allowlist(["api.example.com"])
        guarded = make_guarded_url(policy)
        with self.assertRaises(SsrfCageError) as ctx:
            guarded("https://evil.example.com/")
        self.assertEqual(ctx.exception.code, "host_not_allowed")

    def test_guarded_url_error_maps_to_http_400(self) -> None:
        exc = SsrfCageError("metadata_blocked", "Blocked metadata endpoint")
        body = guarded_url_error(exc)
        self.assertEqual(body["status_code"], 400)
        self.assertEqual(body["detail"]["code"], "metadata_blocked")
        self.assertEqual(body["detail"]["reason"], "Blocked metadata endpoint")

    @unittest.skipUnless(_HAS_FASTAPI, "fastapi is not installed")
    def test_fastapi_depends_integration(self) -> None:
        from fastapi import Depends, FastAPI
        from fastapi.testclient import TestClient

        app = FastAPI()
        guarded = make_guarded_url()

        @app.get("/fetch")
        def fetch(target: ValidatedUrl = Depends(guarded)) -> dict:
            return {"url": target.url}

        client = TestClient(app)
        res = client.get("/fetch", params={"url": "https://Example.COM/path"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {"url": "https://example.com/path"})
