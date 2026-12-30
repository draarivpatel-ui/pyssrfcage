"""Offline hostile transport tests for pinned HTTP requests."""

from __future__ import annotations

import gzip
import ipaddress
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from pyssrfcage import GuardPolicy, SsrfCageError, classify_ip, pinned_request


def loose_policy(*ports, **overrides):
    options = {
        "allow_http": True,
        "allow_private_networks": True,
        "allowed_ports": frozenset(ports),
    }
    options.update(overrides)
    return GuardPolicy(**options)


def find_local_ipv4():
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 80))
        return probe.getsockname()[0]
    except OSError:
        return None
    finally:
        probe.close()


CONNECT_IP = find_local_ipv4()
CONNECT_IP_USABLE = False
if CONNECT_IP is not None:
    try:
        CONNECT_IP_USABLE = classify_ip(ipaddress.ip_address(CONNECT_IP), True) is None
    except ValueError:
        CONNECT_IP_USABLE = False


def pinned_resolver(host):
    return [CONNECT_IP]


def header_value(request, name):
    for header, value in request["headers"]:
        if header.lower() == name.lower():
            return value
    return None


class PinHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args, **kwargs):
        self.requests = []
        self.routes = {}
        self.connections = 0
        super().__init__(*args, **kwargs)

    def verify_request(self, request, client_address):
        self.connections += 1
        return True

    def handle_error(self, request, client_address):
        pass


class RecordingHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _handle(self):
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(length) if length else b""
        self.server.requests.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": list(self.headers.items()),
                "body": body,
            }
        )
        self._answer()

    def _answer(self):
        path = self.path
        if path == "/slow":
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.send_header("Connection", "close")
            self.end_headers()
            for _ in range(100):
                try:
                    self.wfile.write(b"x")
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                    break
                time.sleep(1)
            return
        if path == "/endless":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                try:
                    self.wfile.write(b"x" * 1024)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                    break
            return
        if path.startswith("/chain"):
            number = int(path.rsplit("/chain", 1)[1])
            if number < 6:
                self._write(302, {"Location": "/chain%d" % (number + 1,)}, b"")
            else:
                self._write(200, {}, b"done")
            return
        if path == "/early":
            for hint in (b"/a.css", b"/b.css"):
                self.wfile.write(b"HTTP/1.1 103 Early Hints\r\nLink: <" + hint + b">\r\n\r\n")
        status, headers, body = self.server.routes.get(path, (200, {}, b"ok"))
        self._write(status, headers, body)

    def _write(self, status, headers, body):
        self.send_response(status)
        names = {name.lower() for name in headers}
        for name, value in headers.items():
            self.send_header(name, value)
        if "content-length" not in names:
            self.send_header("Content-Length", str(len(body)))
        if "connection" not in names:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)


class PinnedHTTPTests(unittest.TestCase):
    def start_server(self, tls_context=None):
        if not CONNECT_IP_USABLE:
            raise unittest.SkipTest("no usable non-loopback IPv4 test address is available")
        server = PinHTTPServer((CONNECT_IP, 0), RecordingHandler)
        if tls_context is not None:
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join(2)

        self.addCleanup(cleanup)
        return server

    def fetch(self, server, url, **kwargs):
        kwargs.setdefault("policy", loose_policy(server.server_address[1]))
        kwargs.setdefault("resolver", pinned_resolver)
        return pinned_request(url, **kwargs)

    def test_percent_encoded_and_unicode_paths_are_not_reencoded(self):
        server = self.start_server()
        port = server.server_address[1]
        cases = (
            ("/caf%C3%A9?x=%C3%A9", "/caf%C3%A9?x=%C3%A9"),
            ("/café?x=é", "/caf%C3%A9?x=%C3%A9"),
        )
        for path, expected in cases:
            with self.subTest(path=path):
                before = len(server.requests)
                response = self.fetch(server, "http://example.com:%d%s" % (port, path))
                self.assertEqual(response.status, 200)
                self.assertEqual(server.requests[before]["path"], expected)

    def test_dns_change_after_the_check_cannot_move_the_connection(self):
        server = self.start_server()
        calls = []

        def hostile(host):
            calls.append(host)
            return [CONNECT_IP] if len(calls) == 1 else ["203.0.113.9"]

        url = "http://example.com:%d/ok" % server.server_address[1]
        response = self.fetch(server, url, resolver=hostile)
        self.assertEqual(response.status, 200)
        self.assertEqual(calls, ["example.com"])
        self.assertEqual(header_value(server.requests[0], "Host"), "example.com:%d" % server.server_address[1])

    def test_one_internal_answer_poisons_a_multi_answer_result(self):
        def mixed(host):
            return ["1.1.1.1", "10.0.0.5"]

        with self.assertRaises(SsrfCageError) as caught:
            pinned_request("https://example.com/", resolver=mixed)
        self.assertEqual(caught.exception.code, "ip_blocked")

    def test_ipv6_mapped_nat64_scope_id_and_bad_brackets_are_rejected(self):
        urls = (
            "https://[::ffff:127.0.0.1]/",
            "https://[64:ff9b::7f00:1]/",
            "https://[fe80::1%25eth0]/",
            "https://[example.com]/",
        )
        for url in urls:
            with self.subTest(url=url):
                with self.assertRaises(SsrfCageError):
                    pinned_request(url, resolver=pinned_resolver)

    def test_userinfo_and_line_breaks_are_rejected(self):
        bad_urls = (
            "https://user:pass@example.com/",
            "https://exa\nmple.com/",
            "https://example.com/a\nb",
        )
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(SsrfCageError):
                    pinned_request(url, resolver=pinned_resolver)
        with self.assertRaises(SsrfCageError) as caught:
            pinned_request(
                "https://example.com/",
                headers={"X-Test": "good\r\nInjected: yes"},
                resolver=pinned_resolver,
            )
        self.assertEqual(caught.exception.code, "header_invalid")
        with self.assertRaises(SsrfCageError) as caught:
            pinned_request(
                "https://example.com/",
                resolver=pinned_resolver,
                extra_sensitive_headers="X-Token-Secret",
            )
        self.assertEqual(caught.exception.code, "header_invalid")

    def test_redirect_to_an_internal_literal_is_blocked(self):
        server = self.start_server()
        port = server.server_address[1]
        server.routes["/start"] = (302, {"Location": "http://127.0.0.1:%d/inside" % port}, b"")
        policy = loose_policy(port, blocked_hosts=frozenset({"127.0.0.1"}))
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/start" % port, policy=policy)
        self.assertEqual(caught.exception.code, "host_blocked")
        self.assertEqual(len(server.requests), 1)

    def test_redirect_to_a_name_that_resolves_inside_is_blocked(self):
        server = self.start_server()
        port = server.server_address[1]
        server.routes["/start"] = (302, {"Location": "http://inside.example.com:%d/" % port}, b"")

        if CONNECT_IP.startswith("192.168."):
            inside_ip, inside_cidr = "10.250.0.5", "10.250.0.0/16"
        else:
            inside_ip, inside_cidr = "192.168.250.5", "192.168.250.0/24"

        def resolver(host):
            return [inside_ip] if host == "inside.example.com" else [CONNECT_IP]

        policy = loose_policy(port, blocked_cidrs=(inside_cidr,))
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/start" % port, policy=policy, resolver=resolver)
        self.assertEqual(caught.exception.code, "cidr_blocked")
        self.assertEqual(len(server.requests), 1)

    def test_redirect_to_a_disallowed_port_is_blocked(self):
        server = self.start_server()
        port = server.server_address[1]
        server.routes["/start"] = (302, {"Location": "http://example.com:%d/other" % (port + 1,)}, b"")
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/start" % port)
        self.assertEqual(caught.exception.code, "port_not_allowed")
        self.assertEqual(len(server.requests), 1)

    def test_redirect_to_a_disallowed_scheme_is_blocked(self):
        server = self.start_server()
        port = server.server_address[1]
        server.routes["/start"] = (302, {"Location": "file:///etc/passwd"}, b"")
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/start" % port)
        self.assertEqual(caught.exception.code, "scheme_not_allowed")
        self.assertEqual(len(server.requests), 1)

    def test_redirect_userinfo_is_rejected(self):
        server = self.start_server()
        port = server.server_address[1]
        location = "http://user:secret@example.com:%d/" % port
        server.routes["/start"] = (302, {"Location": location}, b"")
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/start" % port)
        self.assertEqual(caught.exception.code, "userinfo_not_allowed")
        self.assertEqual(len(server.requests), 1)

    def test_redirect_credentials_do_not_cross_an_origin_boundary(self):
        first = self.start_server()
        second = self.start_server()
        first_port = first.server_address[1]
        second_port = second.server_address[1]
        first.routes["/start"] = (
            302,
            {"Location": "http://other.example.com:%d/final" % second_port},
            b"",
        )
        policy = loose_policy(first_port, second_port)
        headers = {
            "Authorization": "Bearer token",
            "Cookie": "session=secret",
            "Proxy-Authorization": "Basic secret",
            "X-Token-Secret": "secret",
            "X-Normal": "kept",
        }
        response = pinned_request(
            "http://example.com:%d/start" % first_port,
            headers=headers,
            policy=policy,
            resolver=pinned_resolver,
            extra_sensitive_headers=("X-Token-Secret",),
        )
        self.assertEqual(response.status, 200)
        final = second.requests[0]
        for name in ("Authorization", "Cookie", "Proxy-Authorization", "X-Token-Secret"):
            self.assertIsNone(header_value(final, name), name)
        self.assertEqual(header_value(final, "X-Normal"), "kept")

    def test_redirect_method_changes_match_browser_rules(self):
        server = self.start_server()
        port = server.server_address[1]
        for status in (301, 302, 303, 307, 308):
            server.routes["/start%d" % status] = (status, {"Location": "/final"}, b"")
        expectations = {301: "GET", 302: "GET", 303: "GET", 307: "POST", 308: "POST"}
        for status, expected in expectations.items():
            with self.subTest(status=status):
                before = len(server.requests)
                response = pinned_request(
                    "http://example.com:%d/start%d" % (port, status),
                    method="POST",
                    headers={"Content-Type": "text/plain"},
                    body=b"payload",
                    policy=loose_policy(port),
                    resolver=pinned_resolver,
                )
                self.assertEqual(response.status, 200)
                final = server.requests[-1]
                self.assertEqual(len(server.requests), before + 2)
                self.assertEqual(final["method"], expected)
                self.assertEqual(final["body"], b"" if expected == "GET" else b"payload")

    def test_gzip_is_decoded_and_a_gzip_bomb_is_capped(self):
        server = self.start_server()
        port = server.server_address[1]
        server.routes["/small"] = (
            200,
            {"Content-Encoding": "gzip"},
            gzip.compress(b"a small answer"),
        )
        server.routes["/bomb"] = (
            200,
            {"Content-Encoding": "gzip"},
            gzip.compress(b"A" * 200000),
        )
        small = self.fetch(server, "http://example.com:%d/small" % port)
        self.assertEqual(small.body, b"a small answer")
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/bomb" % port, max_bytes=1000)
        self.assertEqual(caught.exception.code, "response_too_large")

    def test_an_encoding_without_a_body_is_not_an_error(self):
        server = self.start_server()
        base = "http://example.com:%d" % server.server_address[1]
        encoded = {"Content-Encoding": "gzip"}
        server.routes["/head"] = (200, encoded, gzip.compress(b"not sent"))
        server.routes["/moved"] = (301, dict(encoded, Location="/empty"), b"")
        server.routes["/empty"] = (200, encoded, b"")
        self.assertEqual(self.fetch(server, base + "/head", method="HEAD").body, b"")
        response = self.fetch(server, base + "/moved")
        self.assertEqual((response.status, response.body), (200, b""))
        self.assertEqual(response.history, (base + "/moved",))

    def test_early_hints_are_not_the_answer(self):
        server = self.start_server()
        response = self.fetch(server, "http://example.com:%d/early" % server.server_address[1])
        self.assertEqual((response.status, response.body), (200, b"ok"))
        self.assertNotIn("link", [name.lower() for name, _ in response.headers])

    def test_a_body_that_ends_early_is_an_error(self):
        server = self.start_server()
        server.routes["/short"] = (200, {"Content-Length": "100"}, b"only this")
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/short" % server.server_address[1])
        self.assertEqual(caught.exception.code, "response_invalid")

    def test_an_endless_answer_stops_at_the_size_limit(self):
        server = self.start_server()
        port = server.server_address[1]
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/endless" % port, max_bytes=1024)
        self.assertEqual(caught.exception.code, "response_too_large")

    def test_a_slow_answer_uses_a_total_deadline(self):
        server = self.start_server()
        port = server.server_address[1]
        started = time.monotonic()
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/slow" % port, timeout=1.3)
        elapsed = time.monotonic() - started
        self.assertEqual(caught.exception.code, "request_timeout")
        self.assertLess(elapsed, 3.0)

    def test_redirect_loop_and_redirect_limit_are_rejected(self):
        server = self.start_server()
        port = server.server_address[1]
        server.routes["/loop"] = (302, {"Location": "/loop"}, b"")
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/loop" % port)
        self.assertEqual(caught.exception.code, "redirect_loop")
        with self.assertRaises(SsrfCageError) as caught:
            self.fetch(server, "http://example.com:%d/chain0" % port)
        self.assertEqual(caught.exception.code, "redirect_limit")

    def test_environment_proxy_variables_are_not_used(self):
        server = self.start_server()
        port = server.server_address[1]
        proxies = {
            "HTTP_PROXY": "http://127.0.0.1:1",
            "HTTPS_PROXY": "http://127.0.0.1:1",
            "ALL_PROXY": "http://127.0.0.1:1",
        }
        with mock.patch.dict(os.environ, proxies):
            response = self.fetch(server, "http://example.com:%d/ok" % port)
        self.assertEqual(response.status, 200)

    def test_another_host_gets_a_new_connection_and_the_right_host_header(self):
        server = self.start_server()
        port = server.server_address[1]
        server.routes["/start"] = (
            302,
            {"Location": "http://two.example.com:%d/final" % port},
            b"",
        )
        response = self.fetch(server, "http://one.example.com:%d/start" % port)
        self.assertEqual(response.status, 200)
        self.assertEqual(server.connections, 2)
        self.assertEqual(header_value(server.requests[-1], "Host"), "two.example.com:%d" % port)


@unittest.skipIf(shutil.which("openssl") is None, "openssl command is unavailable")
class PinnedTLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        root = Path(cls.temp.name)
        cls.ca_pem = root / "ca.pem"
        cls.server_key = root / "server.key"
        cls.valid_pem = root / "valid.pem"
        cls.ip_pem = root / "ip.pem"
        cls.wrong_pem = root / "wrong.pem"
        try:
            cls._make_certificates(root)
        except (OSError, subprocess.SubprocessError) as exc:
            raise unittest.SkipTest("openssl certificate generation failed: %s" % (exc,))

    @classmethod
    def _openssl(cls, *args):
        subprocess.run(
            ["openssl"] + list(args),
            cwd=cls.temp.name,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )

    @classmethod
    def _write_ext(cls, name, san):
        path = Path(cls.temp.name) / name
        path.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "authorityKeyIdentifier=keyid\n"  # Python 3.13 and newer ask for it
            "subjectAltName=%s\n" % san,
            encoding="ascii",
        )
        return path

    @classmethod
    def _make_certificates(cls, root):
        cls._openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key",
            "-out", "ca.pem", "-days", "2", "-sha256", "-subj", "/CN=Pinned Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        )
        cls._openssl(
            "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key",
            "-out", "valid.csr", "-sha256", "-subj", "/CN=example.com",
        )
        valid_ext = cls._write_ext("valid.ext", "DNS:example.com,DNS:*.example.com")
        cls._openssl(
            "x509", "-req", "-in", "valid.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "valid.pem", "-days", "2", "-sha256",
            "-extfile", str(valid_ext),
        )
        cls._openssl("req", "-new", "-key", "server.key", "-out", "ip.csr", "-sha256", "-subj", "/CN=127.0.0.1")
        ip_ext = cls._write_ext("ip.ext", "IP:%s" % CONNECT_IP)
        cls._openssl(
            "x509", "-req", "-in", "ip.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "ip.pem", "-days", "2", "-sha256",
            "-extfile", str(ip_ext),
        )
        cls._openssl(
            "req", "-x509", "-new", "-key", "server.key", "-out", "wrong.pem",
            "-days", "2", "-sha256", "-subj", "/CN=example.com",
            "-addext", "subjectAltName=DNS:example.com",
        )

    def start_server(self, tls_context=None):
        if not CONNECT_IP_USABLE:
            raise unittest.SkipTest("no usable non-loopback IPv4 test address is available")
        server = PinHTTPServer((CONNECT_IP, 0), RecordingHandler)
        if tls_context is not None:
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join(2)

        self.addCleanup(cleanup)
        return server

    def server_context(self, certificate, snis=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(certificate), str(self.server_key))
        if snis is not None:
            context.servername_callback = lambda sock, name, ctx: snis.append(name)
        return context

    def https_policy(self, port):
        return loose_policy(port)

    def test_valid_certificate_sni_host_header_and_pinned_connection(self):
        server = self.start_server(self.server_context(self.valid_pem))
        port = server.server_address[1]
        real_wrap = ssl.SSLContext.wrap_socket
        seen_names = []

        def recording_wrap(context, sock, **kwargs):
            seen_names.append(kwargs.get("server_hostname"))
            return real_wrap(context, sock, **kwargs)

        with mock.patch.object(ssl.SSLContext, "wrap_socket", recording_wrap):
            response = pinned_request(
                "https://example.com:%d/ok" % port,
                policy=self.https_policy(port),
                resolver=pinned_resolver,
                cafile=str(self.ca_pem),
            )
        self.assertEqual(response.status, 200)
        self.assertEqual([name for name in seen_names if name is not None], ["example.com"])
        self.assertEqual(header_value(server.requests[0], "Host"), "example.com:%d" % port)
        self.assertEqual(response.pinned_ip, CONNECT_IP)

    def test_https_to_http_redirect_is_refused_by_default(self):
        server = self.start_server(self.server_context(self.valid_pem))
        port = server.server_address[1]
        server.routes["/start"] = (302, {"Location": "http://example.com:%d/plain" % port}, b"")
        with self.assertRaises(SsrfCageError) as caught:
            pinned_request(
                "https://example.com:%d/start" % port,
                policy=self.https_policy(port),
                resolver=pinned_resolver,
                cafile=str(self.ca_pem),
            )
        self.assertEqual(caught.exception.code, "insecure_redirect")
        self.assertEqual(len(server.requests), 1)

    def test_a_handshake_sent_byte_by_byte_uses_the_total_deadline(self):
        if not CONNECT_IP_USABLE:
            raise unittest.SkipTest("no usable non-loopback IPv4 test address is available")
        listener = socket.create_server((CONNECT_IP, 0))
        self.addCleanup(listener.close)

        def drip():
            peer, _ = listener.accept()
            with peer:
                try:
                    # A handshake record of 16000 bytes that arrives one byte at a time.
                    peer.sendall(b"\x16\x03\x03\x3e\x80\x02\x00\x3e\x7c")
                    for _ in range(50):
                        time.sleep(0.2)
                        peer.sendall(b"\x03")
                except OSError:
                    pass

        thread = threading.Thread(target=drip, daemon=True)
        thread.start()
        port = listener.getsockname()[1]
        started = time.monotonic()
        with self.assertRaises(SsrfCageError) as caught:
            pinned_request(
                "https://example.com:%d/" % port,
                policy=self.https_policy(port),
                resolver=pinned_resolver,
                timeout=1.0,
            )
        self.assertEqual(caught.exception.code, "request_timeout")
        self.assertLess(time.monotonic() - started, 3.0)

    def test_wrong_certificate_is_rejected(self):
        server = self.start_server(self.server_context(self.wrong_pem))
        port = server.server_address[1]
        with self.assertRaises(SsrfCageError) as caught:
            pinned_request(
                "https://example.com:%d/" % port,
                policy=self.https_policy(port),
                resolver=pinned_resolver,
                cafile=str(self.ca_pem),
            )
        self.assertEqual(caught.exception.code, "tls_failed")

    def test_certificate_for_the_pinned_address_but_not_the_name_is_rejected(self):
        server = self.start_server(self.server_context(self.ip_pem))
        port = server.server_address[1]
        with self.assertRaises(SsrfCageError) as caught:
            pinned_request(
                "https://example.com:%d/" % port,
                policy=self.https_policy(port),
                resolver=pinned_resolver,
                cafile=str(self.ca_pem),
            )
        self.assertEqual(caught.exception.code, "tls_failed")


if __name__ == "__main__":
    unittest.main()
