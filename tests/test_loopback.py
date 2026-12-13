"""Exercise real curl against local servers without external DNS."""

import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from whoserves.attribution import load_registry
from whoserves.cli import curl_capabilities, evaluate, investigate
from whoserves.http import measure_http
from whoserves.process import investigation_budget
from whoserves.report import render


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            # curl can close a rejected TLS connection abruptly
            pass

    def do_GET(self):
        if self.path == "/partial":
            self.send_response(200)
            self.send_header("Content-Length", "16")
            self.send_header("X-Cache", "HIT")
            self.end_headers()
            self.wfile.write(b"test")
            self.wfile.flush()
            # Deliberately leave the response unfinished past curl's timeout.
            threading.Event().wait(2)
            self.close_connection = True
            return
        if self.path == "/loop":
            location = "/loop"
        elif self.path == "/cross":
            location = "http://localhost:1/"
        elif self.path == "/limit":
            location = "/limit/1"
        elif self.path.startswith("/limit/"):
            location = "/limit/" + str(int(self.path.rsplit("/", 1)[1]) + 1)
        else:
            location = None

        self.send_response(302 if location else 200)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()


@contextmanager
def server(context=None):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    try:
        if context:
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield f"{'https' if context else 'http'}://127.0.0.1:{httpd.server_port}"
        finally:
            httpd.shutdown()
            thread.join()
    finally:
        httpd.server_close()


class TestLoopback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.engine = curl_capabilities("curl")
        except (OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
            raise unittest.SkipTest(f"compatible curl unavailable: {exc}")
        cls.registry = load_registry()

    def check_redirect(self, path, expected_state, expected_hops):
        args = SimpleNamespace(
            resolver=None, family=4, protocols=["h1"], no_asn=True,
            connect_timeout=2, max_time=3, deadline=10,
            follow_redirects=True, allow_cross_origin=False,
            require_protocol=[], require_h3=False, require_status=[],
            expected_provider=None,
        )
        with server() as url, investigation_budget(args.deadline):
            report = investigate(args, "127.0.0.1", url + path, self.engine, self.registry)
        redirect = report["redirects"]["h1"]
        self.assertEqual(redirect["state"], expected_state)
        self.assertEqual(len(redirect["hops"]), expected_hops)
        self.assertEqual(evaluate(report, args, None)["exit_code"], 10)

    def test_redirect_loop(self):
        self.check_redirect("/loop", "loop", 0)

    def test_cross_origin_blocked(self):
        self.check_redirect("/cross", "blocked", 0)

    def test_redirect_limit(self):
        self.check_redirect("/limit", "limit", 5)

    def test_partial_transfer_diagnostics(self):
        args = SimpleNamespace(
            resolver=None, family=4, protocols=["h1"], no_asn=True,
            connect_timeout=1, max_time=1, deadline=5,
            follow_redirects=False, allow_cross_origin=False,
            require_protocol=[], require_h3=False, require_status=[],
            expected_provider=None,
        )
        with server() as url, investigation_budget(args.deadline):
            report = investigate(args, "127.0.0.1", url + "/partial", self.engine, self.registry)
        report["qualification"] = evaluate(report, args, None)
        result = report["http"]["h1"]
        self.assertEqual(result["curl_exit_code"], 28)
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["metrics"]["size_download"], 4)
        self.assertEqual(report["attribution"]["state"], "NOT_OBSERVED")
        self.assertEqual(report["qualification"]["exit_code"], 20)
        for verbose in (False, True):
            text = render(report, verbose=verbose)
            for value in ("Partial HTTP evidence: status 200", "TTFB:",
                          "Body bytes received: 4", "content-length: 16",
                          "x-cache: HIT", "not attribution evidence", "curl exit:  28"):
                self.assertIn(value, text)

    def test_short_deadline_retains_curl_writeout(self):
        # Curl's own reduced timeout should fire before the process guard.
        # The server returns partial data immediately, then stalls for 2 s.
        with server() as url, investigation_budget(1.5):
            result = measure_http(self.engine["path"], url + "/partial", "h1",
                                  connect_timeout=2, max_time=5)
        self.assertEqual(result["outcome"], "error")
        self.assertEqual(result["curl_exit_code"], 28)
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["metrics"]["size_download"], "4")
        self.assertTrue(result["budget_limited"])
        self.assertGreater(result["effective_max_time_seconds"], 0)
        self.assertLess(result["effective_max_time_seconds"], 1.5)

    def test_ipv6_loopback(self):
        class IPv6Server(ThreadingHTTPServer):
            address_family = socket.AF_INET6

        try:
            httpd = IPv6Server(("::1", 0), Handler)
        except OSError as exc:
            self.skipTest(f"IPv6 loopback unavailable: {exc}")
        thread = threading.Thread(target=httpd.serve_forever,
                                  kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            result = measure_http(self.engine["path"],
                                  f"http://[::1]:{httpd.server_port}/", "h1", family=6)
            self.assertEqual(result["outcome"], "response")
            self.assertEqual(result["metrics"]["remote_ip"], "::1")
        finally:
            httpd.shutdown()
            thread.join()
            httpd.server_close()

    @unittest.skipUnless(shutil.which("openssl"), "openssl unavailable")
    def test_untrusted_certificate(self):
        with tempfile.TemporaryDirectory() as temp:
            cert, key = Path(temp) / "cert.pem", Path(temp) / "key.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", str(key), "-out", str(cert),
            ], check=True, capture_output=True, timeout=10)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            with server(context) as url:
                result = measure_http(self.engine["path"], url, "h1")
            self.assertEqual(result["outcome"], "error")
            self.assertEqual(result["curl_exit_code"], 60)
            # curl versions differ in whether they retain the peer on TLS failure.
            self.assertIn(result["metrics"]["remote_ip"], ("", "127.0.0.1"))
            self.assertFalse(result["response_received"])
