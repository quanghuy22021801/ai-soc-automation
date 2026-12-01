"""Offline TLS test: certificates are generated in a temporary directory.

Requires openssl command. Skipped on Windows when OpenSSL CLI is absent.
No real Wazuh credentials or certificates are used.
"""
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
from collector import Indexer


class RequestHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        raw = json.dumps({"hello": "ok"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def log_message(self, *_args):
        pass
    def handle(self):
        # A deliberately rejected TLS hostname can reset the connection.
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
            pass


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI not installed")
class TLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        path = Path(cls.tmp.name)
        cls.cert, cls.key = path / "cert.pem", path / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-sha256", "-days", "1", "-keyout", str(cls.key),
                        "-out", str(cls.cert), "-subj", "/CN=indexer.internal",
                        "-addext", "subjectAltName=DNS:indexer.internal"],
                       check=True, capture_output=True)
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), RequestHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cls.cert), str(cls.key))
        cls.srv.socket = ctx.wrap_socket(cls.srv.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"https://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.thread.join(timeout=3)
        cls.tmp.cleanup()

    def test_verified_dns_over_loopback(self):
        client = Indexer(self.url, self.cert, "reader", "password", "indexer.internal")
        try:
            self.assertEqual(client.api("POST", "/test", data={"ping": True}), {"hello": "ok"})
        finally:
            client.session.close()

    def test_wrong_san_is_rejected(self):
        client = Indexer(self.url, self.cert, "reader", "password", "wrong.internal")
        try:
            with self.assertRaises(requests.exceptions.SSLError):
                client.api("POST", "/test", data={})
        finally:
            client.session.close()


if __name__ == "__main__":
    unittest.main()
