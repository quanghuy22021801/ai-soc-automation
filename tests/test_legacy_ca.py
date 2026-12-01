"""Reproduce Python >=3.13 strict X509 rejection for a lab CA lacking keyUsage.

All TLS traffic is between a temporary local server and this test process.
A self-signed temporary certificate is generated, never a production cert.
"""
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from http.server import ThreadingHTTPServer
import threading

import requests
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
from collector import Indexer
from test_tls import RequestHandler


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI missing")
class LegacyCaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        cls.cert, cls.key = tmp / "legacy-ca.pem", tmp / "legacy-ca-key.pem"
        cls.server_cert, cls.server_key = tmp / "indexer.pem", tmp / "indexer-key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-sha256", "-days", "1", "-keyout", str(cls.key),
                        "-out", str(cls.cert), "-subj", "/CN=LabLegacyCA",
                        "-addext", "basicConstraints=critical,CA:TRUE"],
                       check=True, capture_output=True)
        # Root CA intentionally has CA:TRUE but not keyUsage=keyCertSign.
        data = subprocess.run(["openssl", "x509", "-in", str(cls.cert), "-noout", "-text"],
                              check=True, capture_output=True, text=True).stdout
        assert "X509v3 Key Usage" not in data, "Fixture unexpectedly compliant"
        csr = tmp / "indexer.csr"
        subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(cls.server_key), "-out", str(csr),
                        "-subj", "/CN=indexer.internal"], check=True, capture_output=True)
        ext = tmp / "leaf.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\n"
                       "keyUsage=critical,digitalSignature,keyEncipherment\n"
                       "extendedKeyUsage=serverAuth\n"
                       "subjectAltName=DNS:indexer.internal\n")
        subprocess.run(["openssl", "x509", "-req", "-in", str(csr),
                        "-CA", str(cls.cert), "-CAkey", str(cls.key),
                        "-CAcreateserial", "-out", str(cls.server_cert),
                        "-days", "1", "-sha256", "-extfile", str(ext)],
                       check=True, capture_output=True)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), RequestHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cls.server_cert), str(cls.server_key))
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"https://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)
        cls.tmp.cleanup()

    def test_strict_default_rejects_legacy_ca(self):
        if sys.version_info < (3, 13):
            self.skipTest("Python default strict X509 applies in 3.13+")
        c = Indexer(self.url, self.cert, "reader", "secret", "indexer.internal")
        try:
            with self.assertRaises(requests.exceptions.SSLError):
                c.api("POST", "/test", data={})
        finally:
            c.session.close()

    def test_compat_mode_accepts_known_ca_with_hostname_verification(self):
        c = Indexer(self.url, self.cert, "reader", "secret", "indexer.internal",
                    legacy_ca_compat=True)
        try:
            adapter = c.session.get_adapter(c.url)
            self.assertTrue(adapter.verified_context.check_hostname)
            self.assertEqual(adapter.verified_context.verify_mode, ssl.CERT_REQUIRED)
            self.assertFalse(adapter.verified_context.verify_flags & ssl.VERIFY_X509_STRICT)
            self.assertEqual(c.api("POST", "/test", data={}), {"hello": "ok"})
        finally:
            c.session.close()

    def test_compat_mode_still_rejects_wrong_dns_name(self):
        c = Indexer(self.url, self.cert, "reader", "secret", "wrong.internal",
                    legacy_ca_compat=True)
        try:
            with self.assertRaises(requests.exceptions.SSLError):
                c.api("POST", "/test", data={})
        finally:
            c.session.close()

    def test_compat_mode_still_rejects_untrusted_ca(self):
        unrelated = Path(self.tmp.name) / "untrusted.pem"
        other_key = Path(self.tmp.name) / "untrusted-key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-sha256", "-days", "1", "-keyout", str(other_key),
                        "-out", str(unrelated), "-subj", "/CN=unrelated.local"],
                       check=True, capture_output=True)
        c = Indexer(self.url, unrelated, "reader", "secret", "indexer.internal",
                    legacy_ca_compat=True)
        try:
            with self.assertRaises(requests.exceptions.SSLError):
                c.api("POST", "/test", data={})
        finally:
            c.session.close()

if __name__ == "__main__":
    unittest.main()
