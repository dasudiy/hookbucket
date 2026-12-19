#!/usr/bin/env python3
"""Tests for async signed webhook forwarding. Never prints secrets."""
from __future__ import annotations

import hashlib
import hmac
import importlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="hb-fwd-test-"))
DATA = TMP / "data"
DATA.mkdir()
CFG = TMP / "forward.json"
SECRET_FILE = TMP / "test.secret"
SECRET_FILE.write_bytes(b"hbsec_unit_test_secret_do_not_use")
SECRET_FILE.chmod(0o600)
os.environ["WH_DATA"] = str(DATA)
os.environ["WH_VIEW_PASS"] = "test-pass"
os.environ["FORWARD_CONFIG_PATH"] = str(CFG)
os.environ["WH_PORT"] = "0"

if "hookbucket" in sys.modules:
    hb = importlib.reload(sys.modules["hookbucket"])
else:
    sys.path.insert(0, str(ROOT))
    import hookbucket as hb  # noqa: E402


class Received:
    def __init__(self) -> None:
        self.event = threading.Event()
        self.method = ""
        self.headers: dict[str, str] = {}
        self.body = b""
        self.path = ""
        self.delay = 1.2
        self.status = 200


def start_receiver(rec: Received) -> tuple[ThreadingHTTPServer, int]:
    class H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            rec.method = "POST"
            rec.path = self.path
            rec.headers = {k: v for k, v in self.headers.items()}
            rec.body = self.rfile.read(n)
            if rec.delay:
                time.sleep(rec.delay)
            body = b"ok"
            self.send_response(rec.status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            rec.event.set()

        def log_message(self, fmt: str, *args) -> None:
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


def verify_stripe_header(secret: str, raw_body: bytes, header: str) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
    if "t" not in parts or "v1" not in parts:
        return False
    if not parts["t"].isdigit():
        return False
    t = int(parts["t"])
    expected = hmac.new(secret.encode("utf-8"), f"{t}.".encode("utf-8") + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(parts["v1"], expected)


class ForwardTests(unittest.TestCase):
    def test_normalize_query(self):
        self.assertEqual(hb.normalize_query({"code": ["abc"], "x": ["1", "2"]}), {"code": "abc", "x": ["1", "2"]})

    def test_sign_format(self):
        raw = b'{"event":"hook.received"}'
        ts = 1700000000
        sig = hb.sign_stripe_v1("s3cret", raw, ts)
        self.assertTrue(sig.startswith("t=1700000000,v1="))
        self.assertTrue(verify_stripe_header("s3cret", raw, sig))
        self.assertFalse(verify_stripe_header("wrong", raw, sig))

    def test_payload_and_delivery_async_and_signature(self):
        rec = Received()
        httpd, port = start_receiver(rec)
        try:
            CFG.write_text(json.dumps({
                "buckets": {
                    "hb-fwd-test": {
                        "targets": [{
                            "url": f"http://127.0.0.1:{port}/recv",
                            "enabled": True,
                            "secret_file": str(SECRET_FILE),
                            "signature_header": "X-HookBucket-Signature",
                            "signing_mode": "stripe_v1",
                            "timeout_seconds": 8,
                        }]
                    }
                }
            }))
            hb.reload_forward_config(force=True)
            record = {
                "id": "abc123def456",
                "slug": "hb-fwd-test",
                "method": "GET",
                "path": "/hook/hb-fwd-test",
                "query_string": "code=test-code-not-real&session=s1&state=st1",
                "query": {"code": ["test-code-not-real"], "session": ["s1"], "state": ["st1"]},
                "body": "",
                "received_at": "2026-12-03T14:40:00.000000Z",
            }
            t0 = time.monotonic()
            hb.schedule_async_forwards(record)
            schedule_elapsed = time.monotonic() - t0
            self.assertLess(schedule_elapsed, 0.2, "schedule must not block on delivery")
            self.assertTrue(rec.event.wait(5), "receiver did not get POST")
            self.assertEqual(rec.method, "POST")
            self.assertTrue(rec.headers.get("Content-Type", "").startswith("application/json"))
            payload = json.loads(rec.body.decode("utf-8"))
            self.assertEqual(payload["event"], "hook.received")
            self.assertEqual(payload["id"], "abc123def456")
            self.assertEqual(payload["bucket"], "hb-fwd-test")
            self.assertEqual(payload["method"], "GET")
            self.assertEqual(payload["path"], "/hook/hb-fwd-test")
            self.assertEqual(payload["raw_query"], "code=test-code-not-real&session=s1&state=st1")
            self.assertEqual(payload["query"]["code"], "test-code-not-real")
            self.assertEqual(payload["query"]["session"], "s1")
            self.assertEqual(payload["body"], "")
            self.assertEqual(payload["received_at"], "2026-12-03T14:40:00.000000Z")
            header = rec.headers.get("X-HookBucket-Signature") or rec.headers.get("x-hookbucket-signature")
            self.assertTrue(header, "missing signature header")
            secret = hb._strip_secret_bytes(SECRET_FILE.read_bytes())
            self.assertTrue(verify_stripe_header(secret, rec.body, header))
            self.assertFalse(rec.body.endswith(b"\n"))
            self.assertEqual(rec.body, json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        finally:
            httpd.shutdown()

    def test_redact_code(self):
        s = hb.redact_url_or_path("/hook/oauth-demo?code=SECRET&state=ok")
        self.assertIn("state=ok", s)
        self.assertNotIn("SECRET", s)
        self.assertIn("code=", s)
        self.assertIn("***", s.replace("%2A", "*"))


if __name__ == "__main__":
    unittest.main(verbosity=2)