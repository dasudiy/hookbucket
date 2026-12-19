#!/usr/bin/env python3
"""hookbucket — bucket-based webhook catcher (/hook/{slug} + /admin)."""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import random
import re
import signal
import socket
import string
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen

HOST = os.environ.get("WH_HOST", "0.0.0.0")
PORT = int(os.environ.get("WH_PORT", "28741"))
_DATA_DEFAULT = Path(__file__).resolve().parent / "data"
DATA_DIR = Path(os.environ.get("WH_DATA", str(_DATA_DEFAULT)))
MAX_KEEP = int(os.environ.get("WH_MAX_KEEP", "500"))
RETENTION_DAYS = int(os.environ.get("WH_RETENTION_DAYS", "7"))
CLEAN_INTERVAL_SEC = int(os.environ.get("WH_CLEAN_INTERVAL_SEC", "3600"))
VIEW_USER = os.environ.get("WH_VIEW_USER", "admin")
VIEW_PASS = os.environ.get("WH_VIEW_PASS", "")
BAN_THRESHOLD = int(os.environ.get("WH_BAN_THRESHOLD", "5"))
BAN_MINUTES = int(os.environ.get("WH_BAN_MINUTES", "15"))
FORWARD_TIMEOUT = int(os.environ.get("WH_FORWARD_TIMEOUT", "30"))
FORWARD_CONFIG_PATH = Path(
    os.environ.get("FORWARD_CONFIG_PATH")
    or os.environ.get("WH_FORWARD_CONFIG")
    or str(Path(__file__).resolve().parent / "forward.json")
)

BUCKETS_FILE = DATA_DIR / "buckets.json"
BANS_FILE = DATA_DIR / "bans.json"
AUDIT_FILE = DATA_DIR / "audit.log"
CALLBACKS_DIR = DATA_DIR  # keep flat *.json callbacks; skip meta files

META_NAMES = {"buckets.json", "bans.json", "audit.log"}

_lock = threading.Lock()
_stop = threading.Event()
# ip -> list of failure timestamps (epoch)
_failures: dict[str, list[float]] = {}
# ip -> ban_until epoch
_bans: dict[str, float] = {}
# slug -> list of normalized in-memory forward targets (secrets resolved, never logged)
_forward_targets: dict[str, list[dict[str, Any]]] = {}
_forward_cfg_mtime: float | None = None
_forward_cfg_lock = threading.Lock()
_forward_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="hb-fwd")

SENSITIVE_QUERY_KEYS = {
    "code", "access_token", "id_token", "refresh_token", "password",
    "secret", "token", "authorization", "client_secret",
}

SLUG_RE = re.compile(r"^[a-zA-Z0-9_-]{2,64}$")
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_str() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def html_escape(s: str) -> str:
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def load_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path: Path, obj: Any) -> None:
    ensure_dirs()
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    tmp.replace(path)


def load_buckets() -> list[dict]:
    data = load_json(BUCKETS_FILE, {"buckets": []})
    if isinstance(data, list):
        return data
    return list(data.get("buckets") or [])


def save_buckets(buckets: list[dict]) -> None:
    save_json(BUCKETS_FILE, {"buckets": buckets})


def find_bucket(slug: str | None = None, bid: str | None = None) -> dict | None:
    for b in load_buckets():
        if slug is not None and b.get("slug") == slug:
            return b
        if bid is not None and b.get("id") == bid:
            return b
    return None


def gen_slug() -> str:
    alphabet = string.ascii_lowercase + string.digits
    existing = {b.get("slug") for b in load_buckets()}
    for _ in range(50):
        s = "".join(random.choice(alphabet) for _ in range(8))
        if s not in existing:
            return s
    return uuid.uuid4().hex[:12]


def audit(msg: str) -> None:
    ensure_dirs()
    line = f"{utc_now_str()} {msg}\n"
    with AUDIT_FILE.open("a", encoding="utf-8") as f:
        f.write(line)


def load_bans() -> None:
    global _bans
    raw = load_json(BANS_FILE, {})
    now = time.time()
    _bans = {ip: float(until) for ip, until in (raw or {}).items() if float(until) > now}


def persist_bans() -> None:
    now = time.time()
    save_json(BANS_FILE, {ip: until for ip, until in _bans.items() if until > now})


def is_banned(ip: str) -> bool:
    until = _bans.get(ip)
    if not until:
        return False
    if until <= time.time():
        _bans.pop(ip, None)
        persist_bans()
        return False
    return True


def record_auth_failure(ip: str) -> None:
    now = time.time()
    window = BAN_MINUTES * 60
    arr = [t for t in _failures.get(ip, []) if now - t < window]
    arr.append(now)
    _failures[ip] = arr
    audit(f"AUTH_FAIL ip={ip} count={len(arr)}/{BAN_THRESHOLD}")
    if len(arr) >= BAN_THRESHOLD:
        _bans[ip] = now + window
        persist_bans()
        _failures[ip] = []
        audit(f"BAN ip={ip} minutes={BAN_MINUTES}")


def clear_auth_failures(ip: str) -> None:
    _failures.pop(ip, None)


def parse_received_at(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def list_callback_ids() -> list[str]:
    files = sorted(
        (p for p in DATA_DIR.glob("*.json") if p.name not in META_NAMES),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return [p.stem for p in files]


def load_cb(cid: str) -> dict | None:
    path = DATA_DIR / f"{cid}.json"
    if not path.is_file() or path.name in META_NAMES:
        return None
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def cleanup_old() -> int:
    if RETENTION_DAYS <= 0:
        return 0
    cutoff = utc_now() - timedelta(days=RETENTION_DAYS)
    deleted = 0
    for path in list(DATA_DIR.glob("*.json")):
        if path.name in META_NAMES:
            continue
        remove = False
        try:
            with path.open("r", encoding="utf-8") as f:
                rec = json.load(f)
            ts = parse_received_at(rec.get("received_at"))
            if ts is not None and ts < cutoff:
                remove = True
            elif ts is None:
                mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
                if mtime < cutoff:
                    remove = True
        except Exception:
            try:
                mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
                if mtime < cutoff:
                    remove = True
            except OSError:
                continue
        if remove:
            try:
                path.unlink(missing_ok=True)
                deleted += 1
            except OSError:
                pass
    return deleted


def rotate_max_keep() -> None:
    ids = list_callback_ids()
    for old in ids[MAX_KEEP:]:
        try:
            (DATA_DIR / f"{old}.json").unlink(missing_ok=True)
        except OSError:
            pass


def save_cb(record: dict) -> None:
    ensure_dirs()
    path = DATA_DIR / f"{record['id']}.json"
    with path.open("w", encoding="utf-8") as f:
        json.dump(record, f, ensure_ascii=False, indent=2)
    cleanup_old()
    rotate_max_keep()


def collect_items(slug: str | None = None, limit: int = 200) -> list[dict]:
    cleanup_old()
    items = []
    prefix = f"/hook/{slug}" if slug else None
    for cid in list_callback_ids():
        rec = load_cb(cid)
        if not rec:
            continue
        path = rec.get("path") or ""
        if prefix is not None:
            if not (path == prefix or path.startswith(prefix + "/")):
                # also match stored slug field
                if rec.get("slug") != slug:
                    continue
        items.append(rec)
        if len(items) >= limit:
            break
    return items


def forward_request(method: str, forward_url: str, headers: dict, body: bytes) -> tuple[int, dict[str, str], bytes]:
    out_headers = {}
    for k, v in headers.items():
        if k.lower() in HOP_BY_HOP:
            continue
        out_headers[k] = v
    req = Request(forward_url, data=body if method not in ("GET", "HEAD") else None, headers=out_headers, method=method)
    try:
        with urlopen(req, timeout=FORWARD_TIMEOUT) as resp:
            resp_body = resp.read()
            resp_headers = {k: v for k, v in resp.headers.items()}
            return resp.status, resp_headers, resp_body
    except HTTPError as e:
        resp_body = e.read() if hasattr(e, "read") else b""
        resp_headers = {k: v for k, v in (e.headers.items() if e.headers else [])}
        return e.code, resp_headers, resp_body
    except URLError as e:
        msg = str(e.reason if hasattr(e, "reason") else e).encode()
        return 502, {"Content-Type": "text/plain; charset=utf-8"}, b"forward failed: " + msg
    except Exception as e:  # noqa: BLE001
        return 502, {"Content-Type": "text/plain; charset=utf-8"}, f"forward failed: {e}".encode()


def _strip_secret_bytes(data: bytes) -> str:
    if data.endswith(b"\r\n"):
        data = data[:-2]
    elif data.endswith(b"\n") or data.endswith(b"\r"):
        data = data[:-1]
    return data.decode("utf-8")


def _read_secret_file(path: Path) -> str:
    return _strip_secret_bytes(path.read_bytes())


def normalize_query(qs: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(qs, dict):
        return out
    for key, value in qs.items():
        if isinstance(value, list):
            out[str(key)] = value[0] if len(value) == 1 else value
        else:
            out[str(key)] = value
    return out


def redact_query_string(query: str) -> str:
    if not query:
        return query
    qs = parse_qs(query, keep_blank_values=True)
    redacted: dict[str, list[str]] = {}
    for key, values in qs.items():
        if key.lower() in SENSITIVE_QUERY_KEYS:
            redacted[key] = ["***"] * len(values)
        else:
            redacted[key] = values
    return urlencode(redacted, doseq=True)


def redact_url_or_path(value: str) -> str:
    if not value or "?" not in value:
        return value
    parsed = urlparse(value)
    if not parsed.query:
        return value
    return urlunparse((
        parsed.scheme, parsed.netloc, parsed.path, parsed.params,
        redact_query_string(parsed.query), parsed.fragment,
    ))


_SENSITIVE_QS_RE = re.compile(
    r"(?i)(^|[?&])("
    + "|".join(re.escape(k) for k in sorted(SENSITIVE_QUERY_KEYS))
    + r')=([^&\s"]*)'
)


def redact_query_in_text(value: str) -> str:
    if not value:
        return value
    return _SENSITIVE_QS_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=***", value)


def target_host_label(url: str) -> str:
    parsed = urlparse(url)
    host = parsed.hostname or "unknown"
    if parsed.port:
        return f"{host}:{parsed.port}"
    return host


def _load_forward_config_unlocked() -> dict[str, list[dict[str, Any]]]:
    path = FORWARD_CONFIG_PATH
    if not path.is_file():
        return {}
    with path.open("r", encoding="utf-8") as f:
        raw = json.load(f)
    buckets = raw.get("buckets") if isinstance(raw, dict) else raw
    if not isinstance(buckets, dict):
        sys.stderr.write("forward-config: top-level buckets must be an object\n")
        return {}
    loaded: dict[str, list[dict[str, Any]]] = {}
    enabled_count = 0
    skipped = 0
    for slug, spec in buckets.items():
        if isinstance(spec, list):
            items = spec
        elif isinstance(spec, dict):
            if "url" in spec:
                items = [spec]
            else:
                items = spec.get("targets") or []
        else:
            sys.stderr.write(f"forward-config: skip bucket={slug} (invalid entry)\n")
            skipped += 1
            continue
        targets: list[dict[str, Any]] = []
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                sys.stderr.write(f"forward-config: skip bucket={slug} idx={idx} (not an object)\n")
                skipped += 1
                continue
            enabled = item.get("enabled", True)
            if enabled is False:
                continue
            url = (item.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                sys.stderr.write(f"forward-config: skip bucket={slug} idx={idx} (url must be http(s))\n")
                skipped += 1
                continue
            secret = ""
            secret_file = (item.get("secret_file") or "").strip()
            try:
                if secret_file:
                    secret = _read_secret_file(Path(secret_file))
                elif item.get("secret"):
                    secret = str(item.get("secret"))
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(
                    f"forward-config: skip bucket={slug} idx={idx} "
                    f"(failed reading secret_file: {type(exc).__name__})\n"
                )
                skipped += 1
                continue
            if not secret:
                sys.stderr.write(f"forward-config: skip bucket={slug} idx={idx} (missing secret)\n")
                skipped += 1
                continue
            methods = item.get("methods")
            method_set = None
            if methods:
                method_set = {str(m).upper() for m in methods}
            signing_mode = (item.get("signing_mode") or "stripe_v1").strip()
            if signing_mode != "stripe_v1":
                sys.stderr.write(
                    f"forward-config: skip bucket={slug} idx={idx} "
                    f"(unsupported signing_mode)\n"
                )
                skipped += 1
                continue
            targets.append({
                "url": url,
                "secret": secret,
                "signature_header": (item.get("signature_header") or "X-HookBucket-Signature").strip()
                or "X-HookBucket-Signature",
                "signing_mode": signing_mode,
                "timeout_seconds": float(item.get("timeout_seconds") or 8),
                "connect_timeout_seconds": float(item.get("connect_timeout_seconds") or 3),
                "retry_delay_seconds": float(item.get("retry_delay_seconds") or 0.5),
                "methods": method_set,
            })
            enabled_count += 1
        if targets:
            loaded[str(slug)] = targets
    sys.stderr.write(
        f"forward-config: loaded path={path} buckets={len(loaded)} "
        f"targets={enabled_count} skipped={skipped}\n"
    )
    return loaded


def reload_forward_config(force: bool = False) -> None:
    global _forward_targets, _forward_cfg_mtime
    path = FORWARD_CONFIG_PATH
    try:
        mtime = path.stat().st_mtime if path.is_file() else None
    except OSError as exc:
        sys.stderr.write(f"forward-config: stat failed: {type(exc).__name__}\n")
        mtime = None
    with _forward_cfg_lock:
        if not force and mtime == _forward_cfg_mtime:
            return
        try:
            _forward_targets = _load_forward_config_unlocked()
            _forward_cfg_mtime = mtime
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"forward-config: load failed: {type(exc).__name__}: {exc}\n")
            if force:
                _forward_targets = {}
                _forward_cfg_mtime = mtime


def get_forward_targets(slug: str) -> list[dict[str, Any]]:
    reload_forward_config(force=False)
    with _forward_cfg_lock:
        return list(_forward_targets.get(slug) or [])


def async_forward_summary(slug: str) -> str:
    targets = get_forward_targets(slug)
    if not targets:
        return ""
    hosts = ", ".join(target_host_label(t["url"]) for t in targets)
    n = len(targets)
    return f"{n} enabled target{'s' if n != 1 else ''} ({hosts})"


def sign_stripe_v1(secret: str, raw_body: bytes, ts: int) -> str:
    mac = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode("utf-8") + raw_body,
        hashlib.sha256,
    ).hexdigest()
    return f"t={ts},v1={mac}"


def build_forward_payload(record: dict[str, Any]) -> bytes:
    payload = {
        "event": "hook.received",
        "id": record["id"],
        "bucket": record.get("slug") or "",
        "method": record.get("method") or "",
        "path": record.get("path") or "",
        "raw_query": record.get("query_string") or "",
        "query": normalize_query(record.get("query") or {}),
        "body": record.get("body") or "",
        "received_at": record.get("received_at") or utc_now_str(),
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _http_post_bytes(
    url: str,
    raw_body: bytes,
    headers: dict[str, str],
    connect_timeout: float,
    total_timeout: float,
) -> int:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("url scheme must be http(s)")
    host = parsed.hostname
    if not host:
        raise ValueError("url host required")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    deadline = time.monotonic() + total_timeout
    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=connect_timeout
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=connect_timeout)
    try:
        conn.connect()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("forward total timeout")
        if conn.sock is not None:
            conn.sock.settimeout(remaining)
        conn.timeout = remaining
        hdrs = dict(headers)
        hdrs.setdefault("Content-Length", str(len(raw_body)))
        conn.request("POST", path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        status = resp.status
        resp.read()
        return int(status)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _is_retryable(status: int | None, exc: Exception | None) -> bool:
    if exc is not None:
        return isinstance(
            exc,
            (
                TimeoutError,
                socket.timeout,
                socket.gaierror,
                ConnectionError,
                OSError,
                http.client.HTTPException,
            ),
        )
    return status is not None and status >= 500


def update_cb_async_result(cid: str, result: dict[str, Any]) -> None:
    with _lock:
        rec = load_cb(cid)
        if not rec:
            return
        arr = list(rec.get("async_forwards") or [])
        arr.append(result)
        rec["async_forwards"] = arr
        path = DATA_DIR / f"{rec['id']}.json"
        tmp = path.with_suffix(path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(rec, f, ensure_ascii=False, indent=2)
        tmp.replace(path)


def deliver_async_target(record: dict[str, Any], target: dict[str, Any], raw_body: bytes) -> None:
    cid = record.get("id") or ""
    slug = record.get("slug") or ""
    label = target_host_label(target["url"])
    timeout = float(target.get("timeout_seconds") or 8)
    connect_timeout = min(float(target.get("connect_timeout_seconds") or 3), timeout)
    retry_delay = float(target.get("retry_delay_seconds") or 0.5)
    headers_base = {"Content-Type": "application/json"}
    last_status: int | None = None
    last_error = ""
    attempts = 0
    t0 = time.monotonic()
    for attempt in (1, 2):
        attempts = attempt
        ts = int(time.time())
        headers = dict(headers_base)
        headers[target["signature_header"]] = sign_stripe_v1(target["secret"], raw_body, ts)
        try:
            last_status = _http_post_bytes(
                target["url"], raw_body, headers, connect_timeout, timeout
            )
            last_error = ""
            if last_status < 500:
                break
            if attempt == 1 and _is_retryable(last_status, None):
                sys.stderr.write(
                    f"async-forward: bucket={slug} id={cid} target={label} "
                    f"status={last_status} attempt={attempt} retrying\n"
                )
                time.sleep(retry_delay)
                continue
            break
        except Exception as exc:  # noqa: BLE001
            last_status = None
            last_error = type(exc).__name__
            if attempt == 1 and _is_retryable(None, exc):
                sys.stderr.write(
                    f"async-forward: bucket={slug} id={cid} target={label} "
                    f"error={last_error} attempt={attempt} retrying\n"
                )
                time.sleep(retry_delay)
                continue
            break
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if last_error:
        sys.stderr.write(
            f"async-forward: bucket={slug} id={cid} target={label} "
            f"error={last_error} attempt={attempts} elapsed_ms={elapsed_ms}\n"
        )
    else:
        sys.stderr.write(
            f"async-forward: bucket={slug} id={cid} target={label} "
            f"status={last_status} attempt={attempts} elapsed_ms={elapsed_ms}\n"
        )
    update_cb_async_result(cid, {
        "target": label,
        "status": last_status,
        "error": last_error or None,
        "attempts": attempts,
        "elapsed_ms": elapsed_ms,
    })


def schedule_async_forwards(record: dict[str, Any]) -> None:
    slug = record.get("slug") or ""
    method = (record.get("method") or "").upper()
    targets = []
    for target in get_forward_targets(slug):
        methods = target.get("methods")
        if methods and method not in methods:
            continue
        targets.append(target)
    if not targets:
        return
    raw_body = build_forward_payload(record)
    for target in targets:
        _forward_pool.submit(deliver_async_target, record, target, raw_body)


def render_layout(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{html_escape(title)}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:24px;background:#0b1020;color:#e8ecf5;max-width:1100px}}
a{{color:#7eb6ff}} table{{border-collapse:collapse;width:100%;margin:12px 0}}
th,td{{border:1px solid #2a3350;padding:8px 10px;text-align:left;font-size:14px;vertical-align:top}}
th{{background:#151b2f}} code,pre{{background:#151b2f;padding:2px 6px;border-radius:4px}}
.meta{{color:#9aa6c2;margin-bottom:12px}}
form.inline{{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:12px 0}}
input[type=text],input[type=url]{{background:#151b2f;border:1px solid #2a3350;color:#e8ecf5;padding:8px 10px;border-radius:6px;min-width:220px}}
button,.btn{{background:#2a4a7a;color:#e8ecf5;border:0;padding:8px 14px;border-radius:6px;cursor:pointer;text-decoration:none;display:inline-block}}
.btn.danger,button.danger{{background:#7a2a2a}}
.btn.secondary,button.secondary{{background:#2a3350}}
.card{{background:#12182a;border:1px solid #2a3350;border-radius:8px;padding:16px;margin:16px 0}}
</style></head><body>
{body}
</body></html>"""


def render_admin_list(buckets: list[dict], flash: str = "") -> str:
    rows = []
    for b in sorted(buckets, key=lambda x: x.get("created_at") or "", reverse=True):
        slug = b.get("slug", "")
        fwd = b.get("forward_url") or ""
        rows.append(
            "<tr>"
            f"<td><a href='/admin/buckets/{html_escape(b['id'])}'><code>{html_escape(slug)}</code></a></td>"
            f"<td>{html_escape(b.get('name') or '')}</td>"
            f"<td><code>/hook/{html_escape(slug)}</code></td>"
            f"<td>{html_escape(fwd) if fwd else '<em>—</em>'}</td>"
            f"<td>{html_escape(b.get('created_at') or '')}</td>"
            "<td>"
            f"<form class='inline' method='post' action='/admin/buckets/{html_escape(b['id'])}/delete' "
            f"onsubmit=\"return confirm('Delete bucket {html_escape(slug)}?');\">"
            "<button class='danger' type='submit'>Delete</button></form>"
            "</td></tr>"
        )
    body_rows = "\n".join(rows) or "<tr><td colspan='6'>No buckets yet.</td></tr>"
    flash_html = f"<p class='meta'><strong>{html_escape(flash)}</strong></p>" if flash else ""
    body = f"""
<p><a href="/admin">Admin</a></p>
<h1>Buckets</h1>
{flash_html}
<p class="meta">Ingest only <code>/hook/&lt;slug&gt;</code>. Other paths → 404 (not recorded). Auth fail ban: {BAN_THRESHOLD} / {BAN_MINUTES}m.</p>
<div class="card">
<h2>Create bucket</h2>
<form class="inline" method="post" action="/admin/buckets">
  <input type="text" name="name" placeholder="name (optional)" />
  <input type="text" name="slug" placeholder="slug (blank = auto)" />
  <input type="url" name="forward_url" placeholder="forward URL (optional)" style="min-width:320px" />
  <button type="submit">Create</button>
</form>
</div>
<table>
<thead><tr><th>Slug</th><th>Name</th><th>Path</th><th>Forward</th><th>Created</th><th></th></tr></thead>
<tbody>{body_rows}</tbody>
</table>
"""
    return render_layout("Admin — Buckets", body)


def _async_status_cell(rec: dict) -> str:
    items = rec.get("async_forwards") or []
    if not items:
        return ""
    parts = []
    for it in items:
        label = it.get("target") or "target"
        if it.get("error"):
            parts.append(f"{label}:{it.get('error')}")
        else:
            parts.append(f"{label}:{it.get('status')}")
    return ", ".join(parts)


def render_bucket_detail(bucket: dict, items: list[dict], flash: str = "") -> str:
    slug = bucket.get("slug", "")
    fwd = bucket.get("forward_url") or ""
    flash_html = f"<p class='meta'><strong>{html_escape(flash)}</strong></p>" if flash else ""
    rows = []
    for it in items:
        rows.append(
            "<tr>"
            f"<td><a href='/admin/buckets/{html_escape(bucket['id'])}/c/{html_escape(it['id'])}'>{html_escape(it['id'][:8])}</a></td>"
            f"<td>{html_escape(it.get('received_at',''))}</td>"
            f"<td>{html_escape(it.get('method',''))}</td>"
            f"<td>{html_escape(it.get('path',''))}</td>"
            f"<td>{html_escape(it.get('query_string') or '')}</td>"
            f"<td>{it.get('body_size', 0)}</td>"
            f"<td>{html_escape(str(it.get('forward_status') or '') or _async_status_cell(it))}</td>"
            "</tr>"
        )
    body_rows = "\n".join(rows) or "<tr><td colspan='7'>No callbacks for this bucket.</td></tr>"
    body = f"""
<p><a href="/admin">← Buckets</a></p>
<h1>Bucket <code>{html_escape(slug)}</code></h1>
{flash_html}
<p class="meta">Ingest: <code>/hook/{html_escape(slug)}</code>
 · name: {html_escape(bucket.get('name') or '—')}</p>
<p class="meta">Async signed webhook forwarders: {html_escape(async_forward_summary(slug) or 'none')}</p>
<div class="card">
<h2>Forwarding (sync reverse-proxy)</h2>
<form class="inline" method="post" action="/admin/buckets/{html_escape(bucket['id'])}/forward">
  <input type="url" name="forward_url" value="{html_escape(fwd)}" placeholder="https://example.com/callback" style="min-width:360px" />
  <button type="submit">Save</button>
  <button class="secondary" type="submit" name="clear" value="1">Clear</button>
</form>
<p class="meta">When set, each request is stored then proxied to this URL; caller gets the upstream response.</p>
</div>
<table>
<thead><tr><th>ID</th><th>Time</th><th>Method</th><th>Path</th><th>Query</th><th>Body</th><th>Fwd</th></tr></thead>
<tbody>{body_rows}</tbody>
</table>
"""
    return render_layout(f"Bucket {slug}", body)


def render_callback_detail(bucket: dict, rec: dict) -> str:
    headers = rec.get("headers") or {}
    hdr_rows = "".join(
        f"<tr><td><code>{html_escape(k)}</code></td><td><code>{html_escape(str(v))}</code></td></tr>"
        for k, v in headers.items()
    )
    qs = rec.get("query") or {}
    qs_rows = "".join(
        f"<tr><td><code>{html_escape(k)}</code></td><td><code>{html_escape(json.dumps(v, ensure_ascii=False))}</code></td></tr>"
        for k, v in qs.items()
    ) or "<tr><td colspan='2'><em>empty</em></td></tr>"
    payload = rec.get("body") or ""
    body = f"""
<p><a href="/admin/buckets/{html_escape(bucket['id'])}">← Bucket</a></p>
<h1>Callback <code>{html_escape(rec['id'])}</code></h1>
<p class="meta">{html_escape(rec.get('received_at',''))} · {html_escape(rec.get('method',''))} {html_escape(rec.get('path',''))}
 · forward_status={html_escape(str(rec.get('forward_status') or '—'))}
 · async_forwards={html_escape(_async_status_cell(rec) or '—')}</p>
<h2>Query</h2>
<p><code>{html_escape(rec.get('query_string') or '(none)')}</code></p>
<table><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>{qs_rows}</tbody></table>
<h2>Headers</h2>
<table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>{hdr_rows}</tbody></table>
<h2>Payload</h2>
<pre>{html_escape(payload)}</pre>
"""
    return render_layout("Callback", body)


class Handler(BaseHTTPRequestHandler):
    server_version = "hookbucket/1.1"

    def log_message(self, fmt: str, *args) -> None:
        try:
            msg = fmt % args
        except Exception:
            msg = fmt
        msg = redact_query_in_text(msg)
        sys.stderr.write("%s - %s\n" % (self.address_string(), msg))

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        line = self.requestline
        try:
            parts = line.split(" ")
            if len(parts) >= 2:
                parts[1] = redact_url_or_path(parts[1])
                line = " ".join(parts)
        except Exception:
            line = redact_url_or_path(line)
        self.log_message('"%s" %s %s', line, str(code), str(size))

    def client_ip(self) -> str:
        xri = self.headers.get("X-Real-IP")
        if xri:
            return xri.strip()
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return b""
        length = min(length, 10 * 1024 * 1024)
        return self.rfile.read(length)

    def _send(self, code: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra:
            for k, v in extra.items():
                if k.lower() in ("content-length", "transfer-encoding", "connection"):
                    continue
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _html(self, code: int, html: str) -> None:
        self._send(code, html.encode("utf-8"), "text/html; charset=utf-8")

    def _text(self, code: int, text: str) -> None:
        self._send(code, text.encode("utf-8"), "text/plain; charset=utf-8")

    def _redirect(self, loc: str) -> None:
        self.send_response(302)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _unauthorized(self) -> None:
        self._send(
            401,
            b"Authentication required\n",
            "text/plain; charset=utf-8",
            {"WWW-Authenticate": 'Basic realm="hookbucket admin"'},
        )

    def _check_admin_auth(self) -> bool:
        ip = self.client_ip()
        if is_banned(ip):
            self._text(403, f"banned until {datetime.fromtimestamp(_bans[ip], tz=timezone.utc).isoformat()}\n")
            return False
        if not VIEW_PASS:
            self._text(500, "WH_VIEW_PASS not configured\n")
            return False
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Basic "):
            record_auth_failure(ip)
            self._unauthorized()
            return False
        try:
            raw = base64.b64decode(auth[6:].strip()).decode("utf-8")
        except Exception:
            record_auth_failure(ip)
            self._unauthorized()
            return False
        if ":" not in raw:
            record_auth_failure(ip)
            self._unauthorized()
            return False
        user, passwd = raw.split(":", 1)
        ok = hmac.compare_digest(user, VIEW_USER) and hmac.compare_digest(passwd, VIEW_PASS)
        if not ok:
            record_auth_failure(ip)
            self._unauthorized()
            return False
        clear_auth_failures(ip)
        return True

    def _parse_form(self, raw: bytes) -> dict[str, str]:
        qs = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
        return {k: (v[0] if v else "") for k, v in qs.items()}

    def _handle_admin(self, path: str, parts: list[str]) -> None:
        if not self._check_admin_auth():
            return

        # GET /admin or /admin/
        if self.command in ("GET", "HEAD") and path in ("/admin", "/admin/"):
            return self._html(200, render_admin_list(load_buckets()))

        # POST /admin/buckets — create
        if self.command == "POST" and path == "/admin/buckets":
            form = self._parse_form(self._read_body())
            name = (form.get("name") or "").strip()
            slug = (form.get("slug") or "").strip()
            forward_url = (form.get("forward_url") or "").strip()
            if not slug:
                slug = gen_slug()
            if not SLUG_RE.match(slug):
                return self._html(400, render_admin_list(load_buckets(), flash="Invalid slug"))
            if find_bucket(slug=slug):
                return self._html(400, render_admin_list(load_buckets(), flash="Slug already exists"))
            if forward_url and not forward_url.startswith(("http://", "https://")):
                return self._html(400, render_admin_list(load_buckets(), flash="Forward URL must be http(s)"))
            bucket = {
                "id": uuid.uuid4().hex,
                "slug": slug,
                "name": name,
                "forward_url": forward_url,
                "created_at": utc_now_str(),
            }
            with _lock:
                buckets = load_buckets()
                buckets.append(bucket)
                save_buckets(buckets)
            audit(f"BUCKET_CREATE id={bucket['id']} slug={slug} ip={self.client_ip()}")
            return self._redirect(f"/admin/buckets/{bucket['id']}")

        # /admin/buckets/{id}/...
        if len(parts) >= 3 and parts[0] == "admin" and parts[1] == "buckets":
            bid = parts[2]
            bucket = find_bucket(bid=bid)
            if not bucket:
                return self._text(404, "bucket not found\n")

            # DELETE via POST .../delete
            if self.command == "POST" and len(parts) == 4 and parts[3] == "delete":
                self._read_body()
                with _lock:
                    buckets = [b for b in load_buckets() if b.get("id") != bid]
                    save_buckets(buckets)
                audit(f"BUCKET_DELETE id={bid} slug={bucket.get('slug')} ip={self.client_ip()}")
                return self._redirect("/admin")

            # POST forward
            if self.command == "POST" and len(parts) == 4 and parts[3] == "forward":
                form = self._parse_form(self._read_body())
                if form.get("clear") == "1":
                    forward_url = ""
                else:
                    forward_url = (form.get("forward_url") or "").strip()
                    if forward_url and not forward_url.startswith(("http://", "https://")):
                        items = collect_items(slug=bucket.get("slug"))
                        return self._html(400, render_bucket_detail(bucket, items, flash="Forward URL must be http(s)"))
                with _lock:
                    buckets = load_buckets()
                    for b in buckets:
                        if b.get("id") == bid:
                            b["forward_url"] = forward_url
                            bucket = b
                            break
                    save_buckets(buckets)
                audit(f"BUCKET_FORWARD id={bid} url={forward_url or '(cleared)'} ip={self.client_ip()}")
                return self._redirect(f"/admin/buckets/{bid}")

            # callback detail
            if self.command in ("GET", "HEAD") and len(parts) == 5 and parts[3] == "c":
                rec = load_cb(parts[4])
                if not rec:
                    return self._text(404, "not found\n")
                return self._html(200, render_callback_detail(bucket, rec))

            # bucket detail
            if self.command in ("GET", "HEAD") and len(parts) == 3:
                items = collect_items(slug=bucket.get("slug"))
                return self._html(200, render_bucket_detail(bucket, items))

        return self._text(404, "not found\n")

    def _handle_hook(self, path: str, parts: list[str]) -> None:
        # /hook/{slug}[/...]
        if len(parts) < 2:
            return self._text(404, "not found\n")
        slug = parts[1]
        bucket = find_bucket(slug=slug)
        if not bucket:
            return self._text(404, "not found\n")

        raw = self._read_body()
        try:
            body_text = raw.decode("utf-8")
        except UnicodeDecodeError:
            body_text = raw.decode("utf-8", errors="replace")

        parsed = urlparse(self.path)
        headers = {k: v for k, v in self.headers.items()}
        qs = parse_qs(parsed.query, keep_blank_values=True)
        cid = uuid.uuid4().hex
        record: dict[str, Any] = {
            "id": cid,
            "received_at": utc_now_str(),
            "method": self.command,
            "path": path,
            "slug": slug,
            "bucket_id": bucket.get("id"),
            "query_string": parsed.query,
            "query": qs,
            "headers": headers,
            "content_type": self.headers.get("Content-Type", ""),
            "body": body_text,
            "body_size": len(raw),
            "remote_addr": self.client_ip(),
        }

        def _persist_and_schedule() -> None:
            with _lock:
                save_cb(record)
            schedule_async_forwards(dict(record))

        forward_url = (bucket.get("forward_url") or "").strip()
        if forward_url:
            _persist_and_schedule()
            status, resp_headers, resp_body = forward_request(self.command, forward_url, headers, raw)
            record["forward_url"] = forward_url
            record["forward_status"] = status
            with _lock:
                rec = load_cb(cid) or record
                rec["forward_url"] = forward_url
                rec["forward_status"] = status
                rec_path = DATA_DIR / f"{cid}.json"
                tmp = rec_path.with_suffix(rec_path.suffix + ".tmp")
                with tmp.open("w", encoding="utf-8") as f:
                    json.dump(rec, f, ensure_ascii=False, indent=2)
                tmp.replace(rec_path)
            extra = {}
            ct = resp_headers.get("Content-Type") or resp_headers.get("content-type")
            if ct:
                extra["Content-Type"] = ct
            self._send(status, resp_body, extra.get("Content-Type", "application/octet-stream"), extra)
            return

        _persist_and_schedule()
        payload = json.dumps({"ok": True, "id": cid, "slug": slug, "view": f"/admin/buckets/{bucket['id']}/c/{cid}"}, ensure_ascii=False).encode()
        self._send(200, payload, "application/json; charset=utf-8")

    def _dispatch(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        parts = [p for p in path.split("/") if p]

        # admin
        if path == "/admin" or path.startswith("/admin/"):
            return self._handle_admin(path, parts)

        # hooks only
        if len(parts) >= 1 and parts[0] == "hook":
            return self._handle_hook(path, parts)

        # everything else: 404, do not record
        return self._text(404, "not found\n")

    def do_GET(self):  # noqa: N802
        self._dispatch()

    def do_POST(self):  # noqa: N802
        self._dispatch()

    def do_PUT(self):  # noqa: N802
        self._dispatch()

    def do_PATCH(self):  # noqa: N802
        self._dispatch()

    def do_DELETE(self):  # noqa: N802
        self._dispatch()

    def do_HEAD(self):  # noqa: N802
        self._dispatch()

    def do_OPTIONS(self):  # noqa: N802
        self._dispatch()


def cleaner_loop() -> None:
    while not _stop.wait(CLEAN_INTERVAL_SEC):
        try:
            with _lock:
                n = cleanup_old()
            if n:
                sys.stderr.write(f"cleanup: deleted {n}\n")
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"cleanup error: {exc}\n")


def main() -> None:
    ensure_dirs()
    load_bans()
    reload_forward_config(force=True)
    if not VIEW_PASS:
        print("WARNING: WH_VIEW_PASS empty", flush=True)
    with _lock:
        n = cleanup_old()
        if n:
            print(f"startup cleanup: deleted {n}", flush=True)
    threading.Thread(target=cleaner_loop, name="wh-cleaner", daemon=True).start()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)

    def _stop_handler(signum, frame):  # noqa: ARG001
        _stop.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop_handler)
    signal.signal(signal.SIGINT, _stop_handler)
    print(
        f"hookbucket on {HOST}:{PORT} data={DATA_DIR} "
        f"retention={RETENTION_DAYS}d ban={BAN_THRESHOLD}/{BAN_MINUTES}m "
        f"forward_config={FORWARD_CONFIG_PATH}",
        flush=True,
    )
    try:
        httpd.serve_forever()
    finally:
        _forward_pool.shutdown(wait=False)


if __name__ == "__main__":
    main()
