# hookbucket

A tiny **bucket-based webhook catcher** in one Python 3 file (stdlib only).

Create named **buckets**, each exposed as `/hook/{slug}`. Inspect captured requests (headers, query, body) in a small `/admin` UI. Optionally **synchronously reverse-proxy** each hit to another URL, and/or **asynchronously forward** signed JSON copies to one or more downstream URLs. Non-hook paths return **404** and are **not** stored.

## Features

- **Buckets** — create / delete in admin; slug set manually or auto-assigned (short random)
- **Capture** — method, path, query string, headers, body, client IP
- **Admin UI** — at `/admin` (HTTP Basic); per-bucket history view
- **Sync forwarding** — optional per-bucket `forward_url`: store then proxy; caller gets upstream response
- **Async signed forwarding** — optional `forward.json` targets per slug: HMAC-SHA256 (`stripe_v1`) via `X-HookBucket-Signature`; delivery in a background pool with one retry on 5xx / network errors
- **Log redaction** — sensitive query keys (e.g. OAuth `code`, tokens) redacted in HTTP access logs
- **Fail2ban-style lockout** — repeated admin auth failures ban the IP (default 5 / 15 minutes)
- **Audit log** — failed admin logins appended to `audit.log`
- **Retention** — auto-delete captures older than N days (default 7) + max-count cap
- **Zero dependencies** — Python 3.10+ stdlib

## Quick start

```bash
export WH_VIEW_USER=admin
export WH_VIEW_PASS='change-me'
export WH_DATA=./data
export WH_PORT=28741
python3 hookbucket.py
```

Open `http://127.0.0.1:28741/admin`, sign in, create a bucket, then:

```bash
curl -X POST "http://127.0.0.1:28741/hook/<slug>" \
  -H 'Content-Type: application/json' \
  -d '{"hello":true}'
```

## HTTP surface

| Path | Behavior |
|------|----------|
| `/admin…` | Admin UI (Basic auth + lockout) |
| `/hook/{slug}` and `/hook/{slug}/…` | Capture (and optional forward). Unknown slug → 404 |
| anything else | 404, **not recorded** |

## Environment

See [`.env.example`](.env.example). Important variables:

| Variable | Default | Meaning |
|----------|---------|---------|
| `WH_HOST` / `WH_PORT` | `0.0.0.0` / `28741` | Listen address |
| `WH_DATA` | `./data` | Data directory (`buckets.json`, captures, bans, audit) |
| `WH_VIEW_USER` / `WH_VIEW_PASS` | `admin` / _(empty)_ | Admin Basic credentials (**required**) |
| `WH_RETENTION_DAYS` | `7` | Delete captures older than this |
| `WH_MAX_KEEP` | `500` | Max capture files kept |
| `WH_BAN_THRESHOLD` / `WH_BAN_MINUTES` | `5` / `15` | Admin lockout |
| `WH_FORWARD_TIMEOUT` | `30` | Upstream timeout (seconds) for sync forwarding |
| `FORWARD_CONFIG_PATH` / `WH_FORWARD_CONFIG` | `./forward.json` (next to `hookbucket.py`) | Async signed-forward rules (optional) |

Put a reverse proxy (TLS, rate limits) in front for production. When proxied, client IP is taken from `X-Real-IP` or the first `X-Forwarded-For` hop.

## Async signed forwarding

Configure [`forward.json.example`](forward.json.example) (copy to `forward.json` or set `FORWARD_CONFIG_PATH`). The file is **not** committed; keep secrets in a `secret_file` with mode `0600` when possible.

Top-level shape:

```json
{
  "buckets": {
    "<slug>": { "targets": [ { "url": "https://…", "secret_file": "/path/to/secret" } ] }
  }
}
```

Each target supports:

| Field | Default | Meaning |
|-------|---------|---------|
| `url` | _(required)_ | Downstream POST URL (`http` or `https`) |
| `secret` / `secret_file` | _(one required)_ | HMAC key (`secret_file` preferred; trailing newline stripped) |
| `enabled` | `true` | Skip when `false` |
| `signing_mode` | `stripe_v1` | Only `stripe_v1` today |
| `signature_header` | `X-HookBucket-Signature` | Header carrying the signature |
| `timeout_seconds` | `8` | Total POST timeout |
| `connect_timeout_seconds` | `3` | TCP connect timeout |
| `retry_delay_seconds` | `0.5` | Pause before one retry on 5xx / retryable errors |
| `methods` | all | Optional list limiting which HTTP methods trigger a forward |

After each capture is stored, hookbucket POSTs compact JSON:

```json
{
  "event": "hook.received",
  "id": "<capture-id>",
  "bucket": "<slug>",
  "method": "GET",
  "path": "/hook/<slug>",
  "raw_query": "a=1&code=…",
  "query": { "a": "1", "code": ["…"] },
  "body": "",
  "received_at": "2026-01-01T00:00:00.000000Z"
}
```

### Verifying `X-HookBucket-Signature` (stripe_v1)

Header format: `t=<unix_seconds>,v1=<hex>` where `v1` is HMAC-SHA256 of `b"<t>." + raw_body` using the shared secret (same scheme as Stripe webhooks). Reject replays by enforcing a max age on `t`.

Async delivery never blocks the webhook caller. Results are appended to the capture record as `async_forwards` and summarized in the admin UI. Sync `forward_url` and async targets can both be active; async work starts as soon as the capture is written.

Sensitive query parameters in **server access logs** are masked (`code`, `access_token`, `token`, etc.); stored captures still retain full query data for debugging in admin.

## systemd

See [`hookbucket.service.example`](hookbucket.service.example). Copy, set secrets, enable the unit. For async forwarding, add [`hookbucket-forward.service.example`](hookbucket-forward.service.example) under `hookbucket.service.d/`.

## Data layout

Under `WH_DATA`:

- `buckets.json` — bucket metadata (slug, name, forward URL)
- `*.json` — individual captures
- `bans.json` — active admin IP bans
- `audit.log` — auth / bucket audit lines

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
