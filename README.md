# hookbucket

A tiny **bucket-based webhook catcher** in one Python 3 file (stdlib only).

Create named **buckets**, each exposed as `/hook/{slug}`. Inspect captured requests (headers, query, body) in a small `/admin` UI. Optionally **synchronously reverse-proxy** each hit to another URL. Non-hook paths return **404** and are **not** stored.

## Features

- **Buckets** — create / delete in admin; slug set manually or auto-assigned (short random)
- **Capture** — method, path, query string, headers, body, client IP
- **Admin UI** — at `/admin` (HTTP Basic); per-bucket history view
- **Sync forwarding** — optional `forward_url`: store then proxy; caller gets upstream response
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
| `WH_VIEW_USER` / `WH_VIEW_PASS` | `ops` / _(empty)_ | Admin Basic credentials (**required**) |
| `WH_RETENTION_DAYS` | `7` | Delete captures older than this |
| `WH_MAX_KEEP` | `500` | Max capture files kept |
| `WH_BAN_THRESHOLD` / `WH_BAN_MINUTES` | `5` / `15` | Admin lockout |
| `WH_FORWARD_TIMEOUT` | `30` | Upstream timeout (seconds) when forwarding |

Put a reverse proxy (TLS, rate limits) in front for production. When proxied, client IP is taken from `X-Real-IP` or the first `X-Forwarded-For` hop.

## systemd

See [`hookbucket.service.example`](hookbucket.service.example). Copy, set secrets, enable the unit.

## Data layout

Under `WH_DATA`:

- `buckets.json` — bucket metadata (slug, name, forward URL)
- `*.json` — individual captures
- `bans.json` — active admin IP bans
- `audit.log` — auth / bucket audit lines

## License

[MIT](LICENSE)
