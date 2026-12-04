# Defense Engine

Async TLS 1.3 front end and management API for a newline-delimited legacy TCP command service.

## Run

From this directory, install `requirements.txt`, then start:

```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

The management API listens on port `8000`; the TLS 1.3 proxy listens on `8443` and forwards to `127.0.0.1:9000`. Configure the target with `TARGET_HOST` and `TARGET_PORT`; `PROXY_HOST` and `PROXY_PORT` can change the listener. A self-signed development certificate is generated on first start. TLS verification must be disabled by the demo client, or the generated certificate must be trusted.

The proxy expects one UTF-8 command per line and one newline-terminated response per command. The sample backend commands are `PING` and `GET_SCAN:1234`. The demo model is intentionally conservative: with AI enabled, commands outside those two formats are blocked even when a particular IsolationForest score falls below threshold.

## API

- `GET /api/status`
- `POST /api/shield/toggle` with `{"layer":"all","enabled":false}`
- `POST /api/patches/push` with `cve_id`, `description`, and optional `max_length`, `blocked_regex`, `allowed_prefixes`
- `WS /ws/events`

`all` toggles both virtual patching and AI inspection; TLS remains active so the protected endpoint stays TLS 1.3. Rules are stored in `rules.json` and reloaded when the file changes. New API rules are persisted atomically without restarting the service.
