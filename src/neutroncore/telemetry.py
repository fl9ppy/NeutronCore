"""Local dashboard telemetry with bounded, redacted request events."""

from __future__ import annotations

import copy
import json
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlencode

MAX_EVENTS = 300


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def redact_target(target: str) -> str:
    """Keep the route visible while masking all query parameter values."""
    try:
        parsed = urlsplit(target)
        query = urlencode([(key[:80], "[redacted]") for key, _value in parse_qsl(
            parsed.query, keep_blank_values=True, max_num_fields=64
        )])
        result = parsed.path or "/"
        if query:
            result += "?" + query
    except (ValueError, UnicodeError):
        result = "/[unparseable request target]"
    return result[:240]


class Telemetry:
    """Thread-safe event state, optionally persisted for the host dashboard."""

    def __init__(self, path: str | Path | None = None, reset: bool = False):
        self.path = Path(path) if path else None
        self._lock = threading.RLock()
        self._state = self._empty_state()
        if not reset:
            self._reload_locked()
        self._persist()

    @staticmethod
    def _empty_state() -> dict:
        return {
            "status": "starting",
            "message": "Starting NeutronCore",
            "updated_at": _now(),
            "service": {"name": "", "sha256": "", "analysis_clues": ""},
            "proxy": {"host": "127.0.0.1", "port": 8080},
            "profile": {"active": False, "rule_count": 0, "summary": ""},
            "probes": {"total": 0, "nonce_returned": 0},
            "stats": {"forwarded": 0, "blocked": 0, "rejected": 0, "errors": 0},
            "events": [],
        }

    def _persist(self) -> None:
        if not self.path:
            return
        temp_path = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temp_path = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
            temp_path.write_text(json.dumps(self._state, ensure_ascii=True) + "\n", encoding="utf-8")
            temp_path.chmod(0o644)
            os.replace(temp_path, self.path)
        except OSError:
            # Telemetry must never interfere with request filtering or service startup.
            try:
                if temp_path:
                    temp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def _event(self, kind: str, message: str, **fields) -> None:
        event_id = max((item.get("id", 0) for item in self._state["events"] if isinstance(item, dict)), default=0) + 1
        event = {"id": event_id, "time": _now(),
                 "kind": kind, "message": str(message)[:240]}
        event.update(fields)
        self._state["events"].append(event)
        del self._state["events"][:-MAX_EVENTS]

    def set_status(self, status: str, message: str) -> None:
        with self._lock:
            self._reload_locked()
            self._state["status"] = status[:32]
            self._state["message"] = message[:240]
            self._event("lifecycle", message, status=status[:32])
            self._save_locked()

    def set_service(self, name: str, sha256: str = "", analysis_clues: str = "") -> None:
        with self._lock:
            self._reload_locked()
            self._state["service"].update({"name": name[:160], "sha256": sha256[:64],
                                           "analysis_clues": analysis_clues[:240]})
            self._save_locked()

    def set_proxy(self, host: str, port: int) -> None:
        with self._lock:
            self._reload_locked()
            self._state["proxy"] = {"host": host[:80], "port": int(port)}
            self._save_locked()

    def set_profile(self, active: bool, rule_count: int = 0, summary: str = "") -> None:
        with self._lock:
            self._reload_locked()
            self._state["profile"] = {"active": bool(active), "rule_count": int(rule_count),
                                      "summary": summary[:240]}
            self._save_locked()

    def set_probe_results(self, total: int, nonce_returned: int) -> None:
        with self._lock:
            self._reload_locked()
            self._state["probes"] = {"total": int(total), "nonce_returned": int(nonce_returned)}
            self._save_locked()

    def record_request(self, action: str, method: str, target: str, status: int,
                       rule_id: str = "", detail: str = "") -> None:
        if action not in {"forwarded", "blocked", "rejected", "errors"}:
            action = "errors"
        with self._lock:
            self._reload_locked()
            self._state["stats"][action] += 1
            self._event(action, detail or action.capitalize(), method=method[:16],
                        target=redact_target(target), status=int(status), rule_id=rule_id[:80])
            self._save_locked()

    def _save_locked(self) -> None:
        self._state["updated_at"] = _now()
        self._persist()

    def _reload_locked(self) -> None:
        if not self.path or not self.path.is_file():
            return
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("events"), list):
                self._state.update(loaded)
        except (OSError, json.JSONDecodeError):
            pass

    def snapshot(self) -> dict:
        with self._lock:
            if self.path and self.path.is_file():
                try:
                    loaded = json.loads(self.path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict) and isinstance(loaded.get("events"), list):
                        return loaded
                except (OSError, json.JSONDecodeError):
                    pass
            return copy.deepcopy(self._state)


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NeutronCore telemetry</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#131b2e;--line:#26334d;--muted:#9cabc5;--text:#eef3ff;--green:#43d39e;--red:#ff6677;--amber:#f7c66a;--blue:#77b7ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,sans-serif}main{max-width:1180px;margin:auto;padding:28px 20px 50px}header{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:22px}h1{font-size:25px;margin:0}h2{font-size:16px;margin:0 0 15px}.muted{color:var(--muted)}.badge{border:1px solid var(--line);border-radius:999px;padding:5px 11px;text-transform:uppercase;font-size:12px;letter-spacing:.08em}.protected{color:var(--green)}.failed{color:var(--red)}.running{color:var(--amber)}.grid{display:grid;grid-template-columns:repeat(6,minmax(100px,1fr));gap:12px;margin:14px 0}.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px}.card{padding:16px}.label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em}.value{font-size:26px;font-weight:650;margin-top:3px;overflow-wrap:anywhere}.panel{padding:18px;margin-top:14px}.columns{display:grid;grid-template-columns:1fr 1.5fr;gap:14px}.detail{margin:7px 0;overflow-wrap:anywhere}.events{overflow:auto;max-height:480px}table{width:100%;border-collapse:collapse;min-width:720px}th,td{text-align:left;border-bottom:1px solid var(--line);padding:9px 10px;vertical-align:top}th{position:sticky;top:0;background:var(--panel);font-size:12px;color:var(--muted);text-transform:uppercase}.kind-forwarded{color:var(--green)}.kind-blocked,.kind-rejected{color:var(--red)}.kind-errors{color:var(--amber)}.kind-lifecycle{color:var(--blue)}code{font:13px ui-monospace,monospace;overflow-wrap:anywhere}.foot{margin-top:16px;font-size:12px;color:var(--muted)}
@media(max-width:850px){.grid{grid-template-columns:repeat(2,minmax(120px,1fr))}.columns{grid-template-columns:1fr}header{align-items:flex-start;flex-direction:column}}
</style>
</head>
<body><main>
<header><div><h1>NeutronCore</h1><div class="muted">Live service and proxy telemetry · refreshes every second</div></div><div id="status" class="badge running">connecting</div></header>
<section class="grid">
  <div class="card"><div class="label">Forwarded</div><div id="forwarded" class="value">—</div></div>
  <div class="card"><div class="label">Blocked</div><div id="blocked" class="value">—</div></div>
  <div class="card"><div class="label">Rejected</div><div id="rejected" class="value">—</div></div>
  <div class="card"><div class="label">Backend errors</div><div id="errors" class="value">—</div></div>
  <div class="card"><div class="label">Validated rules</div><div id="rules" class="value">—</div></div>
  <div class="card"><div class="label">Probe evidence</div><div id="probes" class="value">—</div></div>
</section>
<section class="columns">
  <div class="panel"><h2>Protected service</h2><div id="service" class="detail">Waiting for service telemetry…</div><div id="hash" class="detail muted"></div><div id="clues" class="detail muted"></div><div id="profile" class="detail"></div></div>
  <div class="panel"><h2>Current activity</h2><div id="message">Connecting to NeutronCore…</div><div id="proxy" class="detail muted"></div><div id="updated" class="detail muted"></div></div>
</section>
<section class="panel"><h2>Recent events</h2><div class="events"><table><thead><tr><th>Time</th><th>Decision</th><th>Request / event</th><th>Status</th><th>Rule</th></tr></thead><tbody id="events"><tr><td colspan="5" class="muted">Waiting for events…</td></tr></tbody></table></div></section>
<div class="foot">Local, read-only dashboard. Request query values and bodies are not recorded.</div>
</main>
<script>
const el=id=>document.getElementById(id);
function safe(value){return value==null?'':String(value)}
function render(state){
 const status=el('status');status.textContent=safe(state.status||'unknown');status.className='badge '+(state.status==='protected'?'protected':state.status==='failed'?'failed':'running');
 const stats=state.stats||{};el('forwarded').textContent=safe(stats.forwarded||0);el('blocked').textContent=safe(stats.blocked||0);el('rejected').textContent=safe(stats.rejected||0);el('errors').textContent=safe(stats.errors||0);
 const profile=state.profile||{};el('rules').textContent=safe(profile.active?profile.rule_count:0);
 const probes=state.probes||{};el('probes').textContent=`${probes.nonce_returned||0} / ${probes.total||0}`;
 const service=state.service||{};el('service').textContent=safe(service.name||'No service reported');el('hash').textContent=service.sha256?'SHA-256 '+service.sha256:'';el('clues').textContent=safe(service.analysis_clues||'');
 el('profile').textContent=profile.active?`Profile active · ${safe(profile.summary||'validated rules')}`:'No validated profile active';
 el('message').textContent=safe(state.message||'');const proxy=state.proxy||{};el('proxy').textContent=proxy.port?`Protected proxy: http://${proxy.host||'127.0.0.1'}:${proxy.port}`:'';el('updated').textContent=state.updated_at?`Updated ${new Date(state.updated_at).toLocaleTimeString()}`:'';
 const body=el('events');body.replaceChildren();for(const event of (state.events||[]).slice().reverse()){
  const row=document.createElement('tr');const values=[new Date(event.time).toLocaleTimeString(),(event.kind||'event').toUpperCase(),event.target?`${event.method||''} ${event.target}`:event.message,event.status||'',event.rule_id||''];
  values.forEach((value,index)=>{const cell=document.createElement('td');cell.textContent=safe(value);if(index===1)cell.className='kind-'+safe(event.kind);row.appendChild(cell)});body.appendChild(row);
 }
 if(!body.children.length){const row=document.createElement('tr'),cell=document.createElement('td');cell.colSpan=5;cell.className='muted';cell.textContent='No events yet';row.appendChild(cell);body.appendChild(row)}
}
async function refresh(){try{const response=await fetch('/api/state',{cache:'no-store'});if(!response.ok)throw Error(response.status);render(await response.json())}catch(_error){el('status').textContent='disconnected';el('status').className='badge failed';el('message').textContent='NeutronCore telemetry is not reachable.'}}
refresh();setInterval(refresh,1000);
</script></body></html>"""


class DashboardServer:
    """Read-only HTTP dashboard bound to a local interface."""

    def __init__(self, telemetry: Telemetry, host: str = "127.0.0.1", port: int = 8765):
        self.telemetry = telemetry
        self.server = ThreadingHTTPServer((host, port), self._handler())
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       name="neutron-dashboard", daemon=True)

    def _handler(self):
        telemetry = self.telemetry

        class DashboardHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/" or self.path.startswith("/?"):
                    body = PAGE.encode("utf-8")
                    content_type = "text/html; charset=utf-8"
                elif self.path == "/api/state":
                    body = json.dumps(telemetry.snapshot(), ensure_ascii=True).encode("utf-8")
                    content_type = "application/json; charset=utf-8"
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *_args):
                return

        return DashboardHandler

    def start(self) -> None:
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self.thread.is_alive():
            self.thread.join(timeout=2)
