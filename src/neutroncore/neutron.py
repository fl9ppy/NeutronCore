#!/usr/bin/env python3
"""Small HTTP reverse proxy for protecting legacy command services."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
import shutil
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, unquote_plus, urlsplit

from .ai_engine import PROBE_PLAN_VERSION, generate_probe_plan, interpret_probe_results
from .analyze import analyze
from .profile_builder import build_profile
from .telemetry import DashboardServer, Telemetry


LOG = logging.getLogger("neutron")
HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailers", "transfer-encoding", "upgrade"}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def make_handler(backend_host: str, backend_port: int, rules: list[dict], telemetry: Telemetry | None = None):
    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _record(self, action: str, status: int, rule_id: str = "", detail: str = "") -> None:
            if telemetry:
                telemetry.record_request(action, self.command, self.path, status, rule_id, detail)

        def log_message(self, fmt: str, *args) -> None:
            LOG.info("%s - %s", self.client_address[0], fmt % args)

        def _respond(self, status: int, body: bytes, content_type: str = "text/plain; charset=utf-8") -> None:
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _proxy(self) -> None:
            if len(self.path) > 8192:
                self._record("rejected", 414, detail="Request target exceeded the inspection limit")
                self._respond(414, b"NeutronCore: request target too long to inspect safely\n")
                return
            parsed = urlsplit(self.path)
            if not self.path.startswith("/") or parsed.scheme or parsed.netloc:
                self._record("rejected", 400, detail="Rejected non-origin-form request target")
                self._respond(400, b"NeutronCore: origin-form request target required\n")
                return
            if self.headers.get("Transfer-Encoding"):
                self._record("rejected", 400, detail="Rejected unsupported transfer encoding")
                self._respond(400, b"NeutronCore: chunked requests are not supported in this demo\n")
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 16_384:
                    raise ValueError("request body too large")
                body = self.rfile.read(length) if length else b""
            except (ValueError, OSError):
                self._record("rejected", 400, detail="Rejected invalid or oversized request body")
                self._respond(400, b"NeutronCore: invalid request body\n")
                return

            # Inspect decoded values too: HTTP clients commonly percent-encode
            # separators such as ';' before the backend decodes the query.
            decoded_body = body.decode("utf-8", "replace")
            inspect_text = (self.command + " " + unquote(self.path) + "\n" +
                            unquote_plus(decoded_body))
            for rule in rules:
                if re.search(rule["pattern"], inspect_text, re.IGNORECASE):
                    LOG.warning("BLOCK %s %s rule=%s", self.command, self.path, rule.get("id", "unnamed"))
                    self._record("blocked", 403, str(rule.get("id", "unnamed")),
                                 str(rule.get("reason", "Matched an active profile rule")))
                    self._respond(403, ("Blocked by NeutronCore: " + rule.get("reason", "security rule") + "\n").encode())
                    return

            target = parsed.path or "/"
            if parsed.query:
                target += "?" + parsed.query
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in HOP_HEADERS and k.lower() not in {"host", "content-length"}}
            headers["Host"] = f"{backend_host}:{backend_port}"
            headers["Connection"] = "close"
            if body:
                headers["Content-Length"] = str(len(body))
            try:
                conn = http.client.HTTPConnection(backend_host, backend_port, timeout=5)
                conn.request(self.command, target, body=body or None, headers=headers)
                response = conn.getresponse()
                payload = response.read(4 * 1024 * 1024 + 1)
                if len(payload) > 4 * 1024 * 1024:
                    self._record("errors", 502, detail="Backend response exceeded the inspection limit")
                    self._respond(502, b"NeutronCore: backend response too large\n")
                else:
                    self._record("forwarded", response.status, detail="Forwarded to protected service")
                    self.send_response(response.status, response.reason)
                    for key, value in response.getheaders():
                        if key.lower() not in HOP_HEADERS and key.lower() not in {"content-length", "server", "date"}:
                            self.send_header(key, value)
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(payload)
                conn.close()
                LOG.info("ALLOW %s %s", self.command, self.path)
            except (OSError, http.client.HTTPException) as exc:
                LOG.error("backend error: %s", exc)
                self._record("errors", 502, detail="Protected service backend error")
                self._respond(502, b"NeutronCore: legacy service unavailable\n")
            self.close_connection = True

        do_GET = _proxy
        do_POST = _proxy
        do_PUT = _proxy
        do_PATCH = _proxy
        do_DELETE = _proxy
        do_OPTIONS = _proxy

    return ProxyHandler


def proxy_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Protect an HTTP legacy service with NeutronCore")
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--backend", default="127.0.0.1")
    parser.add_argument("--backend-port", type=int, default=18080)
    parser.add_argument("--backend-binary", type=Path,
                        help="Verify active rules are bound to this executable")
    parser.add_argument("--rules", type=Path, help="Optional externally reviewed rules JSON")
    args = parser.parse_args(argv)
    rules_doc = json.loads(args.rules.read_text(encoding="utf-8")) if args.rules else {"rules": []}
    rules = rules_doc.get("rules", [])
    for rule in rules:
        re.compile(rule["pattern"])
    expected_hash = rules_doc.get("binary_sha256")
    if expected_hash:
        if not args.backend_binary:
            parser.error("this ruleset is binary-bound; pass --backend-binary for hash verification")
        actual_hash = file_sha256(args.backend_binary)
        if actual_hash != expected_hash:
            parser.error("backend executable SHA-256 does not match the active ruleset")
        LOG.info("verified backend executable SHA-256 %s", actual_hash)
    telemetry = Telemetry()
    telemetry.set_proxy(args.listen, args.port)
    telemetry.set_profile(bool(rules), len(rules), "Loaded external ruleset" if rules else "No active rules")
    telemetry.set_status("protected", "Standalone proxy is running")
    dashboard = None
    dashboard_port = int(os.getenv("NEUTRON_DASHBOARD_PORT", "8765"))
    if os.getenv("NEUTRON_DASHBOARD", "1") != "0" and dashboard_port > 0:
        try:
            dashboard = DashboardServer(telemetry, port=dashboard_port)
            dashboard.start()
            print(f"[neutron] dashboard http://127.0.0.1:{dashboard_port}")
        except OSError as exc:
            LOG.warning("dashboard unavailable: %s", exc)
    server = ThreadingHTTPServer((args.listen, args.port), make_handler(args.backend, args.backend_port, rules, telemetry))
    server.daemon_threads = True
    LOG.warning("Protecting %s:%d via http://%s:%d (%d rules)", args.backend, args.backend_port,
                args.listen, args.port, len(rules))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOG.info("stopping")
    finally:
        server.server_close()
        if dashboard:
            dashboard.close()
    return 0


def _wait_for_backend(host: str, port: int, process: subprocess.Popen, timeout: float = 20) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def _wrapped_service(command: list[str]) -> int:
    if not command:
        print("usage: neutron [options] <service command> [args...]", file=sys.stderr)
        return 2
    if os.getenv("NEUTRON_CONTAINER_RUNTIME") != "1":
        return _docker_wrapped_service(command)
    binary_arg = command[1] if Path(command[0]).name.lower() in {"wine", "wine64"} and len(command) > 1 else command[0]
    binary_path = Path(binary_arg).expanduser().resolve()
    if not binary_path.is_file():
        print(f"NeutronCore: executable not found: {binary_path}", file=sys.stderr)
        return 2

    telemetry_file = os.getenv("NEUTRON_TELEMETRY_FILE")
    telemetry = Telemetry(telemetry_file)
    telemetry.set_service(binary_path.name)
    telemetry.set_status("analyzing", "Inspecting executable and collecting static clues")

    backend_host = os.getenv("NEUTRON_BACKEND_HOST", "127.0.0.1")
    backend_port = int(os.getenv("NEUTRON_BACKEND_PORT", "18080"))
    listen_host = os.getenv("NEUTRON_LISTEN_HOST", "127.0.0.1")
    listen_port = int(os.getenv("NEUTRON_LISTEN_PORT", "8080"))
    model = os.getenv("NEUTRON_AI_MODEL", "llama3.1")
    ollama_url = os.getenv("NEUTRON_OLLAMA_URL", "http://127.0.0.1:11434")
    if backend_host not in {"127.0.0.1", "localhost", "::1"}:
        telemetry.set_status("failed", "Managed analysis requires a loopback backend")
        print("NeutronCore: managed analysis only probes a loopback backend", file=sys.stderr)
        return 2
    try:
        report = analyze(binary_path)
    except (OSError, ValueError) as exc:
        telemetry.set_status("failed", f"Binary analysis failed: {exc}")
        print(f"NeutronCore: analysis failed: {exc}", file=sys.stderr)
        return 2

    telemetry.set_service(binary_path.name, report["binary"]["sha256"], report["static_triage"]["summary"])
    telemetry.set_proxy("127.0.0.1", listen_port)
    telemetry.set_status("planning", "Generating or loading a bounded AI probe plan")

    artifact_dir = Path(os.getenv("NEUTRON_ARTIFACTS", ".neutron")) / report["binary"]["sha256"]
    artifact_dir.mkdir(parents=True, exist_ok=True)
    artifact_dir.chmod(0o700)
    analysis_path = artifact_dir / "analysis.json"
    analysis_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"[neutron] analyzed {binary_path.name} ({report['binary']['sha256'][:12]})")
    print("[neutron] static review clues:", report["static_triage"]["summary"])

    model_key = hashlib.sha256((model + "\0" + ollama_url).encode()).hexdigest()[:16]
    plan_cache_path = artifact_dir / f"probe-plan-{model_key}.json"
    plan_path = artifact_dir / "probe-plan-active.json"
    plan_cache = json.loads(plan_cache_path.read_text(encoding="utf-8")) if plan_cache_path.exists() else {}
    if (plan_cache.get("binary_sha256") == report["binary"]["sha256"] and
            plan_cache.get("model") == model and plan_cache.get("plan_version") == PROBE_PLAN_VERSION):
        plan = plan_cache.get("plan", {})
        print(f"[neutron] using cached AI probe plan ({model})")
    else:
        try:
            plan = generate_probe_plan(report, model, ollama_url)
        except (OSError, RuntimeError, ValueError) as exc:
            telemetry.set_status("failed", f"AI planning failed: {exc}")
            print(f"NeutronCore: AI planning unavailable; refusing to run without an analysis plan: {exc}", file=sys.stderr)
            return 2
        plan_cache_path.write_text(json.dumps({"binary_sha256": report["binary"]["sha256"],
                                               "model": model, "plan_version": PROBE_PLAN_VERSION,
                                               "plan": plan}, indent=2) + "\n", encoding="utf-8")
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    if not isinstance(plan.get("requests"), list) or not plan["requests"]:
        telemetry.set_status("failed", "AI produced no validated probe plan")
        print("NeutronCore: AI produced no bounded HTTP probes; refusing to claim the service is protected", file=sys.stderr)
        return 2
    telemetry.set_probe_results(len(plan["requests"]), 0)
    telemetry.set_status("starting", f"Starting service; {len(plan['requests'])} bounded probes are ready")
    print(f"[neutron] AI planned {len(plan['requests'])} bounded HTTP request(s)")

    try:
        with socket.create_connection((backend_host, backend_port), timeout=0.2):
            telemetry.set_status("failed", f"Backend port {backend_host}:{backend_port} is already occupied")
            print(f"NeutronCore: backend port {backend_host}:{backend_port} is already occupied", file=sys.stderr)
            return 2
    except OSError:
        pass

    launch_command = list(command)
    executable_index = 1 if Path(command[0]).name.lower() in {"wine", "wine64"} and len(command) > 1 else 0
    launch_command[executable_index] = str(binary_path)
    # Keep the inspected executable away from the daemon's profile directory
    # and drop container capabilities before running any untrusted target code.
    launch_command = ["setpriv", "--bounding-set=-all", "--no-new-privs", "--reuid=65534",
                      "--regid=65534", "--clear-groups", "env",
                      "HOME=/tmp/neutron-service-home", "TMPDIR=/tmp/neutron-service-tmp",
                      "WINEPREFIX=/tmp/neutron-service-home/.wine", *launch_command]
    try:
        telemetry.set_status("starting", "Launching legacy service in the isolated runtime")
        process = subprocess.Popen(launch_command, cwd=binary_path.parent)
    except OSError as exc:
        telemetry.set_status("failed", f"Could not start service: {exc}")
        print(f"NeutronCore: could not start service command: {exc}", file=sys.stderr)
        return 2

    server = None
    try:
        if not _wait_for_backend(backend_host, backend_port, process):
            raise RuntimeError(
                f"service did not listen on {backend_host}:{backend_port}; set NEUTRON_BACKEND_PORT to its HTTP port"
            )

        telemetry.set_status("probing", "Running bounded probes against the isolated loopback service")
        probe_path = artifact_dir / "probe-report.json"
        probe_command = [sys.executable, str(Path(__file__).parent / "probe_http.py"),
                         "--target", f"http://{backend_host}:{backend_port}",
                         "--binary", str(binary_path), "--confirm-isolated-lab",
                         "--analysis-report", str(analysis_path), "--plan", str(plan_path),
                         "--output", str(probe_path)]
        probe_result = subprocess.run(probe_command, cwd=binary_path.parent,
                                      capture_output=True, text=True, timeout=90)
        if probe_result.stdout:
            print(probe_result.stdout.rstrip())
        if probe_result.returncode:
            raise RuntimeError("isolated loopback probe failed: " + probe_result.stderr[-500:])
        probe_report = json.loads(probe_path.read_text(encoding="utf-8"))
        probe_results = probe_report.get("results", [])
        telemetry.set_probe_results(len(probe_results), sum(bool(item.get("nonce_returned")) for item in probe_results))
        telemetry.set_status("reviewing", "Reviewing probe evidence and validating a blocking profile")
        try:
            ai_review = interpret_probe_results(report, probe_report, model, ollama_url)
        except (OSError, RuntimeError, ValueError) as exc:
            raise RuntimeError(f"AI evidence review failed; refusing unprofiled service: {exc}") from exc
        (artifact_dir / "ai-review.json").write_text(json.dumps(ai_review, indent=2) + "\n", encoding="utf-8")
        profile = build_profile(report, probe_report, ai_review)
        rules = profile["rules"]
        profile_path = artifact_dir / "profile.json"
        profile_path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
        # The supervisor remains root inside the container so it can start the
        # target as nobody. Hand the evidence directory back to the invoking
        # host user before opening the proxy; nobody cannot traverse mode 0700.
        if os.geteuid() == 0:
            owner_uid = int(os.getenv("NEUTRON_HOST_UID", "1000"))
            owner_gid = int(os.getenv("NEUTRON_HOST_GID", "1000"))
            os.chown(artifact_dir, owner_uid, owner_gid)
        if not rules:
            telemetry.set_profile(False, 0, "No candidate passed evidence validation")
            reasons = "; ".join(item["reason"] for item in profile["rejected_ai_proposals"][:3])
            raise RuntimeError("AI analysis did not produce a validated blocking rule; refusing to expose the service" +
                               (f" ({reasons})" if reasons else ""))
        telemetry.set_profile(True, len(rules), profile.get("analysis_summary", "Evidence-validated profile"))
        print(f"[neutron] saved AI-evidence profile {profile_path} with {len(rules)} rule(s)")

        telemetry.set_status("protected", "Evidence-validated profile active; proxy is serving requests")
        server = ThreadingHTTPServer((listen_host, listen_port), make_handler(backend_host, backend_port, rules, telemetry))
        server.daemon_threads = True
        server.timeout = 0.5
        print(f"[neutron] protected endpoint http://{listen_host}:{listen_port}")
        while process.poll() is None:
            server.handle_request()
        print(f"[neutron] service exited with status {process.returncode}")
        return process.returncode or 0
    except KeyboardInterrupt:
        telemetry.set_status("stopping", "Stopping protected service")
        print("\n[neutron] stopping protected service")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
        telemetry.set_status("failed", str(exc))
        print(f"NeutronCore: {exc}", file=sys.stderr)
        return 2
    finally:
        if server:
            server.server_close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def _docker_wrapped_service(command: list[str]) -> int:
    docker = shutil.which("docker")
    if not docker:
        print("NeutronCore protected mode requires Docker; no host-network fallback is allowed", file=sys.stderr)
        return 2
    daemon = subprocess.run([docker, "info"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if daemon.returncode:
        detail = daemon.stderr.strip().splitlines()[-1] if daemon.stderr.strip() else "unknown Docker API error"
        print("NeutronCore: current user cannot access the Docker daemon. "
              "Check `docker info` without sudo and refresh docker-group membership. " + detail, file=sys.stderr)
        return 2
    if not command:
        return 2
    exe_index = 1 if Path(command[0]).name.lower() in {"wine", "wine64"} and len(command) > 1 else 0
    binary_path = Path(command[exe_index]).expanduser().resolve()
    if not binary_path.is_file():
        print(f"NeutronCore: executable not found: {binary_path}", file=sys.stderr)
        return 2

    # This module lives in src/neutroncore; Docker build files live at the
    # project root, two parents above this package directory.
    root = Path(__file__).resolve().parents[2]
    image = os.getenv("NEUTRON_DOCKER_IMAGE", "neutroncore-prototype:local")
    build = subprocess.run([docker, "build", "-t", image, "-f", str(root / "Dockerfile"), str(root)])
    run_image = image
    if build.returncode:
        # If Docker Hub DNS is temporarily unavailable but a prior Neutron
        # image is cached locally, refresh only the application layer from it.
        cached = subprocess.run([docker, "image", "inspect", image], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        offline_dockerfile = root / "Dockerfile.offline"
        if cached.returncode or not offline_dockerfile.is_file():
            return build.returncode
        run_image = image + "-offline"
        print("[neutron] normal image build failed; refreshing from the cached local runtime image")
        offline_build = subprocess.run([docker, "build", "-t", run_image,
                                        "--build-arg", f"NEUTRON_OFFLINE_BASE={image}",
                                        "-f", str(offline_dockerfile), str(root)])
        if offline_build.returncode:
            return offline_build.returncode

    artifact_dir = Path(os.getenv("NEUTRON_ARTIFACTS", ".neutron")).resolve()
    artifact_dir.mkdir(parents=True, exist_ok=True)
    backend_port = os.getenv("NEUTRON_BACKEND_PORT", "18080")
    listen_port = os.getenv("NEUTRON_LISTEN_PORT", "8080")
    listen_host = os.getenv("NEUTRON_LISTEN_HOST", "127.0.0.1")
    telemetry = Telemetry(artifact_dir / "live-telemetry.json", reset=True)
    telemetry.set_service(binary_path.name)
    telemetry.set_proxy("127.0.0.1", int(listen_port))
    telemetry.set_status("starting", "Starting the protected runtime")
    dashboard = None
    dashboard_port = int(os.getenv("NEUTRON_DASHBOARD_PORT", "8765"))
    if os.getenv("NEUTRON_DASHBOARD", "1") != "0" and dashboard_port > 0:
        try:
            dashboard = DashboardServer(telemetry, port=dashboard_port)
            dashboard.start()
            print(f"[neutron] live dashboard http://127.0.0.1:{dashboard_port}")
        except OSError as exc:
            print(f"[neutron] dashboard unavailable: {exc}; continuing with proxy protection", file=sys.stderr)
    publish = f"127.0.0.1:{listen_port}:{listen_port}" if listen_host in {"127.0.0.1", "localhost", "::1"} else f"{listen_port}:{listen_port}"

    if exe_index == 1:
        container_command = [command[0], f"/work/{binary_path.name}", *command[2:]]
    elif binary_path.open("rb").read(2) == b"MZ":
        container_command = ["wine", f"/work/{binary_path.name}", *command[1:]]
    else:
        container_command = [f"/work/{binary_path.name}", *command[1:]]
    run = [docker, "run", "--rm", "--init", "--network", "bridge", "--cap-add=NET_ADMIN",
           "--publish", publish,
           "--add-host", "host.docker.internal:host-gateway",
           "--mount", f"type=bind,src={binary_path.parent},dst=/input,readonly",
           "--mount", f"type=bind,src={artifact_dir},dst=/profiles",
           "--workdir", "/work",
           "--env", "NEUTRON_CONTAINER_RUNTIME=1",
           "--env", f"NEUTRON_HOST_UID={os.getuid() if hasattr(os, 'getuid') else 1000}",
           "--env", f"NEUTRON_HOST_GID={os.getgid() if hasattr(os, 'getgid') else 1000}",
           "--env", "NEUTRON_ARTIFACTS=/profiles",
           "--env", f"NEUTRON_BACKEND_PORT={backend_port}",
           "--env", "NEUTRON_BACKEND_HOST=127.0.0.1",
           "--env", f"NEUTRON_LISTEN_PORT={listen_port}",
           "--env", "NEUTRON_LISTEN_HOST=0.0.0.0",
           "--env", "NEUTRON_TELEMETRY_FILE=/profiles/live-telemetry.json",
           "--env", f"NEUTRON_AI_MODEL={os.getenv('NEUTRON_AI_MODEL', 'llama3.1')}",
           "--env", f"NEUTRON_OLLAMA_URL={os.getenv('NEUTRON_OLLAMA_URL', 'http://host.docker.internal:11434')}"]
    run.extend([run_image, *container_command])
    print("[neutron] protected runtime is isolated in a Docker container; only the proxy port is published")
    try:
        result = subprocess.run(run).returncode
        telemetry.set_status("stopped" if result == 0 else "failed",
                             "Protected service stopped" if result == 0 else f"Protected runtime exited with status {result}")
        return result
    except KeyboardInterrupt:
        telemetry.set_status("stopped", "Protected service stopped by operator")
        return 0
    finally:
        if dashboard:
            dashboard.close()


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args = list(sys.argv[1:] if argv is None else argv)
    # A leading service command selects managed mode: `neutron wine app.exe`.
    # Leading options retain the original proxy-only mode.
    if args and not args[0].startswith("-"):
        return _wrapped_service(args)
    return proxy_main(args)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    raise SystemExit(main())
