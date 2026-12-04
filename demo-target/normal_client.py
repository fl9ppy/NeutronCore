#!/usr/bin/env python3
"""
NeutronCore Demo: Normal Hospital Client
Sends legitimate clinical telemetry queries over plain TCP (:9000) or TLS 1.3 (:8443).
"""

import argparse
import socket
import ssl
import sys
import time


def send_command(host: str, port: int, use_tls: bool, cmd: str) -> str:
    raw = socket.create_connection((host, port), timeout=5.0)
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(raw, server_hostname=host)
    else:
        sock = raw

    try:
        sock.sendall((cmd + "\n").encode("utf-8"))
        data = sock.recv(4096).decode("utf-8", errors="replace").strip()
        return data
    finally:
        sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Normal MedTelemetry Client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000, help="9000=direct legacy, 8443=NeutronCore TLS shield")
    parser.add_argument("--tls", action="store_true", help="Enable TLS 1.3 (auto-enabled if port == 8443)")
    parser.add_argument("--loop", action="store_true", help="Continuously send normal traffic every 2s")
    args = parser.parse_args()

    use_tls = args.tls or (args.port == 8443)
    proto = "TLS 1.3" if use_tls else "PLAINTEXT TCP"
    print(f"[NormalClient] Connecting to {args.host}:{args.port} ({proto})")

    scan_id = 1042
    while True:
        try:
            r1 = send_command(args.host, args.port, use_tls, "PING")
            r2 = send_command(args.host, args.port, use_tls, f"GET_SCAN:{scan_id}")
            print(f"[OK] PING -> {r1}")
            print(f"[OK] GET_SCAN:{scan_id} -> {r2}")
            scan_id += 1
        except Exception as exc:
            print(f"[ERROR] Request failed: {exc}", file=sys.stderr)
            if not args.loop:
                return 1
        if not args.loop:
            break
        time.sleep(2.0)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
