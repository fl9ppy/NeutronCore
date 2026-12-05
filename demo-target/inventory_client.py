#!/usr/bin/env python3
"""Send ordinary requests to the legacy inventory demo through its proxy."""

import argparse
import socket
import ssl


COMMANDS = ("HEALTH", "LIST_BINS", "GET_BIN:42", "GET_BIN:77")


def send_command(host: str, port: int, use_tls: bool, command: str) -> str:
    raw = socket.create_connection((host, port), timeout=5.0)
    if use_tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = context.wrap_socket(raw, server_hostname=host)
    else:
        sock = raw
    try:
        sock.sendall((command + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace").strip()
    finally:
        sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Send normal inventory-service traffic")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--tls", action="store_true", help="Use TLS (also enabled automatically on port 8443)")
    parser.add_argument("--count", type=int, default=32, help="Number of normal requests to send")
    args = parser.parse_args()
    if args.count < 1:
        parser.error("--count must be positive")
    use_tls = args.tls or args.port == 8443
    for index in range(args.count):
        command = COMMANDS[index % len(COMMANDS)]
        try:
            response = send_command(args.host, args.port, use_tls, command)
        except OSError as exc:
            print(f"[ERROR] {command}: {exc}")
            return 1
        print(f"{command} -> {response}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
