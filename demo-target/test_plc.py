#!/usr/bin/env python3
"""
NeutronCore Demo #2 Verification Client (Industrial PLC HMI on :9502)
Tests normal PLC status (verifying legacy /opt/legacy_plc path virtualization)
and CVE-2023-OT-099 diagnostic RCE blocking.
"""

import socket


def send_cmd(cmd: str) -> str:
    with socket.create_connection(("127.0.0.1", 9502), timeout=5.0) as s:
        s.sendall((cmd + "\n").encode("utf-8"))
        return s.recv(4096).decode("utf-8", errors="replace").strip()


def main() -> int:
    print("[PLC Client] Sending STATUS...")
    print(" ->", send_cmd("STATUS"))
    print("[PLC Client] Sending CVE-2023-OT-099 RCE probe (EXEC_DIAG:id)...")
    print(" ->", send_cmd("EXEC_DIAG:id"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
