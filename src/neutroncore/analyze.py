#!/usr/bin/env python3
"""Local, bounded PE inventory plus lightweight reverse-engineering clues."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
import shutil
import subprocess

from .binary_inspect import PEFormatError, inspect_binary

MAX_SCAN_BYTES = 64 * 1024 * 1024
API_GROUPS = {
    "process_or_shell": {"system", "_popen", "popen", "CreateProcessA", "CreateProcessW",
                         "WinExec", "ShellExecuteA", "ShellExecuteW"},
    "network": {"socket", "bind", "listen", "accept", "connect", "WSAStartup",
                 "InternetOpenA", "InternetOpenW", "WinHttpOpen", "HttpSendRequestA"},
    "memory_or_input": {"strcpy", "strcat", "sprintf", "gets", "recv", "ReadFile"},
}
INTERESTING = re.compile(r"http|https|/api|/run|/view|/admin|file=|\.\./|cmd|command|shell|exec|token|password|upload|debug|ping|health", re.I)
HTTP_QUERY_SIGNATURE = re.compile(r"(/[A-Za-z0-9_./%-]+)\?([A-Za-z][A-Za-z0-9_-]*)=")


def extract_strings(raw: bytes) -> list[str]:
    found = set()
    for match in re.finditer(rb"[\x20-\x7e]{3,}", raw):
        found.add(match.group().decode("ascii", "replace"))
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){3,}", raw):
        found.add(match.group()[::2].decode("ascii", "replace"))
    return sorted(found)


def disassembly_hints(path: Path) -> dict:
    tool = shutil.which("objdump")
    if not tool:
        return {"available": False, "reason": "objdump not installed", "suspicious_call_sites": []}
    try:
        result = subprocess.run([tool, "-d", "-C", str(path)], capture_output=True,
                                text=True, errors="replace", timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "reason": str(exc), "suspicious_call_sites": []}
    watched = re.compile(r"popen|system|CreateProcess|WinExec|ShellExecute|execve|connect|bind|listen|accept", re.I)
    current_function = "<unknown>"
    sites = []
    for line in result.stdout.splitlines():
        heading = re.match(r"^[0-9a-fA-F]+ <([^>]+)>:", line)
        if heading:
            current_function = heading.group(1)
        elif "call" in line.lower() and watched.search(line):
            sites.append({"function": current_function[:180], "instruction": line.strip()[:300]})
            if len(sites) >= 100:
                break
    return {"available": result.returncode == 0, "tool": Path(tool).name,
            "suspicious_call_sites": sites,
            "note": "Call-site hints are static leads only; this does not establish data flow or exploitability."}


def analyze(path: Path) -> dict:
    inventory = inspect_binary(path)
    with path.open("rb") as stream:
        raw = stream.read(MAX_SCAN_BYTES + 1)
    truncated = len(raw) > MAX_SCAN_BYTES
    raw = raw[:MAX_SCAN_BYTES]
    strings = extract_strings(raw)
    imports = sorted({symbol for item in inventory.get("imports", [])
                      for symbol in item.get("symbols", []) if symbol and not symbol.startswith("<")})
    groups = {name: sorted(set(imports) & apis) for name, apis in API_GROUPS.items()}
    clues = [s for s in strings if not s.startswith(".debug") and INTERESTING.search(s)][:200]
    routes = []
    for value in strings:
        match = HTTP_QUERY_SIGNATURE.search(value)
        if match:
            signature = {"path": match.group(1), "parameter": match.group(2)}
            if signature not in routes:
                routes.append(signature)
            if len(routes) >= 64:
                break
    traversal_tokens = [s for s in strings if s in {"../", "..\\"}]
    if groups["process_or_shell"] and groups["network"]:
        summary = "Network-capable executable imports process-launch APIs; inspect request-to-process data paths."
    elif groups["process_or_shell"]:
        summary = "Process-launch APIs are imported; determine whether untrusted input can reach them."
    elif groups["network"]:
        summary = "Network APIs are imported; identify listeners, protocol routes, and input handlers."
    else:
        summary = "No high-signal network or process APIs found in the static import table."
    reverse = disassembly_hints(path) if inventory.get("format") in {"PE", "ELF"} else {
        "available": False, "reason": "unsupported executable format", "suspicious_call_sites": []}
    return {
        "schema_version": 1,
        "binary": inventory,
        "static_triage": {
            "imported_api_groups": groups,
            "interesting_strings": clues,
            "http_query_routes": routes,
            "traversal_tokens": traversal_tokens,
            "disassembly_hints": reverse,
            "string_scan_truncated": truncated,
            "summary": summary,
            "limitations": [
                "This is triage, not decompilation or proof of a vulnerability.",
                "Packed binaries and dynamically resolved APIs may hide useful evidence.",
                "A suspicious import does not prove untrusted data reaches that API."
            ]
        }
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect a PE or ELF binary locally and produce triage clues.")
    parser.add_argument("binary", type=Path)
    parser.add_argument("--output", "-o", type=Path)
    args = parser.parse_args()
    try:
        report = analyze(args.binary)
    except (OSError, PEFormatError) as exc:
        parser.error(str(exc))
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
        print(f"Wrote {args.output} for SHA-256 {report['binary']['sha256']}")
    else:
        print(encoded, end="")
    print(report["static_triage"]["summary"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
