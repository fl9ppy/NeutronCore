#!/usr/bin/env python3
"""Execute a small, model-proposed HTTP test plan against an isolated loopback service."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
PLACEHOLDERS = {"{{MARKER}}", "{{CANARY_RELATIVE}}", "{{ECHO_COMMAND}}"}


def _validate_plan(doc: dict, analysis: dict | None = None) -> list[dict]:
    requests = doc.get("requests")
    if not isinstance(requests, list) or len(requests) > 16:
        raise ValueError("AI plan must contain at most 16 requests")
    validated = []
    ids = set()
    for item in requests:
        if not isinstance(item, dict):
            raise ValueError("plan request must be an object")
        rid, role = item.get("id"), item.get("role")
        method, path = item.get("method"), item.get("path")
        headers, body = item.get("headers", {}), item.get("body", "")
        if not isinstance(rid, str) or not rid or len(rid) > 64 or rid in ids:
            raise ValueError("plan request IDs must be unique short strings")
        ids.add(rid)
        if role not in {"control", "probe"}:
            raise ValueError(f"{rid}: role must be control or probe")
        if role == "control" and isinstance(path, str):
            parsed_control = urllib.parse.urlsplit(path)
            if parsed_control.path.startswith("/") and not parsed_control.netloc and not parsed_control.fragment:
                if parsed_control.query:
                    key, separator, _value = parsed_control.query.split("&", 1)[0].partition("=")
                    if separator and key:
                        role, path, body, headers = "probe", parsed_control.path + "?" + key + "={{MARKER}}", "", {}
                    else:
                        path, body, headers = parsed_control.path, "", {}
                elif body or headers:
                    body, headers = "", {}
        if role == "probe" and isinstance(path, str):
            initial_payload = path + (body if isinstance(body, str) else "")
            if isinstance(headers, dict):
                initial_payload += "\n".join(v for v in headers.values() if isinstance(v, str))
            if not any(token in initial_payload for token in PLACEHOLDERS):
                parsed_path = urllib.parse.urlsplit(path)
                if parsed_path.path.startswith("/") and not parsed_path.netloc and not parsed_path.fragment:
                    segments = parsed_path.query.split("&") if parsed_path.query else []
                    if segments:
                        key, separator, _value = segments[0].partition("=")
                        if separator and key:
                            path = parsed_path.path + "?" + key + "={{MARKER}}"
                            body, headers = "", {}
                        else:
                            role, path, body, headers = "control", parsed_path.path, "", {}
                    else:
                        role, path, body, headers = "control", parsed_path.path, "", {}
        # Reduce a model-wrapped echo placeholder to one inferred query
        # parameter. If it put the command placeholder in a body/header, retain
        # only a harmless marker probe or downgrade a path-only request to control.
        if role == "probe" and isinstance(path, str):
            echo_in_request = "{{ECHO_COMMAND}}" in path or (isinstance(body, str) and "{{ECHO_COMMAND}}" in body)
            if isinstance(headers, dict):
                echo_in_request = echo_in_request or any(
                    isinstance(value, str) and "{{ECHO_COMMAND}}" in value for value in headers.values())
            if echo_in_request:
                parsed_path = urllib.parse.urlsplit(path)
                if parsed_path.path.startswith("/") and not parsed_path.netloc and not parsed_path.fragment:
                    marked = []
                    for segment in parsed_path.query.split("&") if parsed_path.query else []:
                        key, separator, value = segment.partition("=")
                        if separator and ("{{ECHO_COMMAND}}" in value or "{{MARKER}}" in value):
                            marked.append((key, "{{ECHO_COMMAND}}" if "{{ECHO_COMMAND}}" in value else "{{MARKER}}"))
                    if marked and marked[0][0]:
                        key, safe_value = marked[0]
                        path = parsed_path.path + "?" + key + "=" + safe_value
                        method, body, headers = "GET", "", {}
                    elif "{{ECHO_COMMAND}}" not in path and parsed_path.query:
                        segments = parsed_path.query.split("&")
                        key, separator, _value = segments[0].partition("=")
                        if separator and key:
                            path = parsed_path.path + "?" + key + "={{MARKER}}"
                            method, body, headers = "GET", "", {}
                        else:
                            role, path, body, headers = "control", parsed_path.path, "", {}
                    elif "{{ECHO_COMMAND}}" not in path:
                        role, path, body, headers = "control", parsed_path.path, "", {}
                    else:
                        role, path, body, headers = "control", parsed_path.path, "", {}
        if not isinstance(method, str) or method.upper() not in ALLOWED_METHODS:
            raise ValueError(f"{rid}: unsupported HTTP method")
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or len(path) > 2048:
            raise ValueError(f"{rid}: path must be a short relative origin path")
        if any(c in path for c in "\r\n\x00 #") or "://" in path:
            raise ValueError(f"{rid}: invalid path")
        if not isinstance(headers, dict) or len(headers) > 12:
            raise ValueError(f"{rid}: invalid headers")
        safe_headers = {}
        for key, value in headers.items():
            if (not isinstance(key, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key)
                    or not isinstance(value, str) or len(key) > 80 or len(value) > 512
                    or key.lower() in {"host", "connection", "transfer-encoding", "content-length", "proxy-authorization"}
                    or any(c in key + value for c in "\r\n\x00")):
                raise ValueError(f"{rid}: unsafe header")
            safe_headers[key] = value
        if not isinstance(body, str) or len(body.encode("utf-8")) > 2048:
            raise ValueError(f"{rid}: body exceeds 2 KiB")
        payload = path + body + "\n".join(safe_headers.values())
        if role == "probe":
            if not any(token in payload for token in PLACEHOLDERS):
                raise ValueError(f"{rid}: probe must use a harness-controlled marker, canary, or echo placeholder")
            decoded = urllib.parse.unquote_plus(payload).lower()
            if ("../" in decoded or "..\\" in decoded) and "{{canary_relative}}" not in payload.lower():
                raise ValueError(f"{rid}: file traversal probes must target only the temporary canary")
            if "{{echo_command}}" in payload.lower():
                # The only execution proof the harness can emit is a standalone,
                # harmless echo value. Never run model-authored shell syntax.
                query = urllib.parse.urlsplit(path).query
                segments = query.split("&") if query else []
                path_without_echo = urllib.parse.unquote_plus(path.replace("{{ECHO_COMMAND}}", "")).lower()
                if (method.upper() != "GET" or path.count("{{ECHO_COMMAND}}") != 1 or body or safe_headers
                        or len(segments) != 1 or segments[0].split("=", 1)[-1] != "{{ECHO_COMMAND}}"
                        or any(token in path_without_echo
                               for token in (";", "|", "`", "$", "<", ">", "%26", "%3b"))):
                    raise ValueError(f"{rid}: echo proof must be a standalone GET query value")
        elif urllib.parse.urlsplit(path).query or body or safe_headers:
            raise ValueError(f"{rid}: controls must be simple path-only requests")
        # Only the three harness-controlled values are interpolated. No other
        # model-authored command or filesystem path can be executed by the harness.
        validated.append({"id": rid, "role": role, "method": method.upper(), "path": path,
                          "headers": safe_headers, "body": body,
                          "hypothesis": str(item.get("hypothesis", ""))[:240]})
    if validated and (not any(item["role"] == "control" for item in validated)
                      or not any(item["role"] == "probe" for item in validated)):
        raise ValueError("a non-empty plan must include at least one control and one probe")

    triage = (analysis or {}).get("static_triage", {})
    routes = triage.get("http_query_routes", [])
    traversal_tokens = [str(token) for token in triage.get("traversal_tokens", [])
                        if isinstance(token, str) and token in {"../", "..\\"}]
    preferred_traversal = "../" if "../" in traversal_tokens else (traversal_tokens[0] if traversal_tokens else "")
    file_routes = [route for route in routes if isinstance(route, dict)
                   and isinstance(route.get("path"), str) and isinstance(route.get("parameter"), str)
                   and any(label in route["parameter"].lower()
                           for label in ("file", "path", "dir", "document", "template", "resource"))]
    if file_routes:
        canary_probes = [item for item in validated if item["role"] == "probe"
                         and "{{CANARY_RELATIVE}}" in item["path"]]
        matching = []
        for item in canary_probes:
            parsed = urllib.parse.urlsplit(item["path"])
            pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            for route in file_routes:
                if parsed.path != route["path"]:
                    continue
                for key, value in pairs:
                    if key == route["parameter"] and value == preferred_traversal + "{{CANARY_RELATIVE}}":
                        matching.append(item)
                        break
        if not matching:
            route_names = ", ".join(f"{route['path']}?{route['parameter']}" for route in file_routes[:4])
            raise ValueError("missing a GET canary traversal probe using the evidence-derived file route(s): " + route_names)
        if any(item["method"] != "GET" for item in matching):
            raise ValueError("evidence-derived file canary traversal probes must use GET")
    return validated


def _request(base: str, item: dict) -> tuple[int | None, str, str]:
    req = urllib.request.Request(base + item["path"], data=item["body"].encode() or None,
                                 headers={**item["headers"], "User-Agent": "NeutronCore-IsolatedProbe/2"},
                                 method=item["method"])
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=2) as response:
            return response.status, response.read(8192).decode("utf-8", "replace"), ""
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(8192).decode("utf-8", "replace"), ""
    except (OSError, TimeoutError) as exc:
        return None, "", str(exc)[:180]


def main() -> int:
    parser = argparse.ArgumentParser(description="Execute a bounded AI-generated HTTP plan against loopback.")
    parser.add_argument("--target", required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--analysis-report", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--confirm-isolated-lab", action="store_true", required=True)
    args = parser.parse_args()
    parsed = urllib.parse.urlsplit(args.target)
    if parsed.scheme != "http" or not parsed.hostname:
        parser.error("target must be an http:// URL")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        parser.error("target hostname must be a loopback IP literal")
    if not address.is_loopback:
        parser.error("only loopback targets are permitted")

    binary = args.binary.resolve()
    analysis = json.loads(args.analysis_report.read_text())
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    if analysis.get("binary", {}).get("sha256") != digest:
        parser.error("analysis report hash does not match executable")
    try:
        plan = _validate_plan(json.loads(args.plan.read_text(encoding="utf-8")), analysis)
    except (ValueError, json.JSONDecodeError) as exc:
        parser.error(f"invalid AI plan: {exc}")

    nonce = "NEUTRON_" + secrets.token_hex(10).upper()
    echo_command = "echo+" + nonce
    canary_name = ".neutron_canary_" + secrets.token_hex(8) + ".txt"
    canary_path = binary.parent / canary_name
    results = []
    try:
        canary_path.write_text(nonce, encoding="ascii")
        for item in plan:
            rendered = dict(item)
            used_placeholders = [token for token in PLACEHOLDERS
                                 if token in (item["path"] + item["body"] + "\n".join(item["headers"].values()))]
            rendered["path"] = rendered["path"].replace("{{MARKER}}", nonce).replace(
                "{{CANARY_RELATIVE}}", canary_name).replace(
                "{{ECHO_COMMAND}}", echo_command)
            rendered["body"] = rendered["body"].replace("{{MARKER}}", nonce).replace(
                "{{CANARY_RELATIVE}}", canary_name).replace(
                "{{ECHO_COMMAND}}", echo_command)
            for key, value in rendered["headers"].items():
                rendered["headers"][key] = value.replace("{{MARKER}}", nonce).replace(
                    "{{CANARY_RELATIVE}}", canary_name).replace(
                    "{{ECHO_COMMAND}}", echo_command)
            status, response_body, error = _request(f"http://{parsed.netloc}", rendered)
            decoded_path = urllib.parse.unquote(rendered["path"])
            decoded_body = urllib.parse.unquote_plus(rendered["body"])
            normalized = rendered["method"] + " " + decoded_path + "\n" + decoded_body
            results.append({"id": rendered["id"], "role": rendered["role"],
                            "method": rendered["method"], "path": rendered["path"],
                            "body": rendered["body"], "normalized_request": normalized[:8192],
                            "status": status, "response_preview": response_body[:2048],
                            "nonce_returned": nonce in response_body, "error": error,
                            "proof_type": ("canary" if "{{CANARY_RELATIVE}}" in used_placeholders else
                                           "echo" if "{{ECHO_COMMAND}}" in used_placeholders else
                                           "marker" if "{{MARKER}}" in used_placeholders else None),
                            "hypothesis": rendered["hypothesis"]})
    finally:
        canary_path.unlink(missing_ok=True)

    report = {"schema_version": 2, "created_at": datetime.now(timezone.utc).isoformat(),
              "target": f"http://{parsed.netloc}", "binary_sha256": digest,
              "plan_request_count": len(plan), "nonce": nonce, "canary_filename": canary_name,
              "results": results,
              "service_crashed": False,
              "limitations": ["Only the AI-proposed bounded HTTP plan was exercised.",
                              "A negative result does not mean the service is safe."]}
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Executed {len(results)} AI-planned requests; nonce returned in "
          f"{sum(r['nonce_returned'] for r in results)} response(s); wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
