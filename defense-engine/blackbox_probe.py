"""Lab-only, bounded mutation probe for newline-delimited TCP services.

This tool can crash or alter the target. It refuses to run without an explicit
isolated-lab confirmation and a private/loopback destination.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import socket
from pathlib import Path
from typing import Any

from profile_builder import file_sha256, load_samples

MAX_PLAN_PROBES = 64


def resolve_private_host(host: str) -> list[str]:
    addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    if not addresses:
        raise ValueError("target host did not resolve")
    if any(not (ipaddress.ip_address(address).is_private or ipaddress.ip_address(address).is_loopback
                or ipaddress.ip_address(address).is_link_local) for address in addresses):
        raise ValueError("probe target must resolve only to private, loopback, or link-local addresses")
    return addresses


def request(host: str, port: int, payload: str, timeout: float) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(payload.encode("utf-8", errors="replace") + b"\n")
            chunks: list[bytes] = []
            total = 0
            while total < 65536:
                try:
                    chunk = sock.recv(min(4096, 65536 - total))
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            return True, b"".join(chunks).decode("utf-8", errors="replace")
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"


def make_probes(samples: list[str], injection_suffix: str) -> list[tuple[str, str]]:
    longest = max(samples, key=lambda value: len(value.encode("utf-8")))
    normal_len = len(longest.encode("utf-8"))
    probes: list[tuple[str, str]] = []
    for boundary in sorted({129, 257, max(129, normal_len + 1), max(257, normal_len * 4)}):
        payload = longest + ("A" * max(1, boundary - normal_len))
        probes.append((f"length-{len(payload.encode('utf-8'))}", payload))

    command_samples = [sample for sample in samples if sample.startswith("GET_SCAN:")]
    if command_samples:
        base = command_samples[0]
        for delimiter in (";", "|", "&&"):
            probes.append((f"injection-{delimiter}", base + delimiter + injection_suffix))
    probes.extend([
        ("nul-suffix", longest + "\x00A"),
        ("control-suffix", longest + "\x1f"),
        ("unicode-suffix", longest + "☃"),
    ])
    return probes


def load_probe_plan(path: Path) -> dict[str, Any]:
    plan = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(plan, dict):
        raise ValueError("probe plan must be a JSON object")
    plan_id = plan.get("plan_id")
    health = plan.get("health_check")
    probes = plan.get("probes")
    if not isinstance(plan_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", plan_id):
        raise ValueError("probe plan plan_id must use letters, digits, dot, underscore, or hyphen")
    if not isinstance(health, dict) or not isinstance(health.get("command"), str) or not health["command"]:
        raise ValueError("probe plan needs health_check.command")
    if not isinstance(health.get("contains"), str) or not health["contains"]:
        raise ValueError("probe plan needs health_check.contains")
    if "\n" in health["command"] or "\r" in health["command"]:
        raise ValueError("health command must be a single protocol line")
    if not isinstance(probes, list) or not 1 <= len(probes) <= MAX_PLAN_PROBES:
        raise ValueError(f"probe plan must contain between 1 and {MAX_PLAN_PROBES} probes")

    seen_ids: set[str] = set()
    seen_rule_ids: set[str] = set()
    for probe in probes:
        if not isinstance(probe, dict):
            raise ValueError("each probe must be a JSON object")
        probe_id = probe.get("id")
        payload = probe.get("payload")
        markers = probe.get("positive_markers")
        if not isinstance(probe_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", probe_id):
            raise ValueError("each probe needs a valid id")
        if probe_id in seen_ids:
            raise ValueError(f"duplicate probe id: {probe_id}")
        seen_ids.add(probe_id)
        if not isinstance(payload, str) or not payload or "\n" in payload or "\r" in payload:
            raise ValueError(f"probe {probe_id} payload must be one non-empty protocol line")
        if len(payload.encode("utf-8")) > 4096:
            raise ValueError(f"probe {probe_id} payload exceeds 4096 bytes")
        if (not isinstance(markers, list) or not markers
                or any(not isinstance(marker, str) or not marker or len(marker) > 500 for marker in markers)):
            raise ValueError(f"probe {probe_id} needs one or more non-empty positive_markers")
        if "trigger_on_health_failure" in probe and not isinstance(probe["trigger_on_health_failure"], bool):
            raise ValueError(f"probe {probe_id} trigger_on_health_failure must be boolean")

        rule = probe.get("candidate_rule")
        if rule is not None:
            if not isinstance(rule, dict) or not isinstance(rule.get("cve_id"), str) or not rule["cve_id"]:
                raise ValueError(f"probe {probe_id} candidate_rule needs a cve_id")
            if rule["cve_id"] in seen_rule_ids:
                raise ValueError("each candidate rule ID may appear in only one probe")
            seen_rule_ids.add(rule["cve_id"])
            if not isinstance(rule.get("description"), str) or not rule["description"]:
                raise ValueError(f"probe {probe_id} candidate_rule needs a description")
            if rule.get("blocked_regex"):
                try:
                    re.compile(str(rule["blocked_regex"]), re.IGNORECASE)
                except re.error as exc:
                    raise ValueError(f"probe {probe_id} candidate_rule has an invalid regex") from exc
            max_length = rule.get("max_length")
            if max_length is not None and (isinstance(max_length, bool) or not isinstance(max_length, int)
                                           or max_length < 1):
                raise ValueError(f"probe {probe_id} candidate_rule max_length must be a positive integer")
            prefixes = rule.get("allowed_prefixes", [])
            if not isinstance(prefixes, list) or any(not isinstance(item, str) for item in prefixes):
                raise ValueError(f"probe {probe_id} candidate_rule allowed_prefixes must be strings")
            if not rule.get("blocked_regex") and max_length is None:
                raise ValueError(f"probe {probe_id} candidate_rule needs blocked_regex or max_length")
    return plan


def run_probe_campaign(host: str, port: int, samples_path: Path, binary_path: Path,
                       health_command: str | None, health_contains: str | None,
                       markers: list[str], injection_suffix: str,
                       timeout: float, probe_plan_path: Path | None = None) -> dict[str, Any]:
    samples = load_samples(samples_path)
    plan = load_probe_plan(probe_plan_path) if probe_plan_path else None
    if plan:
        if health_command is not None or health_contains is not None:
            raise ValueError("use health_check from --probe-plan or CLI health options, not both")
        health_command = plan["health_check"]["command"]
        health_contains = plan["health_check"]["contains"]
    if not health_command or not health_contains:
        raise ValueError("provide --probe-plan or both --health-command and --health-contains")
    addresses = resolve_private_host(host)
    healthy, health_response = request(host, port, health_command, timeout)
    if not healthy or health_contains not in health_response:
        raise RuntimeError(f"baseline health check failed: {health_response}")

    findings: list[dict[str, Any]] = []
    probe_results: list[dict[str, Any]] = []
    max_normal_length = max(len(item.encode("utf-8")) for item in samples)
    suspicious_chars: set[str] = set()
    health_failures = 0
    campaign_probes: list[tuple[str, str, list[str], dict[str, Any] | None]] = [
        (mutation, payload, markers, None)
        for mutation, payload in make_probes(samples, injection_suffix)
    ]
    campaign_probes.extend(
        (f"plan:{probe['id']}", probe["payload"], probe["positive_markers"], probe)
        for probe in (plan["probes"] if plan else [])
    )
    proposed_by_id: dict[str, dict[str, Any]] = {}

    for mutation, payload, probe_markers, plan_probe in campaign_probes:
        connected, response_text = request(host, port, payload, timeout)
        matched = [marker for marker in probe_markers if marker in response_text]
        healthy_after, health_after = request(host, port, health_command, timeout)
        if not healthy_after or health_contains not in health_after:
            health_failures += 1
        result = {
            "mutation": mutation,
            "payload_length": len(payload.encode("utf-8")),
            "payload_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            "connected": connected,
            "response_length": len(response_text.encode("utf-8")),
            "matched_markers": matched,
            "health_after": bool(healthy_after and health_contains in health_after),
        }
        if plan_probe:
            result["probe_id"] = plan_probe["id"]
        probe_results.append(result)
        if matched:
            if plan_probe:
                category = "service_specific"
            elif mutation.startswith("length-"):
                category = "oversized_input"
            elif mutation.startswith("injection-"):
                category = "injection_input"
                suspicious_chars.update(char for char in ";|&" if char in payload)
            else:
                category = "malformed_input"
            finding = {
                "category": category,
                "mutation": mutation,
                "payload_length": result["payload_length"],
                "payload_sha256": result["payload_sha256"],
                "matched_markers": matched,
                "health_after": result["health_after"],
            }
            if plan_probe:
                finding["probe_id"] = plan_probe["id"]
            findings.append(finding)
            if plan_probe and plan_probe.get("candidate_rule"):
                rule = dict(plan_probe["candidate_rule"])
                rule.setdefault("max_length", None)
                rule.setdefault("blocked_regex", None)
                rule.setdefault("allowed_prefixes", [])
                key = str(rule["cve_id"])
                if key not in proposed_by_id:
                    rule["evidence_probe_ids"] = []
                    proposed_by_id[key] = rule
                proposed_by_id[key]["evidence_probe_ids"].append(plan_probe["id"])
        elif not result["health_after"]:
            finding = {
                "category": "availability_failure",
                "mutation": mutation,
                "payload_length": result["payload_length"],
                "payload_sha256": result["payload_sha256"],
                "matched_markers": [],
                "health_after": False,
            }
            if plan_probe:
                finding["probe_id"] = plan_probe["id"]
            findings.append(finding)
            if (plan_probe and plan_probe.get("trigger_on_health_failure")
                    and plan_probe.get("candidate_rule")):
                rule = dict(plan_probe["candidate_rule"])
                rule.setdefault("max_length", None)
                rule.setdefault("blocked_regex", None)
                rule.setdefault("allowed_prefixes", [])
                key = str(rule["cve_id"])
                if key not in proposed_by_id:
                    rule["evidence_probe_ids"] = []
                    proposed_by_id[key] = rule
                proposed_by_id[key]["evidence_probe_ids"].append(plan_probe["id"])
        if health_failures:
            break

    proposed_rules: list[dict[str, Any]] = list(proposed_by_id.values())
    if any(item["category"] in {"oversized_input", "availability_failure"}
           and item["mutation"].startswith("length-") for item in findings):
        proposed_rules.append({
            "cve_id": "NEUTRON-AUTO-LENGTH-001",
            "description": "Candidate length limit inferred from a reproducible oversized-input response marker.",
            "max_length": max_normal_length,
            "blocked_regex": None,
            "allowed_prefixes": [],
        })
    if any(item["category"] == "injection_input" for item in findings) and suspicious_chars:
        char_class = re.escape("".join(sorted(suspicious_chars)))
        proposed_rules.append({
            "cve_id": "NEUTRON-AUTO-INJECTION-001",
            "description": "Candidate metacharacter filter inferred from a reproducible injected-input response marker.",
            "max_length": None,
            "blocked_regex": f"[{char_class}]",
            "allowed_prefixes": [],
        })

    inventory = __import__("binary_inspect").inspect_binary(binary_path)
    return {
        "target": {"host": host, "port": port, "resolved_addresses": addresses},
        "binary_sha256": inventory["sha256"],
        "samples_sha256": file_sha256(samples_path),
        "probe_plan": ({"plan_id": plan["plan_id"],
                        "sha256": file_sha256(probe_plan_path)} if plan and probe_plan_path else None),
        "normal_sample_count": len(samples),
        "health_check": {"command": health_command, "expected_text": health_contains,
                         "baseline_response_length": len(health_response.encode("utf-8"))},
        "probe_count": len(probe_results),
        "health_failure_count": health_failures,
        "findings": findings,
        "proposed_virtual_patch_rules": proposed_rules,
        "probes": probe_results,
        "warning": "Lab-only active probes. Findings depend on user-provided response markers and are not proof of complete vulnerability coverage.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run bounded mutation probes against an isolated newline/TCP service.")
    parser.add_argument("--confirm-isolated-lab", action="store_true", help="Required acknowledgement that probing may crash or alter the target")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--health-command", help="Known non-mutating command used before and after probes")
    parser.add_argument("--health-contains", help="Expected text in the health response")
    parser.add_argument("--probe-plan", type=Path,
                        help="JSON plan with service-specific probes, evidence markers, and candidate rules")
    parser.add_argument("--positive-marker", action="append", default=[],
                        help="Response marker that indicates a leak/crash; can be repeated")
    parser.add_argument("--injection-suffix", default="x",
                        help="Safe lab command suffix appended after shell delimiters")
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.confirm_isolated_lab:
        parser.error("--confirm-isolated-lab is required because probes can disrupt the target")
    if not 1 <= args.port <= 65535 or not 0.1 <= args.timeout <= 30:
        parser.error("port or timeout is outside supported bounds")
    try:
        report = run_probe_campaign(args.host, args.port, args.samples, args.binary,
                                    args.health_command, args.health_contains,
                                    args.positive_marker, args.injection_suffix, args.timeout,
                                    args.probe_plan)
    except (OSError, ValueError, RuntimeError, re.error) as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Probe report: {args.output.resolve()}")
    print(f"Findings: {len(report['findings'])}; candidate patch rules: {len(report['proposed_virtual_patch_rules'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
