#!/usr/bin/env python3
"""Ask an optional local Ollama model for a review-only HTTP rule candidate."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
MAX_PROMPT_BYTES = 16_000
MAX_RULES = 12


def compact_evidence(report: dict, probe_report: dict | None = None) -> dict:
    binary = report.get("binary", {})
    triage = report.get("static_triage", {})
    compact = {
        "sha256": binary.get("sha256"),
        "format": binary.get("format"),
        "architecture": binary.get("architecture"),
        "imports": triage.get("imported_api_groups", {}),
        "interesting_strings": triage.get("interesting_strings", [])[:120],
        "local_triage": triage.get("summary", ""),
        "http_query_routes": triage.get("http_query_routes", [])[:24],
        "traversal_tokens": triage.get("traversal_tokens", [])[:20],
    }
    if probe_report:
        compact["validated_lab_probe_findings"] = [
            {k: finding.get(k) for k in ("kind", "route", "parameter", "request_path", "evidence")}
            for finding in probe_report.get("findings", [])[:12]
        ]
    return compact


def call_ollama(model: str, evidence: dict, base_url: str, token_budget: int) -> dict:
    prompt = (
        "You are reviewing static triage clues for a legacy HTTP service. "
        "Suggest only narrow request-filter rules directly supported by the evidence. "
        "Do not claim to prove a vulnerability. If the evidence is insufficient, return no rules. "
        "Return one JSON object exactly: {\"rationale\": string, \"rules\": "
        "[{\"id\": string, \"pattern\": string, \"reason\": string, \"evidence\": string}]} . "
        "Patterns are Python regular expressions matched case-insensitively against decoded method, URL, and body. "
        "No more than 5 rules. Each pattern must be at most 180 characters.\n\nEvidence:\n" +
        json.dumps(evidence, separators=(",", ":"))
    )
    if len(prompt.encode()) > MAX_PROMPT_BYTES:
        raise ValueError("analysis summary exceeds local prompt-size cap")
    request_data = json.dumps({
        "model": model,
        "stream": False,
        "format": "json",
        "messages": [{"role": "user", "content": prompt}],
        "options": {"num_predict": token_budget, "temperature": 0},
    }).encode()
    req = urllib.request.Request(base_url.rstrip("/") + "/api/chat", data=request_data,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=180) as response:
            envelope = json.loads(response.read(2_000_000))
    except urllib.error.URLError as exc:
        raise RuntimeError(f"cannot reach local Ollama at {base_url}: {exc}") from exc
    content = envelope.get("message", {}).get("content", "")
    try:
        return json.loads(content)
    except json.JSONDecodeError as exc:
        raise RuntimeError("model response was not valid JSON; no candidate written") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a local-model rule candidate for human review.")
    parser.add_argument("analysis", type=Path, help="JSON report from analyze.py")
    parser.add_argument("--model", default="llama3.1")
    parser.add_argument("--ollama", default="http://127.0.0.1:11434")
    parser.add_argument("--probe-report", type=Path,
                        help="Optional loopback probe report; executable hash must match")
    parser.add_argument("--tokens", type=int, default=600, help="Maximum generated tokens (default: 600)")
    parser.add_argument("--output", type=Path, default=Path("rules.candidate.json"))
    parser.add_argument("--cache-dir", type=Path, default=Path(".cache/ai-proposals"))
    args = parser.parse_args()
    if not 64 <= args.tokens <= 1200:
        parser.error("--tokens must be between 64 and 1200")
    report = json.loads(args.analysis.read_text(encoding="utf-8"))
    probe_report = json.loads(args.probe_report.read_text(encoding="utf-8")) if args.probe_report else None
    evidence = compact_evidence(report, probe_report)
    digest = evidence.get("sha256")
    if not digest:
        parser.error("analysis report has no binary SHA-256")
    if probe_report and probe_report.get("binary_sha256") != digest:
        parser.error("probe report hash does not match the analyzed executable")
    cache_material = json.dumps(evidence, sort_keys=True, separators=(",", ":"))
    cache_key = hashlib.sha256(f"{args.model}:v1:{cache_material}".encode()).hexdigest()
    cached = args.cache_dir / f"{cache_key}.json"
    if cached.exists():
        generated = json.loads(cached.read_text(encoding="utf-8"))
        print(f"Using cached proposal for SHA-256 {digest}; no model call made.")
    else:
        try:
            generated = call_ollama(args.model, evidence, args.ollama, args.tokens)
        except (OSError, ValueError, RuntimeError) as exc:
            parser.error(str(exc))
        args.cache_dir.mkdir(parents=True, exist_ok=True)
        cached.write_text(json.dumps(generated, indent=2) + "\n", encoding="utf-8")

    rules = generated.get("rules", [])
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        parser.error("model output has invalid rules list")
    normalized = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            parser.error("model returned a malformed rule")
        pattern = str(rule.get("pattern", ""))
        if not pattern or len(pattern) > 180:
            parser.error("candidate patterns must be 1..180 characters")
        try:
            re.compile(pattern)
        except re.error as exc:
            parser.error(f"candidate has invalid regex: {exc}")
        normalized.append({
            "id": str(rule.get("id") or f"ai-candidate-{index + 1}"),
            "pattern": pattern,
            "reason": str(rule.get("reason", "AI-proposed rule; review before activation"))[:400],
            "evidence": str(rule.get("evidence", ""))[:400],
        })
    candidate = {
        "schema_version": 1,
        "status": "candidate_requires_human_review",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "binary_sha256": digest,
        "model": args.model,
        "provider": "local_ollama",
        "rationale": str(generated.get("rationale", ""))[:1200],
        "probe_findings": (probe_report or {}).get("findings", []),
        "rules": normalized,
        "notice": "Static clues do not prove reachability or vulnerability. Validate each rule against normal traffic and an isolated target before activation.",
    }
    args.output.write_text(json.dumps(candidate, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote review-only candidate: {args.output} ({len(normalized)} rules; binary {digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
