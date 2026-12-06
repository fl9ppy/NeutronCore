#!/usr/bin/env python3
"""Validate model-proposed protections against observed loopback evidence."""

from __future__ import annotations

import re
import math
import os
import urllib.parse
from datetime import datetime, timezone


def _safe_pattern(pattern: object) -> tuple[re.Pattern | None, str]:
    if not isinstance(pattern, str) or not pattern or len(pattern) > 180:
        return None, "empty or oversized pattern"
    if re.search(r"\([^)]*[+*][^)]*\)[+*{]", pattern):
        return None, "nested-quantifier pattern rejected"
    try:
        return re.compile(pattern, re.IGNORECASE), ""
    except re.error as exc:
        return None, f"invalid regular expression: {exc}"


def _synthesize_mutation_pattern(samples: list[str]) -> str | None:
    """Infer a narrow variable-span regex from multiple safe mutations of one proven request."""
    if len(set(samples)) < 2:
        return None
    prefix = os.path.commonprefix(samples)
    reversed_suffix = os.path.commonprefix([sample[::-1] for sample in samples])
    suffix = reversed_suffix[::-1] if reversed_suffix else ""
    if len(prefix) + len(suffix) >= min(map(len, samples)):
        return None
    values = [sample[len(prefix):len(sample) - len(suffix) if suffix else None] for sample in samples]
    if len(set(values)) < 2 or any(not value or "/" in value or "\\" in value or "\n" in value for value in values):
        return None
    return "^" + re.escape(prefix) + r"[^/\\\r\n]+" + re.escape(suffix) + "$"


def build_profile(analysis: dict, probe_report: dict, ai_review: dict) -> dict:
    binary_hash = analysis.get("binary", {}).get("sha256")
    if not binary_hash or probe_report.get("binary_sha256") != binary_hash:
        raise ValueError("analysis and probe evidence must refer to the same executable hash")

    results = {r.get("id"): r for r in probe_report.get("results", []) if isinstance(r, dict)}
    accepted, rejected, findings = [], [], []
    validated_mutations = []
    proposals = ai_review.get("findings", []) if isinstance(ai_review, dict) else []
    if not isinstance(proposals, list):
        proposals = []
    for index, finding in enumerate(proposals[:12]):
        if not isinstance(finding, dict):
            rejected.append({"index": index, "reason": "finding is not an object"})
            continue
        confidence = finding.get("confidence", 0)
        rule = finding.get("rule")
        if (not isinstance(confidence, (int, float)) or not math.isfinite(confidence)
                or confidence < 0.8 or not isinstance(rule, dict)):
            rejected.append({"id": finding.get("id"), "reason": "low confidence or missing rule"})
            continue
        pattern, error = _safe_pattern(rule.get("pattern"))
        if error:
            rejected.append({"id": finding.get("id"), "reason": error})
            continue
        attack_ids = rule.get("attack_probe_ids", [])
        control_ids = rule.get("control_probe_ids", [])
        if (not isinstance(attack_ids, list) or not isinstance(control_ids, list)
                or any(not isinstance(pid, str) for pid in attack_ids + control_ids)):
            rejected.append({"id": finding.get("id"), "reason": "evidence IDs must be lists"})
            continue
        attacks = [results.get(pid) for pid in attack_ids]
        controls = [results.get(pid) for pid in control_ids]
        if (not attacks or any(item is None for item in attacks) or
                any(item.get("role") != "probe" or not item.get("nonce_returned") or
                    item.get("proof_type") not in {"canary", "echo"} for item in attacks)):
            rejected.append({"id": finding.get("id"), "reason": "attack IDs lack canary or echo execution evidence"})
            continue
        if (not controls or any(item is None for item in controls) or
                any(item.get("role") != "control" for item in controls)):
            rejected.append({"id": finding.get("id"), "reason": "at least one known control request is required"})
            continue
        mutations, normal_variants = [], []
        canary = str(probe_report.get("canary_filename", ""))
        nonce = str(probe_report.get("nonce", ""))
        for attack in attacks:
            sample = attack.get("normalized_request", "")
            if attack.get("proof_type") == "canary":
                if not canary or canary not in sample or not ("../" in sample or "..\\" in sample):
                    rejected.append({"id": finding.get("id"),
                                     "reason": "canary proof does not demonstrate a traversal path"})
                    mutations = []
                    break
                for filename in ("private.txt", "welcome.txt"):
                    mutations.append(sample.replace(canary, filename))
                benign = sample.replace("../" + canary, "welcome.txt").replace("..\\" + canary, "welcome.txt")
                normal_variants.append(benign)
            elif attack.get("proof_type") == "echo":
                if not nonce or nonce not in sample:
                    rejected.append({"id": finding.get("id"), "reason": "echo proof lacks the run nonce in its request"})
                    mutations = []
                    break
                mutations.append(sample.replace(nonce, "NEUTRON_VALIDATION"))
                # Generalize the entire proven command-input value while keeping
                # the observed route and parameter name. This validates a rule
                # against different commands without executing those mutations.
                request_line, separator, request_body = sample.partition("\n")
                method, space, target = request_line.partition(" ")
                parsed = urllib.parse.urlsplit(target)
                segments = parsed.query.split("&") if parsed.query else []
                for segment in segments:
                    key, equal, value = segment.partition("=")
                    if equal and nonce in value:
                        generalized_target = parsed.path + "?" + key + "=NEUTRON_VALIDATION"
                        mutations.append(method + " " + generalized_target + "\n" + request_body)
                        break
        if not mutations:
            if not any(item.get("id") == finding.get("id") for item in rejected):
                rejected.append({"id": finding.get("id"), "reason": "no safe generalized attack mutations available"})
            continue
        rule_pattern = str(rule.get("pattern", ""))
        if (not all(pattern.search(item.get("normalized_request", "")) for item in attacks)
                or not all(pattern.search(sample) for sample in mutations)):
            synthesis_samples = mutations + [item.get("normalized_request", "") for item in attacks]
            generated = _synthesize_mutation_pattern(synthesis_samples)
            if not generated:
                rejected.append({"id": finding.get("id"), "reason": "AI pattern failed and safe mutations could not be generalized"})
                continue
            candidate, error = _safe_pattern(generated)
            if error or not all(candidate.search(item.get("normalized_request", "")) for item in attacks):
                rejected.append({"id": finding.get("id"), "reason": "synthesized pattern failed validation"})
                continue
            if not all(candidate.search(sample) for sample in synthesis_samples):
                rejected.append({"id": finding.get("id"), "reason": "synthesized pattern misses a safe attack mutation"})
                continue
            pattern, rule_pattern = candidate, generated
        if any(pattern.search(item.get("normalized_request", "")) for item in controls):
            rejected.append({"id": finding.get("id"), "reason": "pattern also matches a control request"})
            continue
        if any(pattern.search(sample) for sample in normal_variants):
            rejected.append({"id": finding.get("id"), "reason": "pattern also matches a normal file request"})
            continue
        proof_types = {item.get("proof_type") for item in attacks}
        if proof_types == {"echo"}:
            rule_id = f"echo-execution-{attack_ids[0]}"
            rule_reason = "A harmless echo probe returned its unique nonce; block requests using this command input"
            finding_summary = "Command execution confirmed by a unique echo response"
        elif proof_types == {"canary"}:
            rule_id = f"canary-traversal-{attack_ids[0]}"
            rule_reason = "A traversal probe returned its unique file canary; block generalized traversal requests"
            finding_summary = "File traversal confirmed by a unique canary response"
        else:
            rule_id = str(rule.get("id") or finding.get("id") or f"ai-rule-{index + 1}")[:80]
            rule_reason = str(rule.get("reason", finding.get("summary", "Evidence-backed model rule")))[:400]
            finding_summary = str(finding.get("summary", ""))[:400]
        if any(existing["id"] == rule_id or existing["pattern"] == rule_pattern for existing in accepted):
            continue
        accepted.append({"id": rule_id, "pattern": rule_pattern,
                         "reason": rule_reason[:400],
                         "source": "validated_model_or_mutation_generalization",
                         "evidence_probe_ids": attack_ids,
                         "control_probe_ids": control_ids})
        validated_mutations.extend(mutations)
        findings.append({"id": rule_id,
                         "summary": finding_summary,
                         "confidence": confidence, "evidence_probe_ids": attack_ids})

    return {"schema_version": 2,
            "status": "active" if accepted else "no_validated_findings",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "binary_sha256": binary_hash,
            "binary_name": analysis.get("binary", {}).get("name"),
            "analysis_summary": analysis.get("static_triage", {}).get("summary", ""),
            "probe_results": probe_report.get("results", []),
            "findings": findings, "rules": accepted,
            "rejected_ai_proposals": rejected,
            "validation_mutations": validated_mutations,
            "validation": {"requires_nonce_returned_by_probe": True,
                           "requires_nonmatching_control": True,
                           "requires_nonce_and_canary_generalization": True,
                           "ai_rule_regex_checked": True}}
