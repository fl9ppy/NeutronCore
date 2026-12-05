"""Build and explicitly activate per-service anomaly profile candidates.

Input must be an opt-in proxy capture of traffic already judged legitimate.
The generated allow-shapes and model are proposals; they are not vulnerability
findings and should be evaluated in monitor mode before enforcement.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ENGINE_DIR = Path(__file__).resolve().parent
SHIM_DIR = ENGINE_DIR.parent / "runtime-shim"
sys.path.insert(0, str(SHIM_DIR))
from binary_inspect import inspect_binary  # noqa: E402
from anomaly_ai import payload_features  # noqa: E402

MIN_SAMPLES = 20


def load_samples(path: Path) -> list[str]:
    samples: list[str] = []
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_number}: expected a JSON object with a payload field") from exc
        payload = record.get("payload") if isinstance(record, dict) else None
        if not isinstance(payload, str) or not payload:
            raise ValueError(f"{path}:{line_number}: payload must be a non-empty string")
        if len(payload.encode("utf-8")) > 65536:
            raise ValueError(f"{path}:{line_number}: payload exceeds 64 KiB")
        samples.append(payload)
    if len(samples) < MIN_SAMPLES:
        raise ValueError(f"need at least {MIN_SAMPLES} reviewed normal requests; found {len(samples)}")
    return samples


def infer_shape(payload: str) -> str:
    """Generalize decimal runs while keeping all other observed syntax literal."""
    pieces: list[str] = []
    cursor = 0
    for match in re.finditer(r"\d+", payload):
        pieces.append(re.escape(payload[cursor:match.start()]))
        pieces.append(r"\d+")
        cursor = match.end()
    pieces.append(re.escape(payload[cursor:]))
    return "^" + "".join(pieces) + "$"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_candidate(binary: Path, samples_path: Path, profile_id: str,
                    output_path: Path, runtime_candidate_path: Path | None = None,
                    probe_report_path: Path | None = None) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", profile_id):
        raise ValueError("profile ID may contain only letters, digits, dot, underscore, and hyphen")
    samples = load_samples(samples_path)
    binary_inventory = inspect_binary(binary)
    runtime_evidence = None
    if runtime_candidate_path:
        runtime_candidate = json.loads(runtime_candidate_path.read_text(encoding="utf-8"))
        runtime_analysis = runtime_candidate.get("analysis", {})
        if runtime_analysis.get("binary_sha256") != binary_inventory["sha256"]:
            raise ValueError("runtime candidate was generated for a different executable hash")
        runtime_evidence = {
            "observed_bind_ports": runtime_analysis.get("observed_bind_ports", []),
            "observed_outbound_ips": runtime_analysis.get("observed_outbound_ips", []),
            "observed_legacy_paths": runtime_analysis.get("observed_legacy_paths", []),
            "review_warnings": runtime_analysis.get("review_warnings", []),
        }

    probe_evidence = None
    proposed_rules: list[dict[str, Any]] = []
    if probe_report_path:
        probe_evidence = json.loads(probe_report_path.read_text(encoding="utf-8"))
        if probe_evidence.get("binary_sha256") != binary_inventory["sha256"]:
            raise ValueError("probe report was generated for a different executable hash")
        if probe_evidence.get("samples_sha256") != file_sha256(samples_path):
            raise ValueError("probe report was generated from a different normal-traffic sample log")
        proposed_rules = probe_evidence.get("proposed_virtual_patch_rules", [])
        if not isinstance(proposed_rules, list):
            raise ValueError("probe report proposed_virtual_patch_rules must be a list")
        for rule in proposed_rules:
            if not isinstance(rule, dict) or not rule.get("cve_id"):
                raise ValueError("probe report contains an invalid virtual patch rule")
            if rule.get("blocked_regex"):
                re.compile(str(rule["blocked_regex"]), re.IGNORECASE)
            if rule.get("max_length") is not None and int(rule["max_length"]) < 1:
                raise ValueError("probe report contains an invalid maximum length")
            if not rule.get("blocked_regex") and rule.get("max_length") is None:
                raise ValueError("probe report contains a rule with no blocking condition")
    indices = list(range(len(samples)))
    random.Random(42).shuffle(indices)
    holdout_count = max(1, len(samples) // 5)
    holdout_indices = set(indices[:holdout_count])
    training_samples = [sample for index, sample in enumerate(samples) if index not in holdout_indices]
    holdout_samples = [sample for index, sample in enumerate(samples) if index in holdout_indices]
    # Infer accepted syntax from training data only; holdout requests must prove
    # the learned profile generalizes to unseen examples.
    shapes = sorted({infer_shape(payload) for payload in training_samples})
    training_matrix = np.asarray([payload_features(payload) for payload in training_samples], dtype=float)
    model = make_pipeline(
        StandardScaler(),
        IsolationForest(n_estimators=160, contamination=0.04, random_state=42),
    )
    model.fit(training_matrix)
    train_scores = [max(0.0, min(1.0, 0.5 - float(value) * 1.8))
                    for value in model.decision_function(training_matrix)]
    # Fit the acceptance boundary from the worst observed training example plus
    # a small margin. Calibration is intentionally measured in the same score
    # space used at inference rather than assuming a universal threshold.
    threshold = min(1.0, max(train_scores) + 0.02)
    compiled_shapes = [re.compile(shape) for shape in shapes]

    def blocked_by_candidate(payload: str) -> tuple[bool, str]:
        if not any(pattern.fullmatch(payload) for pattern in compiled_shapes):
            return True, "shape"
        score = max(0.0, min(1.0, 0.5 - float(model.decision_function(
            [payload_features(payload)]
        )[0]) * 1.8))
        return score > threshold, "model" if score > threshold else "allowed"

    training_rejected = sum(blocked_by_candidate(payload)[0] for payload in training_samples)
    holdout_rejected = sum(blocked_by_candidate(payload)[0] for payload in holdout_samples)
    longest = max(samples, key=lambda value: len(value.encode("utf-8")))
    probes = [
        ("semicolon suffix", longest + ";x"),
        ("pipe suffix", longest + "|x"),
        ("shell substitution suffix", longest + "$(x)"),
        ("oversized suffix", longest + ("A" * 256)),
    ]
    mutation_results = [
        {"probe": name, "blocked": blocked_by_candidate(payload)[0],
         "reason": blocked_by_candidate(payload)[1]}
        for name, payload in probes
    ]

    output_path.parent.mkdir(parents=True, exist_ok=True)
    model_path = output_path.with_suffix(".joblib")
    temporary_model = model_path.with_suffix(model_path.suffix + ".tmp")
    joblib.dump({"model": model}, temporary_model)
    temporary_model.replace(model_path)

    virtual_rule_false_positives = 0
    for rule in proposed_rules:
        pattern = rule.get("blocked_regex")
        compiled = re.compile(pattern, re.IGNORECASE) if pattern else None
        max_length = rule.get("max_length")
        allowed_prefixes = rule.get("allowed_prefixes") or []
        for sample in samples:
            if any(sample.startswith(str(prefix)) for prefix in allowed_prefixes):
                continue
            if (max_length is not None and len(sample.encode("utf-8")) > int(max_length)) or (
                compiled and compiled.search(sample)
            ):
                virtual_rule_false_positives += 1
    warnings = [
        "Only requests captured as legitimate were used; unseen valid workflows may be blocked.",
        "The IsolationForest flags statistical deviations, not proven vulnerabilities.",
        "Numeric runs are generalized; other variable fields remain literal in learned shapes.",
        "Test in monitor mode and replay every supported workflow before enforcement.",
        "The model artifact is a trusted local pickle and must not be loaded from an untrusted source.",
    ]
    if len(shapes) == 1:
        warnings.append("Only one request shape was observed; collect more workflow diversity.")
    if threshold >= 0.98:
        warnings.append("The statistical threshold saturated; this profile relies mainly on learned request shapes.")
    if virtual_rule_false_positives:
        warnings.append(f"Proposed virtual rules reject {virtual_rule_false_positives} captured normal requests; do not activate.")
    if training_rejected:
        warnings.append(f"Candidate rejected {training_rejected} of {len(training_samples)} training samples; do not activate.")
    if holdout_rejected:
        warnings.append(f"Candidate rejected {holdout_rejected} of {len(holdout_samples)} held-out normal samples; improve coverage before activation.")

    profile: dict[str, Any] = {
        "profile_id": profile_id,
        "profile_status": "candidate_requires_review",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "binary": {
            "path": binary_inventory["path"],
            "sha256": binary_inventory["sha256"],
            "format": binary_inventory["format"],
            "architecture": binary_inventory.get("architecture"),
            "imports": binary_inventory.get("imports", []),
        },
        "runtime_observations": runtime_evidence,
        "probe_evidence": probe_evidence,
        "proposed_virtual_patch_rules": proposed_rules,
        "behavior": {
            "sample_count": len(samples),
            "distinct_sample_count": len(set(samples)),
            "sample_log_sha256": file_sha256(samples_path),
            "allowed_patterns": shapes,
            "threshold": threshold,
            "model_file": model_path.name,
            "model_sha256": file_sha256(model_path),
            "feature_names": ["payload_length", "shannon_entropy", "non_alnum_ratio", "digit_ratio", "uppercase_ratio"],
        },
        "validation": {
            "training_sample_count": len(training_samples),
            "training_rejected": training_rejected,
            "holdout_sample_count": len(holdout_samples),
            "holdout_rejected": holdout_rejected,
            "synthetic_mutation_probes": mutation_results,
            "virtual_rule_false_positives": virtual_rule_false_positives,
            "note": "These synthetic mutations are a smoke check, not a penetration test or vulnerability proof.",
        },
        "review_warnings": warnings,
    }
    temporary_profile = output_path.with_suffix(output_path.suffix + ".tmp")
    temporary_profile.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    temporary_profile.replace(output_path)
    return output_path


def activate_candidate(candidate_path: Path, output_path: Path) -> Path:
    profile = json.loads(candidate_path.read_text(encoding="utf-8"))
    if profile.get("profile_status") != "candidate_requires_review":
        raise ValueError("input is not a review-required candidate")
    behavior = profile.get("behavior", {})
    validation = profile.get("validation", {})
    if not profile.get("binary", {}).get("sha256") or not behavior.get("sample_log_sha256"):
        raise ValueError("candidate is missing executable or sample provenance")
    if validation.get("training_rejected", 1) != 0:
        raise ValueError("candidate rejected training samples; collect or review a better baseline")
    if validation.get("holdout_sample_count", 0) < 1:
        raise ValueError("candidate has no held-out normal requests")
    if validation.get("holdout_rejected", 1) != 0:
        raise ValueError("candidate rejected held-out normal requests; improve coverage before activation")
    if validation.get("virtual_rule_false_positives", 1) != 0:
        raise ValueError("candidate virtual rules reject normal samples")
    mutations = validation.get("synthetic_mutation_probes", [])
    if len(mutations) < 4 or any(not probe.get("blocked") for probe in mutations):
        raise ValueError("candidate failed one or more synthetic mutation checks")
    model_path = (candidate_path.parent / behavior.get("model_file", "")).resolve()
    if candidate_path.parent.resolve() not in model_path.parents or not model_path.is_file():
        raise ValueError("candidate model artifact is missing or outside its profile directory")
    if file_sha256(model_path) != behavior.get("model_sha256"):
        raise ValueError("candidate model artifact hash does not match the candidate metadata")
    if output_path.parent.resolve() != candidate_path.parent.resolve():
        raise ValueError("active profile must stay beside its model artifact")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rules_path = output_path.with_suffix(".rules.json")
    rules_tmp = rules_path.with_suffix(rules_path.suffix + ".tmp")
    rules_tmp.write_text(json.dumps({"rules": profile.get("proposed_virtual_patch_rules", [])}, indent=2) + "\n",
                          encoding="utf-8")
    rules_tmp.replace(rules_path)
    profile["profile_status"] = "active"
    profile["activated_at"] = datetime.now(timezone.utc).isoformat()
    profile["activation_note"] = "Explicitly approved by operator; validation evidence is operator supplied."
    profile["virtual_patch_rules_file"] = rules_path.name
    temporary = output_path.with_suffix(output_path.suffix + ".tmp")
    temporary.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    temporary.replace(output_path)
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build or explicitly activate a per-service behavior profile.")
    parser.add_argument("--binary", type=Path, help="Legacy executable used for this service")
    parser.add_argument("--samples", type=Path, help="JSONL of reviewed legitimate proxy samples")
    parser.add_argument("--profile-id", help="Stable service profile ID")
    parser.add_argument("--runtime-candidate", type=Path,
                        help="Optional same-binary runtime observation candidate from neutron-run --learn")
    parser.add_argument("--probe-report", type=Path,
                        help="Optional same-binary isolated black-box probe report")
    parser.add_argument("--output", type=Path, help="Candidate or active profile output path")
    parser.add_argument("--activate", type=Path, help="Explicitly activate a reviewed candidate profile")
    parser.add_argument("--approve", action="store_true", help="Confirm human review when using --activate")
    args = parser.parse_args()
    try:
        if args.activate:
            if not args.approve:
                raise ValueError("activation requires --approve after reviewing the candidate")
            output = args.output or args.activate.with_name(args.activate.stem + ".active.json")
            result = activate_candidate(args.activate, output)
        else:
            if not args.binary or not args.samples or not args.profile_id:
                raise ValueError("building requires --binary, --samples, and --profile-id")
            output = args.output or ENGINE_DIR / "profiles" / "candidates" / f"{args.profile_id}.candidate.json"
            result = build_candidate(args.binary, args.samples, args.profile_id, output,
                                     args.runtime_candidate, args.probe_report)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(result.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
