#!/usr/bin/env python3
"""Explicitly approve and bind a candidate ruleset to the analyzed executable."""

import argparse
import hashlib
import json
import re
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Review and activate an AI-proposed rules candidate.")
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--binary", type=Path, required=True, help="Executable to bind the ruleset to")
    parser.add_argument("--rules", type=Path, default=Path("rules.json"))
    parser.add_argument("--approve", action="store_true", help="Required explicit activation flag")
    args = parser.parse_args()
    candidate = json.loads(args.candidate.read_text(encoding="utf-8"))
    binary_hash = sha256(args.binary)
    if candidate.get("binary_sha256") != binary_hash:
        parser.error("candidate hash does not match --binary; re-analyze the executable")
    ruleset = json.loads(args.rules.read_text(encoding="utf-8")) if args.rules.exists() else {
        "version": 1, "rules": []
    }
    old_hash = ruleset.get("binary_sha256")
    if old_hash and old_hash != binary_hash:
        parser.error("existing rules file is bound to another executable; use a separate rules file")
    merged = list(ruleset.get("rules", []))
    known = {rule.get("id") for rule in merged}
    for rule in candidate.get("rules", []):
        try:
            re.compile(rule["pattern"])
        except re.error as exc:
            parser.error(f"invalid candidate regex: {exc}")
        if rule["id"] not in known:
            merged.append({k: rule[k] for k in ("id", "pattern", "reason")})
            known.add(rule["id"])
    print(f"Candidate for {args.binary} ({binary_hash})")
    print(candidate.get("rationale", "No rationale supplied."))
    for rule in candidate.get("rules", []):
        print(f"  {rule['id']}: /{rule['pattern']}/ — {rule['reason']} [evidence: {rule.get('evidence', '')}]")
    if not args.approve:
        print("\nReview only. Rerun with --approve to activate these rules.")
        return 0
    ruleset.update({"version": 1, "binary_sha256": binary_hash, "rules": merged})
    args.rules.write_text(json.dumps(ruleset, indent=2) + "\n", encoding="utf-8")
    print(f"Activated {len(candidate.get('rules', []))} candidate rule(s) in {args.rules}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
