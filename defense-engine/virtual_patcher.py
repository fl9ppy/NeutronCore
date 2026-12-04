"""Hot-reloadable payload rules for the defense proxy."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


class VirtualPatcher:
    def __init__(self, rules_path: str | Path | None = None) -> None:
        self.rules_path = Path(rules_path or Path(__file__).with_name("rules.json"))
        self._mtime_ns = -1
        self._rules: list[dict[str, Any]] = []
        self.reload()

    def reload(self) -> None:
        try:
            stat = self.rules_path.stat()
            if stat.st_mtime_ns == self._mtime_ns:
                return
            data = json.loads(self.rules_path.read_text(encoding="utf-8"))
            rules = data.get("rules", data) if isinstance(data, dict) else data
            if not isinstance(rules, list):
                raise ValueError("rules.json must contain a list of rules")
            for rule in rules:
                if not isinstance(rule, dict) or not rule.get("cve_id"):
                    raise ValueError("each rule must be an object with cve_id")
                if rule.get("blocked_regex"):
                    re.compile(str(rule["blocked_regex"]), re.IGNORECASE)
            self._rules = rules
            self._mtime_ns = stat.st_mtime_ns
        except FileNotFoundError:
            self._rules = []
            self._mtime_ns = -1

    @property
    def rules(self) -> list[dict[str, Any]]:
        self.reload()
        return list(self._rules)

    def add_rule(self, rule: dict[str, Any]) -> None:
        candidate = dict(rule)
        if not candidate.get("cve_id"):
            raise ValueError("cve_id is required")
        if candidate.get("blocked_regex"):
            re.compile(str(candidate["blocked_regex"]), re.IGNORECASE)
        rules = self.rules
        rules = [item for item in rules if item.get("cve_id") != candidate["cve_id"]]
        rules.append(candidate)
        self.rules_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.rules_path.with_suffix(self.rules_path.suffix + ".tmp")
        temp_path.write_text(json.dumps({"rules": rules}, indent=2) + "\n", encoding="utf-8")
        temp_path.replace(self.rules_path)
        self._mtime_ns = -1
        self.reload()

    def inspect(self, payload: str) -> dict[str, Any] | None:
        self.reload()
        for rule in self._rules:
            prefixes = rule.get("allowed_prefixes") or []
            if any(payload.startswith(str(prefix)) for prefix in prefixes):
                continue
            max_length = rule.get("max_length")
            if max_length is not None and len(payload.encode("utf-8")) > int(max_length):
                return rule
            pattern = rule.get("blocked_regex")
            if pattern and re.search(str(pattern), payload, re.IGNORECASE):
                return rule
        return None
