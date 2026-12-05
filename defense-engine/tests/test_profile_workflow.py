from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ENGINE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ENGINE_DIR))

from anomaly_ai import AnomalyDetector  # noqa: E402
from profile_builder import activate_candidate, build_candidate  # noqa: E402
from proxy import DefenseProxy  # noqa: E402


class ProfileWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="neutron-profile-test-")
        self.root = Path(self.temp.name)
        self.samples = self.root / "normal.jsonl"
        with self.samples.open("w", encoding="utf-8") as stream:
            for index in range(40):
                payload = "PING" if index % 2 == 0 else f"GET_SCAN:{1000 + index:04d}"
                stream.write(json.dumps({"payload": payload}) + "\n")
        self.candidate = self.root / "service.candidate.json"
        build_candidate(Path(sys.executable), self.samples, "service-test", self.candidate)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_candidate_has_holdout_and_mutation_evidence(self) -> None:
        profile = json.loads(self.candidate.read_text(encoding="utf-8"))
        validation = profile["validation"]
        self.assertEqual(validation["holdout_sample_count"], 8)
        self.assertEqual(validation["holdout_rejected"], 0)
        self.assertEqual(validation["training_rejected"], 0)
        self.assertTrue(all(item["blocked"] for item in validation["synthetic_mutation_probes"]))
        self.assertEqual(profile["profile_status"], "candidate_requires_review")

    def test_activation_rejects_failed_holdout(self) -> None:
        profile = json.loads(self.candidate.read_text(encoding="utf-8"))
        profile["validation"]["holdout_rejected"] = 1
        failed = self.root / "failed.candidate.json"
        failed.write_text(json.dumps(profile), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "held-out normal requests"):
            activate_candidate(failed, self.root / "failed.active.json")

    def test_activated_model_is_binary_bound_and_filters_mutations(self) -> None:
        active = activate_candidate(self.candidate, self.root / "service.active.json")
        expected_hash = json.loads(active.read_text(encoding="utf-8"))["binary"]["sha256"]
        with patch.dict(os.environ, {"ANOMALY_BINARY_SHA256": expected_hash}):
            detector = AnomalyDetector(profile_path=active)
        self.assertFalse(detector.is_anomalous("PING"))
        self.assertFalse(detector.is_anomalous("GET_SCAN:1234"))
        self.assertTrue(detector.is_anomalous("GET_SCAN:1234;run"))

    def test_wrong_binary_hash_refuses_model_load(self) -> None:
        active = activate_candidate(self.candidate, self.root / "service.active.json")
        with patch.dict(os.environ, {"ANOMALY_BINARY_SHA256": "wrong-hash"}):
            with self.assertRaisesRegex(ValueError, "must match the binary"):
                AnomalyDetector(profile_path=active)

    def test_learning_capture_is_opt_in_and_private(self) -> None:
        capture = self.root / "private" / "samples.jsonl"
        proxy = DefenseProxy(None, None, None, {})
        with patch.dict(os.environ, {"PROFILE_LEARN_LOG": str(capture)}):
            proxy._record_learning_sample("GET_SCAN:1234")
        self.assertEqual(capture.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(capture.read_text())["payload"], "GET_SCAN:1234")


if __name__ == "__main__":
    unittest.main()
