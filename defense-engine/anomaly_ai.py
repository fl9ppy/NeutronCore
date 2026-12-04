"""Synthetic baseline IsolationForest for legacy medical command traffic."""

from __future__ import annotations

import math
import random
import re
from collections import Counter

from sklearn.ensemble import IsolationForest
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


def payload_features(payload: str) -> list[float]:
    length = len(payload.encode("utf-8"))
    counts = Counter(payload)
    entropy = -sum((count / max(len(payload), 1)) * math.log2(count / max(len(payload), 1)) for count in counts.values())
    size = max(len(payload), 1)
    return [
        float(length),
        entropy,
        sum(not char.isalnum() for char in payload) / size,
        sum(char.isdigit() for char in payload) / size,
        sum(char.isupper() for char in payload) / size,
    ]


class AnomalyDetector:
    def __init__(self, threshold: float = 0.62, random_state: int = 42) -> None:
        rng = random.Random(random_state)
        training: list[list[float]] = []
        # 500 varied but valid commands give the model a small, reproducible baseline.
        for index in range(500):
            payload = "PING" if index % 2 == 0 else f"GET_SCAN:{rng.randrange(0, 10000):04d}"
            # Small benign whitespace variation models real TCP clients.
            if rng.random() < 0.12:
                payload += " "
            training.append(payload_features(payload))
        self.model = make_pipeline(StandardScaler(), IsolationForest(
            n_estimators=160, contamination=0.04, random_state=random_state
        ))
        self.model.fit(training)
        self.threshold = threshold

    def score(self, payload: str) -> float:
        # IsolationForest's decision function is higher for inliers. Convert its
        # offset-relative value to a bounded, intuitive anomaly score.
        decision = float(self.model.decision_function([payload_features(payload)])[0])
        return max(0.0, min(1.0, 0.5 - decision * 1.8))

    def is_anomalous(self, payload: str, score: float | None = None) -> bool:
        value = self.score(payload) if score is None else score
        known_shape = payload == "PING" or bool(re.fullmatch(r"GET_SCAN:\d{4}", payload))
        return value >= self.threshold or not known_shape
