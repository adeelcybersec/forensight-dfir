"""Load the versioned IsolationForest bundle produced by build_model.py and score windows."""

from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.detection.events import Detection, NetEvent
from app.ml.features import FEATURES, window_features

log = logging.getLogger(__name__)


@lru_cache(maxsize=4)
def load_bundle(path: str) -> dict[str, Any] | None:
    p = Path(path)
    if not p.exists():
        log.info("No ML model at %s; run `python build_model.py` to create one", p)
        return None
    # joblib uses pickle: only load model files you built yourself (never untrusted uploads).
    bundle: dict[str, Any] = joblib.load(p)  # nosec B301 - local, self-built artifact
    if bundle.get("features") != FEATURES:
        log.warning("Model feature list does not match this code version; ML disabled")
        return None
    return bundle


def anomaly_scores(bundle: dict[str, Any], matrix: np.ndarray) -> np.ndarray:
    """Higher = more anomalous (negated IsolationForest decision function)."""
    return -bundle["pipeline"].decision_function(matrix)


def run_ml(
    events: list[NetEvent], model_path: str, window_seconds: int, min_packets: int
) -> list[Detection]:
    bundle = load_bundle(model_path)
    if bundle is None or not events:
        return []
    keys, matrix = window_features(events, window_seconds)
    if len(keys) == 0:
        return []
    scores = anomaly_scores(bundle, matrix)
    threshold = float(bundle["threshold"])
    out = []
    for (src, _w), row, score in zip(keys, matrix, scores, strict=True):
        if row[0] < min_packets or score <= threshold:
            continue
        out.append(
            Detection(
                rule_id="fs-ml-iforest",
                title="Anomalous host behaviour (ML)",
                severity="medium" if score > threshold + 0.1 else "low",
                engine="ml",
                src_ip=src,
                description=f"IsolationForest score {score:.3f} above threshold {threshold:.3f}. "
                "Anomaly means 'unusual compared with the training baseline', not 'malicious'.",
                details={
                    "score": round(float(score), 4),
                    "threshold": round(threshold, 4),
                    "model_version": bundle.get("version"),
                    "features": dict(zip(FEATURES, (round(float(x), 3) for x in row), strict=True)),
                },
            )
        )
    return out
