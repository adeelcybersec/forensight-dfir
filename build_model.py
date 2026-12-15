"""Train, evaluate and version the IsolationForest anomaly model.

    python build_model.py            # writes models/iforest.joblib and models/model_card.json

Dataset: ForenSight's deterministic synthetic lab traffic (app/lab/synth.py). It is used
because it has exact ground truth and is freely redistributable. It is NOT real-world
traffic, so the metrics below describe behaviour on this lab only; see docs/MODEL_CARD.md.

Method:
  * Train on benign-only windows (unsupervised novelty detection), seeds 100-104.
  * Threshold = 99th percentile of training scores (targets ~1% false positives).
  * Test on unseen benign seeds 200-202 plus every attack scenario (seeds 300+).
  * A window is labelled malicious when its source IP is the scenario's attacker
    (for the spoofed SYN flood: any of the spoofed sources).
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.detection.sources import packet_to_event
from app.lab import synth
from app.ml.features import FEATURES, window_features

ROOT = Path(__file__).resolve().parent
OUT_MODEL = ROOT / "models" / "iforest.joblib"
OUT_CARD = ROOT / "models" / "model_card.json"
WINDOW = 60
MIN_PACKETS = 5
VERSION = "1.0.0"


def matrix_for(packets, attacker_pred=None):
    events = [e for e in (packet_to_event(p) for p in packets) if e]
    keys, X = window_features(events, WINDOW)
    keep = X[:, 0] >= MIN_PACKETS
    keys = [k for k, m in zip(keys, keep, strict=True) if m]
    X = X[keep]
    y = np.array([1 if attacker_pred and attacker_pred(src) else 0 for src, _ in keys], dtype=int)
    return X, y


def main() -> int:
    print("Generating benign training traffic (seeds 100-104)...")
    train = np.vstack(
        [matrix_for(synth.benign(s, s * 100_000.0, 1800, 25).packets)[0] for s in range(100, 105)]
    )
    pipe = Pipeline(
        [
            ("scale", StandardScaler()),
            ("iforest", IsolationForest(n_estimators=200, contamination="auto", random_state=42)),
        ]
    )
    pipe.fit(train)
    train_scores = -pipe.decision_function(train)
    threshold = float(np.percentile(train_scores, 99))

    print("Building test set (benign seeds 200-202 + attack scenarios)...")
    Xs, ys, per_scenario = [], [], {}
    for s in range(200, 203):
        X, y = matrix_for(synth.benign(s, s * 100_000.0, 1800, 25).packets)
        Xs.append(X)
        ys.append(y)
    for i, attack in enumerate(synth.ATTACKS):
        sc = attack(300 + i, 50_000_000.0 + i * 10_000)
        if sc.attacker:
            pred = (lambda a: lambda src: src == a)(sc.attacker)
        else:  # spoofed flood sources
            pred = lambda src: src.startswith("203.0.113.")  # noqa: E731
        X, y = matrix_for(sc.packets, pred)
        if y.sum():
            flagged = (-pipe.decision_function(X[y == 1]) > threshold).mean()
            per_scenario[sc.name] = {
                "malicious_windows": int(y.sum()),
                "recall": round(float(flagged), 3),
            }
        Xs.append(X)
        ys.append(y)
    X_test, y_test = np.vstack(Xs), np.concatenate(ys)
    pred = (-pipe.decision_function(X_test) > threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, pred, labels=[0, 1]).ravel()
    metrics = {
        "precision": round(float(precision_score(y_test, pred, zero_division=0)), 3),
        "recall": round(float(recall_score(y_test, pred, zero_division=0)), 3),
        "f1": round(float(f1_score(y_test, pred, zero_division=0)), 3),
        "false_positive_rate": round(float(fp / max(fp + tn, 1)), 4),
        "confusion": {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)},
        "per_scenario_recall": per_scenario,
    }
    card = {
        "version": VERSION,
        "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "algorithm": "StandardScaler + IsolationForest(n_estimators=200, random_state=42)",
        "features": FEATURES,
        "window_seconds": WINDOW,
        "min_packets": MIN_PACKETS,
        "threshold": round(threshold, 4),
        "dataset": "ForenSight synthetic lab traffic (app/lab/synth.py); NOT real-world data",
        "train_windows": len(train),
        "test_windows": len(y_test),
        "test_malicious_windows": int(y_test.sum()),
        "metrics": metrics,
        "sklearn_version": sklearn.__version__,
    }
    OUT_MODEL.parent.mkdir(exist_ok=True)
    joblib.dump({**card, "pipeline": pipe}, OUT_MODEL)
    OUT_CARD.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(card, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
