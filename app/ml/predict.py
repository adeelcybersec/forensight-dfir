"""
ml/predict.py

Loads anomaly_model.pkl and runs inference on live packet data.

The .pkl is a dict bundle produced by build_model.py:
    {
        "pipeline":       sklearn Pipeline (RobustScaler + IsolationForest),
        "feature_names":  list[str],   # 12 columns
        "roc_auc":        float,
        "detection_rate": float,
        ...
    }

For backwards compatibility the loader also accepts a bare Pipeline object
(the old format produced by the previous bundled model).
"""

import logging
import os
from typing import Dict, List, Optional

import joblib
import pandas as pd

from app.core.config import settings
from app.ml.feature_extractor import extract_features, extract_features_for_columns

logger = logging.getLogger(__name__)

# Module-level cache — loaded once at first predict call, or on reload_model()
_bundle: Optional[Dict] = None


def _load_bundle() -> Dict:
    """
    Load the pkl file and normalise it into a consistent dict bundle.
    Supports both the new dict format and the legacy bare-Pipeline format.
    """
    path = settings.ml_model_path
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Model not found at '{path}'. "
            "Run build_model.py to generate anomaly_model.pkl."
        )

    raw = joblib.load(path)

    if isinstance(raw, dict):
        # New format from build_model.py
        bundle = raw
    else:
        # Legacy format: bare Pipeline object
        bundle = {
            "pipeline":      raw,
            "feature_names": list(getattr(raw, "feature_names_in_", [])),
        }

    logger.info(
        f"[ML] Model loaded from {path} | "
        f"AUC={bundle.get('roc_auc','?')} | "
        f"Features={len(bundle.get('feature_names', []))}"
    )
    return bundle


def _get_bundle() -> Dict:
    global _bundle
    if _bundle is None:
        _bundle = _load_bundle()
    return _bundle


def reload_model() -> Dict:
    """Hot-swap the model without restarting the server."""
    global _bundle
    _bundle = None
    return _get_bundle()


def model_info() -> Dict:
    """Return metadata about the currently loaded model (no inference)."""
    bundle = _get_bundle()
    return {k: v for k, v in bundle.items() if k != "pipeline"}


def predict_anomalies(packet_data: List[Dict]) -> List[Dict]:
    """
    Run anomaly detection on a list of packet dicts.

    Returns one result dict per packet:
        src, dst, protocol, prediction (-1/1), anomaly_score (0-1), is_anomaly
    """
    if not packet_data:
        return []

    bundle   = _get_bundle()
    pipeline = bundle["pipeline"]
    feature_names: list = bundle.get("feature_names") or []

    # Build feature matrix
    if feature_names:
        df = extract_features_for_columns(packet_data, feature_names)
    else:
        df = extract_features(packet_data)

    if df.empty:
        return []

    preds  = pipeline.predict(df)           # -1 = anomaly, 1 = normal
    scores = pipeline.decision_function(df)

    results = []
    for i, p in enumerate(packet_data):
        # Normalise score to [0, 1] — higher means more anomalous
        raw_score    = float(scores[i])
        anomaly_score = round(max(0.0, min(1.0, 0.5 - raw_score)), 4)

        results.append({
            "src":           p.get("src"),
            "dst":           p.get("dst"),
            "protocol":      p.get("protocol"),
            "src_port":      p.get("src_port"),
            "dst_port":      p.get("dst_port"),
            "prediction":    int(preds[i]),         # -1 anomaly / 1 normal
            "anomaly_score": anomaly_score,
            "is_anomaly":    bool(preds[i] == -1),
        })

    return results
