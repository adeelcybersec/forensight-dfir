"""
ml/train_model.py

IsolationForest retraining pipeline for ForenSight.

Trains on real captured packet data stored in  data/logs/packets.json
(the same log that packet_sniffer.py appends to on every live capture).
Once training is done the new model is saved over the bundled
app/ml/models/anomaly_model.pkl and predict.py is told to hot-swap it.

Usage (CLI):
    python -m app.ml.train_model

    Optional flags:
      --min-samples  N     Minimum rows needed before training starts (default 500)
      --contamination F    IsolationForest contamination parameter (default 0.05)
      --no-reload          Do NOT hot-swap the running model after saving

Environment variables (all optional):
    FORENSIGHT_MIN_SAMPLES    overrides --min-samples
    FORENSIGHT_CONTAMINATION  overrides --contamination

Exit codes:
    0 — success
    1 — not enough data
    2 — training error
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from typing import List, Dict

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

from app.ml.feature_extractor import extract_features_for_columns, FEATURE_COLUMNS

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_PACKET_LOG = os.path.join(_BASE_DIR, "data", "logs", "packets.json")
_MODEL_PATH = os.path.join(_BASE_DIR, "app", "ml", "models", "anomaly_model.pkl")
_MODEL_BACKUP_DIR = os.path.join(_BASE_DIR, "data", "model_backups")

DEFAULT_MIN_SAMPLES = int(os.getenv("FORENSIGHT_MIN_SAMPLES", "500"))
DEFAULT_CONTAMINATION = float(os.getenv("FORENSIGHT_CONTAMINATION", "0.05"))


# --------------------------------------------------------------------------- #
# Public entry-point
# --------------------------------------------------------------------------- #

def train(
    min_samples: int = DEFAULT_MIN_SAMPLES,
    contamination: float = DEFAULT_CONTAMINATION,
    reload_after: bool = True,
) -> dict:
    """
    Load captured packets, train IsolationForest, save model.

    Returns a summary dict with training statistics.
    Raises RuntimeError if there is insufficient data.
    """
    logger.info("=== ForenSight IsolationForest Retraining Pipeline ===")

    # ── 1. Load data ──────────────────────────────────────────────────────────
    packets = _load_packets()
    logger.info(f"Loaded {len(packets)} packet records from {_PACKET_LOG}")

    if len(packets) < min_samples:
        raise RuntimeError(
            f"Not enough data: {len(packets)} packets found, "
            f"need at least {min_samples}.  "
            f"Run the monitor for longer to collect more traffic."
        )

    # ── 2. Feature engineering ────────────────────────────────────────────────
    df = extract_features_for_columns(packets, FEATURE_COLUMNS)
    logger.info(f"Feature matrix: {df.shape[0]} rows × {df.shape[1]} columns")
    logger.info(f"Columns: {list(df.columns)}")

    # Drop rows with NaN (shouldn't happen but be safe)
    df = df.dropna()
    if df.empty:
        raise RuntimeError("Feature matrix is empty after dropping NaN rows.")

    # ── 3. Train / validation split ───────────────────────────────────────────
    # IsolationForest is unsupervised so we don't need labels, but we hold out
    # 20 % to confirm the model scores are sane (anomaly rate should be ~contamination).
    train_df, val_df = train_test_split(df, test_size=0.20, random_state=42)
    logger.info(f"Train rows: {len(train_df)}  |  Validation rows: {len(val_df)}")

    # ── 4. Fit model ──────────────────────────────────────────────────────────
    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        max_features=1.0,
        bootstrap=False,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(train_df)
    logger.info("IsolationForest training complete")

    # ── 5. Validation stats ───────────────────────────────────────────────────
    val_preds = model.predict(val_df)          # -1 anomaly, 1 normal
    anomaly_rate = float(np.mean(val_preds == -1))
    val_scores = model.decision_function(val_df)
    normalised = 0.5 - val_scores             # higher = more anomalous
    normalised = np.clip(normalised, 0.0, 1.0)

    logger.info(f"Validation anomaly rate : {anomaly_rate:.3f}  (target ≈ {contamination:.3f})")
    logger.info(f"Normalised score — mean : {normalised.mean():.4f}  |  std : {normalised.std():.4f}")
    logger.info(f"Normalised score — p95  : {np.percentile(normalised, 95):.4f}")

    # ── 6. Back up existing model ─────────────────────────────────────────────
    if os.path.exists(_MODEL_PATH):
        os.makedirs(_MODEL_BACKUP_DIR, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_path = os.path.join(_MODEL_BACKUP_DIR, f"anomaly_model_{ts}.pkl")
        import shutil
        shutil.copy2(_MODEL_PATH, backup_path)
        logger.info(f"Previous model backed up to {backup_path}")

    # ── 7. Save new model ─────────────────────────────────────────────────────
    os.makedirs(os.path.dirname(_MODEL_PATH), exist_ok=True)
    joblib.dump(model, _MODEL_PATH)
    model_size_kb = os.path.getsize(_MODEL_PATH) / 1024
    logger.info(f"Model saved to {_MODEL_PATH} ({model_size_kb:.1f} KB)")

    # ── 8. Hot-swap running model ─────────────────────────────────────────────
    if reload_after:
        try:
            from app.ml.predict import reload_model
            reload_model()
            logger.info("Running model hot-swapped — no restart needed")
        except Exception as exc:
            logger.warning(f"Hot-swap failed (server may not be running): {exc}")

    # ── 9. Return summary ─────────────────────────────────────────────────────
    summary = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "training_rows": int(len(train_df)),
        "validation_rows": int(len(val_df)),
        "features": list(df.columns),
        "contamination": contamination,
        "validation_anomaly_rate": round(anomaly_rate, 4),
        "val_score_mean": round(float(normalised.mean()), 4),
        "val_score_p95": round(float(np.percentile(normalised, 95)), 4),
        "model_path": _MODEL_PATH,
        "model_size_kb": round(model_size_kb, 1),
    }
    logger.info("=== Training complete ===")
    return summary


# --------------------------------------------------------------------------- #
# Data loader
# --------------------------------------------------------------------------- #

def _load_packets() -> List[Dict]:
    """
    Read data/logs/packets.json — each line is a JSON array of packet dicts
    written by packet_sniffer._append_to_log().
    """
    if not os.path.exists(_PACKET_LOG):
        return []

    packets: List[Dict] = []
    try:
        with open(_PACKET_LOG, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    batch = json.loads(line)
                    if isinstance(batch, list):
                        packets.extend(batch)
                    elif isinstance(batch, dict):
                        packets.append(batch)
                except json.JSONDecodeError:
                    continue
    except Exception as exc:
        logger.warning(f"[TrainModel] Log read error: {exc}")

    return packets


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m app.ml.train_model",
        description="Retrain the ForenSight IsolationForest on captured traffic.",
    )
    parser.add_argument(
        "--min-samples",
        type=int,
        default=DEFAULT_MIN_SAMPLES,
        metavar="N",
        help=f"Minimum packet rows required (default: {DEFAULT_MIN_SAMPLES})",
    )
    parser.add_argument(
        "--contamination",
        type=float,
        default=DEFAULT_CONTAMINATION,
        metavar="F",
        help=f"Expected anomaly fraction 0–0.5 (default: {DEFAULT_CONTAMINATION})",
    )
    parser.add_argument(
        "--no-reload",
        action="store_true",
        default=False,
        help="Skip hot-swapping the running model after saving",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    try:
        result = train(
            min_samples=args.min_samples,
            contamination=args.contamination,
            reload_after=not args.no_reload,
        )
        print("\n=== Training Summary ===")
        for key, value in result.items():
            print(f"  {key:30s}: {value}")
        sys.exit(0)
    except RuntimeError as exc:
        logger.error(f"Training aborted: {exc}")
        sys.exit(1)
    except Exception as exc:
        logger.exception(f"Unexpected training error: {exc}")
        sys.exit(2)
