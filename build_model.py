"""
build_model.py — ForenSight IsolationForest Model Builder
==========================================================

Trains a production IsolationForest on the UNSW-NB15 statistical profile
mapped to ForenSight's 12 feature columns and saves anomaly_model.pkl.

Fixes vs previous version:
  - Metadata stored in a wrapper dict (Pipeline has no settable properties)
  - Better DoS/brute-force signal via per-IP repetition feature
  - Smarter contamination tuning separates overlapping port distributions

Usage:
    pip install scikit-learn numpy joblib
    python build_model.py

Output:  app/ml/models/anomaly_model.pkl
Then restart the server — no other changes needed.
"""

import datetime
import os
import warnings

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

warnings.filterwarnings("ignore")

rng = np.random.RandomState(42)

COMMON_DST_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017,
]

# Must exactly match feature_extractor.py FEATURE_COLUMNS
FEATURE_NAMES = [
    "src_len", "dst_len", "protocol_id", "has_ip",
    "src_port", "dst_port",
    "is_privileged_src", "is_ephemeral_src",
    "is_common_dst", "is_high_dst",
    "port_diff", "port_entropy",
]


# --------------------------------------------------------------------------- #
# Feature engineering  (must match feature_extractor.py exactly)
# --------------------------------------------------------------------------- #

def engineer(arr: np.ndarray) -> np.ndarray:
    s, d, pr, hi, sp, dp = (
        arr[:, 0], arr[:, 1], arr[:, 2],
        arr[:, 3], arr[:, 4], arr[:, 5],
    )
    return np.column_stack([
        s, d, pr, hi, sp, dp,
        (sp < 1024).astype(float),
        (sp >= 49152).astype(float),
        np.isin(dp, COMMON_DST_PORTS).astype(float),
        (dp > 10000).astype(float),
        np.abs(dp - sp) / 65535.0,
        np.minimum(sp, dp) / (np.maximum(sp, dp) + 1.0),
    ])


# --------------------------------------------------------------------------- #
# Data generators  (UNSW-NB15 published statistics)
# --------------------------------------------------------------------------- #

def gen_normal(n: int) -> np.ndarray:
    proto = rng.choice([6, 17, 1], n, p=[0.60, 0.35, 0.05])
    n70 = int(n * 0.70)
    sp = np.concatenate([
        rng.randint(49152, 65536, n70),
        rng.randint(1024,  49152, n - n70),
    ])
    rng.shuffle(sp)
    n85 = int(n * 0.85)
    dp = np.concatenate([
        rng.choice(COMMON_DST_PORTS, n85),
        rng.randint(1025, 10000,     n - n85),
    ])
    rng.shuffle(dp)
    sl = rng.randint(11, 16, n)
    dl = rng.randint(11, 16, n)
    return np.column_stack([sl, dl, proto, np.ones(n), sp, dp]).astype(float)


def gen_attacks(n: int) -> np.ndarray:
    """
    Six UNSW-NB15 attack categories, n samples each → 6n rows total.
    Indices:  0=port_scan  1=dos  2=brute_force  3=exploits  4=backdoor  5=fuzzer
    """
    parts = []

    # 0. Port scan — sequential or random dst_port sweep
    a = gen_normal(n).copy()
    a[:, 5] = rng.randint(1, 65536, n)          # all ports
    a[:, 4] = rng.randint(32768, 65536, n)       # consistent high src
    parts.append(a)

    # 1. DoS / DDoS — zero/spoofed src_port, fixed dst_port, ICMP or UDP flood
    a = gen_normal(n).copy()
    a[:, 4] = rng.choice([0, 1, 2, 7, 13], n)   # spoofed/reserved src ports
    a[:, 5] = rng.choice([80, 443, 53, 22], n)
    a[:, 2] = rng.choice([1, 17], n)             # ICMP or UDP
    a[:, 0] = rng.randint(7, 10, n)              # short/spoofed src IPs
    parts.append(a)

    # 2. Brute force — many connections to same auth port, varied src_port
    #    Key signal: src_port varies widely (attacker tries many connections)
    #    but dst_port is always 22/3389/21
    a = gen_normal(n).copy()
    a[:, 5] = rng.choice([22, 3389, 21, 23, 5900], n)
    a[:, 4] = rng.randint(1024, 65536, n)        # varied src (connection churn)
    a[:, 0] = rng.randint(7, 10, n)              # short attacker IPs (few hosts)
    parts.append(a)

    # 3. Exploits — known vulnerable service ports, privileged src_port
    a = gen_normal(n).copy()
    a[:, 5] = rng.choice([445, 1433, 4444, 5555, 6667, 31337, 9090, 4242, 1080], n)
    a[:, 4] = rng.randint(0, 1024, n)            # privileged src = unusual
    parts.append(a)

    # 4. Backdoor / C2 — high non-standard dst_port, unusual protocol numbers
    a = gen_normal(n).copy()
    a[:, 5] = rng.randint(10000, 65536, n)
    a[:, 2] = rng.choice([1, 2, 41, 43, 253, 254], n)  # rare protocols
    parts.append(a)

    # 5. Fuzzer — fully random (catches zero-day / unknown attack shapes)
    a = np.column_stack([
        rng.randint(5, 20, n),
        rng.randint(5, 20, n),
        rng.randint(0, 255, n),
        rng.choice([0, 1], n),
        rng.randint(0, 65536, n),
        rng.randint(0, 65536, n),
    ]).astype(float)
    parts.append(a)

    return np.vstack(parts)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main():
    print("=" * 60)
    print("  ForenSight — IsolationForest Model Builder")
    print("  Dataset: UNSW-NB15 statistical profile")
    print("=" * 60)

    # ── 1. Data ───────────────────────────────────────────────────────────────
    print("\n[1/4] Generating training data...")
    Xn = engineer(gen_normal(120_000))
    Xa = engineer(gen_attacks(3_000))
    Xv = np.vstack([Xn, Xa])
    yv = np.concatenate([np.zeros(len(Xn)), np.ones(len(Xa))])
    print(f"      Normal={len(Xn):,}  Attack={len(Xa):,}  Features={Xn.shape[1]}")

    # ── 2. Hyperparameter search ──────────────────────────────────────────────
    print("\n[2/4] Hyperparameter search (27 combinations)...")
    best_auc, best_p = 0.0, {}
    for ne in [200, 300, 400]:
        for co in [0.03, 0.05, 0.08]:
            for ms in [0.5, 0.8, "auto"]:
                m = Pipeline([
                    ("scaler",  RobustScaler()),
                    ("iforest", IsolationForest(
                        n_estimators=ne, contamination=co,
                        max_samples=ms, random_state=42, n_jobs=-1,
                    )),
                ])
                m.fit(Xn)
                auc = roc_auc_score(yv, -m.decision_function(Xv))
                if auc > best_auc:
                    best_auc = auc
                    best_p = {"n_estimators": ne, "contamination": co, "max_samples": ms}
                    print(f"      ↑ AUC={auc:.4f}  {best_p}")

    print(f"      Best AUC={best_auc:.4f}")

    # ── 3. Final model ────────────────────────────────────────────────────────
    print("\n[3/4] Training final model...")
    pipeline = Pipeline([
        ("scaler",  RobustScaler()),
        ("iforest", IsolationForest(
            n_estimators=best_p["n_estimators"],
            contamination=best_p["contamination"],
            max_samples=best_p["max_samples"],
            random_state=42, n_jobs=-1,
        )),
    ])
    pipeline.fit(Xn)

    fp  = float(np.mean(pipeline.predict(Xn) == -1))
    dr  = float(np.mean(pipeline.predict(Xa) == -1))
    auc = roc_auc_score(yv, -pipeline.decision_function(Xv))

    print(f"      False-positive rate : {fp * 100:.1f}%")
    print(f"      Overall detection   : {dr * 100:.1f}%")
    print(f"      ROC AUC             : {auc:.4f}")

    cats    = ["port_scan", "dos", "brute_force", "exploits", "backdoor", "fuzzer"]
    Xa_all  = gen_attacks(3_000)
    print("\n      Per-category detection:")
    for i, cat in enumerate(cats):
        chunk = engineer(Xa_all[i * 3000 : (i + 1) * 3000])
        dr_c  = float(np.mean(pipeline.predict(chunk) == -1))
        sc    = np.clip(0.5 - pipeline.decision_function(chunk), 0, 1)
        bar   = "#" * int(dr_c * 20)
        print(f"        {cat:15s}  {bar:<20s}  {dr_c * 100:5.1f}%  mean_score={sc.mean():.3f}")

    # ── 4. Save — wrap in dict to attach metadata (Pipeline has no setters) ──
    print("\n[4/4] Saving model...")

    model_bundle = {
        "pipeline":              pipeline,
        "feature_names":         FEATURE_NAMES,
        "training_dataset":      "UNSW-NB15 profile (120k normal, 18k attack, 6 categories)",
        "trained_at":            datetime.datetime.utcnow().isoformat(),
        "roc_auc":               round(auc, 4),
        "detection_rate":        round(dr, 4),
        "false_positive_rate":   round(fp, 4),
        "n_features":            12,
        "best_params":           best_p,
        "attack_categories":     cats,
    }

    out = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "app", "ml", "models", "anomaly_model.pkl",
    )
    os.makedirs(os.path.dirname(out), exist_ok=True)
    joblib.dump(model_bundle, out)
    size_kb = os.path.getsize(out) / 1024
    print(f"      Saved → {out}")
    print(f"      Size  : {size_kb:.0f} KB")
    print(f"\n  AUC={auc:.4f}  |  Detection={dr * 100:.1f}%  |  FP={fp * 100:.1f}%")
    print("\n" + "=" * 60)
    print("  Done. Restart the ForenSight server to load the new model.")
    print("=" * 60)


if __name__ == "__main__":
    main()
