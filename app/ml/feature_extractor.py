"""
ml/feature_extractor.py

Converts raw packet dicts (from packet_sniffer.py) into the 12-column
feature matrix that anomaly_model.pkl expects.

Columns 1-6  (base):     src_len, dst_len, protocol_id, has_ip, src_port, dst_port
Columns 7-12 (derived):  is_privileged_src, is_ephemeral_src, is_common_dst,
                         is_high_dst, port_diff, port_entropy

The derived columns were chosen because they cleanly separate the six
UNSW-NB15 attack categories from normal traffic:
  - is_privileged_src  catches exploit traffic (low src_port < 1024)
  - is_ephemeral_src   confirms legitimate client connections (src >= 49152)
  - is_common_dst      flags connections to unusual service ports
  - is_high_dst        flags connections to high non-service ports (backdoors)
  - port_diff          measures distance between src and dst ports (scan signal)
  - port_entropy       min/max port ratio — randomness proxy for fuzzing/scans
"""

import zlib
from typing import Dict, Iterable, List

import pandas as pd

# Well-known service ports — matches build_model.py COMMON_DST_PORTS exactly
_COMMON_DST_PORTS: set = {
    20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017,
}

_PROTOCOL_MAP: Dict[str, int] = {
    "TCP": 6, "UDP": 17, "ICMP": 1, "DNS": 53,
    "HTTP": 80, "HTTPS": 443, "ARP": 2054,
}

# 12 feature columns — must match build_model.py FEATURE_NAMES exactly
FEATURE_COLUMNS: List[str] = [
    "src_len", "dst_len", "protocol_id", "has_ip",
    "src_port", "dst_port",
    "is_privileged_src", "is_ephemeral_src",
    "is_common_dst", "is_high_dst",
    "port_diff", "port_entropy",
]


def protocol_to_numeric(proto: str) -> int:
    upper = (proto or "").upper()
    if upper in _PROTOCOL_MAP:
        return _PROTOCOL_MAP[upper]
    return zlib.crc32(upper.encode("utf-8")) % 1000


# Keep old name as alias so any existing callers don't break
_protocol_to_id = protocol_to_numeric


def _packet_to_row(p: Dict) -> Dict:
    """Convert one packet dict to a feature row dict."""
    src  = str(p.get("src") or "")
    dst  = str(p.get("dst") or "")
    sp   = float(p.get("src_port") or 0)
    dp   = float(p.get("dst_port") or 0)
    proto = protocol_to_numeric(p.get("protocol") or "")

    port_max = max(sp, dp)
    port_min = min(sp, dp)

    return {
        # Base features
        "src_len":          float(len(src)),
        "dst_len":          float(len(dst)),
        "protocol_id":      float(proto),
        "has_ip":           1.0 if src else 0.0,
        "src_port":         sp,
        "dst_port":         dp,
        # Derived features
        "is_privileged_src": 1.0 if sp < 1024 else 0.0,
        "is_ephemeral_src":  1.0 if sp >= 49152 else 0.0,
        "is_common_dst":     1.0 if int(dp) in _COMMON_DST_PORTS else 0.0,
        "is_high_dst":       1.0 if dp > 10000 else 0.0,
        "port_diff":         abs(dp - sp) / 65535.0,
        "port_entropy":      port_min / (port_max + 1.0),
    }


def extract_features(packet_data: List[Dict]) -> pd.DataFrame:
    """
    Primary entry point used by predict.py.
    Returns a DataFrame with all 12 FEATURE_COLUMNS.
    """
    if not packet_data:
        return pd.DataFrame(columns=FEATURE_COLUMNS)

    rows = [_packet_to_row(p) for p in packet_data]
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS).fillna(0.0)


def extract_features_for_columns(
    packet_data: List[Dict],
    columns: Iterable[str],
) -> pd.DataFrame:
    """
    Subset version — returns only the requested columns.
    Used when the model's feature_names list specifies a custom order/subset.
    """
    cols = list(columns)
    if not packet_data:
        return pd.DataFrame(columns=cols)

    full = extract_features(packet_data)
    # Add any requested column that isn't in the full set with value 0
    for col in cols:
        if col not in full.columns:
            full[col] = 0.0

    return full[cols].fillna(0.0)
