"""Copy measured results into README.md and docs/MODEL_CARD.md (no hand-typed numbers).

python -m lab.update_docs
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _inject(path: Path, tag: str, body: str) -> None:
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(
        rf"(<!-- BEGIN {re.escape(tag)}.*?-->\n).*?(<!-- END {re.escape(tag)} -->)", re.S
    )
    path.write_text(
        pattern.sub(lambda m: m.group(1) + body.rstrip() + "\n" + m.group(2), text),
        encoding="utf-8",
    )


def main() -> None:
    validation = (ROOT / "lab" / "results" / "validation.md").read_text(encoding="utf-8")
    _inject(ROOT / "README.md", "validation.md", validation)

    card = json.loads((ROOT / "models" / "model_card.json").read_text(encoding="utf-8"))
    m = card["metrics"]
    rows = [
        "| Metric | Value |",
        "|---|---|",
        f"| Precision | {m['precision']} |",
        f"| Recall | {m['recall']} |",
        f"| F1 | {m['f1']} |",
        f"| False-positive rate | {m['false_positive_rate']} |",
        f"| Confusion (tp/fp/tn/fn) | {m['confusion']['tp']}/{m['confusion']['fp']}/"
        f"{m['confusion']['tn']}/{m['confusion']['fn']} |",
        f"| Train / test windows | {card['train_windows']} / {card['test_windows']} "
        f"({card['test_malicious_windows']} malicious) |",
        f"| Threshold | {card['threshold']} |",
        "",
        "| Scenario | Malicious windows | Recall |",
        "|---|---:|---:|",
        *[
            f"| {k} | {v['malicious_windows']} | {v['recall']} |"
            for k, v in m["per_scenario_recall"].items()
        ],
        "",
        f"Model v{card['version']}, trained {card['trained_at']}, scikit-learn {card['sklearn_version']}.",
    ]
    _inject(ROOT / "docs" / "MODEL_CARD.md", "model_card.json", "\n".join(rows))


if __name__ == "__main__":
    main()
