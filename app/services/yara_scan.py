"""Optional YARA scanning of stored evidence (pip install 'forensight-dfir[yara]')."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any


class YaraUnavailable(RuntimeError):
    pass


@lru_cache(maxsize=2)
def _compiled(rules_dir: str) -> Any:
    try:
        import yara
    except ImportError as exc:
        raise YaraUnavailable("yara-python is not installed") from exc
    files = {p.stem: str(p) for p in Path(rules_dir).glob("*.yar")}
    if not files:
        raise YaraUnavailable(f"no .yar files in {rules_dir}")
    return yara.compile(filepaths=files)


def scan_file(path: Path, rules_dir: Path) -> list[dict[str, Any]]:
    rules = _compiled(str(rules_dir))
    matches = rules.match(str(path), timeout=60)
    return [
        {"rule": m.rule, "namespace": m.namespace, "description": m.meta.get("description", "")}
        for m in matches
    ]
