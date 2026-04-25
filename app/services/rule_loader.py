import os
import yaml
import logging
from typing import List, Dict

logger = logging.getLogger(__name__)

# FIX: original used a hardcoded relative path "data/rules/sigma" which breaks
# depending on CWD. Now resolved relative to this file's location.
_BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES_DIR = os.path.join(_BASE_DIR, "data", "rules", "sigma")


def load_rules() -> List[Dict]:
    if not os.path.exists(RULES_DIR):
        logger.warning(f"[RuleLoader] Sigma rules directory not found: {RULES_DIR}")
        return []

    rules = []

    for filename in sorted(os.listdir(RULES_DIR)):
        if not filename.endswith(".yml"):
            continue

        path = os.path.join(RULES_DIR, filename)
        try:
            with open(path, "r", encoding="utf-8") as f:
                rule = yaml.safe_load(f)
                if rule:
                    rules.append(rule)
        except Exception as e:
            logger.warning(f"[RuleLoader] Failed to load {filename}: {e}")

    logger.debug(f"[RuleLoader] Loaded {len(rules)} rules from {RULES_DIR}")
    return rules
