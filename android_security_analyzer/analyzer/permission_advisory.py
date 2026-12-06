"""
permission_advisory.py

Compares an app's requested permissions against the "typical/expected"
permission baseline for its (guessed) declared category, and flags any
sensitive permission that looks unusual for that category.

Satisfies: FR-9
"""

import json
import os

from analyzer.privacy_score import PERMISSION_WEIGHTS

_BASELINE_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "category_baselines.json")

with open(_BASELINE_PATH) as f:
    _RAW_BASELINES = json.load(f)

CATEGORY_BASELINES = {k: set(v) for k, v in _RAW_BASELINES.items() if not k.startswith("_")}

# Only flag permissions that are BOTH (a) outside the category baseline AND
# (b) sensitive enough to matter (weight >= this threshold). This avoids
# flooding the report with noise over harmless permissions like VIBRATE.
FLAG_WEIGHT_THRESHOLD = 5


def check_permission_advisory(permissions: list, category: str) -> dict:
    """
    Returns:
        {
          "category": str,
          "flags": [
              {"permission": str, "weight": int, "reason": str}, ...
          ],
          "flag_count": int
        }
    """
    baseline = CATEGORY_BASELINES.get(category, CATEGORY_BASELINES.get("unknown", set()))

    flags = []
    for perm in permissions:
        weight = PERMISSION_WEIGHTS.get(perm, 0)
        if perm not in baseline and weight >= FLAG_WEIGHT_THRESHOLD:
            flags.append({
                "permission": perm,
                "weight": weight,
                "reason": (
                    f"This permission is uncommon for a '{category}' app "
                    f"and grants access to sensitive data or device functions."
                ),
            })

    flags.sort(key=lambda x: x["weight"], reverse=True)

    return {
        "category": category,
        "flags": flags,
        "flag_count": len(flags),
    }
