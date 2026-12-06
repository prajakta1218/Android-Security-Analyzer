"""
privacy_score.py

Computes the Privacy Exposure Score (0-100) for an analyzed app, based on
the sensitivity of the permissions it requests.

Satisfies: FR-8
"""

import json
import os

_WEIGHTS_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "permission_weights.json")

with open(_WEIGHTS_PATH) as f:
    _RAW_WEIGHTS = json.load(f)

PERMISSION_WEIGHTS = {k: v for k, v in _RAW_WEIGHTS.items() if not k.startswith("_")}
_MAX_POSSIBLE_WEIGHT_SUM = sum(sorted(PERMISSION_WEIGHTS.values(), reverse=True)[:12])
# Normalizing against the sum of the top ~12 heaviest permissions (rather
# than ALL permissions) keeps the score meaningful: an app would need to
# request most of the truly sensitive permissions to approach 100, instead
# of the denominator being inflated by every low-weight permission too.


def compute_privacy_score(permissions: list) -> dict:
    """
    Returns:
        {
          "score": int (0-100),
          "level": "Low" | "Moderate" | "High" | "Critical",
          "contributing_permissions": [ {"permission": str, "weight": int}, ... ]
        }
    """
    matched = []
    total_weight = 0
    for perm in permissions:
        w = PERMISSION_WEIGHTS.get(perm)
        if w:
            matched.append({"permission": perm, "weight": w})
            total_weight += w

    raw_score = (total_weight / _MAX_POSSIBLE_WEIGHT_SUM) * 100 if _MAX_POSSIBLE_WEIGHT_SUM else 0
    score = int(round(min(raw_score, 100)))

    if score < 25:
        level = "Low"
    elif score < 50:
        level = "Moderate"
    elif score < 75:
        level = "High"
    else:
        level = "Critical"

    matched.sort(key=lambda x: x["weight"], reverse=True)

    return {
        "score": score,
        "level": level,
        "contributing_permissions": matched,
    }
