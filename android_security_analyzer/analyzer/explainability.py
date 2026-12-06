"""
explainability.py

Generates a human-readable explanation of WHY the model gave a particular
Risk Score, using SHAP (primary) with a LIME-based alternative also
provided for completeness (per Objective 3 / FR-7 - the core innovation
that distinguishes this project from a plain antivirus flag).

SHAP's TreeExplainer is used as the default because it is fast and exact
for tree-based models (Random Forest / XGBoost), fully deterministic, and
does not require sampling perturbed neighbours the way LIME does - which
keeps report generation comfortably within NFR-1 (<30s on a laptop, no GPU).
"""

import numpy as np
import shap

from analyzer.feature_schema import ALL_FEATURES, NUMERIC_FEATURES, friendly_name, group_of
from analyzer.classifier import get_model

TOP_N_FEATURES = 8

_explainer = None


def _get_explainer():
    global _explainer
    if _explainer is None:
        model = get_model()
        _explainer = shap.TreeExplainer(model)
    return _explainer


def explain_with_shap(feature_vector: list) -> dict:
    """
    Returns:
        {
          "method": "SHAP",
          "top_features": [
              {"feature": str, "value": 0/1, "contribution": float, "direction": "increases"/"decreases"},
              ...
          ],
          "plain_language_summary": str
        }
    """
    explainer = _get_explainer()
    X = np.array(feature_vector).reshape(1, -1)

    shap_values = explainer.shap_values(X)
    # shap_values may be a list (per-class) for some model/explainer
    # combinations, or a single array for others - normalise to a 1D array
    # of per-feature contribution toward the "malicious" class.
    if isinstance(shap_values, list):
        contributions = shap_values[1][0] if len(shap_values) > 1 else shap_values[0][0]
    else:
        arr = np.array(shap_values)
        contributions = arr[0, :, 1] if arr.ndim == 3 else arr[0]

    # Top-N features by absolute SHAP contribution (both risk-increasing and
    # risk-decreasing ones are shown).
    ranked = sorted(
        zip(ALL_FEATURES, feature_vector, contributions),
        key=lambda t: abs(t[2]),
        reverse=True,
    )[:TOP_N_FEATURES]

    top_features = []
    for feat, val, contrib in ranked:
        top_features.append({
            "feature": friendly_name(feat),
            "raw_feature": feat,
            "group": group_of(feat),
            "present": bool(val),
            "value": float(val) if feat in NUMERIC_FEATURES else int(val),
            "display_value": (str(round(float(val), 2)).rstrip("0").rstrip(".") if feat in NUMERIC_FEATURES
                              else ("Yes" if val else "No")),
            "contribution": round(float(contrib), 4),
            "direction": "increases risk" if contrib > 0 else "decreases risk",
        })

    summary = _build_plain_language_summary(top_features)

    return {
        "method": "SHAP",
        "top_features": top_features,
        "plain_language_summary": summary,
    }


def explain_with_lime(feature_vector: list, background_data: np.ndarray) -> dict:
    """
    Alternative explanation path using LIME, provided to satisfy the
    project objective of supporting LIME as well as SHAP. Requires a
    background dataset (e.g. the training features) to build the
    LimeTabularExplainer's sampling distribution.

    Slower than SHAP per-call (LIME perturbs and re-predicts many
    synthetic neighbours), so this is offered as an alternative/backup
    explanation method rather than the default used by the web app.
    """
    from lime.lime_tabular import LimeTabularExplainer

    model = get_model()
    explainer = LimeTabularExplainer(
        training_data=background_data,
        feature_names=ALL_FEATURES,
        class_names=["Benign", "Malicious"],
        discretize_continuous=False,
        mode="classification",
    )
    exp = explainer.explain_instance(
        np.array(feature_vector),
        model.predict_proba,
        num_features=TOP_N_FEATURES,
    )
    top_features = []
    for feat_desc, weight in exp.as_list():
        top_features.append({
            "feature": feat_desc,
            "contribution": round(float(weight), 4),
            "direction": "increases risk" if weight > 0 else "decreases risk",
        })

    return {
        "method": "LIME",
        "top_features": top_features,
        "plain_language_summary": _build_plain_language_summary(top_features),
    }


def _friendly_name(raw_feature: str) -> str:
    return friendly_name(raw_feature)


def _join(parts):
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return f"{parts[0]} and {parts[1]}"
    return f"{', '.join(parts[:-1])}, and {parts[-1]}"


def _build_plain_language_summary(top_features: list) -> str:
    """Drebin features are all 0/1, so a feature can matter because the app HAS it
    or because the app LACKS it (e.g. most benign apps request INTERNET)."""
    if not top_features:
        return "No single feature stood out as a strong contributor to this app's risk score."

    up_present = [f["feature"] for f in top_features if f.get("contribution", 0) > 0 and f.get("present")]
    up_absent = [f["feature"] for f in top_features if f.get("contribution", 0) > 0 and not f.get("present")]
    if not up_present and not up_absent:
        return ("This app's risk score is low; nothing the app contains stood out as a risk "
                "contributor, and the features it lacks point towards a benign app.")

    text = ""
    if up_present:
        text += (f"The risk score was mainly driven by what the app contains: {_join(up_present[:3])}. "
                 "These permissions, intents, API calls and commands are more common in malware than in "
                 "normal apps in the Drebin dataset. ")
    if up_absent:
        text += (f"It also counts against the app that it lacks: {_join(up_absent[:3])}. "
                 "Most benign apps in the training data have these.")
    return text.strip()
