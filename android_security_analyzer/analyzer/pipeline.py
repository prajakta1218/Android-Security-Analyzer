"""
pipeline.py

Orchestrates the full analysis pipeline for one uploaded APK:
    upload -> decompile/extract -> classify -> explain -> privacy score
    -> permission advisory -> consolidated report

Satisfies: FR-10 (single consolidated report)
"""

import time
import os

from analyzer.apk_extractor import extract_apk_info, APKAnalysisError
from analyzer.classifier import predict_risk, ModelNotTrainedError
from analyzer.explainability import explain_with_shap
from analyzer.privacy_score import compute_privacy_score
from analyzer.permission_advisory import check_permission_advisory
from analyzer.risk_reducer import build_remediation_plan
from analyzer.classifier import get_metadata


def analyze_apk(apk_path: str) -> dict:
    """
    Runs the full pipeline and returns a single dict ready to render in
    the report template. Raises APKAnalysisError / ModelNotTrainedError
    on failure so the Flask route can show a friendly error (NFR-5).
    """
    start = time.time()

    info = extract_apk_info(apk_path)  # FR-3, FR-4
    risk = predict_risk(info["feature_vector"])  # FR-5, FR-6
    explanation = explain_with_shap(info["feature_vector"])  # FR-7
    privacy = compute_privacy_score(info["permissions"])  # FR-8
    advisory = check_permission_advisory(info["permissions"], info["category"])  # FR-9

    # NEW: counterfactual risk-reduction plan (what-if analysis on the model)
    remediation = build_remediation_plan(
        info["feature_dict"], info["permissions"], info["package_name"],
        risk["risk_score"], risk["prediction"],
    )

    elapsed = round(time.time() - start, 2)
    meta = get_metadata()

    return {
        "app_name": info["app_name"],
        "package_name": info["package_name"],
        "category": info["category"],
        "permission_count": len(info["permissions"]),
        "permissions": info["permissions"],
        "extracted": info["extracted"],
        "feature_dict": info["feature_dict"],
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "model_type": risk["model_type"],
        "model_name": meta.get("model_display_name", risk["model_type"]),
        "n_features": meta.get("n_features", len(info["feature_vector"])),
        "remediation": remediation,
        "prediction": risk["prediction"],
        "malicious_probability": risk["malicious_probability"],
        "explanation": explanation,
        "privacy": privacy,
        "advisory": advisory,
        "analysis_time_seconds": elapsed,
    }


def analyze_apk_batch(apk_paths: list) -> list:
    """
    Runs analyze_apk() over a list of APK file paths, one at a time (the
    ML model and SHAP explainer are lightweight enough that this stays
    well within NFR-1 per file). Any single file that fails to analyze
    is recorded with an "error" entry instead of stopping the whole batch
    (extends NFR-5's graceful-failure principle to batch mode).

    Returns a list of report dicts (or error dicts), in the SAME order as
    apk_paths, with results also pre-sorted by risk_score descending for
    convenience when the caller wants a "riskiest first" table.
    """
    results = []
    for path in apk_paths:
        try:
            report = analyze_apk(path)
            report["error"] = None
            results.append(report)
        except (APKAnalysisError, ModelNotTrainedError) as e:
            results.append({
                "app_name": os.path.basename(path),
                "package_name": "-",
                "error": str(e),
            })
    results.sort(key=lambda r: r.get("risk_score", -1), reverse=True)
    return results
