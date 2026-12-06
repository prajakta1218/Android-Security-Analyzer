"""
risk_reducer.py  -  Risk-Reduction Advisor ("what can be done about this score?")

Instead of only REPORTING a risk score, this module answers: *which concrete
changes would lower it, and by how much?*

Method - counterfactual ("what-if") analysis on the trained model:
  1. Take the app's feature dict and list every FIXABLE feature that is
     present (permission, intent, API call, insecure config).
  2. For each one, switch it off, recompute the derived counts and re-run the
     classifier -> the drop in malicious-probability is that fix's impact.
  3. Greedy plan: repeatedly apply the single fix with the biggest remaining
     impact (re-evaluating after each step, because features interact) until
     the score is under the target or no fix helps any more.
  4. Add privacy-only advice (sensitive permissions that the model does not
     penalise much, but that expose user data) and best-practice hardening.
  5. Translate each step into user-level actions (revoke permission, adb
     command, restrict background use) and developer-level actions
     (manifest / code change).

Caveat (shown in the UI): projected scores are the MODEL's estimate after the
change; they are not a guarantee that the app is then safe, and a user cannot
"fix" an app that is genuinely malicious - the right action is to uninstall it.
"""

import copy

from analyzer.feature_schema import (
    ALL_FEATURES, add_derived, feature_dict_to_vector, NUMERIC_FEATURES,
    short_permission_name, full_permission_name,
)
from analyzer.classifier import predict_proba_batch, risk_level
from analyzer.mitigation_catalog import FIXABLE_FEATURES, get_mitigation
from analyzer.privacy_score import compute_privacy_score, PERMISSION_WEIGHTS

TARGET_SCORE = 25          # "Low" risk band upper bound
MAX_STEPS = 10
MIN_GAIN_POINTS = 0.5      # ignore fixes that change the score by < 0.5 points


def _vectors_with_fix(base: dict, features: list) -> list:
    rows = []
    for f in features:
        fd = copy.deepcopy(base)
        fd[f] = 0
        add_derived(fd)
        rows.append(feature_dict_to_vector(fd))
    return rows


def _score(fd: dict) -> float:
    fd = add_derived(copy.deepcopy(fd))
    return float(predict_proba_batch([feature_dict_to_vector(fd)])[0]) * 100


def build_remediation_plan(feature_dict: dict, permissions: list, package_name: str,
                           risk_score: int, prediction: str) -> dict:
    base = add_derived(copy.deepcopy(feature_dict))
    base_pts = _score(base)

    present = [f for f in FIXABLE_FEATURES if base.get(f, 0) > 0]

    # ---- single-fix impact (independent) ------------------------------
    single_impact = {}
    if present:
        probs = predict_proba_batch(_vectors_with_fix(base, present)) * 100
        single_impact = {f: base_pts - float(p) for f, p in zip(present, probs)}

    # ---- greedy plan ----------------------------------------------------
    steps, current, current_pts = [], copy.deepcopy(base), base_pts
    remaining = [f for f in present if single_impact.get(f, 0) > 0]
    already_low = base_pts <= TARGET_SCORE
    limit = 5 if already_low else MAX_STEPS

    while remaining and len(steps) < limit:
        probs = predict_proba_batch(_vectors_with_fix(current, remaining)) * 100
        gains = [current_pts - float(p) for p in probs]
        best_i = max(range(len(remaining)), key=lambda i: gains[i])
        if gains[best_i] < MIN_GAIN_POINTS:
            break
        feat = remaining.pop(best_i)
        current[feat] = 0
        add_derived(current)
        new_pts = current_pts - gains[best_i]
        m = get_mitigation(feat, package_name)
        steps.append({
            "feature": feat, **m,
            "impact_points": round(gains[best_i], 1),
            "standalone_impact": round(single_impact.get(feat, 0), 1),
            "risk_before": int(round(current_pts)),
            "risk_after": int(round(new_pts)),
            "present_value": base[feat] if feat in NUMERIC_FEATURES else None,
        })
        current_pts = new_pts
        if not already_low and current_pts <= TARGET_SCORE:
            break

    risk_after = int(round(current_pts))
    in_plan = {s["feature"] for s in steps}

    # ---- privacy-only advice -----------------------------------------
    privacy_extra = []
    for perm in permissions:
        w = PERMISSION_WEIGHTS.get(perm, 0)
        if short_permission_name(perm) in in_plan or w < 7:
            continue
        m = get_mitigation(perm, package_name)
        privacy_extra.append({"feature": perm, **m, "sensitivity": w})
    privacy_extra.sort(key=lambda x: x["sensitivity"], reverse=True)

    # ---- best-practice hardening (not model-driven) ----------------------
    hardening = []
    for f in ("is_debuggable", "num_cleartext_http_urls", "num_hardcoded_ip_urls",
              "num_exported_components", "allow_backup", "targets_legacy_sdk"):
        if base.get(f, 0) > 0 and f not in in_plan:
            hardening.append({"feature": f, **get_mitigation(f, package_name),
                              "present_value": base[f] if f in NUMERIC_FEATURES else None})

    # ---- privacy score after revoking what a user can revoke ------------
    removable_perms = {full_permission_name(s["feature"]) for s in steps if s["category"] == "Permission"}
    removable_perms |= {p["feature"] for p in privacy_extra}
    privacy_before = compute_privacy_score(permissions)
    privacy_after = compute_privacy_score([p for p in permissions if p not in removable_perms])

    adb_commands = [x["adb"] for x in steps + privacy_extra if x.get("adb")]

    return {
        "risk_before": int(round(base_pts)),
        "risk_after": risk_after,
        "reduction": int(round(base_pts)) - risk_after,
        "level_before": risk_level(int(round(base_pts))),
        "level_after": risk_level(risk_after),
        "target": TARGET_SCORE,
        "target_reached": risk_after <= TARGET_SCORE,
        "steps": steps,
        "privacy_extra": privacy_extra,
        "hardening": hardening,
        "privacy_before": privacy_before["score"],
        "privacy_after": privacy_after["score"],
        "adb_commands": adb_commands,
        "advice": _headline_advice(int(round(base_pts)), prediction, bool(steps), risk_after),
        "checklist": _checklist(int(round(base_pts)), prediction),
        "n_candidates": len(present),
    }


def _headline_advice(score: int, prediction: str, has_steps: bool, after: int) -> dict:
    if prediction == "Malicious" or score >= 75:
        return {"tone": "danger",
                "title": "Do not keep this app installed",
                "text": ("The model rates this app as very likely malicious. Revoking individual "
                         "permissions will not make a malicious app trustworthy - uninstall it, "
                         "and if you already entered passwords or banking details, change them. "
                         "The steps below show what would have to change in the app's code to bring "
                         "the score down (useful for developers, or for understanding the risk).")}
    if score >= 50:
        return {"tone": "warning",
                "title": "High risk - install only if you fully trust the source",
                "text": ("Several risky behaviours were found. Apply the user actions below before "
                         "using the app, and prefer an alternative from an official store if one exists.")}
    if score >= 25:
        return {"tone": "caution",
                "title": "Moderate risk - reduce it with a few changes",
                "text": ("The app is probably legitimate but requests more than it needs. "
                         "Following the plan below should bring the score into the Low band.")}
    return {"tone": "ok",
            "title": "Low risk - only optional hardening left",
            "text": "No major problems were found. The suggestions below are optional improvements."}


def _checklist(score: int, prediction: str) -> list:
    base = [
        "Install apps only from Google Play or another trusted store; avoid side-loaded APKs.",
        "Review permissions after every update - an update can add new ones.",
        "Keep Android and Google Play Protect up to date.",
    ]
    if prediction == "Malicious" or score >= 75:
        return ["Uninstall the app now (Settings -> Apps -> app -> Uninstall; use Safe Mode if it will not uninstall).",
                "Change passwords for accounts used while it was installed and check bank/SMS activity.",
                "Run a Google Play Protect scan and consider a factory reset if it re-appears."] + base
    if score >= 50:
        return ["Apply the permission revocations listed in the plan before first use.",
                "Disable background activity for the app (Battery -> Restricted)."] + base
    return base
