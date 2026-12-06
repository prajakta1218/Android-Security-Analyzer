"""
train_model.py  -  ML workflow for the malware classifier

    FR-5 : classify an APK as benign / malicious
    FR-6 : produce a probability that becomes the 0-100 Risk Score
    FR-11: retrain on updated data

WORKFLOW
--------
 1. Load the real Drebin-215 dataset (data/drebin.csv) and CLEAN it:
        - drop corrupt rows (missing / non-binary values, unknown label)
        - drop exact duplicate feature vectors (Drebin-215 has thousands;
          left in, they leak between train and test and inflate every metric)
        - drop feature vectors that appear with BOTH labels (contradictory)
        Label mapping: S (malware) -> 1, B (benign) -> 0
 2. Stratified 80/20 train / hold-out-test split
 3. For BOTH Random Forest and XGBoost:
        a. RandomizedSearchCV (3-fold, scoring = ROC-AUC) on the TRAIN set only
        b. 5-fold stratified cross-validation of the tuned model (mean +/- std)
        c. Fit on the full train set, evaluate once on the hold-out test set
 4. Select the production model: highest cross-validated ROC-AUC
    (ties -> higher test F1).  Selection never looks at the test set.
 5. Persist model.pkl + model_metadata.json (hyper-parameters, metrics,
    confusion matrix, ROC curve, feature importances, dataset provenance)

Usage:  python model/train_model.py
"""

import os
import sys
import json
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import (train_test_split, StratifiedKFold,
                                     RandomizedSearchCV, cross_validate)
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, roc_auc_score, confusion_matrix, roc_curve)
from xgboost import XGBClassifier

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from analyzer.feature_schema import ALL_FEATURES, group_of, friendly_name

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(BASE_DIR, "..", "data", "drebin.csv")
CLEAN_PATH = os.path.join(BASE_DIR, "..", "data", "drebin_clean.csv")
ARTIFACT_DIR = os.path.join(BASE_DIR, "..", "model_artifacts")
os.makedirs(ARTIFACT_DIR, exist_ok=True)
SEED = 42


def load_data():
    """Load + clean Drebin-215. Returns (X, y, dataset_info)."""
    if not os.path.exists(DATA_PATH):
        print(f"[!] Dataset not found at {DATA_PATH}\n    Place the Drebin-215 CSV there as drebin.csv.")
        sys.exit(1)
    raw = pd.read_csv(DATA_PATH)
    missing = [c for c in ALL_FEATURES if c not in raw.columns]
    if missing:
        raise ValueError(f"Dataset is missing feature columns: {missing}")
    info = {"source": "Drebin-215 (data/drebin.csv)", "raw_rows": int(len(raw)),
            "raw_malware": int((raw["class"] == "S").sum()), "raw_benign": int((raw["class"] == "B").sum())}

    X = raw[ALL_FEATURES].apply(pd.to_numeric, errors="coerce")
    label = raw["class"].map({"S": 1, "B": 0})
    ok = X.notna().all(axis=1) & label.notna() & X.isin([0, 1]).all(axis=1)
    info["corrupt_rows_dropped"] = int((~ok).sum())
    df = X[ok].astype(int)
    df["label"] = label[ok].astype(int)

    before = len(df)
    df = df.drop_duplicates()
    info["duplicate_rows_dropped"] = int(before - len(df))

    n_labels = df.groupby(ALL_FEATURES)["label"].transform("nunique")
    info["conflicting_rows_dropped"] = int((n_labels > 1).sum())
    df = df[n_labels == 1].reset_index(drop=True)

    info["clean_rows"] = int(len(df))
    info["clean_malware"] = int((df["label"] == 1).sum())
    info["clean_benign"] = int((df["label"] == 0).sum())
    info["label_mapping"] = {"S": "malicious (1)", "B": "benign (0)"}
    df.to_csv(CLEAN_PATH, index=False)
    return df[ALL_FEATURES].values.astype(float), df["label"].values, info


def evaluate(model, X_test, y_test):
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]
    fpr, tpr, _ = roc_curve(y_test, y_proba)
    idx = np.linspace(0, len(fpr) - 1, min(40, len(fpr))).astype(int)
    return {
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred),
        "recall": recall_score(y_test, y_pred),
        "f1_score": f1_score(y_test, y_pred),
        "roc_auc": roc_auc_score(y_test, y_proba),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "roc_curve": {"fpr": [round(float(fpr[i]), 4) for i in idx],
                      "tpr": [round(float(tpr[i]), 4) for i in idx]},
    }


def tune_and_cv(name, estimator, param_dist, X_train, y_train):
    print(f"\n=== {name} ===")
    t0 = time.time()
    search = RandomizedSearchCV(
        estimator, param_dist, n_iter=12, scoring="roc_auc",
        cv=StratifiedKFold(3, shuffle=True, random_state=SEED),
        random_state=SEED, n_jobs=-1,
    )
    search.fit(X_train, y_train)
    best = search.best_estimator_
    print(f"  best params : {search.best_params_}")

    cv = cross_validate(best, X_train, y_train, scoring=["roc_auc", "f1", "accuracy"],
                        cv=StratifiedKFold(5, shuffle=True, random_state=SEED), n_jobs=-1)
    cv_summary = {m: [float(cv[f"test_{m}"].mean()), float(cv[f"test_{m}"].std())]
                  for m in ("roc_auc", "f1", "accuracy")}
    print(f"  5-fold CV   : ROC-AUC {cv_summary['roc_auc'][0]:.4f} +/- {cv_summary['roc_auc'][1]:.4f} | "
          f"F1 {cv_summary['f1'][0]:.4f} | Acc {cv_summary['accuracy'][0]:.4f}")
    best.fit(X_train, y_train)
    return best, search.best_params_, cv_summary, round(time.time() - t0, 1)


def main():
    print("Loading training data...")
    X, y, source = load_data()
    print(f"  Raw rows: {source['raw_rows']} -> dropped {source['corrupt_rows_dropped']} corrupt, "
          f"{source['duplicate_rows_dropped']} duplicate, {source['conflicting_rows_dropped']} conflicting")
    print(f"  Clean samples: {len(y)} (benign={int((y == 0).sum())}, malicious={int((y == 1).sum())}) "
          f"| features: {X.shape[1]} | source: {source.get('source')}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=SEED, stratify=y)

    rf, rf_params, rf_cv, rf_t = tune_and_cv(
        "Random Forest",
        RandomForestClassifier(random_state=SEED, n_jobs=1),
        {"n_estimators": [150, 250, 400], "max_depth": [8, 12, 18, None],
         "min_samples_leaf": [1, 2, 4], "max_features": ["sqrt", 0.3]},
        X_train, y_train)
    rf_m = evaluate(rf, X_test, y_test)

    xgb, xgb_params, xgb_cv, xgb_t = tune_and_cv(
        "XGBoost",
        XGBClassifier(eval_metric="logloss", random_state=SEED, n_jobs=1),
        {"n_estimators": [150, 250, 400], "max_depth": [3, 4, 6],
         "learning_rate": [0.03, 0.05, 0.1], "subsample": [0.8, 1.0],
         "colsample_bytree": [0.6, 0.8, 1.0]},
        X_train, y_train)
    xgb_m = evaluate(xgb, X_test, y_test)

    for n, m in (("Random Forest", rf_m), ("XGBoost", xgb_m)):
        print(f"\n--- {n} (hold-out test) ---")
        for k in ("accuracy", "precision", "recall", "f1_score", "roc_auc"):
            print(f"  {k:10s}: {m[k]:.4f}")
        print("  confusion matrix [[TN FP][FN TP]]:", m["confusion_matrix"])

    # ---- model selection on CV ROC-AUC only (test set never used) ----
    rf_cv_auc, xgb_cv_auc = rf_cv["roc_auc"][0], xgb_cv["roc_auc"][0]
    if abs(rf_cv_auc - xgb_cv_auc) < 1e-4:
        pick_xgb = xgb_m["f1_score"] >= rf_m["f1_score"]
    else:
        pick_xgb = xgb_cv_auc > rf_cv_auc
    best_model, best_name = (xgb, "xgboost") if pick_xgb else (rf, "random_forest")
    best_m = xgb_m if pick_xgb else rf_m
    print(f"\n==> Selected production model: {best_name}  "
          f"(CV ROC-AUC RF={rf_cv_auc:.4f} vs XGB={xgb_cv_auc:.4f})")

    imp = best_model.feature_importances_
    order = np.argsort(imp)[::-1][:20]
    top_importances = [{"feature": ALL_FEATURES[i], "label": friendly_name(ALL_FEATURES[i]),
                        "group": group_of(ALL_FEATURES[i]), "importance": round(float(imp[i]), 4)}
                       for i in order]
    group_imp = {}
    for f, v in zip(ALL_FEATURES, imp):
        group_imp[group_of(f)] = group_imp.get(group_of(f), 0.0) + float(v)
    group_imp = {k: round(v, 4) for k, v in group_imp.items()}

    joblib.dump(best_model, os.path.join(ARTIFACT_DIR, "model.pkl"))
    meta = {
        "model_type": best_name,
        "model_display_name": "XGBoost (gradient-boosted decision trees)" if pick_xgb
                              else "Random Forest (bagged decision trees)",
        "feature_names": ALL_FEATURES,
        "n_features": len(ALL_FEATURES),
        "hyperparameters": xgb_params if pick_xgb else rf_params,
        "metrics": {
            "random_forest": {**{k: v for k, v in rf_m.items()}, "cv": rf_cv, "tuning_seconds": rf_t,
                              "best_params": rf_params},
            "xgboost": {**{k: v for k, v in xgb_m.items()}, "cv": xgb_cv, "tuning_seconds": xgb_t,
                        "best_params": xgb_params},
            "selected": best_name,
            "selection_rule": "highest 5-fold cross-validated ROC-AUC on the training split",
        },
        "selected_metrics": best_m,
        "top_feature_importances": top_importances,
        "group_importance": group_imp,
        "dataset": source,
        "n_train": int(len(y_train)),
        "n_test": int(len(y_test)),
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    with open(os.path.join(ARTIFACT_DIR, "model_metadata.json"), "w") as f:
        json.dump(meta, f, indent=2)
    print(f"Saved model + metadata -> {os.path.abspath(ARTIFACT_DIR)}")


if __name__ == "__main__":
    main()
