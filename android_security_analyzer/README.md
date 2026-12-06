# AI-Powered Android Application Security Analyzer (Drebin edition)

An explainable, offline tool that scans an Android APK and answers three questions:

1. **Is it malicious?**  (XGBoost classifier trained on the **real Drebin-215 dataset** -> Risk Score 0-100)
2. **Why?**  (SHAP explanation of the top contributing features)
3. **What can be done about it?**  (Risk-Reduction Advisor: what-if plan that lowers the score)

## What changed in this edition

The model is no longer trained on synthetic data. It is trained on the **Drebin-215 dataset**
(`data/drebin.csv`: 215 binary features per app, label `S` = malware, `B` = benign), and the APK extractor was
rebuilt to produce exactly those 215 features, so a scanned app is described the same way as the apps the model learned from.

| Before | Now |
|---|---|
| Synthetic dataset (generated from archetypes), 95 features | Real Drebin-215 dataset, **215 features** |
| Accuracy numbers described demo data only | Metrics measured on a **deduplicated** hold-out set of real apps |
| Structural properties were classifier inputs | Structural properties are still reported (context + hardening advice) but are not classifier inputs, because Drebin-215 does not contain them |

## 1. The dataset (and how it is cleaned)

| | Rows | Malware | Benign |
|---|---|---|---|
| Raw `drebin.csv` | 7,255 | 5,560 | 1,694 |
| After cleaning (used for training) | **3,122** | 1,717 | 1,405 |

`model/train_model.py` cleans the file before splitting, and records what it removed in `model_artifacts/model_metadata.json`:

- **6 corrupt rows** (missing or non-binary values / unknown label) dropped.
- **4,123 duplicate rows** dropped. Drebin-215 contains thousands of identical feature vectors. Left in, the same app
  appears in both train and test and every metric is inflated.
- **4 rows with contradictory labels** (identical features, both `S` and `B`) dropped.

The cleaned copy is written to `data/drebin_clean.csv`.

## 2. Feature extraction (Objective 1)

| Group | Count | Source in the APK | Examples |
|---|---|---|---|
| Permissions | 115 | `<uses-permission>` + component-bound permissions | SEND_SMS, READ_PHONE_STATE, INSTALL_PACKAGES |
| Intents | 24 | manifest `<action>` (or the same constant in the code) | BOOT_COMPLETED, NEW_OUTGOING_CALL, PACKAGE_ADDED |
| API calls | 69 | DEX method table + type table | TelephonyManager.getDeviceId, DexClassLoader, Runtime.exec |
| Commands & system strings | 7 | DEX string pool | chmod, mount, /system/bin |

All features are 0/1. The exact column order is in `data/drebin_features.json`; `analyzer/feature_schema.py` loads it, and
both the trainer and the extractor use it, so the vectors always line up.

How each kind of Drebin feature is matched is documented at the top of `analyzer/apk_extractor.py`
(`DexIndex`). For example `Ljava.lang.Class.forName` matches the method reference `java/lang/Class -> forName`,
`TelephonyManager.getDeviceId` matches that method on any class named `TelephonyManager`, and `chmod` is matched as a whole
word in the string pool. The extractor reads the real `method_ids` / `type_ids` tables of every `classes*.dex` file.

## 3. Classification (Objective 2) - model & workflow

Random Forest and XGBoost are both tuned (`RandomizedSearchCV`, 3-fold), cross-validated (5-fold) and compared. The one with the higher
cross-validated ROC-AUC is saved as `model_artifacts/model.pkl`. The test set is never used to choose.

```
APK -> extractor -> 215-value vector -> XGBoost -> P(malicious)
                                          |-> Risk Score = P x 100   (>= 50 => "Malicious")
                                          |-> SHAP explanation
                                          `-> what-if risk-reduction plan
Training: drebin.csv -> clean -> 80/20 split -> tune -> 5-fold CV -> pick best by CV AUC -> hold-out test -> save
```

Risk bands: Low < 25, Medium 25-49, High 50-74, Critical >= 75.

**Results** (hold-out test set: 625 apps, trained on 2,497):

| Metric | Random Forest | XGBoost (selected) |
|---|---|---|
| Accuracy | 0.942 | 0.944 |
| Precision | 0.940 | 0.945 |
| Recall | 0.956 | 0.954 |
| F1 | 0.948 | 0.949 |
| ROC-AUC (test) | 0.9868 | 0.9875 |
| ROC-AUC (5-fold CV, mean) | 0.9910 | 0.9941 |

XGBoost confusion matrix: 262 benign and 328 malware classified correctly, 19 benign flagged as malware, 16 malware missed.
Re-running `train_model.py` reproduces these (seed 42).

## 4. Risk-Reduction Advisor

(`analyzer/risk_reducer.py`) For every present, fixable feature (permission / intent / API call / command) the model is re-run
with that feature switched off; the drop in score is its impact. A greedy plan applies the biggest fix, re-evaluates (features
interact) and repeats until the score is Low. Each step shows a **user action** (revoke in Settings / `adb shell pm revoke` /
restrict background use) and a **developer action** (manifest or code change). For apps rated malicious the advisor says
**uninstall**: revoking permissions does not make malware safe. Projected scores are the model's estimate, not a guarantee.

## Project structure

```
app.py                         Flask app (routes: /, /analyze, /batch, /history, /report/<id>/pdf)
analyzer/
  feature_schema.py            the 215 Drebin features, groups, friendly names
  apk_extractor.py             manifest + DEX extraction -> Drebin vector (FR-3, FR-4)
  classifier.py                load model, Risk Score & level (FR-5, FR-6)
  explainability.py            SHAP / LIME (FR-7)
  risk_reducer.py, mitigation_catalog.py   what-if risk-reduction plan
  privacy_score.py, permission_advisory.py, pipeline.py, scan_history.py, pdf_report.py
model/
  train_model.py               clean Drebin, tune + cross-validate RF & XGBoost, save best
  build_dataset_from_apks.py   turn your own APK folders into Drebin-format rows
data/                          drebin.csv, drebin_features.json, drebin_clean.csv (generated), weights/baselines
templates/ static/ model_artifacts/ sample_apks/
```

## Setup

```bash
pip install -r requirements.txt
python model/train_model.py     # cleans Drebin, trains RF + XGBoost, saves the best (about a minute)
python app.py                   # http://127.0.0.1:5000
```
A trained model is already included, so `python app.py` works immediately. Try `sample_apks/a2dp.Vol_137.apk`.

## IMPORTANT - limitations (please read before presenting results)

1. **The extractor is an approximation.** Drebin-215 ships only the 0/1 values, not the tool that produced them, and the original
   APKs are not included. The matching rules in `apk_extractor.py` are our interpretation of each feature name. They have been tested
   on the three sample APKs (all benign) but **could not be validated against Drebin's own APKs**. If you can obtain real
   benign and malware APKs, `model/build_dataset_from_apks.py` lets you measure how well they agree.
2. **The dataset is old.** Drebin-215 reflects Android 2.x/4.x-era apps and malware. Newer permissions (for example
   `POST_NOTIFICATIONS`, `READ_MEDIA_*`) are not among the 115 permission features, so the model cannot see them, and modern malware
   may behave differently. Results on recent apps are expected to be weaker than the hold-out numbers above.
3. **The model partly learns "how complex is the app".** In this dataset benign apps set more features on average (about 40)
   than malware (about 29). The most important features are generic IPC APIs (`transact`, `attachInterface`, `ServiceConnection`),
   not classic malware signals such as `SEND_SMS`. So some explanations read as "this app uses Binder, which lowers risk": a
   dataset artefact, not a security insight.
4. **Hold-out accuracy is not field accuracy.** The split is random, not time-ordered. Time-ordered evaluation (as in the TESSERACT paper)
   usually gives lower numbers.
5. **Class balance after cleaning** is 55% malware / 45% benign. The raw file was 77% malware, and deduplicating changed that.
6. Static analysis only: APKs are never executed; obfuscated or packed code can hide features.

## Troubleshooting

- *Error loading `model.pkl` (version mismatch)*: re-run `python model/train_model.py`. It rebuilds the model for your installed
  scikit-learn / XGBoost versions.
