"""
classifier.py

Loads the trained ML model (produced by model/train_model.py) and turns a
feature vector into a Risk Score.

Satisfies:
    FR-5: classify the APK as benign or malicious
    FR-6: generate a numerical Risk Score (0-100)
"""

import os
import json
import joblib
import numpy as np

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "model_artifacts", "model.pkl")
META_PATH = os.path.join(BASE_DIR, "model_artifacts", "model_metadata.json")

_model = None
_metadata = None


class ModelNotTrainedError(Exception):
    pass


def _load():
    global _model, _metadata
    if _model is None:
        if not os.path.exists(MODEL_PATH):
            raise ModelNotTrainedError(
                "No trained model found. Run 'python model/train_model.py' first."
            )
        _model = joblib.load(MODEL_PATH)
        with open(META_PATH) as f:
            _metadata = json.load(f)
    return _model, _metadata


def get_model():
    model, _ = _load()
    return model


def get_metadata():
    _, meta = _load()
    return meta


RISK_LEVELS = [(25, "Low"), (50, "Medium"), (75, "High"), (101, "Critical")]


def risk_level(score: int) -> str:
    for limit, name in RISK_LEVELS:
        if score < limit:
            return name
    return "Critical"


def predict_proba_batch(matrix) -> np.ndarray:
    """Malicious-class probability for many feature vectors at once (used by
    the what-if / risk-reduction engine)."""
    model, _ = _load()
    return model.predict_proba(np.asarray(matrix, dtype=float))[:, 1]


def predict_risk(feature_vector: list) -> dict:
    """
    Returns:
        {
          "risk_score": int (0-100),
          "risk_level": "Low" | "Medium" | "High" | "Critical",
          "prediction": "Malicious" | "Benign",
          "malicious_probability": float (0-1),
          "model_type": "random_forest" | "xgboost"
        }
    """
    model, meta = _load()
    X = np.array(feature_vector, dtype=float).reshape(1, -1)
    malicious_prob = float(model.predict_proba(X)[0][1])
    risk_score = int(round(malicious_prob * 100))
    return {
        "risk_score": risk_score,
        "risk_level": risk_level(risk_score),
        "prediction": "Malicious" if malicious_prob >= 0.5 else "Benign",
        "malicious_probability": malicious_prob,
        "model_type": meta.get("model_type", "unknown"),
    }
