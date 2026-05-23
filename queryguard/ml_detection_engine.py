from __future__ import annotations

from pathlib import Path
from typing import Dict

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC


class MLEngine:
    def __init__(self, model_path: str | Path = "models/queryguard_model.pkl") -> None:
        self.model_path = Path(model_path)
        self.model = None

    def load_model(self) -> None:
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"Model file not found at {self.model_path}. Train it first with train_model.py."
            )
        self.model = joblib.load(self.model_path)

    @staticmethod
    def build_ensemble_model(random_state: int = 42) -> VotingClassifier:
        rf = RandomForestClassifier(
            n_estimators=150,
            max_depth=12,
            min_samples_leaf=2,
            random_state=random_state,
            n_jobs=-1,
        )
        svc = SVC(probability=True, kernel="rbf", C=2.0, gamma="scale", random_state=random_state)

        return VotingClassifier(
            estimators=[("rf", rf), ("svc", svc)],
            voting="soft",
            n_jobs=-1,
        )

    @staticmethod
    def _prepare_vector(feature_vector: np.ndarray) -> np.ndarray:
        vector = np.asarray(feature_vector, dtype=float)
        if vector.ndim == 1:
            vector = vector.reshape(1, -1)
        return vector

    def detect(self, feature_vector: np.ndarray) -> Dict[str, object]:
        if self.model is None:
            self.load_model()

        vector = self._prepare_vector(feature_vector)
        result = self.model.predict(vector)
        probabilities = self.model.predict_proba(vector)[0]

        classes = getattr(self.model, "classes_", [0, 1])
        score_map = {str(int(cls)): float(prob) for cls, prob in zip(classes, probabilities)}

        attack_prob = score_map.get("1", float(probabilities[-1]))
        return {
            "is_attack": bool(int(result[0]) == 1),
            "confidence": float(max(0.0, min(1.0, attack_prob))),
            "raw_scores": score_map,
        }


def fit_and_save_model(X_train: np.ndarray, y_train: np.ndarray, model_path: str | Path) -> VotingClassifier:
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_train)

    model = MLEngine.build_ensemble_model()
    model.fit(X_scaled, y_train)

    wrapped = ScaledModel(model=model, scaler=scaler)

    model_path = Path(model_path)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(wrapped, model_path)
    return wrapped


class ScaledModel:
    def __init__(self, model: VotingClassifier, scaler: StandardScaler) -> None:
        self.model = model
        self.scaler = scaler
        self.classes_ = model.classes_

    def predict(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict(self.scaler.transform(X))

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict_proba(self.scaler.transform(X))
