"""Isolation Forest : apprentissage normal et seuil normal de validation séparé."""
from __future__ import annotations

import hashlib
import json
import platform
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.exceptions import NotFittedError
from sklearn.utils.validation import check_is_fitted

from src.config import FEATURE_COLUMNS, PRIVILEGE_ACTIONS, SENSITIVE_ACTIONS, Settings, get_settings


def preprocessing_contract(settings: Settings) -> dict:
    return {
        "schema_version": 1,
        "features": FEATURE_COLUMNS,
        "window_minutes": settings.window_minutes,
        "business_start_hour": settings.business_start_hour,
        "business_end_hour": settings.business_end_hour,
        "timezone": settings.timezone,
        "sensitive_actions": sorted(SENSITIVE_ACTIONS),
        "privilege_actions": sorted(PRIVILEGE_ACTIONS),
    }


def contract_hash(settings: Settings) -> str:
    return hashlib.sha256(json.dumps(preprocessing_contract(settings), sort_keys=True).encode()).hexdigest()


def numeric_features(windows: pd.DataFrame) -> pd.DataFrame:
    """Liste blanche stricte : aucun identifiant, label ou nom de scénario."""
    missing = set(FEATURE_COLUMNS) - set(windows.columns)
    if missing:
        raise ValueError(f"Caractéristiques manquantes : {', '.join(sorted(missing))}")
    if windows.columns[windows.columns.isin(FEATURE_COLUMNS)].duplicated().any():
        raise ValueError("Les colonnes de caractéristiques ne doivent pas être dupliquées.")
    try:
        values = windows.loc[:, FEATURE_COLUMNS].astype(float)
    except (TypeError, ValueError) as exc:
        raise ValueError("Les caractéristiques doivent être numériques.") from exc
    if not np.isfinite(values.to_numpy()).all() or (values < 0).any().any():
        raise ValueError("Les caractéristiques doivent être finies et positives ou nulles.")
    return values


class AnomalyDetector:
    """Le score est un indice statistique croissant, jamais une probabilité."""

    def __init__(self):
        self.model: IsolationForest | None = None
        self.threshold: float | None = None
        self.settings: Settings | None = None
        self.metadata: dict = {}

    def fit(self, train_windows: pd.DataFrame, validation_windows: pd.DataFrame,
            settings: Settings | None = None) -> "AnomalyDetector":
        """Apprend sur train puis calibre sur validation, toutes deux normales.

        scripts.train_model contrôle les labels et la séparation des fichiers ;
        cette méthode reçoit uniquement les fenêtres numériques déjà préparées.
        """
        settings = settings or get_settings()
        train = numeric_features(train_windows)
        validation = numeric_features(validation_windows)
        if len(train) < 20 or len(validation) < 20:
            raise ValueError("Au moins 20 fenêtres normales de train et de validation sont nécessaires.")
        self.model = IsolationForest(
            n_estimators=settings.model.n_estimators,
            max_samples=min(settings.model.max_samples, len(train)),
            contamination=settings.model.contamination,
            random_state=settings.model.random_state,
            n_jobs=1,
        )
        self.model.fit(train)
        validation_scores = -self.model.score_samples(validation)
        # Le quantile supérieur et la comparaison stricte évitent de forcer des
        # anomalies lorsque plusieurs fenêtres ont exactement le même score.
        self.threshold = float(np.quantile(validation_scores, 1 - settings.model.validation_fpr, method="higher"))
        self.settings = settings
        self.metadata = {
            "schema_version": 1,
            "contract": preprocessing_contract(settings),
            "contract_hash": contract_hash(settings),
            "python_version": platform.python_version(),
            "sklearn_version": sklearn.__version__,
            "parameters": self.model.get_params(),
            "training_windows": len(train),
            "validation_windows": len(validation),
            "threshold": self.threshold,
            "score_definition": "-IsolationForest.score_samples ; score élevé = plus atypique",
            "decision": "anomaly_score > threshold",
            "calibration": "quantile supérieur des scores de validation normale, sans labels de test",
            "target_validation_fpr": settings.model.validation_fpr,
            "observed_validation_fpr": float((validation_scores > self.threshold).mean()),
            "normal_feature_medians": train.median().to_dict(),
            "normal_feature_q95": train.quantile(0.95).to_dict(),
        }
        return self

    def assert_compatible(self, settings: Settings) -> None:
        if self.model is None or self.threshold is None or self.settings is None:
            raise ValueError("Le modèle doit être entraîné ou chargé avant l'analyse.")
        if contract_hash(settings) != self.metadata.get("contract_hash"):
            raise ValueError("Le prétraitement a changé (fenêtre, horaires ou features). Réentraînez le modèle.")

    def predict(self, windows: pd.DataFrame) -> pd.DataFrame:
        if self.settings is None:
            raise ValueError("Le modèle n'est pas entraîné.")
        self.assert_compatible(self.settings)
        values = numeric_features(windows)
        scores = -self.model.score_samples(values) if len(values) else np.array([], dtype=float)
        return pd.DataFrame({
            "window_id": windows["window_id"].to_numpy(),
            "anomaly_score": scores,
            "ml_anomaly": scores > self.threshold,
            "threshold": self.threshold,
        })

    def save(self, path: str | Path) -> None:
        if self.settings is None:
            raise ValueError("Aucun modèle entraîné à sauvegarder.")
        self.assert_compatible(self.settings)
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": self.model, "threshold": self.threshold,
                     "settings": self.settings.model_dump(), "metadata": self.metadata}, path)
        path.with_suffix(".metadata.json").write_text(
            json.dumps(self.metadata, indent=2, ensure_ascii=False), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "AnomalyDetector":
        # joblib désérialise du Python : appeler uniquement sur un modèle local de confiance.
        bundle = joblib.load(path)
        required = {"model", "threshold", "settings", "metadata"}
        if not isinstance(bundle, dict) or not required <= bundle.keys():
            raise ValueError("Format de modèle incomplet. Réentraînez le modèle local.")
        metadata = bundle["metadata"]
        if not isinstance(metadata, dict) or metadata.get("schema_version") != 1:
            raise ValueError("Format de modèle inconnu. Réentraînez le modèle local.")
        if metadata.get("sklearn_version") != sklearn.__version__:
            raise ValueError("Version scikit-learn différente de l'entraînement. Réentraînez le modèle.")
        detector = cls()
        detector.model = bundle["model"]
        try:
            detector.threshold = float(bundle["threshold"])
            detector.settings = Settings.model_validate(bundle["settings"])
        except (TypeError, ValueError) as exc:
            raise ValueError("Seuil ou configuration du modèle invalide.") from exc
        detector.metadata = metadata
        if not isinstance(detector.model, IsolationForest) or not np.isfinite(detector.threshold):
            raise ValueError("Le fichier ne contient pas un Isolation Forest valide.")
        detector.assert_compatible(detector.settings)
        try:
            check_is_fitted(detector.model, attributes=["estimators_", "feature_names_in_"])
        except NotFittedError as exc:
            raise ValueError("Le fichier contient un modèle non entraîné.") from exc
        if list(detector.model.feature_names_in_) != FEATURE_COLUMNS:
            raise ValueError("Liste des caractéristiques incompatible.")
        return detector
