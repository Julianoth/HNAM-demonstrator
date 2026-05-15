# s1_analysis/S1ModelManager.py
from __future__ import annotations

from pathlib import Path
from typing import Dict, Optional, Any, Iterable, Union
import joblib
import Logger


class S1ModelManager:
    """
    Manages loading and inference for multiple S1 machine learning models.
    Supports both raw models and dict packages like:
        {"model": trained_model, "features": [...], "metadata": {...}}
    """

    def __init__(self, model_paths: Dict[str, Path]) -> None:
        self._models: Dict[str, Any] = {}
        self._features: Dict[str, Optional[list[str]]] = {}
        self._metadata: Dict[str, dict] = {}
        self._load_models(model_paths)

    def register_model(self,name: str,model: Any, features: Optional[list[str]] = None, metadata: Optional[dict] = None, ) -> None:
            """
            Manuell ein bereits instanziiertes Modell registrieren.
            Praktisch für PyTorch-Modelle oder andere Nicht-joblib-Modelle.
            """
            self._models[name] = model
            self._features[name] = features
            self._metadata[name] = metadata or {}
            Logger.info(f"Model '{name}' registered manually in S1ModelManager.")

    def _load_models(self, model_paths: Dict[str, Path]) -> None:
        for name, path in model_paths.items():
            try:
                obj = joblib.load(path)

                if isinstance(obj, dict) and "model" in obj:
                    self._models[name] = obj["model"]
                    self._features[name] = obj.get("features")
                    self._metadata[name] = obj.get("metadata", {})
                else:
                    self._models[name] = obj
                    self._features[name] = None
                    self._metadata[name] = {}

            except Exception as e:
                Logger.error(f"Error loading model '{name}' from {path}: {e}")

    def get_model(self, model_name: str):
        model = self._models.get(model_name)
        if model is None:
            raise ValueError(
                f"Model '{model_name}' not found. Available: {list(self._models.keys())}"
            )
            Logger.error(f"Model '{model_name}' not found. Available: {list(self._models.keys())}")

        return model

    def predict(self, X, model_name: Optional[str] = None) -> Union[Dict[str, Iterable], Any]:
        """
        Run .predict(X) on one or all loaded models.
        """
        if model_name is not None:
            model = self.get_model(model_name)
            return model.predict(X)

        predictions: Dict[str, Iterable] = {}
        for name, model in self._models.items():
            predictions[name] = model.predict(X)
        return predictions

    def predict_proba(self, X, model_name: Optional[str] = None):
        """
        Run .predict_proba(X) on a given model (if supported).
        """
        if model_name is None:
            Logger.error("predict_proba requires model_name for disambiguation.")
            raise ValueError("predict_proba requires model_name for disambiguation.")
        
        model = self.get_model(model_name)
        if hasattr(model, "predict_proba"):
            return model.predict_proba(X)
        else:
            return None