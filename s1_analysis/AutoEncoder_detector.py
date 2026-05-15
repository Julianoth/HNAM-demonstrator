# s1_analysis/autoencoder/autoencoder_detector.py
from __future__ import annotations

from pathlib import Path
from typing import Optional, Union
import json

import joblib
import numpy as np
import pandas as pd
import torch
from torch import nn

import Logger

from s1_analysis.AutoEncoder import AutoEncoder  


class AutoencoderAnomalyDetector:
    """
    Wrapper um deinen AutoEncoder + Scaler mit sklearn-ähnlichem Interface.

    .predict(X) liefert:
      -1 = Anomalie
      +1 = normal
    """

    def __init__(
        self,
        model_path: Path,
        scaler_path: Path,
        metadata_path: Path,
        device: Optional[str] = None,
    ) -> None:
        self.model_path = model_path
        self.scaler_path = scaler_path
        self.metadata_path = metadata_path

        with self.metadata_path.open("r", encoding="utf-8") as f:
            meta = json.load(f)

        self.threshold_mse: float = float(meta["threshold_mse"])
        self.input_dim: int = int(meta["input_dim"])
        hidden_dims = tuple(meta.get("hidden_dims", [256, 128, 64]))
        bottleneck_dim: int = int(meta.get("bottleneck_dim", 8))
        activation_name: str = meta.get("activation", "relu")

        activation_map = {
            "relu": nn.ReLU,
            "leaky_relu": nn.LeakyReLU,
        }
        activation_cls = activation_map.get(activation_name)
        if activation_cls is None:
            raise ValueError(f"Unknown activation '{activation_name}' in {metadata_path}")

        self.device = torch.device(
            device or ("cuda" if torch.cuda.is_available() else "cpu")
        )

        self.scaler = joblib.load(self.scaler_path)

        self.model = AutoEncoder(
            input_dim=self.input_dim,
            hidden_dims=hidden_dims,
            bottleneck_dim=bottleneck_dim,
            activation=activation_cls,
        )

        state_dict = torch.load(self.model_path, map_location=self.device)
        self.model.load_state_dict(state_dict)
        self.model.to(self.device)
        self.model.eval()

        Logger.info(
            "AutoencoderAnomalyDetector initialisiert: "
            f"threshold_mse={self.threshold_mse:.6f}, "
            f"input_dim={self.input_dim}, hidden_dims={hidden_dims}, "
            f"bottleneck_dim={bottleneck_dim}, activation={activation_name}"
        )

    def _prepare_X(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        if isinstance(X, pd.DataFrame):
            arr = X.to_numpy(dtype=np.float32)
        else:
            arr = np.asarray(X, dtype=np.float32)

        if arr.ndim == 1:
            arr = arr.reshape(1, -1)

        if arr.shape[1] != self.input_dim:
            raise ValueError(
                f"AutoencoderAnomalyDetector: Input-Dim stimmt nicht: "
                f"erwartet {self.input_dim}, bekommen {arr.shape[1]}"
            )

        arr_scaled = self.scaler.transform(arr)
        return arr_scaled.astype(np.float32)

    def predict(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """
        -1 = Anomalie, +1 = normal
        """
        errors = self._reconstruction_error(X)
        labels = np.where(errors > self.threshold_mse, -1, 1)
        return labels

    @torch.no_grad()
    def _reconstruction_error(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        arr_scaled = self._prepare_X(X)
        inputs = torch.from_numpy(arr_scaled).to(self.device)

        outputs = self.model(inputs)
        mse = torch.mean((outputs - inputs) ** 2, dim=1)
        return mse.cpu().numpy()

    def decision_function(self, X: Union[pd.DataFrame, np.ndarray]) -> np.ndarray:
        """
        Score: größer = stärker anomal (hier: Rekonstruktions-MSE).
        """
        return self._reconstruction_error(X)