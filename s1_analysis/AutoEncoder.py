from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Union

import joblib
import numpy as np
import torch
from torch import nn

class AutoEncoder(nn.Module):
    def __init__(
        self,
        input_dim: int,
        hidden_dims=(256, 128, 64),
        bottleneck_dim: int = 8,
        activation=nn.ReLU,
    ):
        super().__init__()

        act = activation

        # Encoder
        encoder_layers = []
        prev_dim = input_dim
        for h in hidden_dims:
            encoder_layers.append(nn.Linear(prev_dim, h))
            encoder_layers.append(act())
            prev_dim = h
        encoder_layers.append(nn.Linear(prev_dim, bottleneck_dim))
        self.encoder = nn.Sequential(*encoder_layers)

        # Decoder
        decoder_layers = []
        prev_dim = bottleneck_dim
        for h in reversed(hidden_dims):
            decoder_layers.append(nn.Linear(prev_dim, h))
            decoder_layers.append(act())
            prev_dim = h
        decoder_layers.append(nn.Linear(prev_dim, input_dim))
        self.decoder = nn.Sequential(*decoder_layers)

    def forward(self, x):
        z = self.encoder(x)
        x_hat = self.decoder(z)
        return x_hat

    def encode(self, x):
        return self.encoder(x)