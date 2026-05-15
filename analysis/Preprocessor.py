from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder, StandardScaler

import pandas as pd


class Preprocessor:

    def __init__(self):
        self.pipeline = Pipeline(
            steps=[("scale", ScaleTransform()), ("1hot", OneHotTransformer()), ("fillna", NATransformer())]
        )
        self.pipeline.set_output(transform="pandas")

    def preprocess(self, X: pd.DataFrame):
        return self.pipeline.transform(X)


class ScaleTransform(BaseEstimator, TransformerMixin):

    def fit_transform(self, X: pd.DataFrame, y=None, **fit_params) -> pd.DataFrame:
        numeric_cols = list(X.select_dtypes(include="number").columns)
        numeric_cols.remove("intrusion")
        X[numeric_cols] = StandardScaler().fit_transform(X[numeric_cols])
        return X


class NATransformer(BaseEstimator, TransformerMixin):

    def fit_transform(self, X: pd.DataFrame, y=None, **fit_params) -> pd.DataFrame:
        number_cols = list(X.select_dtypes(include="number").columns)
        X[number_cols] = X[number_cols].fillna(value=-1)
        return X


class OneHotTransformer(BaseEstimator, TransformerMixin):
    def __init__(self):
        self.encoder = OneHotEncoder(sparse_output=False)
        self.encoder.set_output(transform="pandas")

    def fit_transform(self, X, y=None, **fit_params):
        return X
