from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


BASE_NUMERIC_FEATURES = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "missed_bytes",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    "id_orig_p",
    "id_resp_p",
    "bytes_per_packet",
    "orig_resp_byte_ratio",
]

BASE_CATEGORICAL_FEATURES = ["proto", "service", "conn_state"]


def add_engineered_features(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.copy()
    for column in [
        "duration",
        "orig_bytes",
        "resp_bytes",
        "orig_pkts",
        "resp_pkts",
        "orig_ip_bytes",
        "resp_ip_bytes",
    ]:
        if column not in frame.columns:
            frame[column] = np.nan
        frame[column] = pd.to_numeric(frame[column], errors="coerce")

    packets = frame["orig_pkts"].fillna(0) + frame["resp_pkts"].fillna(0)
    bytes_total = frame["orig_bytes"].fillna(0) + frame["resp_bytes"].fillna(0)
    frame["bytes_per_packet"] = bytes_total / packets.replace(0, np.nan)
    frame["orig_resp_byte_ratio"] = frame["orig_bytes"].fillna(0) / (
        frame["resp_bytes"].fillna(0) + 1.0
    )

    for column in BASE_CATEGORICAL_FEATURES:
        if column not in frame.columns:
            frame[column] = "missing"
        frame[column] = frame[column].fillna("missing").astype(str)

    return frame


def build_preprocessor(frame: pd.DataFrame) -> ColumnTransformer:
    numeric_features = [column for column in BASE_NUMERIC_FEATURES if column in frame.columns]
    categorical_features = [column for column in BASE_CATEGORICAL_FEATURES if column in frame.columns]

    numeric_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler(with_mean=False)),
        ]
    )
    categorical_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=True)),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("numeric", numeric_pipeline, numeric_features),
            ("categorical", categorical_pipeline, categorical_features),
        ],
        remainder="drop",
        sparse_threshold=0.3,
    )


def split_xy(frame: pd.DataFrame, multiclass: bool = False) -> tuple[pd.DataFrame, pd.Series]:
    enriched = add_engineered_features(frame)
    
    if multiclass:
        # Multi-class classification by malware family
        if "malware_family" not in enriched.columns:
            raise ValueError("Dataset must contain a `malware_family` column for multi-class classification.")
        if enriched["malware_family"].isna().any():
            raise ValueError("Training requires labeled traffic. Unlabeled rows are supported for detect/analyze only.")
        feature_columns = [
            column
            for column in BASE_NUMERIC_FEATURES + BASE_CATEGORICAL_FEATURES
            if column in enriched.columns
        ]
        return enriched[feature_columns], enriched["malware_family"]
    else:
        # Binary classification (benign vs malicious)
        if "target" not in enriched.columns:
            raise ValueError("Dataset must contain a binary `target` column.")
        if enriched["target"].isna().any():
            raise ValueError("Training requires labeled traffic. Unlabeled rows are supported for detect/analyze only.")
        feature_columns = [
            column
            for column in BASE_NUMERIC_FEATURES + BASE_CATEGORICAL_FEATURES
            if column in enriched.columns
        ]
        return enriched[feature_columns], enriched["target"].astype(int)
