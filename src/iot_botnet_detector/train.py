from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.tree import DecisionTreeClassifier

from .data import describe_traffic, load_iot23_dataset
from .energy import EnergyMeter
from .features import add_engineered_features, build_preprocessor, split_xy
from .paths import MODELS_DIR, PROCESSED_DATA_DIR, REPORTS_DIR, ensure_project_dirs


@dataclass
class TrainingResult:
    model_name: str
    model_path: str
    report_path: str
    rows: int
    accuracy: float
    precision: float
    recall: float
    f1: float
    roc_auc: float | None
    train_seconds: float
    avg_prediction_latency_ms: float
    throughput_rows_per_second: float
    estimated_joules: float
    joules_per_1000_rows: float


def build_model(model_name: str, random_state: int = 42):
    normalized = model_name.lower()
    if normalized in {"sgd", "linear", "logistic"}:
        return SGDClassifier(
            loss="log_loss",
            alpha=0.0005,
            max_iter=1000,
            tol=1e-3,
            class_weight="balanced",
            random_state=random_state,
        )
    if normalized in {"tree", "decision_tree"}:
        return DecisionTreeClassifier(
            max_depth=12,
            min_samples_leaf=5,
            class_weight="balanced",
            random_state=random_state,
        )
    if normalized in {"forest", "random_forest", "rf"}:
        return RandomForestClassifier(
            n_estimators=80,
            max_depth=14,
            min_samples_leaf=4,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=random_state,
        )
    raise ValueError(f"Unknown model '{model_name}'. Choose sgd, tree, or forest.")


def train_detector(
    input_paths: list[Path] | None = None,
    model_name: str = "sgd",
    max_rows_per_file: int | None = 100_000,
    test_size: float = 0.25,
    random_state: int = 42,
    multiclass: bool = False,
    verbose: bool = False,
) -> TrainingResult:
    ensure_project_dirs()
    _log("Loading IoT-23 dataset...", verbose)
    frame = load_iot23_dataset(input_paths, max_rows_per_file=max_rows_per_file)
    unlabeled_rows = int(frame["target"].isna().sum())
    if unlabeled_rows:
        _log(f"Ignoring {unlabeled_rows} unlabeled rows for supervised training.", verbose)
        frame = frame[frame["target"].notna()].copy()
    if frame.empty:
        raise ValueError("No labeled rows available for training.")
    frame = add_engineered_features(frame)
    summary = describe_traffic(frame)
    _log(
        f"Loaded {summary['rows']} labeled rows "
        f"({summary['benign_rows']} benign, {summary['botnet_rows']} botnet).",
        verbose,
    )

    dataset_path = PROCESSED_DATA_DIR / "iot23_features.csv"
    _log(f"Saving processed features to {dataset_path}...", verbose)
    frame.to_csv(dataset_path, index=False)

    _log("Building feature matrix...", verbose)
    x, y = split_xy(frame, multiclass=multiclass)
    
    # Get class names for reporting
    if multiclass:
        class_names = sorted(y.unique())
        _log(f"Multi-class classification with {len(class_names)} classes: {class_names}", verbose)
    else:
        class_names = ["benign", "botnet"]
    
    stratify = y if y.nunique() > 1 else None
    _log(f"Splitting train/test data with test_size={test_size}...", verbose)
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=test_size, random_state=random_state, stratify=stratify
    )

    _log(f"Training {model_name} model on {len(x_train)} rows...", verbose)
    pipeline = Pipeline(
        steps=[
            ("preprocess", build_preprocessor(frame)),
            ("model", build_model(model_name, random_state=random_state)),
        ]
    )

    energy = EnergyMeter()
    energy.start()
    start = time.perf_counter()
    pipeline.fit(x_train, y_train)
    train_seconds = time.perf_counter() - start
    energy_sample = energy.stop(rows_processed=len(x_train))
    _log(f"Training finished in {train_seconds:.4f} seconds.", verbose)

    _log(f"Evaluating on {len(x_test)} test rows...", verbose)
    latency_start = time.perf_counter()
    predictions = pipeline.predict(x_test)
    prediction_seconds = time.perf_counter() - latency_start
    avg_latency_ms = prediction_seconds / max(len(x_test), 1) * 1000.0
    throughput = len(x_test) / prediction_seconds if prediction_seconds > 0 else float("inf")

    probabilities = _positive_probabilities(pipeline, x_test, multiclass=multiclass)
    report = _build_report(
        frame=frame,
        y_test=y_test,
        predictions=predictions,
        probabilities=probabilities,
        train_seconds=train_seconds,
        avg_latency_ms=avg_latency_ms,
        throughput=throughput,
        energy_sample=energy_sample,
        class_names=class_names,
        multiclass=multiclass,
    )

    model_path = MODELS_DIR / "iot23_botnet_detector.joblib"
    report_path = REPORTS_DIR / "training_report.json"
    _log(f"Saving model to {model_path}...", verbose)
    joblib.dump(
        {
            "pipeline": pipeline,
            "model_name": model_name,
            "feature_columns": list(x.columns),
            "created_from_rows": len(frame),
            "multiclass": multiclass,
            "class_names": class_names,
        },
        model_path,
    )
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    _log(f"Saving training report to {report_path}...", verbose)

    return TrainingResult(
        model_name=model_name,
        model_path=str(model_path),
        report_path=str(report_path),
        rows=len(frame),
        accuracy=report["metrics"]["accuracy"],
        precision=report["metrics"]["precision"],
        recall=report["metrics"]["recall"],
        f1=report["metrics"]["f1"],
        roc_auc=report["metrics"]["roc_auc"],
        train_seconds=train_seconds,
        avg_prediction_latency_ms=avg_latency_ms,
        throughput_rows_per_second=throughput,
        estimated_joules=energy_sample.estimated_joules,
        joules_per_1000_rows=energy_sample.joules_per_1000_rows,
    )


def _log(message: str, enabled: bool) -> None:
    if enabled:
        print(message, flush=True)


def _positive_probabilities(pipeline: Pipeline, x_test: pd.DataFrame, multiclass: bool = False):
    if hasattr(pipeline, "predict_proba"):
        try:
            proba = pipeline.predict_proba(x_test)
            if multiclass:
                return proba  # Return full probability matrix for multi-class
            else:
                return proba[:, 1]  # Return positive class probability for binary
        except Exception:
            return None
    if hasattr(pipeline, "decision_function"):
        try:
            return pipeline.decision_function(x_test)
        except Exception:
            return None
    return None


def _build_report(
    frame: pd.DataFrame,
    y_test,
    predictions,
    probabilities,
    train_seconds: float,
    avg_latency_ms: float,
    throughput: float,
    energy_sample,
    class_names: list,
    multiclass: bool = False,
) -> dict[str, object]:
    roc_auc = None
    
    # For binary classification, compute ROC-AUC
    if not multiclass and probabilities is not None and len(set(y_test)) > 1:
        roc_auc = float(roc_auc_score(y_test, probabilities))
    
    # For multi-class, compute weighted ROC-AUC if probabilities available
    elif multiclass and probabilities is not None and len(set(y_test)) > 1:
        try:
            from sklearn.preprocessing import label_binarize
            y_test_bin = label_binarize(y_test, classes=class_names)
            if y_test_bin.shape[1] > 1:
                roc_auc = float(roc_auc_score(y_test_bin, probabilities, multi_class='ovr', average='weighted'))
        except Exception:
            roc_auc = None

    return {
        "traffic_summary": describe_traffic(frame),
        "multiclass": multiclass,
        "class_names": class_names,
        "metrics": {
            "accuracy": float(accuracy_score(y_test, predictions)),
            "precision": float(precision_score(y_test, predictions, zero_division=0, average='weighted' if multiclass else 'binary')),
            "recall": float(recall_score(y_test, predictions, zero_division=0, average='weighted' if multiclass else 'binary')),
            "f1": float(f1_score(y_test, predictions, zero_division=0, average='weighted' if multiclass else 'binary')),
            "roc_auc": roc_auc,
            "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
            "classification_report": classification_report(
                y_test,
                predictions,
                target_names=class_names,
                zero_division=0,
                output_dict=True,
            ),
        },
        "latency": {
            "avg_prediction_latency_ms": avg_latency_ms,
            "throughput_rows_per_second": throughput,
        },
        "energy": asdict(energy_sample)
        | {"joules_per_1000_rows": energy_sample.joules_per_1000_rows},
        "training": {"train_seconds": train_seconds},
    }
