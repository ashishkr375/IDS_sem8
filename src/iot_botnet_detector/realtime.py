from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator

import joblib
import pandas as pd

from .data import read_zeek_conn_log
from .energy import EnergyMeter
from .features import add_engineered_features
from .paths import MODELS_DIR, REPORTS_DIR, ensure_project_dirs


@dataclass
class DetectionEvent:
    row_index: int
    prediction: int
    label: str
    score: float | None
    latency_ms: float
    source: str | None
    destination: str | None
    proto: str | None
    detailed_label: str | None


def load_model(model_path: Path | None = None):
    model_path = model_path or MODELS_DIR / "iot23_botnet_detector.joblib"
    bundle = joblib.load(model_path)
    return bundle["pipeline"]


def stream_rows(frame: pd.DataFrame, batch_size: int = 1) -> Iterator[pd.DataFrame]:
    for start in range(0, len(frame), batch_size):
        yield frame.iloc[start : start + batch_size].copy()


def detect_stream(
    input_path: Path,
    model_path: Path | None = None,
    batch_size: int = 1,
    sleep_seconds: float = 0.0,
    output_path: Path | None = None,
) -> dict[str, object]:
    ensure_project_dirs()
    output_path = output_path or REPORTS_DIR / "detections.jsonl"
    pipeline = load_model(model_path)
    frame = add_engineered_features(read_zeek_conn_log(input_path))

    events: list[DetectionEvent] = []
    meter = EnergyMeter()
    meter.start()

    with output_path.open("w", encoding="utf-8") as handle:
        row_offset = 0
        for batch in stream_rows(frame, batch_size=batch_size):
            start = time.perf_counter()
            predictions = pipeline.predict(batch)
            scores = _scores(pipeline, batch)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            per_row_ms = elapsed_ms / max(len(batch), 1)

            for local_index, (_, row) in enumerate(batch.iterrows()):
                score = None if scores is None else float(scores[local_index])
                prediction = int(predictions[local_index])
                event = DetectionEvent(
                    row_index=row_offset + local_index,
                    prediction=prediction,
                    label="botnet" if prediction else "benign",
                    score=score,
                    latency_ms=per_row_ms,
                    source=_maybe_str(row.get("id_orig_h")),
                    destination=_maybe_str(row.get("id_resp_h")),
                    proto=_maybe_str(row.get("proto")),
                    detailed_label=_maybe_str(row.get("detailed_label")),
                )
                handle.write(json.dumps(asdict(event)) + "\n")
                events.append(event)
            row_offset += len(batch)
            if sleep_seconds > 0:
                time.sleep(sleep_seconds)

    energy_sample = meter.stop(rows_processed=len(frame))
    summary = {
        "rows": len(frame),
        "alerts": sum(event.prediction for event in events),
        "avg_latency_ms": sum(event.latency_ms for event in events) / max(len(events), 1),
        "max_latency_ms": max((event.latency_ms for event in events), default=0.0),
        "output_path": str(output_path),
        "energy": asdict(energy_sample)
        | {"joules_per_1000_rows": energy_sample.joules_per_1000_rows},
    }
    summary_path = REPORTS_DIR / "detection_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def _scores(pipeline, batch: pd.DataFrame):
    if hasattr(pipeline, "predict_proba"):
        try:
            return pipeline.predict_proba(batch)[:, 1]
        except Exception:
            return None
    if hasattr(pipeline, "decision_function"):
        try:
            return pipeline.decision_function(batch)
        except Exception:
            return None
    return None


def _maybe_str(value) -> str | None:
    if value is None or pd.isna(value):
        return None
    return str(value)

