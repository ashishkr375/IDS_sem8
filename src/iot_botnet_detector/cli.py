from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .data import available_raw_logs, describe_traffic, download_default_scenarios, load_iot23_dataset
from .paths import MODELS_DIR, REPORTS_DIR, ensure_project_dirs
from .realtime import detect_stream
from .train import train_detector


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="iotbot",
        description="Real-time botnet detection in IoT networks with IoT-23.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    download_parser = subparsers.add_parser("download", help="Download selected IoT-23 logs.")
    download_parser.add_argument("--force", action="store_true", help="Redownload existing files.")

    analyze_parser = subparsers.add_parser("analyze", help="Analyze traffic patterns.")
    analyze_parser.add_argument("--input", nargs="*", type=Path, help="IoT-23 conn logs.")
    analyze_parser.add_argument("--max-rows-per-file", type=int, default=100_000)

    train_parser = subparsers.add_parser("train", help="Train a lightweight detector.")
    train_parser.add_argument("--input", nargs="*", type=Path, help="IoT-23 conn logs.")
    train_parser.add_argument("--model", default="sgd", choices=["sgd", "tree", "forest"])
    train_parser.add_argument("--max-rows-per-file", type=int, default=100_000)
    train_parser.add_argument("--multiclass", action="store_true", help="Enable multi-class malware family classification.")

    detect_parser = subparsers.add_parser("detect", help="Run real-time-style stream detection.")
    detect_parser.add_argument("--input", type=Path, required=True, help="IoT-23 conn log to stream.")
    detect_parser.add_argument("--model-path", type=Path, default=MODELS_DIR / "iot23_botnet_detector.joblib")
    detect_parser.add_argument("--batch-size", type=int, default=1)
    detect_parser.add_argument("--sleep-seconds", type=float, default=0.0)

    run_all_parser = subparsers.add_parser("run-all", help="Download, analyze, train, and detect.")
    run_all_parser.add_argument("--model", default="sgd", choices=["sgd", "tree", "forest"])
    run_all_parser.add_argument("--max-rows-per-file", type=int, default=100_000)
    run_all_parser.add_argument("--detect-batch-size", type=int, default=64)
    run_all_parser.add_argument("--skip-download", action="store_true")
    run_all_parser.add_argument("--multiclass", action="store_true", help="Enable multi-class malware family classification.")

    args = parser.parse_args()
    ensure_project_dirs()

    if args.command == "download":
        _section("Dataset Download")
        paths = download_default_scenarios(force=args.force)
        for path in paths:
            print(f"OK  {path}", flush=True)
        return

    if args.command == "analyze":
        _section("Traffic Analysis")
        print("Loading traffic logs...", flush=True)
        frame = load_iot23_dataset(args.input, max_rows_per_file=args.max_rows_per_file)
        summary = describe_traffic(frame)
        output = REPORTS_DIR / "traffic_summary.json"
        output.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        _print_traffic_summary(summary)
        print(f"\nSaved report: {output}", flush=True)
        return

    if args.command == "train":
        _section("Model Training")
        result = train_detector(
            input_paths=args.input,
            model_name=args.model,
            max_rows_per_file=args.max_rows_per_file,
            multiclass=args.multiclass,
            verbose=True,
        )
        report = _read_json(Path(result.report_path))
        _print_training_report(report, Path(result.model_path), Path(result.report_path))
        return

    if args.command == "detect":
        _section("Real-Time Detection Simulation")
        print(f"Streaming input: {args.input}", flush=True)
        summary = detect_stream(
            input_path=args.input,
            model_path=args.model_path,
            batch_size=args.batch_size,
            sleep_seconds=args.sleep_seconds,
        )
        _print_detection_summary(summary)
        return

    if args.command == "run-all":
        _section("Full Pipeline")
        if not args.skip_download:
            print("Step 1/4: Downloading selected IoT-23 files...", flush=True)
            download_default_scenarios(force=False)
        else:
            print("Step 1/4: Skipping download and using files in data/raw/.", flush=True)
        print("\nStep 2/4: Analyzing traffic patterns...", flush=True)
        frame = load_iot23_dataset(max_rows_per_file=args.max_rows_per_file)
        traffic_summary = describe_traffic(frame)
        summary_path = REPORTS_DIR / "traffic_summary.json"
        summary_path.write_text(json.dumps(traffic_summary, indent=2), encoding="utf-8")
        _print_traffic_summary(traffic_summary)

        print("\nStep 3/4: Training and evaluating detector...", flush=True)
        result = train_detector(
            model_name=args.model,
            max_rows_per_file=args.max_rows_per_file,
            multiclass=args.multiclass,
            verbose=True,
        )
        report = _read_json(Path(result.report_path))
        _print_training_report(report, Path(result.model_path), Path(result.report_path))

        print("\nStep 4/4: Running stream detection demo...", flush=True)
        logs = available_raw_logs()
        detection_log = _prefer_mirai_log(logs)
        detection = (
            detect_stream(input_path=detection_log, batch_size=args.detect_batch_size)
            if detection_log
            else None
        )
        if detection is not None:
            _print_detection_summary(detection)
        print(f"\nTraffic report: {summary_path}", flush=True)


def _prefer_mirai_log(logs: list[Path]) -> Path | None:
    for path in logs:
        if "mirai" in path.name.lower():
            return path
    return logs[0] if logs else None


def _section(title: str) -> None:
    print(f"\n{'=' * 72}", flush=True)
    print(title, flush=True)
    print(f"{'=' * 72}", flush=True)


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _print_traffic_summary(summary: dict[str, Any]) -> None:
    print("\nTraffic Summary", flush=True)
    print(f"  Total rows       : {summary.get('rows', 0)}", flush=True)
    print(f"  Benign rows      : {summary.get('benign_rows', 0)}", flush=True)
    print(f"  Botnet rows      : {summary.get('botnet_rows', 0)}", flush=True)
    print(f"  Unlabeled rows   : {summary.get('unlabeled_rows', 0)}", flush=True)
    print(f"  Mirai-like rows  : {summary.get('mirai_rows', 0)}", flush=True)
    print(f"  Mean duration    : {_fmt(summary.get('duration_seconds_mean'))} sec", flush=True)
    print(f"  Mean orig bytes  : {_fmt(summary.get('orig_bytes_mean'))}", flush=True)
    print(f"  Mean resp bytes  : {_fmt(summary.get('resp_bytes_mean'))}", flush=True)
    _print_dict("Labels", summary.get("labels", {}))
    _print_dict("Detailed labels", summary.get("detailed_labels", {}))
    if "malware_families" in summary:
        _print_dict("Malware Families", summary.get("malware_families", {}))


def _print_training_report(report: dict[str, Any], model_path: Path, report_path: Path) -> None:
    metrics = report["metrics"]
    latency = report["latency"]
    energy = report["energy"]
    training = report["training"]
    multiclass = report.get("multiclass", False)
    class_names = report.get("class_names", ["benign", "botnet"])

    print("\nModel Metrics", flush=True)
    print(f"  Classification   : {'Multi-class' if multiclass else 'Binary'}", flush=True)
    if multiclass:
        print(f"  Classes          : {len(class_names)} ({', '.join(class_names)})", flush=True)
    print(f"  Accuracy         : {_pct(metrics['accuracy'])}", flush=True)
    print(f"  Precision        : {_pct(metrics['precision'])}", flush=True)
    print(f"  Recall           : {_pct(metrics['recall'])}", flush=True)
    print(f"  F1-score         : {_pct(metrics['f1'])}", flush=True)
    print(f"  ROC-AUC          : {_fmt(metrics.get('roc_auc'))}", flush=True)

    print("\nConfusion Matrix", flush=True)
    print("  Rows = actual, Columns = predicted", flush=True)
    matrix = metrics["confusion_matrix"]
    
    if multiclass:
        # Print multi-class confusion matrix
        header = "  " + " ".join([f"{name[:8]:>10}" for name in class_names])
        print(header, flush=True)
        for i, actual_class in enumerate(class_names):
            row_values = " ".join([f"{matrix[i][j]:>10}" for j in range(len(class_names))])
            print(f"  {actual_class[:8]:<8} {row_values}", flush=True)
    else:
        # Print binary confusion matrix
        print("                 predicted_benign  predicted_botnet", flush=True)
        print(f"  actual_benign  {matrix[0][0]:16}  {matrix[0][1]:16}", flush=True)
        print(f"  actual_botnet  {matrix[1][0]:16}  {matrix[1][1]:16}", flush=True)

    print("\nClassification Report", flush=True)
    print("  class       precision    recall       f1-score     support", flush=True)
    class_report = metrics["classification_report"]
    
    # Print per-class metrics
    for label in class_names:
        if label in class_report:
            row = class_report[label]
            print(
                f"  {label:<11} {_fmt(row['precision']):>10}  {_fmt(row['recall']):>10}  "
                f"{_fmt(row['f1-score']):>10}  {_fmt(row['support']):>10}",
                flush=True,
            )
    
    # Print averages
    for label in ("macro avg", "weighted avg"):
        if label in class_report:
            row = class_report[label]
            print(
                f"  {label:<11} {_fmt(row['precision']):>10}  {_fmt(row['recall']):>10}  "
                f"{_fmt(row['f1-score']):>10}  {_fmt(row['support']):>10}",
                flush=True,
            )

    print("\nLatency", flush=True)
    print(f"  Average prediction latency : {_fmt(latency['avg_prediction_latency_ms'])} ms/row", flush=True)
    print(f"  Throughput                 : {_fmt(latency['throughput_rows_per_second'])} rows/sec", flush=True)

    print("\nEnergy Proxy", flush=True)
    print(f"  Training time              : {_fmt(training['train_seconds'])} sec", flush=True)
    print(f"  Estimated energy           : {_fmt(energy['estimated_joules'])} J", flush=True)
    print(f"  Energy per 1000 rows       : {_fmt(energy['joules_per_1000_rows'])} J", flush=True)

    print("\nSaved Outputs", flush=True)
    print(f"  Model  : {model_path}", flush=True)
    print(f"  Report : {report_path}", flush=True)


def _print_detection_summary(summary: dict[str, Any]) -> None:
    energy = summary["energy"]
    print("\nDetection Summary", flush=True)
    print(f"  Rows streamed       : {summary['rows']}", flush=True)
    print(f"  Botnet alerts       : {summary['alerts']}", flush=True)
    print(f"  Average latency     : {_fmt(summary['avg_latency_ms'])} ms/row", flush=True)
    print(f"  Max latency         : {_fmt(summary['max_latency_ms'])} ms/row", flush=True)
    print(f"  Estimated energy    : {_fmt(energy['estimated_joules'])} J", flush=True)
    print(f"  Energy / 1000 rows  : {_fmt(energy['joules_per_1000_rows'])} J", flush=True)
    print(f"  Events saved to     : {summary['output_path']}", flush=True)


def _print_dict(title: str, values: dict[str, Any]) -> None:
    print(f"\n{title}", flush=True)
    if not values:
        print("  none", flush=True)
        return
    for key, value in values.items():
        print(f"  {key}: {value}", flush=True)


def _pct(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:.2f}%"


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value)


if __name__ == "__main__":
    main()
