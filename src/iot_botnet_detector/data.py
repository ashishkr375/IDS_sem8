from __future__ import annotations

import json
import math
import shutil
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import pandas as pd

from .paths import CONFIG_DIR, PROJECT_ROOT, RAW_DATA_DIR, SAMPLE_DATA_DIR, ensure_project_dirs


NUMERIC_COLUMNS = [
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
]


@dataclass(frozen=True)
class Scenario:
    name: str
    type: str
    family: str
    url: str
    target: Path


def load_scenarios(config_path: Path | None = None) -> list[Scenario]:
    config_path = config_path or CONFIG_DIR / "scenarios.json"
    payload = json.loads(config_path.read_text(encoding="utf-8"))
    scenarios: list[Scenario] = []
    for item in payload["default_scenarios"]:
        target = Path(item["target"])
        if not target.is_absolute():
            target = PROJECT_ROOT / target
        scenarios.append(
            Scenario(
                name=item["name"],
                type=item["type"],
                family=item["family"],
                url=item["url"],
                target=target,
            )
        )
    return scenarios


def download_default_scenarios(force: bool = False) -> list[Path]:
    """Download selected official IoT-23 v2 labeled Zeek conn logs."""
    ensure_project_dirs()
    downloaded: list[Path] = []
    for scenario in load_scenarios():
        scenario.target.parent.mkdir(parents=True, exist_ok=True)
        if scenario.target.exists() and not force:
            downloaded.append(scenario.target)
            continue
        print(f"Downloading {scenario.name} -> {scenario.target}")
        with _open_dataset_url(scenario.url) as response:
            with scenario.target.open("wb") as output:
                shutil.copyfileobj(response, output)
        downloaded.append(scenario.target)
    return downloaded


def _open_dataset_url(url: str):
    try:
        return urllib.request.urlopen(url, timeout=120)
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, ssl.SSLCertVerificationError):
            print(f"TLS certificate verification failed for {url}; retrying with verification disabled.")
            context = ssl._create_unverified_context()
            return urllib.request.urlopen(url, timeout=120, context=context)
        raise


def available_raw_logs(raw_dir: Path = RAW_DATA_DIR) -> list[Path]:
    patterns = ["*.log.labeled", "*.labeled", "*.log", "*.txt"]
    files: list[Path] = []
    for pattern in patterns:
        files.extend(raw_dir.glob(pattern))
    return sorted(set(files))


def sample_log_path() -> Path:
    return SAMPLE_DATA_DIR / "sample_conn.log.labeled"


def read_zeek_conn_log(path: Path, max_rows: int | None = None) -> pd.DataFrame:
    path = Path(path)
    separator = "\t"
    fields: list[str] | None = None
    rows: list[list[str]] = []

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("#separator"):
                separator = _decode_zeek_separator(line)
                continue
            if line.startswith("#fields"):
                fields = [_sanitize_column(col) for col in _split_zeek_tokens(line, separator)[1:]]
                continue
            if line.startswith("#"):
                continue
            if fields is None:
                raise ValueError(f"{path} does not contain a Zeek #fields header")

            values = _split_data_values(line, separator, expected_columns=len(fields))
            if len(values) < len(fields):
                values.extend([""] * (len(fields) - len(values)))
            elif len(values) > len(fields):
                values = values[: len(fields)]

            rows.append(values)
            if max_rows is not None and len(rows) >= max_rows:
                break

    if fields is None:
        raise ValueError(f"{path} does not contain a Zeek #fields header")

    frame = pd.DataFrame(rows, columns=fields)
    frame = frame.replace({"-": pd.NA, "(empty)": pd.NA})
    frame["source_file"] = path.name
    return normalize_conn_frame(frame)


def normalize_conn_frame(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.copy()
    if "label" not in frame.columns:
        frame["label"] = "unknown"
    if "detailed_label" not in frame.columns:
        frame["detailed_label"] = "-"

    frame["label"] = frame["label"].fillna("unknown").astype(str).str.strip()
    frame["detailed_label"] = frame["detailed_label"].fillna("-").astype(str).str.strip()
    
    # Binary target (0=benign, 1=malicious)
    frame["target"] = frame["label"].map(_label_to_target)
    
    # Multi-class target (malware family classification)
    frame["malware_family"] = frame.apply(_extract_malware_family, axis=1)
    
    detailed_mirai = frame["detailed_label"].str.lower().str.contains("mirai", na=False)
    file_mirai = (
        frame["source_file"].str.lower().str.contains("mirai", na=False)
        if "source_file" in frame.columns
        else False
    )
    frame["is_mirai"] = (detailed_mirai | file_mirai).astype(int)

    for column in NUMERIC_COLUMNS:
        if column in frame.columns:
            frame[column] = pd.to_numeric(frame[column], errors="coerce")
    if "ts" in frame.columns:
        frame["ts"] = pd.to_numeric(frame["ts"], errors="coerce")
    return frame


def load_iot23_dataset(
    paths: Iterable[Path] | None = None,
    max_rows_per_file: int | None = None,
    use_sample_if_empty: bool = True,
) -> pd.DataFrame:
    if paths is None:
        paths = available_raw_logs()

    selected = [Path(path) for path in paths if Path(path).exists()]
    if not selected and use_sample_if_empty:
        selected = [sample_log_path()]
    if not selected:
        raise FileNotFoundError(
            "No IoT-23 logs found. Run `iotbot download` or place conn logs in data/raw/."
        )

    frames = [read_zeek_conn_log(path, max_rows=max_rows_per_file) for path in selected]
    dataset = pd.concat(frames, ignore_index=True)
    return dataset.sample(frac=1.0, random_state=42).reset_index(drop=True)


def describe_traffic(frame: pd.DataFrame) -> dict[str, object]:
    summary: dict[str, object] = {
        "rows": int(len(frame)),
        "botnet_rows": int((frame["target"] == 1).sum()),
        "benign_rows": int((frame["target"] == 0).sum()),
        "unlabeled_rows": int(frame["target"].isna().sum()),
        "mirai_rows": int(frame["is_mirai"].sum()),
        "labels": frame["label"].value_counts(dropna=False).to_dict(),
        "detailed_labels": frame["detailed_label"].value_counts(dropna=False).head(20).to_dict(),
    }
    
    # Add malware family distribution
    if "malware_family" in frame.columns:
        summary["malware_families"] = frame["malware_family"].value_counts(dropna=False).to_dict()
    
    if "duration" in frame.columns:
        summary["duration_seconds_mean"] = _safe_float(frame["duration"].mean())
    if "orig_bytes" in frame.columns:
        summary["orig_bytes_mean"] = _safe_float(frame["orig_bytes"].mean())
    if "resp_bytes" in frame.columns:
        summary["resp_bytes_mean"] = _safe_float(frame["resp_bytes"].mean())
    return summary


def _decode_zeek_separator(raw: str) -> str:
    token = raw.strip().split(maxsplit=1)[-1]
    if token == r"\x09":
        return "\t"
    return token.encode("utf-8").decode("unicode_escape")


def _split_zeek_tokens(line: str, separator: str) -> list[str]:
    tokens: list[str] = []
    for part in line.split(separator):
        tokens.extend(part.split())
    return tokens


def _split_data_values(line: str, separator: str, expected_columns: int) -> list[str]:
    values = line.split(separator)
    if len(values) == expected_columns or not values:
        return values

    trailing = values[-1].split()
    candidate = values[:-1] + trailing
    if len(candidate) == expected_columns:
        return candidate
    return values


def _sanitize_column(name: str) -> str:
    return name.strip().replace(".", "_").replace("-", "_")


def _label_to_target(value: object) -> int | None:
    label = str(value).strip().lower()
    if "benign" in label:
        return 0
    if any(token in label for token in ("malicious", "botnet", "attack", "ddos", "c&c")):
        return 1
    return None


def _safe_float(value: object) -> float | None:
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(numeric):
        return None
    return numeric


def _extract_malware_family(row) -> str:
    """Extract malware family from source file, detailed label, or label."""
    # Check source file name first
    if "source_file" in row.index and pd.notna(row["source_file"]):
        filename = str(row["source_file"]).lower()
        
        # Map common patterns to malware families
        if "mirai" in filename:
            return "Mirai"
        if "hajime" in filename:
            return "Linux.Hajime"
        if "kenjiro" in filename:
            return "Kenjiro"
        if "muhstik" in filename:
            return "Muhstik"
        if "torii" in filename:
            return "Torii"
        if "trojan" in filename:
            return "Trojan"
        if "gagfyt" in filename or "gafgyt" in filename:
            return "Gagfyt"
        if "okiru" in filename:
            return "Okiru"
        if "hakai" in filename:
            return "Hakai"
        if "ircbot" in filename:
            return "IRCBot"
        if "hide" in filename and "seek" in filename:
            return "Hide and Seek"
        if "benign" in filename or "honeypot" in filename or "somfy" in filename:
            return "Benign"
    
    # Check detailed label
    if "detailed_label" in row.index and pd.notna(row["detailed_label"]):
        detailed = str(row["detailed_label"]).lower()
        if "mirai" in detailed:
            return "Mirai"
        if "hajime" in detailed:
            return "Linux.Hajime"
        if "kenjiro" in detailed:
            return "Kenjiro"
        if "muhstik" in detailed:
            return "Muhstik"
        if "torii" in detailed:
            return "Torii"
        if "gagfyt" in detailed or "gafgyt" in detailed:
            return "Gagfyt"
        if "okiru" in detailed:
            return "Okiru"
        if "hakai" in detailed:
            return "Hakai"
        if "ircbot" in detailed:
            return "IRCBot"
    
    # Check label field
    if "label" in row.index and pd.notna(row["label"]):
        label = str(row["label"]).lower()
        if "benign" in label:
            return "Benign"
        if "malicious" in label or "botnet" in label or "attack" in label:
            return "Unknown Malware"
    
    return "Unknown"
