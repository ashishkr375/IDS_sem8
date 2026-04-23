# Real-Time Botnet Detection in IoT Networks

This project detects botnet activity in IoT network traffic with lightweight machine learning models trained on IoT-23 Zeek `conn.log` files.

It covers the requested tasks:

- Analyze IoT network traffic patterns.
- Train lightweight ML models.
- Detect Mirai-like botnets.
- Measure real-time prediction latency.
- Estimate energy efficiency with a CPU-energy proxy.

## Dataset

The project uses the official Stratosphere Laboratory / CTU IoT-23 dataset v2 labeled Zeek connection logs:

- Dataset root: <https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/>
- Default downloader scenarios:
  - `CTU-IoT-Malware-Capture-34-1`, a Mirai malware capture.
  - `CTU-Honeypot-Capture-4-1`, benign IoT traffic.
  - `CTU-Honeypot-Capture-5-1`, benign IoT traffic.

The full IoT-23 dataset is large. For quick training, this repo downloads only a few labeled connection logs by default. You can place any additional IoT-23 `conn.log.labeled` files into `data/raw/` and the same pipeline will use them.

## Project Structure

```text
.
|-- config/scenarios.json               # Official IoT-23 scenario URLs
|-- data/sample/sample_conn.log.labeled  # Tiny self-contained sample
|-- data/raw/                           # Downloaded IoT-23 logs
|-- data/processed/                     # Generated features
|-- models/                             # Trained model artifacts
|-- reports/                            # Metrics, latency, detections
|-- scripts/download_iot23.py           # Dataset download helper
|-- src/iot_botnet_detector/            # Main package
`-- tests/                              # Parser/feature tests
```

## Architecture Diagram

See the full process flow, ML pipeline, real-time detection architecture, and viva questions here:

```text
docs/ARCHITECTURE.md
```

## Setup

Activate your existing environment if you already have one:

```powershell
.\.venv\Scripts\Activate.ps1
```

Or create a new environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .[dev]
```

## Best Command To Run

Use this command to show every process in the terminal:

```powershell
python -m iot_botnet_detector.cli run-all --model sgd --max-rows-per-file 1000 --skip-download
```

If you want it to download the dataset first:

```powershell
python -m iot_botnet_detector.cli run-all --model sgd --max-rows-per-file 1000
```

The CLI prints:

- Dataset loading progress.
- Traffic summary.
- Label distribution.
- Training progress.
- Accuracy, precision, recall, F1, ROC-AUC.
- Confusion matrix.
- Classification report.
- Detection latency.
- Energy proxy.
- Output file paths.

## Run Each Stage Separately

Analyze traffic:

```powershell
python -m iot_botnet_detector.cli analyze --max-rows-per-file 1000
```

Train model:

```powershell
python -m iot_botnet_detector.cli train --model sgd --max-rows-per-file 1000
```

Run detection:

```powershell
python -m iot_botnet_detector.cli detect --input data/raw/mirai_34_conn.log.labeled --batch-size 64
```

## Real Traffic Analysis

The model expects Zeek connection logs (`conn.log`). For real traffic, first capture traffic with Zeek, then run `detect`.

Option 1: Analyze a PCAP from Wireshark:

```powershell
mkdir real_capture
cd real_capture
zeek -r path\to\your_capture.pcapng
cd A:\Projects\IDS_sem8
python -m iot_botnet_detector.cli analyze --input path\to\real_capture\conn.log
python -m iot_botnet_detector.cli detect --input path\to\real_capture\conn.log --batch-size 64
```

Option 2: Capture live traffic with Zeek on Linux/WSL/VM/router:

```bash
mkdir real_capture
cd real_capture
sudo zeek -i eth0
```

Then, in the project terminal:

```powershell
python -m iot_botnet_detector.cli detect --input path\to\real_capture\conn.log --batch-size 64
```

Important: real traffic is usually unlabeled, so the project can show traffic patterns, botnet alerts, latency, and energy. It cannot show accuracy/confusion matrix for real traffic unless you also provide ground-truth labels.

## Models

Available lightweight models:

- `sgd`: Linear logistic model using `SGDClassifier`, fastest and best for low-resource IoT gateways.
- `tree`: Shallow decision tree, interpretable and still fast.
- `forest`: Small random forest, usually stronger but heavier.

The trained model is saved to:

```text
models/iot23_botnet_detector.joblib
```

## Outputs

The pipeline writes:

- `reports/traffic_summary.json`: traffic pattern summary.
- `reports/training_report.json`: accuracy, precision, recall, F1, ROC-AUC, confusion matrix, latency, and energy proxy.
- `reports/detections.jsonl`: one JSON event per streamed connection.
- `reports/detection_summary.json`: alert count, average latency, max latency, and energy proxy.
- `data/processed/iot23_features.csv`: processed features used for training.

## Energy Efficiency

Direct energy counters are hardware-specific and usually unavailable on Windows. This project estimates energy with:

```text
estimated joules = process CPU seconds * average CPU watts
```

The default average CPU power is `15W`. To change it:

```powershell
$env:IOTBOT_AVG_CPU_WATTS = "8"
python -m iot_botnet_detector.cli train --model sgd
```

Use this as a comparative metric on the same machine, for example `sgd` vs `tree` vs `forest`.

## Testing

```powershell
pytest
```
