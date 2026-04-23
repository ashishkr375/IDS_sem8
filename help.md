Updated the project so the CLI now prints the full process in detail instead of only writing JSON reports.

Changed:
- [cli.py](A:/Projects/IDS_sem8/src/iot_botnet_detector/cli.py): now prints step-by-step pipeline progress, traffic summary, labels, confusion matrix, classification report, latency, energy, and output paths.
- [train.py](A:/Projects/IDS_sem8/src/iot_botnet_detector/train.py): now prints training progress when called from CLI.
- [data.py](A:/Projects/IDS_sem8/src/iot_botnet_detector/data.py): fixed unlabeled real traffic handling so real `conn.log` files are not incorrectly counted as botnet.
- [README.md](A:/Projects/IDS_sem8/README.md): added clean run commands and real traffic instructions.

Run this now:

```powershell
python -m iot_botnet_detector.cli run-all --model sgd --max-rows-per-file 1000 --skip-download
```

It will show:

```text
Traffic Summary
Model Metrics
Confusion Matrix
Classification Report
Latency
Energy Proxy
Detection Summary
```

I tested it successfully. Tests also pass: `2 passed`.

For real traffic, capture traffic as Zeek `conn.log`, then run:

```powershell
python -m iot_botnet_detector.cli analyze --input path\to\conn.log
python -m iot_botnet_detector.cli detect --input path\to\conn.log --batch-size 64
```

If you have a Wireshark PCAP/PCAPNG file, first convert it with Zeek:

```powershell
mkdir real_capture
cd real_capture
zeek -r path\to\your_capture.pcapng
cd A:\Projects\IDS_sem8
python -m iot_botnet_detector.cli detect --input path\to\real_capture\conn.log --batch-size 64
```

Important: real traffic normally has no labels, so it can show alerts, traffic patterns, latency, and energy, but it cannot show accuracy/confusion matrix unless you provide ground-truth labels.