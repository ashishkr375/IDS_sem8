# Architecture and Process Flow

Project: Real-Time Botnet Detection in IoT Networks

Goal: detect botnet activity, especially Mirai-like behavior, from IoT network traffic in near real time.

## 1. High-Level Architecture

```mermaid
flowchart LR
    A["IoT Network Traffic"] --> B["Zeek conn.log Flow Records"]
    C["IoT-23 Dataset"] --> D["Labeled Zeek conn.log Files"]
    D --> E["Data Parser and Cleaner"]
    B --> E
    E --> F["Feature Engineering"]
    F --> G["Train/Test Split"]
    G --> H["Lightweight ML Model Training"]
    H --> I["Model Evaluation"]
    H --> J["Saved Model: models/iot23_botnet_detector.joblib"]
    J --> K["Real-Time Stream Detection"]
    K --> L["Botnet / Benign Prediction"]
    K --> M["Latency Measurement"]
    K --> N["Energy Proxy Measurement"]
    I --> O["Reports: Accuracy, F1, ROC-AUC, Confusion Matrix"]
    L --> P["reports/detections.jsonl"]
    M --> Q["reports/detection_summary.json"]
    N --> Q
```

## 2. What Dataset We Use

Dataset: IoT-23

Source: Stratosphere Laboratory / CTU IoT-23 Dataset v2.

File type used in this project: Zeek connection logs, usually named `conn.log.labeled`.

Why Zeek `conn.log`?

- It converts raw packets into network-flow records.
- It is lighter than training directly on PCAP packets.
- It is suitable for real-time IDS-style detection.
- It contains useful flow-level fields such as IPs, ports, protocol, service, bytes, packets, duration, connection state, and labels.

Default scenarios used:

- `CTU-IoT-Malware-Capture-34-1`: Mirai malware/botnet traffic.
- `CTU-Honeypot-Capture-4-1`: benign IoT traffic.
- `CTU-Honeypot-Capture-5-1`: benign IoT traffic.

Local dataset files:

- `data/raw/mirai_34_conn.log.labeled`
- `data/raw/benign_honeypot_4_conn.log.labeled`
- `data/raw/benign_honeypot_5_conn.log.labeled`
- `data/sample/sample_conn.log.labeled`

## 3. End-to-End Process Flow

```mermaid
flowchart TD
    A["Start"] --> B["Download / Load IoT-23 Dataset"]
    B --> C["Read Zeek conn.log Headers"]
    C --> D["Parse Flow Rows"]
    D --> E["Clean Missing Values"]
    E --> F["Normalize Labels"]
    F --> G["Create Binary Target"]
    G --> H["Feature Engineering"]
    H --> I["Split Data: Train and Test"]
    I --> J["Train Lightweight ML Model"]
    J --> K["Predict on Test Data"]
    K --> L["Calculate Metrics"]
    L --> M["Save Model and Reports"]
    M --> N["Run Real-Time Detection Simulation"]
    N --> O["Measure Prediction Latency"]
    N --> P["Estimate Energy Efficiency"]
    O --> Q["Final Detection Summary"]
    P --> Q
```

## 4. Data Preprocessing

The parser reads Zeek `conn.log` files and extracts these important fields:

- `duration`: connection duration.
- `orig_bytes`: bytes sent by source/originator.
- `resp_bytes`: bytes sent by responder.
- `orig_pkts`: packets sent by source/originator.
- `resp_pkts`: packets sent by responder.
- `orig_ip_bytes`: source IP bytes.
- `resp_ip_bytes`: responder IP bytes.
- `id.orig_p`: source port.
- `id.resp_p`: destination port.
- `proto`: protocol, for example TCP or UDP.
- `service`: detected service, for example DNS, HTTP, SSL.
- `conn_state`: Zeek connection state.
- `label`: benign or malicious.
- `detailed-label`: attack detail, for example C&C, DDoS, Mirai-like behavior.

Missing values such as `-` are converted into missing/null values. Numeric columns are converted into numbers. Categorical columns are filled with `"missing"` when required.

## 5. Feature Engineering

Raw network flow fields are converted into ML-friendly features.

Numeric features:

- `duration`
- `orig_bytes`
- `resp_bytes`
- `missed_bytes`
- `orig_pkts`
- `orig_ip_bytes`
- `resp_pkts`
- `resp_ip_bytes`
- `id_orig_p`
- `id_resp_p`

Engineered features:

- `bytes_per_packet = (orig_bytes + resp_bytes) / (orig_pkts + resp_pkts)`
- `orig_resp_byte_ratio = orig_bytes / (resp_bytes + 1)`

Categorical features:

- `proto`
- `service`
- `conn_state`

Target variable:

- `0`: benign traffic.
- `1`: botnet/malicious traffic.

Mirai-like flag:

- `is_mirai = 1` if detailed label or file name indicates Mirai-like capture.

## 6. Machine Learning Techniques Used

This project uses supervised binary classification.

Main model used:

- `SGDClassifier` with logistic loss.
- This behaves like a lightweight logistic regression trained with stochastic gradient descent.
- It is fast, low memory, and suitable for IoT gateway or edge-device style deployment.

Other available models:

- `DecisionTreeClassifier`
- `RandomForestClassifier`

Why lightweight ML?

- IoT networks often use low-resource gateways.
- Real-time detection needs low prediction latency.
- Simple models are easier to deploy and explain.
- Lightweight models consume less CPU and energy.

## 7. Training Pipeline

```mermaid
flowchart LR
    A["Cleaned Dataset"] --> B["Feature Matrix X"]
    A --> C["Target y: 0 Benign, 1 Botnet"]
    B --> D["Preprocessing Pipeline"]
    D --> E["Numeric Imputer"]
    E --> F["Standard Scaler"]
    D --> G["Categorical Imputer"]
    G --> H["One-Hot Encoder"]
    F --> I["Final Training Features"]
    H --> I
    I --> J["SGDClassifier / Decision Tree / Random Forest"]
    C --> J
    J --> K["Trained Model"]
```

Preprocessing methods:

- Median imputation for numeric missing values.
- Standard scaling for numeric features.
- Most-frequent imputation for categorical missing values.
- One-hot encoding for categorical features.

Train/test split:

- The dataset is split into training and testing sets.
- Default test size is `25%`.
- Stratified split is used when possible so benign and botnet class balance is preserved.

## 8. Evaluation Metrics

The project prints and saves:

- Accuracy: total correct predictions.
- Precision: among predicted botnet flows, how many were really botnet.
- Recall: among real botnet flows, how many were detected.
- F1-score: balance between precision and recall.
- ROC-AUC: ability to separate benign and botnet traffic.
- Confusion matrix.
- Classification report.

Confusion matrix format:

```text
Rows = actual class, columns = predicted class

                 predicted_benign  predicted_botnet
actual_benign          TN                 FP
actual_botnet          FN                 TP
```

Meaning:

- TN: benign traffic correctly detected as benign.
- FP: benign traffic wrongly detected as botnet.
- FN: botnet traffic missed as benign.
- TP: botnet traffic correctly detected as botnet.

For security projects, recall is very important because missed botnet traffic can be dangerous.

## 9. Real-Time Detection Flow

```mermaid
sequenceDiagram
    participant N as IoT Network
    participant Z as Zeek
    participant P as Parser
    participant M as Trained ML Model
    participant R as Reports

    N->>Z: Network packets / PCAP
    Z->>P: conn.log flow record
    P->>P: Clean and engineer features
    P->>M: Send one row or batch
    M->>M: Predict benign or botnet
    M->>R: Save detection event
    M->>R: Save latency and energy summary
```

In this project, real-time detection is simulated by streaming rows from a Zeek `conn.log` file. With a small batch size, each row behaves like one arriving network flow.

Command:

```powershell
python -m iot_botnet_detector.cli detect --input data/raw/mirai_34_conn.log.labeled --batch-size 64
```

## 10. Latency Measurement

Latency is measured during prediction:

```text
average latency = total prediction time / number of rows
```

The CLI reports:

- Average prediction latency in milliseconds per row.
- Maximum prediction latency.
- Throughput in rows per second during training evaluation.

Why this matters:

- Real-time IDS must detect attacks quickly.
- Lower latency means faster alerting.
- Lightweight models are useful because they produce predictions quickly.

## 11. Energy Efficiency Measurement

Direct hardware energy measurement is difficult on normal Windows laptops, so this project uses a CPU energy proxy:

```text
estimated joules = process CPU seconds * average CPU watts
```

Default average CPU power:

```text
15 watts
```

CLI output includes:

- Estimated energy in joules.
- Joules per 1000 rows.

Why this is acceptable for a student project:

- It gives a comparable measurement between models on the same machine.
- `SGDClassifier` should usually consume less energy than heavier models.
- It matches the project objective of evaluating energy efficiency.

## 12. Main Project Files

```text
src/iot_botnet_detector/data.py
```

Purpose:

- Downloads IoT-23 files.
- Reads Zeek logs.
- Parses labels.
- Creates binary target.
- Produces traffic summary.

```text
src/iot_botnet_detector/features.py
```

Purpose:

- Creates numeric and categorical features.
- Adds engineered features.
- Builds preprocessing pipeline.

```text
src/iot_botnet_detector/train.py
```

Purpose:

- Trains ML models.
- Evaluates model.
- Saves model and training report.

```text
src/iot_botnet_detector/realtime.py
```

Purpose:

- Loads trained model.
- Streams Zeek rows.
- Predicts botnet or benign.
- Measures latency and energy.

```text
src/iot_botnet_detector/cli.py
```

Purpose:

- Command-line interface.
- Shows full process in terminal.
- Runs download, analyze, train, and detect commands.

## 13. Commands To Demonstrate

Full pipeline:

```powershell
python -m iot_botnet_detector.cli run-all --model sgd --max-rows-per-file 1000 --skip-download
```

Only analyze:

```powershell
python -m iot_botnet_detector.cli analyze --max-rows-per-file 1000
```

Only train:

```powershell
python -m iot_botnet_detector.cli train --model sgd --max-rows-per-file 1000
```

Only detect:

```powershell
python -m iot_botnet_detector.cli detect --input data/raw/mirai_34_conn.log.labeled --batch-size 64
```

Try another model:

```powershell
python -m iot_botnet_detector.cli train --model tree --max-rows-per-file 1000
python -m iot_botnet_detector.cli train --model forest --max-rows-per-file 1000
```

## 14. Real Traffic Usage

For real traffic, first create Zeek `conn.log` from live traffic or PCAP.

From PCAP:

```powershell
mkdir real_capture
cd real_capture
zeek -r path\to\your_capture.pcapng
cd A:\Projects\IDS_sem8
python -m iot_botnet_detector.cli analyze --input path\to\real_capture\conn.log
python -m iot_botnet_detector.cli detect --input path\to\real_capture\conn.log --batch-size 64
```

From live interface on Linux/WSL/VM/router:

```bash
mkdir real_capture
cd real_capture
sudo zeek -i eth0
```

Then run:

```powershell
python -m iot_botnet_detector.cli detect --input path\to\real_capture\conn.log --batch-size 64
```

Important:

- Real traffic is usually unlabeled.
- For unlabeled traffic, the system can show alerts, latency, energy, and traffic patterns.
- It cannot calculate accuracy or confusion matrix without ground truth labels.

## 15. Questions Teacher May Ask

Question: What is the aim of the project?

Answer: The aim is to detect botnet activity in IoT network traffic in near real time using lightweight machine learning models trained on IoT-23 flow data.

Question: Which dataset is used?

Answer: IoT-23 dataset from Stratosphere Laboratory / CTU. We use labeled Zeek `conn.log` flow records.

Question: Why use Zeek logs instead of raw PCAP?

Answer: Zeek converts packets into structured flow records. Flow records are smaller, easier to process, and more suitable for real-time ML-based IDS.

Question: What is Mirai?

Answer: Mirai is an IoT botnet malware family that infects IoT devices and uses them for attacks such as DDoS and command-and-control communication.

Question: What type of ML problem is this?

Answer: It is supervised binary classification: benign traffic is class `0`, botnet/malicious traffic is class `1`.

Question: Which model is mainly used?

Answer: `SGDClassifier` with logistic loss. It is a lightweight linear classifier trained using stochastic gradient descent.

Question: Why did you choose a lightweight model?

Answer: IoT gateways may have limited CPU, memory, and power. Lightweight models provide fast prediction, low latency, and lower energy usage.

Question: What features are used?

Answer: Duration, bytes, packets, source/destination ports, protocol, service, connection state, bytes per packet, and originator-to-responder byte ratio.

Question: What preprocessing is done?

Answer: Missing values are handled, numeric columns are scaled, categorical columns are one-hot encoded, and labels are converted into binary targets.

Question: What is the confusion matrix?

Answer: It shows actual vs predicted classes. It contains true benign, false alarms, missed botnets, and correctly detected botnets.

Question: Which metric is most important for botnet detection?

Answer: Recall is very important because false negatives mean malicious botnet traffic was missed. Precision is also important to reduce false alarms.

Question: How is real-time detection implemented?

Answer: The trained model is loaded and Zeek flow records are streamed row-by-row or batch-by-batch. Each flow is classified as benign or botnet.

Question: How do you measure latency?

Answer: We measure prediction time and divide it by the number of processed rows to get milliseconds per row.

Question: How do you evaluate energy efficiency?

Answer: We estimate energy using process CPU time multiplied by average CPU watts, and report joules per 1000 rows.

Question: Can this detect all botnets?

Answer: No model can guarantee detection of all botnets. It is trained on IoT-23 patterns, especially Mirai-like behavior. New unseen attacks may require retraining or additional data.

Question: What are limitations of this project?

Answer: It depends on labeled training data, real traffic may be unlabeled, energy is estimated rather than measured from hardware sensors, and the model may not generalize perfectly to all networks.

Question: How can this project be improved?

Answer: Use more IoT-23 scenarios, add live Zeek integration, compare more models, tune hyperparameters, add drift detection, and deploy on an IoT gateway or Raspberry Pi for real energy measurement.

## 16. Short Explanation For Presentation

This project uses IoT-23 labeled Zeek flow logs to train a lightweight supervised ML model for IoT botnet detection. The system parses network flows, cleans missing values, extracts numeric and categorical features, engineers extra traffic features, trains a classifier, evaluates it with accuracy, precision, recall, F1, ROC-AUC, and confusion matrix, then simulates real-time detection by streaming Zeek flow records. It also measures prediction latency and estimates energy usage, making it suitable for low-resource IoT IDS scenarios.

