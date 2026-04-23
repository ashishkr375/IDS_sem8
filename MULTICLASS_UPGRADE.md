# Multi-Class Malware Classification Upgrade

## Overview
The IoT Botnet Detector has been upgraded to support multi-class malware family classification in addition to binary (benign vs malicious) classification.

## Key Changes

### 1. Data Processing (`data.py`)
- Added `malware_family` column extraction from filenames and labels
- Supports detection of: Mirai, Linux.Hajime, Kenjiro, Muhstik, Torii, Trojan, Gagfyt, Okiru, Hakai, IRCBot, Hide and Seek
- Enhanced `describe_traffic()` to include malware family distribution
- Maintains backward compatibility with binary `target` column

### 2. Feature Engineering (`features.py`)
- Updated `split_xy()` function with `multiclass` parameter
- Binary mode: Uses `target` column (0=benign, 1=malicious)
- Multi-class mode: Uses `malware_family` column for classification

### 3. Model Training (`train.py`)
- Added `multiclass` parameter to `train_detector()`
- Supports multi-class metrics: weighted precision, recall, F1
- Computes multi-class ROC-AUC using one-vs-rest approach
- Saves class names in model metadata for inference

### 4. CLI Interface (`cli.py`)
- Added `--multiclass` flag to `train` and `run-all` commands
- Enhanced output formatting for multi-class confusion matrices
- Displays per-class metrics in classification report

## Usage

### Binary Classification (Default)
```bash
python -m iot_botnet_detector.cli run-all --model sgd --max-rows-per-file 1000
```

### Multi-Class Classification (NEW)
```bash
python -m iot_botnet_detector.cli run-all --model sgd --max-rows-per-file 1000 --multiclass
```

### Training Only
```bash
# Binary
python -m iot_botnet_detector.cli train --model forest

# Multi-class
python -m iot_botnet_detector.cli train --model forest --multiclass
```

## Dataset Configuration
Updated `config/scenarios.json` with verified IoT-23 dataset URLs:
- 6 malware scenarios (Mirai, Kenjiro, Linux.Hajime, Muhstik)
- 3 benign scenarios
- All URLs verified and accessible

## Supported Malware Families
1. **Mirai** - Most common IoT botnet
2. **Linux.Hajime** - P2P botnet
3. **Kenjiro** - Mirai variant
4. **Muhstik** - Exploits IoT vulnerabilities
5. **Benign** - Normal traffic

## Benefits
- **Better threat intelligence**: Identify specific malware families
- **Improved response**: Tailor mitigation strategies per malware type
- **Research value**: Analyze family-specific attack patterns
- **Backward compatible**: Binary mode still available

## Model Performance
Multi-class classification provides:
- Per-family precision, recall, F1-score
- Confusion matrix showing misclassifications between families
- Weighted averages for overall performance
- ROC-AUC for multi-class evaluation

## Next Steps
1. Download more diverse malware samples
2. Experiment with different models (forest, tree)
3. Tune hyperparameters for multi-class performance
4. Add more malware families as data becomes available
