# ML Methodology — Anomaly Detection & Threat Classification

## Separation of Concerns
1. **Anomaly Detection (Unsupervised ML)**: `IsolationForest` in `backend/ml/model.py` identifies statistical outliers relative to baseline flow behavior.
2. **Threat Classification (Rule-Based Heuristics)**: `_classify_threat()` labels known patterns (`DDoS`, `SYN_FLOOD`, `PORT_SCAN`, `UDP_FLOOD`, `BRUTE_FORCE`, `DATA_EXFILTRATION`, `C2_BEACONING`, or `UNKNOWN`).

An Isolation Forest outlier is **not** automatically a confirmed attack; heuristic rules supply explanatory labels alongside the normalized anomaly score.

## Feature Extraction & Preprocessing
- `RobustScaler` normalizes flow features (resistant to heavy-tailed burst outliers).
- 28 flow feature columns defined in `FEATURE_COLUMNS` (packet/byte rates, packet size stats, IAT stats, TCP flag ratios, protocol indicators).
- Model artifact: `ml/models/anomaly_detector.pkl` (`fitted=True`, `threshold=0.71929277662041`).

## Training & Reproducibility
- `generate_synthetic_data(n_samples=5000, anomaly_ratio=0.05)` creates baseline normal and anomalous synthetic distributions for reproducible local startup when no trained artifact is present.
- **Measured held-out synthetic evaluation** (`seed=42`, train `4000`, test `1000`, `contamination=0.05`, default `ModelConfig.threshold_percentile=99.5`):
  - Threshold: `0.721320`
  - Confusion matrix: `TN=950, FP=0, FN=45, TP=5`
  - Precision: `1.0000` | Recall: `0.1000` | F1: `0.1818`
  - FPR: `0.0000` | FNR: `0.9000`
  - *Interpretation*: The conservative `99.5`th-percentile threshold produces zero false positives on synthetic data at the cost of low recall — lowering `threshold_percentile` toward `95` trades modest FPR for higher recall.
- Note: These numbers measure **synthetic** held-out data only. Real-world benchmark evaluation (e.g., CIC-IDS2017) has not been executed in this workspace and is not claimed.

## Known Limitation
- `ml/models/anomaly_detector.pkl` was pickled with `scikit-learn 1.8.0` and loaded on `1.9.1`, producing a non-fatal `InconsistentVersionWarning`. Retrain with the installed environment version before production deployment.
