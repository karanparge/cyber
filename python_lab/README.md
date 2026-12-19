# Python & Docker Offline Lab Bundle

This folder contains the runnable Python implementation aligned with **Figure 4.2** and **Chapters 4–6** of the Stage I Dissertation Report (*Towards Self-Auditing Cyber Deception: Behavioural Intelligence, Decoy Consistency and Adaptive Honeypot Management*):

- `docker-compose.yml` — Isolated internal bridge (`internal: true`, no external egress) running OpenCanary, Cowrie SSH, and Vulnerable Web API bound to `127.0.0.1`.
- `requirements.txt` — Pinned dependencies (`lightgbm`, `scikit-learn`, `pandas`, `numpy`, `joblib`, `streamlit`, `flask`, `pyyaml`, `pytest`).
- `src/train_model.py` — Trains **LightGBM**, **L2 Multinomial Logistic Regression**, and **K-Means Anomaly Detector** using `GroupShuffleSplit` (zero family leakage). Supports external CIC-IDS2018 / UNSW-NB15 / CTU-13 CSVs via `--csv`.
- `src/behaviour_profiler.py` — Loads the trained model bundle with confidence abstention (`unknown`), anomaly flag, and rule-engine fallback.
- `src/feature_extractor.py` — Computes all 12 session features including 60s sliding-window peak rate, tactic stage transitions, session depth score, and missing-data indicators.
- `src/selection_policy.py` — Enforces allowlist, health, CPU cap, and Scope Gate 5.6 filters before computing `S(h|b,c) = w1·B + w2·C + w3·T - w4·K` with structured reason codes.
- `src/event_collector.py` — HMAC-SHA256 source pseudonymization, strict ISO UTC timestamp checks, and malformed JSONL quarantine.
- `src/audit_logger.py` — SHA-256 hash-chained tamper-evident decision logging.

## Quick Start

```bash
pip install -r requirements.txt
python src/train_model.py --output models/profiler_bundle.joblib
# Or with your downloaded CIC-IDS2018 / UNSW-NB15 session CSV:
python src/train_model.py --csv data/cic_sessions.csv --output models/profiler_bundle.joblib
```
