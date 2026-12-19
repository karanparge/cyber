# AegisDecept Lab — Self-Auditing Adaptive Cyber Deception

A Stage I-aligned adaptive cyber deception workbench combining genuinely trained ML behaviour profiling (LightGBM-style GBDT, L2 Multinomial Logistic Regression, and K-Means centroid anomaly detection), versioned context-aware honeypot selection `S(h|b,c)`, external website webhook monitoring, tamper-evident SHA-256 audit logging, and baseline/profiler ablation evaluation.

---

## Run Locally (Zero-Config Quickstart)

Prerequisites: **Node.js 20+** and `npm`.

```bash
npm install
npm run dev
```

Open **http://localhost:3000**. State persists to `data/lab_state.json`, trained models persist to `data/trained_model.json`, and hash-chained decisions persist to `logs/audit_decisions.jsonl`.

---

## Connecting External Websites

1. Open **Monitored Websites** and add the URL of a separate local or external website (e.g., `http://localhost:4000`).
2. Copy the generated **Integration Key** and webhook snippet to send telemetry to `POST http://localhost:3000/api/ingest/site`.
3. Use **Test Event** or **Ping Heartbeat** to confirm live delivery into **Overview** and **Adaptive Engine**.

---

## Offline Python/Docker Decoy Lab (`python_lab/`)

Runnable Python scripts aligned with Figure 4.2 of the Stage I report (`event_collector.py`, `feature_extractor.py`, `train_model.py`, `behaviour_profiler.py`, `selection_policy.py`, `audit_logger.py`) and an internal-bridge `docker-compose.yml` for isolated Cowrie/OpenCanary/API deployment.

> **Scope note:** Built-in web sandbox training uses benchmark-aligned synthetic session distributions (matching CIC-IDS2018, UNSW-NB15, HoneyNet/CTU-13, and Controlled Testbed profiles) with strict disjoint `family_id` splits. Real multi-GB CSV training and isolated container routing run offline via `python_lab/`.

---

## Optional Docker + PostgreSQL Setup

```bash
docker compose up --build
```
