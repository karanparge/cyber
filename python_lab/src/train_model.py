"""Train LightGBM, L2 Multinomial Logistic Regression, and K-Means anomaly detector."""
import argparse
import json
import os
import joblib
import numpy as np
import pandas as pd
import lightgbm as lgb
from sklearn.cluster import KMeans
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

STAGES = [
    "reconnaissance",
    "credential_probing",
    "exploitation",
    "post_compromise",
    "benign",
]

FEATURE_COLUMNS = [
    "event_count",
    "unique_services",
    "connection_rate_per_min",
    "window_events_per_min",
    "auth_attempts",
    "auth_failure_ratio",
    "request_path_diversity",
    "exploit_pattern_count",
    "command_family_count",
    "session_duration_sec",
    "stage_transitions",
    "session_depth_score",
]


def load_or_generate_dataset(csv_path: str | None, seed: int = 42) -> pd.DataFrame:
    if csv_path and os.path.exists(csv_path):
        df = pd.read_csv(csv_path)
        missing = set(FEATURE_COLUMNS + ["stage", "family_id"]) - set(df.columns)
        if missing:
            raise ValueError(f"CSV missing required columns: {sorted(missing)}")
        return df

    rng = np.random.default_rng(seed)
    rows = []
    for stage in STAGES:
        for i in range(160):
            fam = f"{stage}_fam_{i % 10}"
            edge = rng.random() < 0.14
            if stage == "reconnaissance":
                rate = rng.normal(12 if edge else 34, 10)
                row = [rng.normal(20, 7), rng.normal(3.1, 1.1), rate, rate * 1.15,
                       0, 0.0, rng.normal(5.4, 2.0), int(rng.random() < 0.08), 0,
                       rng.normal(35, 18), rng.normal(0.6, 0.6), rng.normal(0.28, 0.11)]
            elif stage == "credential_probing":
                auth = max(1, rng.normal(3.5 if edge else 13, 4.5))
                rate = rng.normal(24, 9)
                row = [auth + 3, rng.normal(1.1, 0.4), rate, rate * 1.1,
                       auth, rng.normal(0.9, 0.15), rng.normal(1.6, 0.9), int(rng.random() < 0.08), 0,
                       rng.normal(42, 20), rng.normal(0.8, 0.6), rng.normal(0.42, 0.12)]
            elif stage == "exploitation":
                rate = rng.normal(15, 6)
                row = [rng.normal(11, 4.5), rng.normal(1.3, 0.6), rate, rate * 1.15,
                       0, 0.0, rng.normal(3.9, 1.5), max(0, rng.normal(1.1 if edge else 2.8, 1.1)), 0,
                       rng.normal(48, 22), rng.normal(1.5, 0.9), rng.normal(0.68, 0.14)]
            elif stage == "post_compromise":
                rate = rng.normal(10, 4.5)
                row = [rng.normal(16, 6), rng.normal(1.2, 0.5), rate, rate * 1.1,
                       rng.normal(1.6, 1.2), rng.normal(0.32, 0.25), rng.normal(1.8, 1.0),
                       int(rng.random() < 0.18), max(1, rng.normal(1.4 if edge else 3.2, 1.0)),
                       rng.normal(98, 38), rng.normal(2.1, 1.0), rng.normal(0.88, 0.1)]
            else:
                rate = rng.normal(9 if edge else 3.2, 3.0)
                row = [rng.normal(3.5, 1.5), 1, rate, rate * 1.05,
                       0, 0.0, rng.normal(1.4, 0.8), 0, 0,
                       rng.normal(70, 30), 0, rng.normal(0.12, 0.06)]
            clipped = [max(0.0, float(v)) for v in row]
            clipped[5] = min(1.0, clipped[5])
            clipped[11] = min(1.0, clipped[11])
            rows.append(dict(zip(FEATURE_COLUMNS, clipped), stage=stage, family_id=fam))
    return pd.DataFrame(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=None)
    parser.add_argument("--output", default="models/profiler_bundle.joblib")
    parser.add_argument("--metrics-out", default="models/training_metrics.json")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    df = load_or_generate_dataset(args.csv, args.seed)
    X = df[FEATURE_COLUMNS].fillna(0.0).to_numpy(dtype=float)
    y = np.array([STAGES.index(s) for s in df["stage"]])
    groups = df["family_id"].to_numpy()

    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=args.seed)
    train_idx, test_idx = next(gss.split(X, y, groups))
    assert len(set(groups[train_idx]) & set(groups[test_idx])) == 0, "Family leakage detected!"

    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    gbdt = lgb.LGBMClassifier(
        objective="multiclass",
        num_class=len(STAGES),
        n_estimators=60,
        learning_rate=0.08,
        max_depth=4,
        random_state=args.seed,
        verbose=-1,
    )
    gbdt.fit(X_train, y_train)
    gbdt_preds = gbdt.predict(X_test)

    logreg = make_pipeline(StandardScaler(), LogisticRegression(max_iter=500, C=1.0))
    logreg.fit(X_train, y_train)
    lr_preds = logreg.predict(X_test)

    scaler = StandardScaler().fit(X_train)
    kmeans = KMeans(n_clusters=len(STAGES), n_init=10, random_state=args.seed).fit(scaler.transform(X_train))
    train_dists = kmeans.transform(scaler.transform(X_train)).min(axis=1)
    p97_threshold = float(np.percentile(train_dists, 97))

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    joblib.dump({
        "stages": STAGES,
        "feature_columns": FEATURE_COLUMNS,
        "gbdt": gbdt,
        "logreg": logreg,
        "scaler": scaler,
        "kmeans": kmeans,
        "anomaly_threshold_p97": p97_threshold,
    }, args.output)

    metrics = {
        "gbdt_macro_f1": round(float(f1_score(y_test, gbdt_preds, average="macro")), 4),
        "logreg_macro_f1": round(float(f1_score(y_test, lr_preds, average="macro")), 4),
        "gbdt_confusion_matrix": confusion_matrix(y_test, gbdt_preds).tolist(),
        "gbdt_report": classification_report(y_test, gbdt_preds, target_names=STAGES, output_dict=True),
        "anomaly_threshold_p97": round(p97_threshold, 4),
        "train_samples": int(len(train_idx)),
        "test_samples": int(len(test_idx)),
    }
    with open(args.metrics_out, "w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2)
    print(f"Saved model bundle to {args.output} | GBDT Macro-F1={metrics['gbdt_macro_f1']}")


if __name__ == "__main__":
    main()
