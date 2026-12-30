"""Train and serialize the lexical scoring model bundle for the Scoring API.

Uses the exact same feature extractor (src/lexical_features.py) used by
train_baselines.py so training and serving stay skew-free. Selects
NO_PATH_LENGTH_FEATURES (which achieved the highest strict-group Recall @ 1% FPR:
0.7831 vs. 0.6289 with path-length shortcuts).

Outputs:
  - models/scoring_model.joblib
  - models/model_metadata.json
"""

from datetime import datetime, timezone
from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve

from lexical_features import NO_PATH_LENGTH_FEATURES, extract_feature_matrix

ROOT_DIR = Path(__file__).resolve().parent.parent
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
MODELS_DIR = ROOT_DIR / "models"

MODEL_PATH = MODELS_DIR / "scoring_model.joblib"
METADATA_PATH = MODELS_DIR / "model_metadata.json"

RANDOM_STATE = 42


def recall_at_fixed_fpr(y_true, y_score, max_fpr: float) -> tuple[float, float, float]:
    fpr, tpr, thresholds = roc_curve(y_true, y_score)
    valid = fpr <= max_fpr
    if not np.any(valid):
        return 0.0, 0.0, 1.0
    idx = np.where(valid)[0][-1]
    return float(tpr[idx]), float(fpr[idx]), float(thresholds[idx])


def main():
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(PROCESSED_DIR / "strict_group_split.csv", low_memory=False)

    print(f"Extracting features for {len(df)} URLs...")
    X_all = extract_feature_matrix(df["normalized_url"])[NO_PATH_LENGTH_FEATURES]
    y_all = df["label"].astype(int).values

    tr_mask = (df["split"] == "train").values
    te_mask = (df["split"] == "test").values

    X_train = X_all.loc[tr_mask].to_numpy(dtype=np.float64)
    y_train = y_all[tr_mask]
    X_test = X_all.loc[te_mask].to_numpy(dtype=np.float64)
    y_test = y_all[te_mask]

    model = HistGradientBoostingClassifier(
        max_iter=300,
        learning_rate=0.08,
        max_depth=6,
        l2_regularization=1.0,
        class_weight="balanced",
        random_state=RANDOM_STATE,
    )
    print("Training HistGradientBoostingClassifier (no path-length shortcuts)...")
    model.fit(X_train, y_train)

    y_score = model.predict_proba(X_test)[:, 1]
    pr_auc = float(average_precision_score(y_test, y_score))
    roc_auc = float(roc_auc_score(y_test, y_score))
    rec_1, fpr_1, thr_1 = recall_at_fixed_fpr(y_test, y_score, 0.01)
    rec_5, fpr_5, thr_5 = recall_at_fixed_fpr(y_test, y_score, 0.05)

    bundle = {
        "model": model,
        "feature_columns": NO_PATH_LENGTH_FEATURES,
        "model_name": "hgb_lexical_no_path_len",
        "model_version": "1.0.0",
        "threshold_high": 0.85,
        "threshold_medium": 0.45,
        "threshold_1pct_fpr": thr_1,
        "threshold_5pct_fpr": thr_5,
    }
    joblib.dump(bundle, MODEL_PATH)

    metadata = {
        "model_name": bundle["model_name"],
        "model_version": bundle["model_version"],
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "split_file": "data/processed/strict_group_split.csv",
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "feature_count": len(NO_PATH_LENGTH_FEATURES),
        "features": NO_PATH_LENGTH_FEATURES,
        "metrics_strict_group": {
            "pr_auc": round(pr_auc, 4),
            "roc_auc": round(roc_auc, 4),
            "recall_at_1pct_fpr": round(rec_1, 4),
            "achieved_fpr_at_1pct": round(fpr_1, 4),
            "threshold_at_1pct_fpr": round(thr_1, 4),
            "recall_at_5pct_fpr": round(rec_5, 4),
            "achieved_fpr_at_5pct": round(fpr_5, 4),
            "threshold_at_5pct_fpr": round(thr_5, 4),
        },
        "label_caveat": "Benign labels are provisional; split is group-aware and non-temporal.",
    }
    METADATA_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print("\nSaved model bundle:", MODEL_PATH, f"({MODEL_PATH.stat().st_size / 1024:.1f} KB)")
    print("Saved metadata:", METADATA_PATH)
    print("Metrics (strict_group):", json.dumps(metadata["metrics_strict_group"], indent=2))


if __name__ == "__main__":
    main()
