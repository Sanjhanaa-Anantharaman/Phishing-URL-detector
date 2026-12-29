"""Baseline modeling and leakage-inflation comparison.

Trains and evaluates:
  1. Char n-gram TF-IDF + LogisticRegression (baseline)
  2. Lexical features + HistGradientBoostingClassifier
  3. Lexical features (no path-length/root-URL ablation) + HistGradientBoostingClassifier

Evaluates all models on three splits:
  - strict_registered_domain (primary leakage-safe split: data/processed/strict_group_split.csv)
  - hosting_aware (sensitivity split: data/processed/hosting_aware_group_split.csv)
  - random_stratified (intentionally leaky random split to demonstrate metric inflation)

Outputs:
  - data/processed/baseline_metrics.csv
  - data/processed/baseline_feature_importance.csv
  - docs/baseline_pr_curves.svg
"""

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from lexical_features import (
    FEATURE_COLUMNS,
    NO_PATH_LENGTH_FEATURES,
    extract_feature_matrix,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
DOCS_DIR = ROOT_DIR / "docs"

RANDOM_STATE = 42
TEST_SIZE = 0.20

METRICS_OUTPUT = PROCESSED_DIR / "baseline_metrics.csv"
IMPORTANCE_OUTPUT = PROCESSED_DIR / "baseline_feature_importance.csv"
PR_SVG_OUTPUT = DOCS_DIR / "baseline_pr_curves.svg"


def recall_at_fixed_fpr(y_true, y_score, max_fpr: float) -> tuple[float, float, float]:
    """Return (max TPR, achieved FPR, threshold) with FPR strictly <= max_fpr."""
    fpr, tpr, thresholds = roc_curve(y_true, y_score)
    valid = fpr <= max_fpr
    if not np.any(valid):
        return 0.0, 0.0, 1.0
    idx = np.where(valid)[0][-1]
    return float(tpr[idx]), float(fpr[idx]), float(thresholds[idx])


def evaluate_predictions(split_name, model_name, y_true, y_score) -> dict:
    pr_auc = float(average_precision_score(y_true, y_score))
    roc_auc = float(roc_auc_score(y_true, y_score))
    rec_1, fpr_1, thr_1 = recall_at_fixed_fpr(y_true, y_score, 0.01)
    rec_5, fpr_5, _ = recall_at_fixed_fpr(y_true, y_score, 0.05)
    y_pred_05 = (y_score >= 0.5).astype(int)
    f1_05 = float(f1_score(y_true, y_pred_05))

    # False positive count at the 1% FPR threshold (out of benign test URLs)
    n_benign = int((y_true == 0).sum())
    n_phish = int((y_true == 1).sum())
    fp_at_1 = int(((y_score >= thr_1) & (y_true == 0)).sum())

    return {
        "split_strategy": split_name,
        "model": model_name,
        "test_urls": len(y_true),
        "test_benign": n_benign,
        "test_phishing": n_phish,
        "prevalence_phish_pct": round(100.0 * n_phish / len(y_true), 2),
        "pr_auc": round(pr_auc, 4),
        "roc_auc": round(roc_auc, 4),
        "recall_at_1pct_fpr": round(rec_1, 4),
        "achieved_fpr_at_1pct": round(fpr_1, 4),
        "fp_count_at_1pct": fp_at_1,
        "recall_at_5pct_fpr": round(rec_5, 4),
        "achieved_fpr_at_5pct": round(fpr_5, 4),
        "f1_at_0_5": round(f1_05, 4),
        "threshold_at_1pct_fpr": round(thr_1, 4),
    }


def make_tfidf_logreg() -> Pipeline:
    return Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                min_df=3,
                max_features=100_000,
                sublinear_tf=True,
                lowercase=True,
            ),
        ),
        (
            "clf",
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=RANDOM_STATE,
            ),
        ),
    ])


def make_hgb() -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(
        max_iter=300,
        learning_rate=0.08,
        max_depth=6,
        l2_regularization=1.0,
        class_weight="balanced",
        random_state=RANDOM_STATE,
    )


def write_pr_curves_svg(curves: list[tuple[str, str, np.ndarray, np.ndarray, float]], output_path: Path):
    """Write a crisp standalone SVG plotting Precision-Recall curves."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    width, height = 860, 480
    ml, mr, mt, mb = 70, 30, 58, 72
    pw, ph = width - ml - mr, height - mt - mb

    def x_px(r):
        return ml + float(r) * pw

    def y_px(p):
        return mt + (1.0 - float(p)) * ph

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<style>text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; fill: #1f2937; }</style>',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{width/2}" y="26" text-anchor="middle" font-size="16" font-weight="600">Precision-Recall Curves: Random Split Inflation vs. Group-Aware Splits</text>',
        f'<text x="{width/2}" y="44" text-anchor="middle" font-size="11" fill="#4b5563">Zoomed Y-axis shows 0.50–1.00 precision so separation between splits and models is visible</text>',
    ]

    # Zoom precision axis to [0.5, 1.0] for readability
    y_min = 0.50

    def y_zoom(p):
        clamped = max(y_min, min(1.0, float(p)))
        return mt + (1.0 - (clamped - y_min) / (1.0 - y_min)) * ph

    # Grid
    for tick in [0.0, 0.2, 0.4, 0.6, 0.8, 1.0]:
        x = x_px(tick)
        lines.append(f'<line x1="{x:.1f}" y1="{mt}" x2="{x:.1f}" y2="{mt+ph}" stroke="#e5e7eb" stroke-width="1"/>')
        lines.append(f'<text x="{x:.1f}" y="{mt+ph+18}" text-anchor="middle" font-size="11" fill="#4b5563">{tick:.1f}</text>')

    for tick in [0.5, 0.6, 0.7, 0.8, 0.9, 1.0]:
        y = y_zoom(tick)
        lines.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{ml+pw}" y2="{y:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        lines.append(f'<text x="{ml-8}" y="{y+4:.1f}" text-anchor="end" font-size="11" fill="#4b5563">{tick:.2f}</text>')

    # Plot curves (downsample to <= 250 points for clean SVG size)
    for label, style, rec, prec, ap in curves:
        color, dash = style.split("|")
        step = max(1, len(rec) // 250)
        idxs = list(range(0, len(rec), step))
        if idxs[-1] != len(rec) - 1:
            idxs.append(len(rec) - 1)
        pts = " ".join(f"{x_px(rec[i]):.1f},{y_zoom(prec[i]):.1f}" for i in idxs)
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        lines.append(
            f'<polyline fill="none" stroke="{color}" stroke-width="2.2"{dash_attr} points="{pts}"/>'
        )

    # Axes
    lines.append(f'<line x1="{ml}" y1="{mt+ph}" x2="{ml+pw}" y2="{mt+ph}" stroke="#374151" stroke-width="1.2"/>')
    lines.append(f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#374151" stroke-width="1.2"/>')
    lines.append(f'<text x="{ml+pw/2}" y="{height-28}" text-anchor="middle" font-size="12" font-weight="500">Recall (True Positive Rate)</text>')
    lines.append(f'<text x="18" y="{mt+ph/2}" text-anchor="middle" font-size="12" font-weight="500" transform="rotate(-90 18 {mt+ph/2})">Precision (Positive Predictive Value)</text>')

    # Legend box (bottom-left inside plot where curves rarely sit)
    box_x, box_y = ml + 14, mt + ph - 20 - len(curves) * 19
    box_w, box_h = 375, 16 + len(curves) * 19
    lines.append(f'<rect x="{box_x}" y="{box_y}" width="{box_w}" height="{box_h}" rx="4" fill="#ffffff" fill-opacity="0.93" stroke="#d1d5db"/>')
    for i, (label, style, _, _, ap) in enumerate(curves):
        color, dash = style.split("|")
        ly = box_y + 15 + i * 19
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        lines.append(f'<line x1="{box_x+10}" y1="{ly-3}" x2="{box_x+34}" y2="{ly-3}" stroke="{color}" stroke-width="2.4"{dash_attr}/>')
        lines.append(f'<text x="{box_x+42}" y="{ly+1}" font-size="11">{label} (PR-AUC={ap:.4f})</text>')

    lines.append("</svg>")
    output_path.write_text("\n".join(lines), encoding="utf-8")


def main():
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading group-aware splits...")
    strict_df = pd.read_csv(PROCESSED_DIR / "strict_group_split.csv", low_memory=False)
    hosting_df = pd.read_csv(PROCESSED_DIR / "hosting_aware_group_split.csv", low_memory=False)

    # Extract lexical features once for all unique normalized_url values (fast!).
    print("Extracting lexical features for", strict_df["normalized_url"].nunique(), "unique URLs...")
    feat_df = extract_feature_matrix(strict_df["normalized_url"])
    feat_df.index = strict_df["normalized_url"].values
    # Deduplicate index defensively
    feat_df = feat_df[~feat_df.index.duplicated(keep="first")]

    # Build intentionally leaky random stratified split (for inflation comparison).
    rand_df = strict_df[["normalized_url", "label"]].copy()
    tr_idx, te_idx = train_test_split(
        rand_df.index,
        test_size=TEST_SIZE,
        stratify=rand_df["label"],
        random_state=RANDOM_STATE,
    )
    rand_df["split"] = "train"
    rand_df.loc[te_idx, "split"] = "test"

    # Quantify domain leakage inside the random split!
    dom_series = strict_df["strict_group"].astype("string")
    rand_train_doms = set(dom_series.loc[tr_idx].dropna())
    rand_test_doms = set(dom_series.loc[te_idx].dropna())
    rand_overlap = len(rand_train_doms & rand_test_doms)
    rand_test_in_train_pct = 100.0 * dom_series.loc[te_idx].isin(rand_train_doms).mean()
    print(
        f"\nRandom split leakage check: {rand_overlap} overlapping groups "
        f"({rand_test_in_train_pct:.1f}% of test URLs come from domains ALSO in train!)"
    )

    splits = [
        ("strict_group", strict_df),
        ("hosting_aware", hosting_df),
        ("random_stratified_leaky", rand_df),
    ]

    results = []
    pr_curves = []
    curve_styles = {
        ("random_stratified_leaky", "tfidf_logreg"): "#dc2626|5,3",
        ("random_stratified_leaky", "hgb_lexical"): "#ea580c|5,3",
        ("strict_group", "tfidf_logreg"): "#2563eb|",
        ("strict_group", "hgb_lexical"): "#16a34a|",
        ("hosting_aware", "hgb_lexical"): "#7c3aed|2,2",
        ("strict_group", "hgb_no_path_len"): "#0d9488|6,3",
    }
    label_names = {
        ("random_stratified_leaky", "tfidf_logreg"): "Random (leaky) — TF-IDF+LogReg",
        ("random_stratified_leaky", "hgb_lexical"): "Random (leaky) — HGB Lexical",
        ("strict_group", "tfidf_logreg"): "Strict Group — TF-IDF+LogReg",
        ("strict_group", "hgb_lexical"): "Strict Group — HGB Lexical",
        ("hosting_aware", "hgb_lexical"): "Hosting-Aware — HGB Lexical",
        ("strict_group", "hgb_no_path_len"): "Strict Group — HGB No-Path-Len",
    }

    strict_hgb_model = None
    strict_X_test = None
    strict_y_test = None

    for split_name, df in splits:
        print(f"\n--- Evaluating split: {split_name} ---")
        tr_mask = df["split"] == "train"
        te_mask = df["split"] == "test"

        X_tr_url = df.loc[tr_mask, "normalized_url"].astype(str).values
        X_te_url = df.loc[te_mask, "normalized_url"].astype(str).values
        y_tr = df.loc[tr_mask, "label"].astype(int).values
        y_te = df.loc[te_mask, "label"].astype(int).values

        # 1. Char n-gram TF-IDF + Logistic Regression
        tfidf_model = make_tfidf_logreg()
        tfidf_model.fit(X_tr_url, y_tr)
        p_tfidf = tfidf_model.predict_proba(X_te_url)[:, 1]
        res_tfidf = evaluate_predictions(split_name, "tfidf_logreg", y_te, p_tfidf)
        results.append(res_tfidf)
        print(
            f"  tfidf_logreg     | PR-AUC={res_tfidf['pr_auc']:.4f} | ROC-AUC={res_tfidf['roc_auc']:.4f} "
            f"| R@1%FPR={res_tfidf['recall_at_1pct_fpr']:.4f} | R@5%FPR={res_tfidf['recall_at_5pct_fpr']:.4f}"
        )

        # 2. Lexical features + HistGradientBoosting
        X_tr_lex = feat_df.loc[df.loc[tr_mask, "normalized_url"].values, FEATURE_COLUMNS]
        X_te_lex = feat_df.loc[df.loc[te_mask, "normalized_url"].values, FEATURE_COLUMNS]
        hgb_model = make_hgb()
        hgb_model.fit(X_tr_lex, y_tr)
        p_hgb = hgb_model.predict_proba(X_te_lex)[:, 1]
        res_hgb = evaluate_predictions(split_name, "hgb_lexical", y_te, p_hgb)
        results.append(res_hgb)
        print(
            f"  hgb_lexical      | PR-AUC={res_hgb['pr_auc']:.4f} | ROC-AUC={res_hgb['roc_auc']:.4f} "
            f"| R@1%FPR={res_hgb['recall_at_1pct_fpr']:.4f} | R@5%FPR={res_hgb['recall_at_5pct_fpr']:.4f}"
        )

        # 3. Ablation: Lexical features WITHOUT path-length / root-URL shortcuts
        X_tr_abl = X_tr_lex[NO_PATH_LENGTH_FEATURES]
        X_te_abl = X_te_lex[NO_PATH_LENGTH_FEATURES]
        hgb_abl = make_hgb()
        hgb_abl.fit(X_tr_abl, y_tr)
        p_abl = hgb_abl.predict_proba(X_te_abl)[:, 1]
        res_abl = evaluate_predictions(split_name, "hgb_no_path_len", y_te, p_abl)
        results.append(res_abl)
        print(
            f"  hgb_no_path_len  | PR-AUC={res_abl['pr_auc']:.4f} | ROC-AUC={res_abl['roc_auc']:.4f} "
            f"| R@1%FPR={res_abl['recall_at_1pct_fpr']:.4f} | R@5%FPR={res_abl['recall_at_5pct_fpr']:.4f}"
        )

        if split_name == "strict_group":
            strict_hgb_model = hgb_model
            strict_X_test = X_te_lex
            strict_y_test = y_te

        for m_name, scores, ap in [
            ("tfidf_logreg", p_tfidf, res_tfidf["pr_auc"]),
            ("hgb_lexical", p_hgb, res_hgb["pr_auc"]),
            ("hgb_no_path_len", p_abl, res_abl["pr_auc"]),
        ]:
            key = (split_name, m_name)
            if key in curve_styles:
                prec, rec, _ = precision_recall_curve(y_te, scores)
                pr_curves.append((label_names[key], curve_styles[key], rec, prec, ap))

    metrics_df = pd.DataFrame(results)
    metrics_df.to_csv(METRICS_OUTPUT, index=False)

    # Permutation importance on the strict group test split (scoring = average_precision)
    print("\nComputing permutation importance on strict_group test split (PR-AUC)...")
    perm = permutation_importance(
        strict_hgb_model,
        strict_X_test,
        strict_y_test,
        scoring="average_precision",
        n_repeats=5,
        random_state=RANDOM_STATE,
    )
    imp_df = (
        pd.DataFrame({
            "feature": FEATURE_COLUMNS,
            "importance_mean": np.round(perm.importances_mean, 5),
            "importance_std": np.round(perm.importances_std, 5),
        })
        .sort_values("importance_mean", ascending=False)
        .reset_index(drop=True)
    )
    imp_df.to_csv(IMPORTANCE_OUTPUT, index=False)
    print("\nTop 15 features (strict_group test PR-AUC drop when shuffled):")
    print(imp_df.head(15).to_string(index=False))

    write_pr_curves_svg(pr_curves, PR_SVG_OUTPUT)

    print("\nSaved:")
    print(METRICS_OUTPUT)
    print(IMPORTANCE_OUTPUT)
    print(PR_SVG_OUTPUT)


if __name__ == "__main__":
    main()
