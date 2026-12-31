"""Comprehensive model diagnostics on strict_group_split.csv (zero test leakage).

Covers:
  1. Error analysis: worst false positives & false negatives (URL- and domain-level).
  2. Probability calibration: reliability curve, Brier score, log loss, ECE
     comparing uncalibrated, Platt (sigmoid), and isotonic calibration fit ONLY on
     an inner group-aware validation split drawn from train.
  3. Threshold validation: selects <=1% FPR and <=5% FPR thresholds on the inner
     validation split, then reports actual achieved FPR & recall on the untouched
     final test set.
  4. Feature robustness: quantifies the `www.` subdomain shortcut and tests
     stripping `www.` and dropping subdomain features.
"""

from pathlib import Path
from urllib.parse import urlsplit
import math

import numpy as np
import pandas as pd
from sklearn.calibration import calibration_curve
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    log_loss,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import GroupShuffleSplit

from lexical_features import (
    NO_PATH_LENGTH_FEATURES,
    extract_feature_matrix,
    shannon_entropy,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
DOCS_DIR = ROOT_DIR / "docs"

RANDOM_STATE = 42
VAL_SIZE = 0.20


def make_hgb() -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(
        max_iter=300,
        learning_rate=0.08,
        max_depth=6,
        l2_regularization=1.0,
        class_weight="balanced",
        random_state=RANDOM_STATE,
    )


def inner_group_val_split(train_df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    """Split train into (inner_train_pos, val_pos) with zero strict_group overlap per class."""
    inner_train = []
    val = []
    for label in sorted(train_df["label"].unique()):
        pos = np.where((train_df["label"] == label).values)[0]
        groups = train_df["strict_group"].iloc[pos].values
        splitter = GroupShuffleSplit(
            n_splits=1,
            test_size=VAL_SIZE,
            random_state=RANDOM_STATE,
        )
        tr_rel, va_rel = next(splitter.split(pos, groups=groups))
        inner_train.extend(pos[tr_rel].tolist())
        val.extend(pos[va_rel].tolist())
    return np.array(inner_train), np.array(val)


def expected_calibration_error(y_true, y_prob, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        if mask.any():
            acc = y_true[mask].mean()
            conf = y_prob[mask].mean()
            ece += (mask.sum() / n) * abs(acc - conf)
    return float(ece)


def threshold_for_max_fpr(y_true, y_score, max_fpr: float) -> tuple[float, float, float]:
    fpr, tpr, thresholds = roc_curve(y_true, y_score)
    valid = fpr <= max_fpr
    if not np.any(valid):
        return 1.0, 0.0, 0.0
    idx = np.where(valid)[0][-1]
    return float(thresholds[idx]), float(tpr[idx]), float(fpr[idx])


def apply_threshold(y_true, y_score, threshold: float) -> dict:
    preds = (y_score >= threshold).astype(int)
    n_pos = int((y_true == 1).sum())
    n_neg = int((y_true == 0).sum())
    tp = int(((preds == 1) & (y_true == 1)).sum())
    fp = int(((preds == 1) & (y_true == 0)).sum())
    fn = int(((preds == 0) & (y_true == 1)).sum())
    return {
        "threshold": round(float(threshold), 5),
        "tpr_recall": round(tp / max(n_pos, 1), 4),
        "fpr": round(fp / max(n_neg, 1), 4),
        "fp_count": fp,
        "fn_count": fn,
        "benign_total": n_neg,
        "phish_total": n_pos,
    }


def strip_leading_www_features(urls: pd.Series, base_X: pd.DataFrame) -> pd.DataFrame:
    """Recompute host/subdomain-dependent lexical features after stripping leading 'www.'."""
    X = base_X.copy()
    sub_counts, sub_lens, host_lens, max_lbls, avg_lbls, host_ents, dots, urls_lens = [], [], [], [], [], [], [], []
    for u, orig_dot, orig_url_len in zip(urls, X["dot_count"], X["url_length"]):
        host = (urlsplit(str(u)).hostname or "").lower().rstrip(".")
        had_www = host.startswith("www.")
        new_host = host[4:] if had_www else host
        # Recompute subdomain stats from original host relative to stripping 'www.'
        # Only touch www. prefix without altering path/query.
        labels = [lbl for lbl in new_host.split(".") if lbl]
        host_lens.append(float(len(new_host)))
        max_lbls.append(float(max((len(l) for l in labels), default=0)))
        avg_lbls.append(float(sum(len(l) for l in labels) / max(len(labels), 1)))
        host_ents.append(shannon_entropy(new_host))
        dots.append(float(orig_dot - (1 if had_www else 0)))
        urls_lens.append(float(orig_url_len - (4 if had_www else 0)))
        sub_counts.append(1 if had_www else 0)
        sub_lens.append(4 if had_www else 0)

    X["subdomain_count"] = np.maximum(0.0, X["subdomain_count"].values - np.array(sub_counts))
    X["subdomain_length"] = np.maximum(0.0, X["subdomain_length"].values - np.array(sub_lens))
    X["host_length"] = host_lens
    X["max_label_length"] = max_lbls
    X["avg_label_length"] = avg_lbls
    X["host_entropy"] = host_ents
    X["dot_count"] = dots
    X["url_length"] = urls_lens
    return X


def write_calibration_svg(curves: list[tuple[str, str, np.ndarray, np.ndarray, float]], output_path: Path):
    output_path.parent.mkdir(parents=True, exist_ok=True)
    width, height = 700, 480
    ml, mr, mt, mb = 70, 30, 58, 68
    pw, ph = width - ml - mr, height - mt - mb

    def x_px(v):
        return ml + float(v) * pw

    def y_px(v):
        return mt + (1.0 - float(v)) * ph

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<style>text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; fill: #1f2937; }</style>',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{width/2}" y="26" text-anchor="middle" font-size="16" font-weight="600">Probability Calibration Curves (Strict Group Test Set)</text>',
        f'<text x="{width/2}" y="44" text-anchor="middle" font-size="11" fill="#4b5563">Calibrators fit strictly on an inner group-aware validation split (zero test leakage)</text>',
    ]

    for tick in [0.0, 0.2, 0.4, 0.6, 0.8, 1.0]:
        x, y = x_px(tick), y_px(tick)
        lines.append(f'<line x1="{x:.1f}" y1="{mt}" x2="{x:.1f}" y2="{mt+ph}" stroke="#e5e7eb"/>')
        lines.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{ml+pw}" y2="{y:.1f}" stroke="#e5e7eb"/>')
        lines.append(f'<text x="{x:.1f}" y="{mt+ph+18}" text-anchor="middle" font-size="11" fill="#4b5563">{tick:.1f}</text>')
        lines.append(f'<text x="{ml-8}" y="{y+4:.1f}" text-anchor="end" font-size="11" fill="#4b5563">{tick:.1f}</text>')

    # Perfect calibration diagonal
    lines.append(f'<line x1="{x_px(0):.1f}" y1="{y_px(0):.1f}" x2="{x_px(1):.1f}" y2="{y_px(1):.1f}" stroke="#6b7280" stroke-width="1.5" stroke-dasharray="6,4"/>')

    for label, color, prob_pred, prob_true, brier in curves:
        pts = " ".join(f"{x_px(px):.1f},{y_px(py):.1f}" for px, py in zip(prob_pred, prob_true))
        lines.append(f'<polyline fill="none" stroke="{color}" stroke-width="2.4" points="{pts}"/>')
        for px, py in zip(prob_pred, prob_true):
            lines.append(f'<circle cx="{x_px(px):.1f}" cy="{y_px(py):.1f}" r="3.5" fill="{color}"/>')

    lines.append(f'<line x1="{ml}" y1="{mt+ph}" x2="{ml+pw}" y2="{mt+ph}" stroke="#374151" stroke-width="1.2"/>')
    lines.append(f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#374151" stroke-width="1.2"/>')
    lines.append(f'<text x="{ml+pw/2}" y="{height-26}" text-anchor="middle" font-size="12" font-weight="500">Mean Predicted Probability</text>')
    lines.append(f'<text x="18" y="{mt+ph/2}" text-anchor="middle" font-size="12" font-weight="500" transform="rotate(-90 18 {mt+ph/2})">Observed Phishing Fraction</text>')

    bx, by = ml + 16, mt + 14
    bw, bh = 300, 18 + (len(curves) + 1) * 19
    lines.append(f'<rect x="{bx}" y="{by}" width="{bw}" height="{bh}" rx="4" fill="#ffffff" fill-opacity="0.93" stroke="#d1d5db"/>')
    lines.append(f'<line x1="{bx+10}" y1="{by+14}" x2="{bx+34}" y2="{by+14}" stroke="#6b7280" stroke-width="1.5" stroke-dasharray="6,4"/>')
    lines.append(f'<text x="{bx+42}" y="{by+18}" font-size="11">Perfect calibration</text>')
    for i, (label, color, _, _, brier) in enumerate(curves):
        ly = by + 33 + i * 19
        lines.append(f'<line x1="{bx+10}" y1="{ly-3}" x2="{bx+34}" y2="{ly-3}" stroke="{color}" stroke-width="2.4"/>')
        lines.append(f'<text x="{bx+42}" y="{ly+1}" font-size="11">{label} (Brier={brier:.4f})</text>')

    lines.append("</svg>")
    output_path.write_text("\n".join(lines), encoding="utf-8")


def main():
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    DOCS_DIR.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(PROCESSED_DIR / "strict_group_split.csv", low_memory=False)
    print(f"Loaded strict_group_split.csv: {len(df)} rows")

    # Quantify `www.` prevalence by class!
    has_www = df["host"].astype("string").str.lower().str.startswith("www.")
    print("\n=== WWW. SUBDOMAIN PREVALENCE BY CLASS ===")
    print(
        pd.DataFrame({"label": df["label"], "has_www": has_www})
        .groupby("label")["has_www"]
        .agg(["count", "sum", "mean"])
        .assign(pct=lambda d: (d["mean"] * 100).round(2))
        .to_string()
    )

    print("\nExtracting lexical features...")
    X_full = extract_feature_matrix(df["normalized_url"])
    X_base = X_full[NO_PATH_LENGTH_FEATURES].copy()
    y_all = df["label"].astype(int).values

    tr_mask = (df["split"] == "train").values
    te_mask = (df["split"] == "test").values

    train_df = df.loc[tr_mask].reset_index(drop=True)
    test_df = df.loc[te_mask].reset_index(drop=True)

    X_train_full = X_base.loc[tr_mask].reset_index(drop=True)
    X_test_full = X_base.loc[te_mask].reset_index(drop=True)
    y_train_full = y_all[tr_mask]
    y_test = y_all[te_mask]

    # Inner group-aware validation split inside TRAIN ONLY (zero test leakage!)
    in_tr, in_val = inner_group_val_split(train_df)
    tr_g = set(train_df.iloc[in_tr]["strict_group"].dropna())
    va_g = set(train_df.iloc[in_val]["strict_group"].dropna())
    te_g = set(test_df["strict_group"].dropna())
    assert len(tr_g & va_g) == 0 and len(tr_g & te_g) == 0 and len(va_g & te_g) == 0, "Group leakage!"
    print(
        f"\nInner split check (0 overlap): inner_train={len(in_tr)} ({len(tr_g)} groups), "
        f"val={len(in_val)} ({len(va_g)} groups), test={len(test_df)} ({len(te_g)} groups)"
    )

    # Fit base model on inner_train ONLY so val scores are truly out-of-sample.
    base_model = make_hgb()
    base_model.fit(X_train_full.iloc[in_tr].to_numpy(dtype=np.float64), y_train_full[in_tr])

    p_val_raw = base_model.predict_proba(X_train_full.iloc[in_val].to_numpy(dtype=np.float64))[:, 1]
    p_test_raw = base_model.predict_proba(X_test_full.to_numpy(dtype=np.float64))[:, 1]
    y_val = y_train_full[in_val]

    # Platt scaling (logistic regression on log-odds of raw probability)
    eps = 1e-6
    logit_val = np.log(np.clip(p_val_raw, eps, 1 - eps) / (1 - np.clip(p_val_raw, eps, 1 - eps))).reshape(-1, 1)
    logit_test = np.log(np.clip(p_test_raw, eps, 1 - eps) / (1 - np.clip(p_test_raw, eps, 1 - eps))).reshape(-1, 1)
    platt = LogisticRegression(random_state=RANDOM_STATE)
    platt.fit(logit_val, y_val)
    p_val_platt = platt.predict_proba(logit_val)[:, 1]
    p_test_platt = platt.predict_proba(logit_test)[:, 1]

    # Isotonic regression
    iso = IsotonicRegression(out_of_bounds="clip")
    iso.fit(p_val_raw, y_val)
    p_val_iso = iso.predict(p_val_raw)
    p_test_iso = iso.predict(p_test_raw)

    # ------------------------------------------------------------------
    # 2. CALIBRATION METRICS (on untouched final test set)
    # ------------------------------------------------------------------
    cal_rows = []
    svg_curves = []
    for name, color, p_te in [
        ("Uncalibrated HGB", "#dc2626", p_test_raw),
        ("Platt (Sigmoid)", "#2563eb", p_test_platt),
        ("Isotonic", "#16a34a", p_test_iso),
    ]:
        p_clip = np.clip(p_te, eps, 1 - eps)
        brier = brier_score_loss(y_test, p_te)
        ll = log_loss(y_test, p_clip)
        ece = expected_calibration_error(y_test, p_te, n_bins=10)
        ap = average_precision_score(y_test, p_te)
        roc = roc_auc_score(y_test, p_te)
        _, rec1, _ = threshold_for_max_fpr(y_test, p_te, 0.01)
        cal_rows.append({
            "method": name,
            "brier_score": round(brier, 5),
            "log_loss": round(ll, 5),
            "ece_10bin": round(ece, 5),
            "pr_auc": round(ap, 4),
            "roc_auc": round(roc, 4),
            "oracle_recall_at_1pct_fpr": round(rec1, 4),
        })
        prob_true, prob_pred = calibration_curve(y_test, p_te, n_bins=10, strategy="uniform")
        svg_curves.append((name, color, prob_pred, prob_true, brier))

    cal_df = pd.DataFrame(cal_rows)
    cal_df.to_csv(PROCESSED_DIR / "calibration_metrics.csv", index=False)
    write_calibration_svg(svg_curves, DOCS_DIR / "calibration_curve.svg")
    print("\n=== PROBABILITY CALIBRATION (Strict Group Test Set) ===")
    print(cal_df.to_string(index=False))

    # ------------------------------------------------------------------
    # 3. THRESHOLD VALIDATION (pick on val, evaluate on untouched test!)
    # ------------------------------------------------------------------
    thr_rows = []
    for target_fpr in (0.01, 0.05):
        for name, p_va, p_te in [
            ("Uncalibrated HGB", p_val_raw, p_test_raw),
            ("Platt (Sigmoid)", p_val_platt, p_test_platt),
            ("Isotonic", p_val_iso, p_test_iso),
        ]:
            thr, val_tpr, val_fpr = threshold_for_max_fpr(y_val, p_va, target_fpr)
            test_res = apply_threshold(y_test, p_te, thr)
            thr_rows.append({
                "target_max_fpr": target_fpr,
                "method": name,
                "val_chosen_threshold": round(thr, 5),
                "val_achieved_fpr": round(val_fpr, 4),
                "val_recall": round(val_tpr, 4),
                "test_achieved_fpr": test_res["fpr"],
                "test_fp_count": test_res["fp_count"],
                "test_recall": test_res["tpr_recall"],
                "test_fn_count": test_res["fn_count"],
            })

    thr_df = pd.DataFrame(thr_rows)
    thr_df.to_csv(PROCESSED_DIR / "threshold_validation.csv", index=False)
    print("\n=== THRESHOLD VALIDATION (Tuned on val -> Evaluated on test) ===")
    print(thr_df.to_string(index=False))

    # ------------------------------------------------------------------
    # 1. ERROR ANALYSIS (using full-train uncalibrated HGB for strict_group test)
    # ------------------------------------------------------------------
    full_model = make_hgb()
    full_model.fit(X_train_full.to_numpy(dtype=np.float64), y_train_full)
    p_test_full = full_model.predict_proba(X_test_full.to_numpy(dtype=np.float64))[:, 1]
    thr_1_full, _, _ = threshold_for_max_fpr(y_val, p_val_raw, 0.01)

    ea = test_df[["normalized_url", "registered_domain", "host", "sources", "url_origin", "review_tier", "path_length", "label"]].copy()
    ea["pred_score"] = np.round(p_test_full, 5)
    ea["has_www"] = ea["host"].astype("string").str.lower().str.startswith("www.")
    ea["is_root"] = ea["path_length"] <= 1
    ea["subdomain_length"] = X_test_full["subdomain_length"].values
    ea["url_entropy"] = X_test_full["url_entropy"].round(3).values
    ea["pred_at_0_5"] = (p_test_full >= 0.5).astype(int)
    ea["pred_at_val_1pct"] = (p_test_full >= thr_1_full).astype(int)

    # Worst false positives: benign URLs with highest phishing scores
    fps = ea[ea["label"] == 0].sort_values("pred_score", ascending=False).head(50)
    fps.to_csv(PROCESSED_DIR / "error_analysis_false_positives.csv", index=False)

    fp_dom = (
        ea[ea["label"] == 0]
        .groupby("registered_domain", as_index=False)
        .agg(
            total_urls=("normalized_url", "count"),
            fp_at_0_5=("pred_at_0_5", "sum"),
            fp_at_val_1pct=("pred_at_val_1pct", "sum"),
            max_score=("pred_score", "max"),
            mean_score=("pred_score", "mean"),
            review_tier=("review_tier", "first"),
            pct_www=("has_www", lambda s: round(100 * s.mean(), 1)),
        )
        .sort_values(["fp_at_0_5", "mean_score"], ascending=False)
    )
    fp_dom.to_csv(PROCESSED_DIR / "error_analysis_fp_domains.csv", index=False)

    # Worst false negatives: phishing URLs with lowest phishing scores
    fns = ea[ea["label"] == 1].sort_values("pred_score", ascending=True).head(50)
    fns.to_csv(PROCESSED_DIR / "error_analysis_false_negatives.csv", index=False)

    fn_dom = (
        ea[ea["label"] == 1]
        .groupby("registered_domain", as_index=False)
        .agg(
            total_urls=("normalized_url", "count"),
            fn_at_0_5=("pred_at_0_5", lambda s: int((s == 0).sum())),
            fn_at_val_1pct=("pred_at_val_1pct", lambda s: int((s == 0).sum())),
            min_score=("pred_score", "min"),
            mean_score=("pred_score", "mean"),
            sources=("sources", lambda s: ",".join(sorted(set(s.dropna())))),
            pct_www=("has_www", lambda s: round(100 * s.mean(), 1)),
            pct_root=("is_root", lambda s: round(100 * s.mean(), 1)),
        )
        .sort_values(["fn_at_0_5", "mean_score"], ascending=[False, True])
    )
    fn_dom.to_csv(PROCESSED_DIR / "error_analysis_fn_domains.csv", index=False)

    print("\n=== TOP 10 FALSE-POSITIVE BENIGN DOMAINS (strict_group test, @0.5 and @val_1%thr) ===")
    print(fp_dom.head(10).to_string(index=False))
    print("\n=== TOP 10 FALSE-NEGATIVE PHISHING DOMAINS (strict_group test, @0.5 and @val_1%thr) ===")
    print(fn_dom.head(10).to_string(index=False))

    # ------------------------------------------------------------------
    # 4. FEATURE ROBUSTNESS: SUBDOMAIN LENGTH / WWW. SHORTCUT AUDIT
    # ------------------------------------------------------------------
    print("\nRunning subdomain / www. robustness experiments...")
    X_no_www = strip_leading_www_features(df["normalized_url"], X_base)
    drop_sub_cols = [c for c in NO_PATH_LENGTH_FEATURES if c not in {"subdomain_count", "subdomain_length"}]

    variants = [
        ("baseline_no_path_len (44 feat)", X_base, NO_PATH_LENGTH_FEATURES),
        ("strip_www_prefix (44 feat)", X_no_www, NO_PATH_LENGTH_FEATURES),
        ("drop_subdomain_feats (42 feat)", X_base, drop_sub_cols),
        ("strip_www + drop_sub (42 feat)", X_no_www, drop_sub_cols),
    ]

    rob_rows = []
    for label, X_src, cols in variants:
        Xtr = X_src.loc[tr_mask, cols].to_numpy(dtype=np.float64)
        Xte = X_src.loc[te_mask, cols].to_numpy(dtype=np.float64)
        m = make_hgb()
        m.fit(Xtr, y_train_full)
        ps = m.predict_proba(Xte)[:, 1]
        ap = average_precision_score(y_test, ps)
        roc = roc_auc_score(y_test, ps)
        _, rec1, _ = threshold_for_max_fpr(y_test, ps, 0.01)
        _, rec5, _ = threshold_for_max_fpr(y_test, ps, 0.05)
        brier = brier_score_loss(y_test, ps)
        rob_rows.append({
            "variant": label,
            "feature_count": len(cols),
            "pr_auc": round(ap, 4),
            "roc_auc": round(roc, 4),
            "recall_at_1pct_fpr": round(rec1, 4),
            "recall_at_5pct_fpr": round(rec5, 4),
            "brier_score": round(brier, 5),
        })

    rob_df = pd.DataFrame(rob_rows)
    rob_df.to_csv(PROCESSED_DIR / "subdomain_robustness.csv", index=False)
    print("\n=== SUBDOMAIN / WWW. ROBUSTNESS (strict_group test) ===")
    print(rob_df.to_string(index=False))

    print("\nSaved all diagnostic artifacts under data/processed/ and docs/calibration_curve.svg")


if __name__ == "__main__":
    main()
