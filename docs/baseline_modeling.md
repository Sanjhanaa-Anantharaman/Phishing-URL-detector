# Lexical Features, Baseline Modeling, and Leakage Inflation

This document summarizes the modeling concepts, scripts, verified results, and key insights from running [train_baselines.py](../src/train_baselines.py) with [lexical_features.py](../src/lexical_features.py).

---

## 1. Models & Splits Compared

### Models
1. **`tfidf_logreg` (Baseline):** Character n-gram TF-IDF (`char_wb`, 3–5 grams, `min_df=3`, `max_features=100,000`, `sublinear_tf=True`) + `LogisticRegression(class_weight="balanced")`.
2. **`hgb_lexical`:** `48` lexical/structural URL features + `HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, max_depth=6, l2_regularization=1.0, class_weight="balanced")`.
3. **`hgb_no_path_len` (Ablation):** Same HGB model with `path_length`, `is_root_path`, `path_depth`, and `slash_count` removed to test the sitemap-vs-phishing path-length shortcut risk.

### Splits
- **`strict_group`** (`data/processed/strict_group_split.csv`): Primary leakage-safe split (`0` overlapping registered domains/IPs; `53` benign / `964` phishing test groups; `80.15%` phishing prevalence).
- **`hosting_aware`** (`data/processed/hosting_aware_group_split.csv`): Sensitivity split separating tenants on `web.app`, `firebaseapp.com`, `pages.dev`, `vercel.app` (`87.79%` phishing prevalence).
- **`random_stratified_leaky`**: Intentionally leaky random 80/20 split — **`737` overlapping domains (`92.0%` of test URLs come from domains also in train!)**.

---

## 2. Verified Results Table

| Split Strategy | Model | Phish % | PR-AUC | ROC-AUC | Recall @ 1% FPR | FP Count (≤1%) | Threshold @ 1% FPR | Recall @ 5% FPR | F1 @ 0.5 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`strict_group`** | `tfidf_logreg` | 80.15% | **0.9915** | 0.9684 | **0.6263** | 14 / 1,423 | 0.8745 | 0.8409 | 0.9165 |
| **`strict_group`** | `hgb_lexical` | 80.15% | **0.9953** | 0.9834 | **0.6289** | 14 / 1,423 | 0.9994 | 0.9051 | 0.9748 |
| **`strict_group`** | `hgb_no_path_len` | 80.15% | **0.9955** | 0.9841 | **0.7831** | 14 / 1,423 | 0.9977 | 0.9194 | 0.9722 |
| `hosting_aware` | `tfidf_logreg` | 87.79% | 0.9973 | 0.9851 | 0.5165 | 14 / 1,423 | 0.8625 | 0.9753 | 0.9854 |
| `hosting_aware` | `hgb_lexical` | 87.79% | 0.9964 | 0.9774 | 0.6821 | 14 / 1,423 | 0.9988 | 0.8636 | 0.9680 |
| `hosting_aware` | `hgb_no_path_len` | 87.79% | 0.9974 | 0.9830 | 0.7219 | 14 / 1,423 | 0.9969 | 0.8786 | 0.9826 |
| `random_stratified_leaky` | `tfidf_logreg` | 85.63% | 0.9999 | 0.9996 | **0.9958** | 12 / 1,386 | 0.2596 | 0.9981 | 0.9944 |
| `random_stratified_leaky` | `hgb_lexical` | 85.63% | 0.9998 | 0.9989 | **0.9856** | 13 / 1,386 | 0.5252 | 0.9961 | 0.9921 |
| `random_stratified_leaky` | `hgb_no_path_len` | 85.63% | 0.9998 | 0.9987 | **0.9827** | 13 / 1,386 | 0.5559 | 0.9949 | 0.9909 |

See the curve plot: [baseline_pr_curves.svg](baseline_pr_curves.svg).

---

## 3. Top 15 Permutation Importances (`strict_group` test, PR-AUC drop)

| Rank | Feature | Mean Drop | Std |
| ---: | --- | ---: | ---: |
| 1 | `subdomain_length` | 0.02301 | 0.00057 |
| 2 | `url_entropy` | 0.00363 | 0.00030 |
| 3 | `path_length` | 0.00281 | 0.00018 |
| 4 | `hyphen_count_path` | 0.00183 | 0.00016 |
| 5 | `has_hex_or_long_token` | 0.00169 | 0.00011 |
| 6 | `path_entropy` | 0.00145 | 0.00009 |
| 7 | `url_length` | 0.00145 | 0.00007 |
| 8 | `brand_in_reg_domain` | 0.00139 | 0.00017 |
| 9 | `host_entropy` | 0.00114 | 0.00016 |
| 10 | `is_multi_tenant_host` | 0.00110 | 0.00006 |
| 11 | `digit_count_url` | 0.00102 | 0.00011 |
| 12 | `hyphen_count_host` | 0.00080 | 0.00018 |
| 13 | `host_length` | 0.00068 | 0.00018 |
| 14 | `reg_domain_length` | 0.00064 | 0.00004 |
| 15 | `avg_label_length` | 0.00054 | 0.00006 |

---

## 4. Key Takeaways and Next Steps

1. **Random split massively inflates Recall @ 1% FPR:** `+36.95` points for `tfidf_logreg` (`99.58%` vs. `62.63%`) and `+35.67` points for `hgb_lexical` (`98.56%` vs. `62.89%`).
2. **PR-AUC alone hides domain-shift errors here:** Because phishing is `80–88%` of the test set, even a random baseline scores `0.80–0.88` PR-AUC, making `0.99+` look misleadingly "solved." Recall @ 1% FPR exposes the real performance gap immediately.
3. **Path-length shortcut warning was real:** Dropping `path_length`, `is_root_path`, `path_depth`, and `slash_count` **improved** strict-group Recall @ 1% FPR from **`62.89%` -> `78.31%`** (`+15.42` points) and hosting-aware from `68.21%` -> `72.19%`.
4. **Watch `subdomain_length` (`www.` shortcut risk):** Because `subdomain_length` dominates importance (`6×` larger than #2), test stripping leading `www.` before computing subdomain features next.
5. **Overconfident probabilities:** On `strict_group`, achieving `≤1%` FPR required a threshold of **`0.9994`** (vs. `0.5252` on the random split) — probability calibration and error analysis are essential next steps.

## Reproduce

```bash
uv run python src/train_baselines.py
```
