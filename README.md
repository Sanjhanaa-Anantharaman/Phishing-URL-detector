# Phishing URL Detector

A URL-based phishing detection project focused on leakage-free dataset engineering, domain-grouped evaluation, and privacy-first design.

> **Current status:** Data pipeline, leakage-safe group splits, lexical feature extractor, baseline benchmarks, FastAPI scoring API (with validation, TTL cache, per-install API keys, rate limiting, domain-only stats, and 21 passing tests), and an opt-in Manifest V3 Chrome extension are implemented.

## Repository Structure

```text
phishing-url-detector/
├── docs/
│   ├── problem_statement.md
│   ├── data_sources.md
│   ├── threat_model.md
│   ├── privacy_policy.md
│   ├── temporal_data_limitations.md
│   ├── dataset_leakage_report.md
│   ├── baseline_modeling.md
│   ├── baseline_pr_curves.svg
│   ├── calibration_curve.svg
│   ├── model_diagnostics.md
│   ├── scoring_api.md
│   └── url_path_distribution.svg
├── src/                                  # Core data, modeling & API pipeline
│   ├── collect_data.py                   # Download daily PhishTank & OpenPhish snapshots
│   ├── format_data.py                    # Format raw feeds into interim CSVs
│   ├── prepare_dataset.py                # Normalize, extract domains, deduplicate phishing URLs
│   ├── build_snapshot_history.py         # Track dated raw snapshots & SHA-256 deduplication
│   ├── collect_sitemap.py                # Original Tranco sitemap collector
│   ├── expand_benign_v1.py               # Expanded collector (homepages + sitemap URLs)
│   ├── build_v1_dataset.py               # Assemble deduplicated v1 dataset
│   ├── analyze_url_distributions.py      # Path-length comparison CSV + SVG plot
│   ├── add_grouping_keys.py              # Strict & hosting-aware grouping keys
│   ├── create_group_splits.py            # Reproducible GroupShuffleSplit + leakage report
│   ├── lexical_features.py               # Shared zero-network lexical features & reasons
│   ├── train_baselines.py                # TF-IDF+LogReg & HGB baseline benchmarks
│   ├── train_scoring_model.py            # Serialize scoring model bundle & metadata
│   ├── api.py                            # FastAPI scoring API (/health, /register, /score, /stats)
│   ├── benchmark_api.py                  # Cold/warm p95 latency benchmark
│   ├── model_diagnostics.py              # Error analysis, calibration, threshold & www. checks
│   └── review/                           # Benign inspection, triage & evidence scripts
├── models/                               # Model metadata (joblib artifact gitignored)
├── extension/                            # Opt-in Chrome Manifest V3 navigation checker
├── dashboard/                            # Local live scan dashboard and offline report
├── tests/
│   ├── test_scoring_api.py               # Scoring API & privacy pytest suite
│   └── test_collect_data.py              # Snapshot collection safety tests
├── scripts/
│   └── archive/                          # One-off / superseded helper scripts
├── tests/
├── data/                                 # Local only (gitignored: raw/, interim/, processed/)
├── pyproject.toml
└── uv.lock
```

## Setup

Requires Python `>=3.14` and [`uv`](https://docs.astral.sh/uv/):

```bash
uv sync
```

## Reproducing the Pipeline

```bash
# 1. Core phishing & snapshot pipeline
uv run python src/collect_data.py
uv run python src/format_data.py
uv run python src/prepare_dataset.py
uv run python src/build_snapshot_history.py

# 2. Benign review & consolidated evidence pipeline (preserves manual decisions)
uv run python src/review/automated_domain_review.py
uv run python src/review/create_consolidated_evidence.py
uv run python src/review/create_domain_evidence_summary.py
uv run python src/review/prioritize_domain_review.py
uv run python src/review/create_provisional_candidate_review.py

# 3. Assemble v1 dataset, path distributions, and group-aware splits
uv run python src/expand_benign_v1.py
uv run python src/build_v1_dataset.py
uv run python src/analyze_url_distributions.py
uv run python src/add_grouping_keys.py
uv run python src/create_group_splits.py

# 4. Run baseline modeling and leakage-inflation comparison
uv run python src/train_baselines.py

# 5. Train scoring bundle, run tests, benchmark latency, and serve API
uv run python src/train_scoring_model.py
uv run pytest -v
uv run python src/benchmark_api.py
uv run uvicorn --app-dir src api:app --host 127.0.0.1 --port 8000
```

## Verified Dataset Summary

| Metric | Value |
| --- | ---: |
| Phishing unique normalized URLs (`v1_phishing.csv`) | 41,277 (`4,798` domains, `46` IP URLs) |
| Benign provisional URLs (`v1_benign_provisional.csv`) | 6,929 (`262` independent domains, `247` root URLs) |
| Cross-class URL conflicts / domain overlap | `0` / `0` |
| Class ratio (phishing : benign) | `5.96 : 1` |
| Strict registered-domain split overlap (`seed=42`) | `0` groups (`53` benign / `964` phishing test groups) |
| Hosting-aware split overlap (`seed=42`) | `0` groups (`53` benign / `1,850` phishing test groups) |

See [docs/dataset_leakage_report.md](docs/dataset_leakage_report.md), [docs/temporal_data_limitations.md](docs/temporal_data_limitations.md), [docs/baseline_modeling.md](docs/baseline_modeling.md), and [docs/scoring_api.md](docs/scoring_api.md) for full methodology, results, and limitations.

## Chrome Extension

The opt-in Manifest V3 extension redirects HTTP(S) main-frame navigations to a
local interstitial, checks the destination with the scoring API, and holds
high-risk pages behind a warning. Enabling it requests broad HTTP(S) site
access; disabling it removes interception rules and releases that access.
Follow [extension/README.md](extension/README.md) to load it unpacked and verify
the known high-risk test URL in a fresh Chrome profile.

## Local Dashboard

The API serves a local dashboard at `http://127.0.0.1:8000/dashboard/` with live
scan counts, high-risk domains, score distribution, and an offline evaluation
report. Its aggregate endpoints are restricted to loopback requests. Keep the
API bound to `127.0.0.1` for local use; the dashboard is not an authenticated
public reporting interface.

## Key Limitations

- **Provisional benign labels:** Expanded benign URLs are filtered against phishing domains, spam keywords, and anti-bot challenges (with verified HTTP 200 homepages), but are **not** manually audited page-by-page or guaranteed safe.
- **Not a temporal split:** With only `2` distinct OpenPhish days and `1` distinct PhishTank snapshot, `GroupShuffleSplit` measures cross-domain generalization, **not** future temporal drift.
- **Path-length skew:** Benign root URLs are `3.56%` vs. `26.40%` phishing (`64.50%` OpenPhish); see the path-length ablation in [docs/baseline_modeling.md](docs/baseline_modeling.md).
