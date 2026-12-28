# Phishing URL Detector

A URL-based phishing detection project focused on leakage-free dataset engineering, domain-grouped evaluation, and privacy-first design.

> **Current status:** **Day 2 complete** (data normalization, snapshot tracking, benign review pipeline, expanded provisional benign dataset, path-distribution analysis, strict vs. hosting-aware grouping, and zero-leakage group splits). Model training (Day 3+) is not started yet.

## Repository Structure

```text
phishing-url-detector/
├── docs/
│   ├── problem_statement.md
│   ├── data_sources.md
│   ├── threat_model.md
│   ├── privacy_policy.md
│   ├── temporal_data_limitations.md
│   ├── day2_leakage_and_dataset_report.md
│   └── url_path_distribution.svg
├── src/                                  # Core Day 1–2 pipeline
│   ├── collect_data.py                   # Download daily PhishTank & OpenPhish snapshots
│   ├── format_data.py                    # Format raw feeds into interim CSVs
│   ├── prepare_dataset.py                # Normalize, extract domains, deduplicate phishing URLs
│   ├── build_snapshot_history.py         # Track dated raw snapshots & SHA-256 deduplication
│   ├── collect_sitemap.py                # Original Tranco sitemap collector
│   ├── expand_benign_v1.py               # Expanded collector (homepages + sitemap URLs)
│   ├── build_v1_dataset.py               # Assemble deduplicated Day 2 v1 dataset
│   ├── analyze_url_distributions.py      # Path-length comparison CSV + SVG plot
│   ├── add_grouping_keys.py              # Strict & hosting-aware grouping keys
│   ├── create_group_splits.py            # Reproducible GroupShuffleSplit + leakage report
│   └── review/                           # Benign inspection, triage & evidence scripts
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

## Reproducing the Day 2 Pipeline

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

# 3. Assemble Day 2 v1 dataset, path distributions, and group-aware splits
uv run python src/expand_benign_v1.py
uv run python src/build_v1_dataset.py
uv run python src/analyze_url_distributions.py
uv run python src/add_grouping_keys.py
uv run python src/create_group_splits.py
```

## Verified Day 2 Dataset Summary

| Metric | Value |
| --- | ---: |
| Phishing unique normalized URLs (`v1_phishing.csv`) | 41,277 (`4,798` domains, `46` IP URLs) |
| Benign provisional URLs (`v1_benign_provisional.csv`) | 6,929 (`262` independent domains, `247` root URLs) |
| Cross-class URL conflicts / domain overlap | `0` / `0` |
| Class ratio (phishing : benign) | `5.96 : 1` |
| Strict registered-domain split overlap (`seed=42`) | `0` groups (`53` benign / `964` phishing test groups) |
| Hosting-aware split overlap (`seed=42`) | `0` groups (`53` benign / `1,850` phishing test groups) |

See [docs/day2_leakage_and_dataset_report.md](docs/day2_leakage_and_dataset_report.md) and [docs/temporal_data_limitations.md](docs/temporal_data_limitations.md) for full methodology, caveats, and audit details.

## Key Limitations

- **Provisional benign labels:** Expanded benign URLs are filtered against phishing domains, spam keywords, and anti-bot challenges (with verified HTTP 200 homepages), but are **not** manually audited page-by-page or guaranteed safe.
- **Not a temporal split:** With only `2` distinct OpenPhish days and `1` distinct PhishTank snapshot, `GroupShuffleSplit` measures cross-domain generalization, **not** future temporal drift.
- **Path-length skew:** Benign root URLs are `3.56%` vs. `26.40%` phishing (`64.50%` OpenPhish); Day 3 modeling should include a path-length / root-URL ablation check.
