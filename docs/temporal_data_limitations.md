# Temporal Data Limitations and Snapshot Collection Plan

## 1. Why a Chronological Split Is Not Currently Defensible

A true temporal (chronological) train/test evaluation requires reliable, consistent timestamps showing when URLs first appeared across **both** phishing and benign sources. Based on the current project files in `data/raw/` and `data/processed/`, those conditions are **not yet met**.

| Fact / Source | Current Status in Repository | Temporal Limitation |
| --- | --- | --- |
| **PhishTank** (`online-valid_*.csv.gz`) | `40,831` raw URLs (`40,678` in `normalized_phishing.csv`, `download_date = 2026-12-23`). Raw files exist for `2026-12-23` and `2026-12-24`, but both files are byte-for-byte identical (`1,454,136` bytes; identical URL sets). | `submission_time` spans `2013-05-28` to `2026-12-22`, but **it is not the true first-seen date**. It only records when a URL was submitted to PhishTank; campaigns often run before submission, and the online-valid feed is a rolling pool of still-online URLs with survivorship bias. |
| **OpenPhish community feed** (`feed_*.txt`) | `300` URLs in `normalized_phishing.csv` (`download_date = 2026-12-23`). Raw files exist for `2026-12-23` (`300` URLs) and `2026-12-24` (`300` URLs) with **0 overlap** (300 brand-new URLs in `2026-12-24`), though `2026-12-24` has not yet been ingested into `normalized_phishing.csv`. | The community feed provides **no historical timestamps at all** (`source_timestamp` is null for all `300` rows in `normalized_phishing.csv`). It is a volatile snapshot of active URLs. |
| **Tranco** (`tranco.csv`) | `1,000,000` ranked domains (`data/interim/tranco_formatted.csv`). | Tranco ranks **domains** by popularity/traffic, **not verified benign URLs**, and carries no URL-level first-seen timestamps. Popular domains can host compromised, abusive, or user-generated content (816 Tranco domains also appear in the phishing dataset). |
| **Benign sitemap candidates** (`sitemap_candidates.csv`, `sitemap_candidates_expanded.csv`) | Original `550` URLs collected `2026-12-23`; expanded `2,321` URLs collected `2026-12-23` (`967`) and `2026-12-24` (`1,354`). | `download_date` / `collection_date` reflects **when our scraper fetched the sitemap**, not when the webpages were created or verified benign. |

> **Bottom line:** `normalized_phishing.csv` currently contains **one processed snapshot per phishing source** (`2026-12-23`). Even on disk, PhishTank only has one unique snapshot content (`2026-12-23` and `2026-12-24` are identical). Therefore, **`GroupShuffleSplit` must not be presented as a temporally independent evaluation.**

---

## 2. How `first_observed_date` Should Be Derived (Not True First-Seen)

Once repeated daily snapshots accumulate over weeks/months, we can derive a **project-observed** timestamp without claiming it is when the phishing URL first went live on the internet:

1. **Collect immutable daily raw snapshots** (never overwrite previous dates):
   - `data/raw/openphish/feed_YYYY-MM-DD.txt`
   - `data/raw/phishtank/online-valid_YYYY-MM-DD.csv.gz`
   - Keep a collection manifest logging `source`, `snapshot_date`, `sha256`, `byte_size`, `row_count`, and HTTP fetch timestamp (UTC).
2. **Verify freshness before counting a snapshot as distinct**:
   - Compute SHA-256 hash and URL-set diff against the previous day's file (e.g., notice PhishTank `2026-12-23` and `2026-12-24` were identical — likely cached or unchanged within the feed refresh window).
3. **Normalize every snapshot with the exact same pipeline** (`src/prepare_dataset.py` logic) so identical URLs map to the same `normalized_url`.
4. **Compute `first_observed_date` per `(source, normalized_url)` and overall**:
   - `first_observed_date = min(snapshot_date)` across all snapshots in which that `normalized_url` appears.
   - `last_observed_date = max(snapshot_date)`.
   - `observation_days = count(distinct snapshot_date)`.
   - **Always document** `first_observed_date` as *"earliest date our collector observed the URL in a feed snapshot"*, **never** as the true attack launch or first-seen timestamp.
5. **Keep `source_timestamp` separate** (e.g., `phishtank_submission_time`):
   - Do **not** mix PhishTank `submission_time` and OpenPhish `first_observed_date` into one column without a `timestamp_type` indicator, because they measure completely different events.
6. **Check benign temporal alignment too**:
   - If benign URLs are also collected across the same snapshot window, train/test periods will not suffer from an artificial date shortcut. Never use `collection_date` or `source_timestamp` as a model feature.

---

## 3. When Will a Temporal Split Be Ready?

A defensible forward-in-time evaluation requires:
- Multiple genuinely distinct daily snapshots across **at least several weeks** (ideally 4–8+ weeks of OpenPhish and refreshed PhishTank snapshots).
- A **burn-in period** excluded from test metrics (or clearly labeled), because URLs appearing in the very first snapshot (`2026-12-23`) are **left-censored** — we do not know how long they existed prior to collection.
- **Combined temporal + group-aware check**: evaluate *both* future time window (`train_date < cutoff <= test_date`) *and* unseen registered domains / group keys so we separate temporal drift from domain memorization.

---

## 4. Recommended Daily Collection Routine (Free, No API Keys)

```bash
# Run once per day (same UTC window) without overwriting previous snapshots
uv run python src/collect_data.py

# Rebuild snapshot manifest (with SHA-256 deduplication) and first_observed_date history
uv run python src/build_snapshot_history.py
```

Current manifest snapshot counts (generated by `src/build_snapshot_history.py` into `data/processed/phishing_snapshot_manifest.csv` and `data/processed/phishing_snapshot_history.csv`):
- **OpenPhish:** **`3` distinct snapshots** (`2026-12-23`: 300 URLs; `2026-12-24`: 300 new URLs; `2026-12-31`: 300 new URLs; `900` total unique URLs).
- **PhishTank:** **`2` distinct snapshots** (`2026-12-23`: 40,678 URLs, with `2026-12-24` SHA-256 identical; `2026-12-31`: 39,677 active URLs, `866` new).
- **Combined:** `42,444` `(normalized_url, source)` rows / `42,422` unique `normalized_url`.

### Early Forward-in-Time Phishing Recall Check (`2026-12-31` Snapshot)
Evaluating the saved `models/scoring_model.joblib` (trained only on `<= 2026-12-24` data) on **`1,157` newly observed `2026-12-31` phishing URLs** *(phishing recall only — no matching future benign snapshot yet)*:

| Slice | URLs | Mean Score | Detect @ 0.5 | Detect @ 0.85 | Detect @ `1% FPR` thr (`0.9977`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| All new `2026-12-31` phishing URLs | 1,157 | 0.964 | 97.0% | 92.9% | 79.8% |
| OpenPhish (`2026-12-31`) | 300 | 0.969 | 97.7% | 94.3% | 84.0% |
| PhishTank (`2026-12-31`) | 857 | 0.962 | 96.7% | 92.4% | 78.3% |
| Previously seen domains | 478 | 0.998 | 100.0% | 99.6% | 95.2% |
| **Unseen future domains only (temporal + group)** | **679** | **0.939** | **94.8%** | **88.2%** | **68.9%** |
