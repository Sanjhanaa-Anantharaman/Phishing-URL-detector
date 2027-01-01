# Data Sources and Acquisition Process

This document records **where** the project's datasets come from, **exactly how** they were acquired and processed, and the **known limitations** of each source. No API keys or paid APIs were required.

---

## 1. External Data Sources

| Source | Endpoint / Website | Raw File Path | Format | Role | Verified Counts |
| --- | --- | --- | --- | --- | --- |
| **PhishTank** | `https://data.dev.phishtank.com/data/online-valid.csv.gz` | `data/raw/phishtank/online-valid_YYYY-MM-DD.csv.gz` | Gzipped CSV | Verified online phishing URLs (`label = 1`) | Latest valid snapshot: `39,677` (`2026-12-31`); `2027-01-01` endpoint returned a header-only feed and was rejected |
| **OpenPhish (Community)** | `https://openphish.com/feed.txt` | `data/raw/openphish/feed_YYYY-MM-DD.txt` | Plain text (1 URL/line) | Active phishing URLs (`label = 1`) | `4` dated snapshots through `2027-01-01`, `300` unique normalized URLs per snapshot |
| **Tranco** | `https://tranco-list.eu/` | `data/raw/tranco/tranco.csv` | Headerless CSV (`rank,domain`) | Starting list of popular **domains** for benign URL discovery | `1,000,000` ranked domains (`816` overlap with phishing registered domains) |

> **Important source limitations:**
> - **PhishTank** `submission_time` (`2013-05-28` to `2026-12-22`) is submission time, **not** true first-seen time, and the rolling `online-valid` feed has survivorship bias.
> - **PhishTank downloads** use the documented descriptive User-Agent. Without an application key, the provider limits automated downloads; register a key before scheduling frequent collection. A valid snapshot must contain URL records, not only a CSV header.
> - **OpenPhish** community feed provides **no timestamps** (`source_timestamp` is null).
> - **Tranco** ranks domains by traffic/popularity, **not** safety. Popular domains can be compromised or host user-generated abuse, so Tranco domains are never assumed safe automatically.
> - Review each source's terms of use before redistributing raw data publicly; raw/interim/processed datasets are gitignored in this repository.

---

## 2. End-to-End Acquisition Pipeline

```mermaid
flowchart TD
    PT["PhishTank Feed (gzipped CSV)"] --> CD["src/collect_data.py"]
    OP["OpenPhish Feed (txt)"] --> CD
    CD --> FD["src/format_data.py"]
    TR["Tranco Top 1M Domains (csv)"] --> FD
    FD --> PD["src/prepare_dataset.py"]
    CD --> SH["src/build_snapshot_history.py"]

    TR --> CS["src/collect_sitemap.py"]
    PD --> CS
    CS --> RV["src/review/* (inspect, retry, triage, quarantine)"]

    TR --> EX["src/expand_benign_v1.py (homepage + sitemap)"]
    SH --> EX

    SH --> V1["src/build_v1_dataset.py"]
    RV --> V1
    EX --> V1
    CS --> V1
    V1 --> OUT["v1_phishing.csv (41,277) + v1_benign_provisional.csv (6,929)"]
```

---

## 3. Step-by-Step Acquisition Process

### A. Phishing URLs (`label = 1`)

1. **Download daily dated snapshots** (`src/collect_data.py`):
   - Fetches PhishTank `online-valid.csv.gz` and OpenPhish `feed.txt`.
   - Saves both the latest copy and an immutable dated copy (`*_YYYY-MM-DD.*`) under `data/raw/phishtank/` and `data/raw/openphish/`.
   - **Never overwrite prior dated snapshots**, so repeated daily runs can build observation history.
2. **Standardize schema** (`src/format_data.py`):
   - Converts PhishTank, OpenPhish, and Tranco into a common 10-column schema (`url`, `domain`, `label`, `source`, `source_timestamp`, `download_date`, `verified`, `online`, `target`, `rank`) saved to `data/interim/`.
   - Leaves `url` empty for Tranco because Tranco only supplies domains, not URLs.
3. **Normalize & deduplicate** (`src/prepare_dataset.py`):
   - Lowercases scheme/host, strips fragments, preserves non-default ports & userinfo, brackets IPv6 hosts, sets empty paths to `/`.
   - Extracts `host`, `registered_domain`, and `is_ip_host`.
   - Deduplicates `(normalized_url, label)` pairs and logs conflicts to `data/processed/conflicting_urls.csv`.
   - Filters Tranco against phishing registered domains, recording **`816` overlapping domains** in `data/processed/tranco_phishing_overlap.csv`.
4. **Track multi-day snapshots & SHA-256 deduplication** (`src/build_snapshot_history.py`):
   - Scans all dated raw files in `data/raw/openphish/feed_*.txt` and `data/raw/phishtank/online-valid_*.csv.gz`.
   - Computes SHA-256 hashes to detect unchanged duplicate feeds (found PhishTank `2026-12-24` == `2026-12-23`).
   - Records `first_observed_date`, `last_observed_date`, and `observation_days` per `(normalized_url, source)` in `data/processed/phishing_snapshot_history.csv`; the latest collected OpenPhish snapshot is `2027-01-01`.
   - Writes the audit manifest to `data/processed/phishing_snapshot_manifest.csv`.

### B. Benign Candidate URLs (`label = 0`, Provisional)

No URL paths were ever invented. Every benign URL comes from a real, publicly accessible website via `robots.txt` sitemap discovery and/or verified homepage fetch:

1. **Initial sitemap collection** (`src/collect_sitemap.py` -> `data/interim/sitemap_candidates.csv`):
   - Excludes all registered domains present in the phishing dataset.
   - Fetches `https://{domain}/robots.txt`, parses `Sitemap:` directives (supports plain XML, gzipped `.gz` sitemaps, and `sitemapindex` files with bounded child-sitemap limits).
   - Verifies each extracted `<loc>` URL belongs to the intended registered domain and records `collection_date` and `label_status = provisional`.
   - Output: **`550` URLs across `11` domains** (`2026-12-23`).
2. **Expanded sitemap collection** (`src/collect_sitemap.py` -> `data/interim/sitemap_candidates_expanded.csv`):
   - Randomly samples Tranco domains across ranks (not just top ranks) using fixed seed `42`, excluding existing benign domains and phishing domains, with polite request delays and progress checkpointing (`data/interim/sitemap_progress.csv`).
   - Output: **`2,321` URLs across `87` domains** (`967` collected `2026-12-23`, `1,354` collected `2026-12-24`).
3. **Automated & manual review / quarantine** (`src/review/`):
   - Pre-rejected **`12` domains (`267` URLs)** for hosting, adult, gambling, or lottery categories before URL-level review.
   - Ran local URL checks, HTTP page inspection, saved HTML snapshots (`data/interim/page_html/`), deep form/input inspection, brand-context review, and controlled timeout retries (`retry_timeout_urls.py`).
   - Fixed loop-indentation and retry-join bugs in `src/review/automated_domain_review.py` and `src/review/create_consolidated_evidence.py`, reconciling all `87` domains / `2,054` reviewed URLs:
     - **`24` quarantined domains** (`19` manual + `5` content: `theemperorinfotech.com`, `dynamicsteps.fr`, `bulletinbeacon.co.uk`, `jackoralounge.co.uk`, `echomodernplus.co.uk`).
     - **`60` uncertain domains** (including `sismonibambi.com` [same-domain OTP modal], `duc-hub.de`/`sumena.ee`/`rmmagazine.com` [same-domain/parent-org login forms], `cappingthegame.com` [anti-bot interstitial], and `sionah.com` [visa-job bait]).
     - **`3` provisional candidate domains** (`godisageek.com`: 30/30, `contentignite.com`: 30/30, `eventsadda.com`: 29/30 inspected + 1 HTTP 500).
     - **`0` domains manually marked `approved_for_benign_training = True`**.
   - Saved explicit 5-category assignments in `data/processed/benign_candidate_categories.csv`.
4. **Expanded v1 collection with verified homepages** (`src/expand_benign_v1.py` -> `data/interim/sitemap_candidates_v1_extra.csv`):
   - Added real homepage URLs to reduce sitemap deep-path bias (`0.73%` -> `3.56%` root URLs) and dramatically expand domain diversity.
   - Excluded all `98` previously sampled domains and all `4,839` phishing registered domains (across `normalized_phishing.csv` and `phishing_snapshot_history.csv`).
   - Pre-filtered obvious gambling/adult/hosting/proxy domain names via regex before making requests.
   - Sampled a deterministic (`RANDOM_STATE = 2026`) **60/40 mix** of Tranco top-50k and mid-tail (ranks 50k–500k) domains using bounded concurrency (`MAX_WORKERS = 10`, `7s` timeout).
   - For each candidate domain:
     - Verified `https://{domain}/` returned `HTTP 200`, `text/html`, stayed on the same registered domain, and did not return an anti-bot or spam title (`checking your browser`, `just a moment`, casino/slot/porn terms).
     - Discovered sitemaps via `robots.txt` (falling back to `/sitemap.xml`) and collected up to `24` shuffled same-domain URLs (requiring at least `3` sitemap URLs per domain).
   - Result: attempted **`520`** candidates -> **`190` new independent domains**, **`4,610` URLs** (`4,420` sitemap + **`190` verified homepages**, **`217` root URLs**), all tagged `verification_status = provisional_benign_v1`.
5. **Final v1 dataset assembly & conflict verification** (`src/build_v1_dataset.py`):
   - Combines `phishing_snapshot_history.csv` (`label = 1`) with:
     - `sitemap_candidates.csv` (`550` URLs, `11` domains),
     - non-quarantined, non-HTTP-500 reviewed URLs excluding `cappingthegame.com` and `sionah.com` (`1,775` URLs, `61` domains), and
     - `sitemap_candidates_v1_extra.csv` (`4,604` unique URLs after dedup, `190` domains).
   - Normalizes all URLs with the exact same `prepare_dataset.py` functions, drops duplicates, drops any benign domain overlapping phishing (`0` found), and verifies `0` cross-class exact URL conflicts (`data/processed/v1_conflicting_urls.csv`).
   - Outputs:
     - `data/processed/v1_phishing.csv`: **`41,277` unique URLs**, `4,798` registered domains (`46` IP URLs).
     - `data/processed/v1_benign_provisional.csv`: **`6,929` unique URLs**, `262` independent registered domains (`247` root URLs).
     - `data/processed/v1_dataset_summary.csv`: summary metrics (`5.96 : 1` phishing:benign ratio).

---

## 4. Reproducible Acquisition Commands

```bash
# 1. Fetch & process phishing snapshots (run daily to accumulate history)
uv run python src/collect_data.py
uv run python src/format_data.py
uv run python src/prepare_dataset.py
uv run python src/build_snapshot_history.py

# 2. Benign sitemap collection (optional: re-run only when expanding further)
uv run python src/collect_sitemap.py
uv run python src/expand_benign_v1.py

# 3. Rebuild benign review & consolidated evidence (uses existing local HTML/retry files)
uv run python src/review/automated_domain_review.py
uv run python src/review/create_consolidated_evidence.py
uv run python src/review/create_domain_evidence_summary.py
uv run python src/review/prioritize_domain_review.py
uv run python src/review/create_provisional_candidate_review.py

# 4. Build final deduplicated v1 dataset
uv run python src/build_v1_dataset.py
```

---

## 5. Data Collection Principles

- Preserve immutable dated raw files (`*_YYYY-MM-DD.*`) and record collection dates and SHA-256 hashes.
- Keep `source` / `url_origin` / `review_tier` / `verification_status` metadata attached to every record.
- Never invent URL paths or treat HTTP `200` / Tranco rank as proof that a website is safe.
- Avoid mixing incompatible timestamp definitions (`submission_time` vs. `first_observed_date`).
- Keep raw, interim, and processed data out of git history (`.gitignore`).

For deeper leakage, grouping, and temporal details, see:
- [dataset_leakage_report.md](dataset_leakage_report.md)
- [temporal_data_limitations.md](temporal_data_limitations.md)
