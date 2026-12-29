# Dataset Preparation and Leakage Prevention Report

**Project:** Phishing URL Detector  
**Report Date:** 2026-12-29  
**Scope:** Data preparation, review pipeline, benign expansion, path-distribution analysis, grouping strategies, group-aware splits, and leakage documentation. All numbers are verified directly from repository outputs; provisional benign URLs are explicitly not claimed as guaranteed safe.

---

## 1. Data Sources and Label Limitations

| Source | File | Unique URLs | Domains / Notes | Limitations |
| --- | --- | ---: | --- | --- |
| **PhishTank** | `data/raw/phishtank/online-valid_2026-12-23.csv.gz` | 40,678 | 4,696 registered domains | `submission_time` (`2013-05-28` to `2026-12-22`) is submission time, not true first-seen. Raw `2026-12-24` file is SHA-256 identical to `2026-12-23`. |
| **OpenPhish** | `data/raw/openphish/feed_2026-12-23.txt` + `feed_2026-12-24.txt` | 600 | 141 registered domains (`2` distinct snapshots, `0` overlap) | Community feed provides no historical timestamps; `first_observed_date` reflects collector observation only. |
| **Combined Phishing (v1)** | `data/processed/v1_phishing.csv` | **41,277** | **4,798** registered domains, **46** IP URLs (`1` URL appeared in both PhishTank and OpenPhish) | Single PhishTank snapshot + 2 OpenPhish days; **not** sufficient for chronological evaluation. |
| **Benign Original** | `data/interim/sitemap_candidates.csv` | 550 | 11 domains (`2026-12-23`) | Provisional; sitemap-only (`0.73%` root URLs). |
| **Benign Expanded Reviewed** | `data/processed/benign_candidate_categories.csv` | 1,775 retained | 63 non-quarantined domains (`3` `provisional_reviewed`: 89 URLs; `60` `uncertain_non_quarantined` minus `cappingthegame.com` & `sionah.com`: 1,686 URLs) | Excludes all `24` quarantined domains, `1` HTTP 500 URL, anti-bot interstitials (`cappingthegame.com`), and visa-job bait (`sionah.com`). |
| **Benign Expanded v1 (Extra)** | `data/interim/sitemap_candidates_v1_extra.csv` | 4,610 (`4,604` after dedup) | **190** new independent Tranco domains (`4,420` sitemap + **`190` verified real homepages**, `217` root URLs) | Provisional (`provisional_benign_v1`); pre-filtered against phishing domains and spam/gambling/adult/hosting keywords, homepage HTTP 200 HTML verified, no manual per-page audit of every URL. |
| **Combined Benign (v1 Provisional)** | `data/processed/v1_benign_provisional.csv` | **6,929** | **262** independent registered domains (`0` missing domains, `0` IP URLs) | Provisional assumption — **never** treat as guaranteed safe. |

---

## 2. URL Normalization, Deduplication, and Conflict Checks

Implemented in `src/prepare_dataset.py`, `src/build_snapshot_history.py`, and `src/build_v1_dataset.py`:
- **Normalization:** Lowercases scheme/hostname, strips fragments, preserves non-default ports & userinfo, brackets IPv6 hosts, normalizes empty paths to `/`.
- **Registered-domain extraction:** `0` mismatches between `prepare_dataset.py` and `tldextract`'s `top_domain_under_public_suffix` across `40,932` non-IP phishing URLs; `0` missing non-IP domains in both phishing and benign datasets.
- **Tranco overlap filtering:** `816` domains overlap between Tranco (`1,000,000` rows) and `normalized_phishing.csv` (`data/processed/tranco_phishing_overlap.csv`).
- **v1 Cross-class & domain checks (`data/processed/v1_dataset_summary.csv`):**
  - `cross_class_exact_url_conflicts`: **`0`** (`data/processed/v1_conflicting_urls.csv` empty).
  - `benign_dropped_domain_overlap_with_phishing`: **`0`**.
  - `remaining_domain_overlap`: **`0`**.
  - `phishing_to_benign_url_ratio`: **`5.96 : 1`** (down from **`74.5 : 1`** originally!).

---

## 3. Domain Review Pipeline, Bug Fix, and Retry-Aware Evidence

- **Fixed indentation bug** in `src/automated_domain_review.py` that had dedented per-domain evaluation outside the loop (reducing output to 1 row and leaving downstream candidate tables empty).
- **Joined retry results strictly on normalized URLs** (`page_normalized_url` -> `normalized_url`) in both `src/automated_domain_review.py` and `src/create_consolidated_evidence.py`, and added retry-aware counts in `src/create_domain_evidence_summary.py`.
- **Preserved all manual decisions** in `data/processed/domain_triage.csv`; kept `approved_for_benign_training = False` across all `87` domains / `2,054` reviewed URLs.
- **Rebuilt counts across the 87 triaged domains:**
  - `quarantine`: **`24`** (`19` manual + `5` content: `theemperorinfotech.com`, `dynamicsteps.fr`, `bulletinbeacon.co.uk` [24/30 Indonesian slot/casino spam], `jackoralounge.co.uk` [6/7 casino/forex spam], `echomodernplus.co.uk` [1/1 casino gambling]).
  - `uncertain`: **`60`** (including `sismonibambi.com`: 474 OTP inputs verified same-domain, 0 external form actions, 3 account pages missing deep snapshots; `duc-hub.de`: 30 same-domain `/login/` forms; `sumena.ee`: 30 same-domain `/wp-login.php` forms; `rmmagazine.com`: 1 login form posting to parent org `www1.rims.org`; `cappingthegame.com`: 30/30 anti-bot interstitials; `sionah.com`: visa-job bait).
  - `provisional_candidate`: **`3`** (`godisageek.com`: 30/30 inspected, `contentignite.com`: 30/30 inspected, `eventsadda.com`: **29/30 inspected, 1 HTTP 500** on `https://eventsadda.com/customers.aspx?location=Hyderabad`).
  - `consolidated_evidence_report.csv`: **`2,054` URLs / `2,054` unique URLs**, `has_retry_evidence = 31` (`30` `inspected`, `1` `http_error`), `0` duplicates.
  - `domain_evidence_summary.csv`: `1,759` originally inspected -> **`1,789` effectively inspected**, `265` not inspected.
  - `benign_candidate_categories.csv`: `quarantined` = `218`, `uncertain` = `1,746`, `pending_review` = `1`, `provisional_benign_candidate` = `89`, `approved_for_benign_training` = `0`.

---

## 4. URL Path Distribution Comparison (Final v1)

Generated by `src/analyze_url_distributions.py` -> `data/processed/url_path_distribution_summary.csv` and `docs/url_path_distribution.svg`.

| Dataset | URLs | Domains | Mean | Median | P25 | P75 | P90 | Max | Root URLs (%) | Non-Empty (%) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `phishing_v1_all` | 41,277 | 4,798 | 19.03 | 7.0 | 1.0 | 18.00 | 63.0 | 997 | 10,898 (26.40%) | 30,379 (73.60%) |
| `phishing_phishtank` | 40,678 | 4,696 | 19.18 | 7.0 | 1.0 | 18.00 | 64.0 | 997 | 10,512 (25.84%) | 30,166 (74.16%) |
| `phishing_openphish` | 600 | 141 | 9.26 | 1.0 | 1.0 | 14.00 | 32.0 | 80 | 387 (64.50%) | 213 (35.50%) |
| `benign_sitemap_original` | 550 | 11 | 36.96 | 25.0 | 18.0 | 50.75 | 85.0 | 140 | 4 (0.73%) | 546 (99.27%) |
| `benign_provisional_reviewed` | 89 | 3 | 41.44 | 42.0 | 16.0 | 53.00 | 84.6 | 118 | 2 (2.25%) | 87 (97.75%) |
| **`benign_v1_provisional_all`** | **6,929** | **262** | **42.99** | **36.0** | **19.0** | **58.00** | **83.2** | **563** | **247 (3.56%)** | **6,682 (96.44%)** |

**Modeling warning (dataset-source skew):** Adding 190 verified real homepages raised benign root URLs from `4` (`0.73%`) to **`247` (`3.56%`)**, but phishing still has `26.40%` root URLs (`64.50%` in OpenPhish) and a much shorter median path (`7` vs. `36` chars). Include a **path-length / root-URL ablation** during modeling to verify the classifier is not relying purely on collection-source path differences.

---

## 5. Grouping Strategies and Validated Group-Aware Splits

### Strict vs. Hosting-Aware Grouping (`src/add_grouping_keys.py`)
- **Strict registered-domain grouping (`strict_group`):**
  - Phishing: **`4,817`** groups (`4,798` registered domains + `19` unique IP hosts across `46` IP URLs).
  - Benign (`v1_benign_provisional.csv`): **`262`** groups (`0` IPs).
- **Hosting-aware grouping (`group_domain`):** Separates tenant hostnames on `web.app` (`1,846` URLs / `1,839` hosts), `firebaseapp.com` (`1,827` / `1,821`), `pages.dev` (`464` / `431`), and `vercel.app` (`400` / `343`).
  - Phishing: **`9,247`** groups (`+4,430` tenant groups vs. strict grouping).
  - Benign: **`262`** groups.
- **Trade-off:** Strict grouping is **more conservative** and prevents cross-tenant campaign/template leakage; hosting-aware grouping reduces giant-group distortion but risks campaign leakage if one attacker reuses templates across subdomains. **Both grouping keys are retained** (`strict_group` as primary benchmark, `group_domain` as sensitivity check).
- **Top shared/shortener phishing domains** (kept strictly grouped): `google.com` (`4,841`), `qrco.de` (`4,590`), `q-r.to` (`3,511`), `ead.me` (`3,290`), `bit.ly` (`1,534`), `adobe.com` (`1,112`), `r2.dev` (`906`), `campaign-archive.com` (`824`), `weebly.com` (`678`), `dropbox.com` (`629`).

### Reproducible Group-Aware Splits (`src/create_group_splits.py`)
Parameters: `GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)` per class. Report: `data/processed/group_split_leakage_report.csv`.

| Strategy | Total URLs | Train URLs (0 / 1) | Test URLs (0 / 1) | Train Groups (0 / 1) | Test Groups (0 / 1) | Overlap | Temporal? |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `strict_registered_domain` | **48,206** | 41,038 (5,506 / 35,532) | 7,168 (1,423 / 5,745) | 4,062 (209 / 3,853) | 1,017 (**53** / 964) | **0** | **No** |
| `hosting_aware` | **48,206** | 36,556 (5,506 / 31,050) | 11,650 (1,423 / 10,227) | 7,606 (209 / 7,397) | 1,903 (**53** / 1,850) | **0** | **No** |

*(Benign test coverage jumped from **3 domains / 150 URLs** to **53 independent registered domains / 1,423 URLs**.)*

---

## 6. Temporal Limitations & Remaining Concerns

1. **Temporal split not yet possible:** Only `2` distinct OpenPhish days and `1` distinct PhishTank snapshot exist (see [temporal_data_limitations.md](file:///Users/Sanjhanaa/Desktop/phishing-url-detector/docs/temporal_data_limitations.md)). `GroupShuffleSplit` is **not** temporally independent.
2. **Provisional benign labels:** The `6,929` benign URLs are filtered and largely homepage-verified, **not** manually audited page-by-page. Report metrics accordingly.
3. **Path-length confound:** Benign root URLs are `3.56%` vs. `26.40%` phishing (`64.50%` OpenPhish). Tested via feature ablation in [baseline_modeling.md](baseline_modeling.md).
4. **Remaining class imbalance (`5.96 : 1`):** Much healthier than `74.5 : 1`; handled with class weighting, PR-AUC, and fixed-FPR evaluation.
