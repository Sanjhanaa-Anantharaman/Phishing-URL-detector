"""Assemble the consolidated Day 2 dataset (v1) with strict deduplication and overlap checks.

Phishing side:
  - data/processed/phishing_snapshot_history.csv
    (PhishTank 2026-12-23 + OpenPhish 2026-12-23 & 2026-12-24, normalized & deduplicated)

Benign side (PROVISIONAL, NOT guaranteed safe):
  - data/interim/sitemap_candidates.csv (11 original domains)
  - Non-quarantined URLs from data/processed/benign_candidate_categories.csv,
    excluding: quarantined, pending_review (HTTP 500), cappingthegame.com
    (anti-bot interstitials), and sionah.com (visa-job bait).
  - data/interim/sitemap_candidates_v1_extra.csv (expanded domains with homepages + sitemaps)

Outputs:
  - data/processed/v1_phishing.csv
  - data/processed/v1_benign_provisional.csv
  - data/processed/v1_conflicting_urls.csv
  - data/processed/v1_dataset_summary.csv
"""

from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd

from prepare_dataset import (
    normalize_url,
    extract_host,
    extract_registered_domain,
    is_ip_address,
)

ROOT_DIR = Path(__file__).resolve().parents[1]
INTERIM_DIR = ROOT_DIR / "data" / "interim"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

EXCLUDED_UNCERTAIN_DOMAINS = {
    "cappingthegame.com",  # 30/30 returned "Checking your browser" anti-bot interstitial
    "sionah.com",          # Generic visa-sponsorship job-bait titles
}


def build_phishing() -> pd.DataFrame:
    hist = pd.read_csv(PROCESSED_DIR / "phishing_snapshot_history.csv", low_memory=False)
    hist["normalized_url"] = hist["normalized_url"].astype("string").str.strip()

    # Collapse URLs appearing in multiple phishing sources (e.g. PhishTank & OpenPhish).
    phishing = (
        hist.groupby("normalized_url", as_index=False)
        .agg(
            sources=("source", lambda s: ",".join(sorted(set(s.dropna().astype(str))))),
            first_observed_date=("first_observed_date", "min"),
            last_observed_date=("last_observed_date", "max"),
            observation_days=("observation_days", "max"),
            source_timestamp=("source_timestamp", "first"),
            timestamp_type=("timestamp_type", lambda s: ",".join(sorted(set(s.dropna().astype(str))))),
        )
    )
    phishing["url"] = phishing["normalized_url"]
    phishing["host"] = phishing["normalized_url"].apply(extract_host)
    phishing["registered_domain"] = phishing["normalized_url"].apply(extract_registered_domain)
    phishing["is_ip_host"] = phishing["host"].apply(is_ip_address)
    phishing["path_length"] = phishing["normalized_url"].apply(lambda u: len(urlsplit(str(u)).path or "/"))
    phishing["label"] = 1
    phishing["verification_status"] = "phishing_feed"
    phishing["review_tier"] = "phishing_feed"
    phishing["url_origin"] = "phishing_snapshot"
    return phishing


def build_benign_provisional(phishing_domains: set[str]) -> tuple[pd.DataFrame, int]:
    frames = []

    # 1. Original sitemap_candidates.csv (11 domains, 550 URLs)
    orig = pd.read_csv(INTERIM_DIR / "sitemap_candidates.csv", low_memory=False)
    frames.append(pd.DataFrame({
        "url": orig["url"],
        "requested_domain": orig["requested_domain"],
        "url_origin": "sitemap_original",
        "collection_date": orig["download_date"],
        "review_tier": "provisional_original",
    }))

    # 2. Expanded reviewed dataset (excluding quarantined, pending HTTP 500, and flagged uncertain sites)
    cats = pd.read_csv(PROCESSED_DIR / "review" / "benign_candidate_categories.csv", low_memory=False)
    exp_meta = pd.read_csv(INTERIM_DIR / "sitemap_candidates_expanded.csv", usecols=["url", "collection_date"], low_memory=False).drop_duplicates(subset=["url"])
    cats = cats.merge(exp_meta, on="url", how="left")
    keep_mask = (
        cats["benign_category"].isin(["provisional_benign_candidate", "uncertain"])
        & ~cats["registered_domain"].astype("string").str.lower().isin(EXCLUDED_UNCERTAIN_DOMAINS)
    )
    kept = cats[keep_mask].copy()
    kept["review_tier"] = kept["benign_category"].map({
        "provisional_benign_candidate": "provisional_reviewed",
        "uncertain": "uncertain_non_quarantined",
    })
    frames.append(pd.DataFrame({
        "url": kept["url"],
        "requested_domain": kept["registered_domain"],
        "url_origin": "sitemap_expanded_reviewed",
        "collection_date": kept["collection_date"],
        "review_tier": kept["review_tier"],
    }))

    # 3. Newly collected v1 extra domains (homepages + sitemaps)
    extra_path = INTERIM_DIR / "sitemap_candidates_v1_extra.csv"
    if extra_path.exists():
        extra = pd.read_csv(extra_path, low_memory=False)
        if not extra.empty:
            frames.append(pd.DataFrame({
                "url": extra["url"],
                "requested_domain": extra["requested_domain"],
                "url_origin": extra["source"],
                "collection_date": extra["collection_date"],
                "review_tier": "provisional_expanded_v1",
            }))

    benign = pd.concat(frames, ignore_index=True)
    benign["normalized_url"] = benign["url"].apply(normalize_url)
    benign = benign.dropna(subset=["normalized_url"]).copy()
    benign = benign.drop_duplicates(subset=["normalized_url"], keep="first").copy()

    benign["host"] = benign["normalized_url"].apply(extract_host)
    benign["registered_domain"] = benign["normalized_url"].apply(extract_registered_domain)
    benign["is_ip_host"] = benign["host"].apply(is_ip_address)
    benign["path_length"] = benign["normalized_url"].apply(lambda u: len(urlsplit(str(u)).path or "/"))
    benign["label"] = 0
    benign["sources"] = benign["url_origin"]
    benign["verification_status"] = "provisional_benign_v1"

    # Drop any benign URL whose registered domain overlaps with phishing
    dom_overlap_mask = (
        benign["registered_domain"].astype("string").str.lower().isin(phishing_domains)
    )
    dropped_domain_overlap = int(dom_overlap_mask.sum())
    benign = benign[~dom_overlap_mask].copy()

    return benign, dropped_domain_overlap


def main():
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    phishing = build_phishing()
    phishing_domains = set(
        phishing["registered_domain"].dropna().astype(str).str.lower()
    )

    benign, dropped_dom_overlap = build_benign_provisional(phishing_domains)

    # Cross-class exact normalized URL conflict check
    phish_urls = set(phishing["normalized_url"].dropna())
    benign_urls = set(benign["normalized_url"].dropna())
    conflict_urls = sorted(phish_urls & benign_urls)

    conflicts = pd.concat(
        [
            phishing[phishing["normalized_url"].isin(conflict_urls)][["normalized_url", "label", "sources"]],
            benign[benign["normalized_url"].isin(conflict_urls)][["normalized_url", "label", "sources"]],
        ],
        ignore_index=True,
    )
    conflicts.to_csv(PROCESSED_DIR / "v1_conflicting_urls.csv", index=False)

    if conflict_urls:
        phishing = phishing[~phishing["normalized_url"].isin(conflict_urls)].copy()
        benign = benign[~benign["normalized_url"].isin(conflict_urls)].copy()

    phishing.to_csv(PROCESSED_DIR / "v1_phishing.csv", index=False)
    benign.to_csv(PROCESSED_DIR / "v1_benign_provisional.csv", index=False)

    # Verify zero remaining domain overlap
    benign_domains = set(benign["registered_domain"].dropna().astype(str).str.lower())
    remaining_overlap = len(phishing_domains & benign_domains)

    summary = pd.DataFrame([
        {
            "metric": "phishing_unique_urls",
            "value": len(phishing),
        },
        {
            "metric": "phishing_unique_registered_domains",
            "value": int(phishing["registered_domain"].nunique()),
        },
        {
            "metric": "phishing_ip_urls",
            "value": int(phishing["is_ip_host"].sum()),
        },
        {
            "metric": "benign_unique_urls_provisional",
            "value": len(benign),
        },
        {
            "metric": "benign_unique_registered_domains_provisional",
            "value": int(benign["registered_domain"].nunique()),
        },
        {
            "metric": "benign_dropped_domain_overlap_with_phishing",
            "value": dropped_dom_overlap,
        },
        {
            "metric": "cross_class_exact_url_conflicts",
            "value": len(conflict_urls),
        },
        {
            "metric": "remaining_domain_overlap",
            "value": remaining_overlap,
        },
        {
            "metric": "benign_root_urls_count",
            "value": int((benign["path_length"] <= 1).sum()),
        },
        {
            "metric": "benign_root_urls_pct",
            "value": round(100.0 * (benign["path_length"] <= 1).mean(), 2),
        },
        {
            "metric": "phishing_root_urls_count",
            "value": int((phishing["path_length"] <= 1).sum()),
        },
        {
            "metric": "phishing_root_urls_pct",
            "value": round(100.0 * (phishing["path_length"] <= 1).mean(), 2),
        },
        {
            "metric": "phishing_to_benign_url_ratio",
            "value": round(len(phishing) / max(len(benign), 1), 2),
        },
    ])
    summary.to_csv(PROCESSED_DIR / "v1_dataset_summary.csv", index=False)

    print("V1 DAY 2 DATASET SUMMARY")
    print(summary.to_string(index=False))
    print("\nBenign by review_tier:")
    print(benign["review_tier"].value_counts().to_string())
    print("\nBenign by url_origin:")
    print(benign["url_origin"].value_counts().to_string())
    print("\nPhishing by sources:")
    print(phishing["sources"].value_counts().to_string())


if __name__ == "__main__":
    main()
