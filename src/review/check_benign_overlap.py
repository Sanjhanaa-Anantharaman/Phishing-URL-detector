
from pathlib import Path

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"
INTERIM_DIR = ROOT_DIR / "data" / "interim"


def main():
    phishing = pd.read_csv(
        ROOT_DIR / "data" / "processed" / "normalized_phishing.csv"
    )

    benign = pd.read_csv(
        INTERIM_DIR / "sitemap_candidates.csv"
    )

    # Exact URL overlap.
    phishing_urls = set(
        phishing["normalized_url"].dropna()
    )

    benign_urls = set(
        benign["url"].dropna()
    )

    exact_overlap = phishing_urls & benign_urls

    print("Exact URL overlap:", len(exact_overlap))

    # Registered-domain overlap.
    phishing_domains = set(
        phishing["registered_domain"].dropna().str.lower()
    )

    benign_domains = set(
        benign["requested_domain"].dropna().str.lower()
    )

    domain_overlap = phishing_domains & benign_domains

    print("Registered-domain overlap:", len(domain_overlap))
    print("\nOverlapping domains:")
    for domain in sorted(domain_overlap):
        print(domain)

    # Save overlapping candidate URLs for inspection.
    overlapping_candidates = benign[
        benign["requested_domain"].str.lower().isin(domain_overlap)
        | benign["url"].isin(exact_overlap)
    ].copy()

    overlapping_candidates.to_csv(
        PROCESSED_DIR / "benign_overlap_review.csv",
        index=False,
    )

    print(
        "\nCandidates requiring review:",
        len(overlapping_candidates),
    )

    print(
        "Saved:",
        PROCESSED_DIR / "benign_overlap_review.csv",
    )


if __name__ == "__main__":
    main()
