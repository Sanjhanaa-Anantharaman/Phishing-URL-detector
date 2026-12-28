
from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

DOMAIN_FILE = PROCESSED_DIR / "domain_triage.csv"
URL_FILE = PROCESSED_DIR / "automated_url_review.csv"
OUTPUT_FILE = PROCESSED_DIR / "automated_domain_review.csv"

domains_review = pd.read_csv(DOMAIN_FILE)

# Preserve previous manual decisions.
PREVIOUS_QUARANTINE = set(
    domains_review.loc[
        domains_review["triage_status"] == "quarantine",
        "requested_domain"
    ].dropna()
)

PREVIOUS_MANUAL_REVIEW = set(
    domains_review.loc[
        domains_review["triage_status"] == "manual_review",
        "requested_domain"
    ].dropna()
)

# Preserve domains whose manual content review is complete.
REVIEWED_CANDIDATES = set(
    domains_review.loc[
        domains_review["triage_status"] == "reviewed_candidate",
        "requested_domain"
    ].dropna()
)

CONTENT_QUARANTINE = {
    "theemperorinfotech.com":
        "Page titles show unrelated Japanese marketplace product listings",

    "dynamicsteps.fr":
        "Multiple unrelated slot-game articles mixed with unrelated website content",
}

MANUAL_UNCERTAIN = {
    "snaptik.net":
        "TikTok downloader; unsuitable as an unverified general benign reference",

    "teleserial.club":
        "Online book-reading catalogue; content provenance requires verification",

    "rutomik.com":
        "Online book-reading pages; content provenance requires verification",

    "bondsolutions.net":
        "Repeated SEO-style financial and bonding articles require verification",

    "iec.exchange":
        "Website purpose and page consistency require verification",

    "orvium.io":
        "Only one URL inspected; insufficient evidence",
}


def main():
    domains = domains_review.copy()
    urls = pd.read_csv(URL_FILE)

    results = []

    for _, domain_row in domains.iterrows():
        domain = domain_row["requested_domain"]

        domain_urls = urls[
            urls["registered_domain"].astype("string").eq(domain)
        ].copy()

        total_urls = len(domain_urls)

        # Start with original inspection results.
    domain_urls["effective_inspection_status"] = (
        domain_urls["page_inspection_status"]
        .astype("string")
    )

    # Apply retry results where available.
    retry_file = PROCESSED_DIR / "retry_timeout_results.csv"

    if retry_file.exists():
        retries = pd.read_csv(retry_file)

        retry_statuses = retries[
            ["page_normalized_url", "retry_status"]
        ].drop_duplicates(
            subset=["page_normalized_url"],
            keep="last"
        )

        retry_status_map = retry_statuses.set_index(
            "page_normalized_url"
        )["retry_status"]

        domain_urls["retry_status"] = (
            domain_urls["normalized_url"]
            .map(retry_status_map)
        )

        domain_urls["effective_inspection_status"] = (
            domain_urls["retry_status"]
            .combine_first(domain_urls["effective_inspection_status"])
        )

        inaccessible = (
            domain_urls["effective_inspection_status"]
            .ne("inspected")
            .sum()
        )

        if domain in PREVIOUS_QUARANTINE:
            status = "quarantine"
            reason = "Preserved from previous manual quarantine decision"

        elif domain in CONTENT_QUARANTINE:
            status = "quarantine"
            reason = CONTENT_QUARANTINE[domain]

        elif domain in PREVIOUS_MANUAL_REVIEW:
            status = "uncertain"
            reason = (
                "Manual review required; automated checks cannot override "
                "the existing manual decision"
            )

        elif domain in REVIEWED_CANDIDATES:
            status = "provisional_candidate"
            reason = (
                "Manual content review completed; sampled pages showed no "
                "configured warning indicators; legitimacy not independently verified"
            )

        elif domain in MANUAL_UNCERTAIN:
            status = "uncertain"
            reason = MANUAL_UNCERTAIN[domain]

        elif inaccessible > 0:
            status = "uncertain"
            reason = (
                f"{inaccessible} URLs could not be successfully inspected"
            )

        elif total_urls == 0:
            status = "uncertain"
            reason = "No URL records available"

        else:
            status = "provisional_candidate"
            reason = (
                "Page inspection completed without configured warning rules; "
                "website legitimacy not independently verified"
            )

        results.append({
            "requested_domain": domain,
            "rank": domain_row.get("rank"),
            "total_urls": total_urls,
            "inspected_urls": total_urls - inaccessible,
            "inaccessible_urls": inaccessible,
            "automated_domain_status": status,
            "automated_domain_reason": reason,
            "approved_for_benign_training": False,
        })

    result = pd.DataFrame(results)

    result = result.sort_values(
        ["automated_domain_status", "rank"]
    )

    result.to_csv(OUTPUT_FILE, index=False)

    print("Automated domain review completed.")
    print("Total domains:", len(result))

    print("\nDomain statuses:")
    print(result["automated_domain_status"].value_counts().to_string())

    print("\nTraining approval:")
    print(
        result["approved_for_benign_training"]
        .value_counts()
        .to_string()
    )

    print("\nReviewed candidates:")
    print(
        result.loc[
            result["requested_domain"].isin(REVIEWED_CANDIDATES),
            [
                "requested_domain",
                "automated_domain_status",
                "automated_domain_reason",
            ]
        ].to_string(index=False)
    )

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
