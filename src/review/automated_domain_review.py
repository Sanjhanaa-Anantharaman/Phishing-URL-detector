
from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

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

    "bulletinbeacon.co.uk":
        "24/30 sampled page titles are Indonesian/English online slot and casino spam",

    "jackoralounge.co.uk":
        "6/7 sampled page titles are casino slot and forex spam despite hospitality domain name",

    "echomodernplus.co.uk":
        "Only 1 URL available and its title promotes casino gambling content",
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

    "cappingthegame.com":
        "All 30 fetched pages returned anti-bot interstitial ('Checking your browser'); real content not inspected",

    "sionah.com":
        "Titles consist of generic visa-sponsorship job bait across countries; provenance requires verification",

    "sismonibambi.com":
        "Persian baby-goods shop; 474 OTP inputs are same-domain SMS-login modal fields (0 external actions), but 3 account pages lack deep snapshots and ownership is unverified",

    "duc-hub.de":
        "German motorcycle forum; 30 password inputs post to same-domain /login/ (0 external actions); ownership not independently verified",

    "sumena.ee":
        "Estonian grocery store; 30 password inputs post to same-domain /wp-login.php (0 external actions); ownership not independently verified",

    "rmmagazine.com":
        "Risk Management publication; 1 password form posts to parent org www1.rims.org; ownership verification still pending",
}


def load_retry_status_map():
    retry_file = PROCESSED_DIR / "retry_timeout_results.csv"

    if not retry_file.exists():
        print("Retry results file not found; using original inspection statuses only.")
        return pd.Series(dtype="string")

    retries = pd.read_csv(retry_file)

    required_cols = {"page_normalized_url", "retry_status"}
    missing = required_cols - set(retries.columns)
    if missing:
        raise ValueError(
            f"retry_timeout_results.csv is missing required columns: {sorted(missing)}"
        )

    retries = retries[["page_normalized_url", "retry_status"]].copy()
    retries["page_normalized_url"] = (
        retries["page_normalized_url"].astype("string").str.strip()
    )
    retries["retry_status"] = (
        retries["retry_status"].astype("string").str.strip()
    )
    retries = retries.dropna(subset=["page_normalized_url"])
    retries = retries.drop_duplicates(
        subset=["page_normalized_url"],
        keep="last",
    )

    return retries.set_index("page_normalized_url")["retry_status"]


def main():
    domains = domains_review.copy()
    urls = pd.read_csv(URL_FILE)
    retry_status_map = load_retry_status_map()

    urls["registered_domain_key"] = (
        urls["registered_domain"]
        .astype("string")
        .str.strip()
        .str.lower()
        .str.rstrip(".")
    )
    urls["normalized_url_key"] = (
        urls["normalized_url"].astype("string").str.strip()
    )

    results = []

    for _, domain_row in domains.iterrows():
        domain = str(domain_row["requested_domain"]).strip().lower().rstrip(".")

        domain_urls = urls[
            urls["registered_domain_key"].eq(domain)
        ].copy()

        total_urls = len(domain_urls)

        # Start with original inspection results.
        domain_urls["effective_inspection_status"] = (
            domain_urls["page_inspection_status"]
            .astype("string")
            .str.strip()
        )

        # Apply retry results where available, matched on normalized_url.
        if not retry_status_map.empty and total_urls > 0:
            domain_urls["retry_status"] = (
                domain_urls["normalized_url_key"].map(retry_status_map)
            )
            domain_urls["effective_inspection_status"] = (
                domain_urls["retry_status"]
                .combine_first(domain_urls["effective_inspection_status"])
            )
        else:
            domain_urls["retry_status"] = pd.Series(
                pd.NA, index=domain_urls.index, dtype="string"
            )

        retry_inspected = int(
            domain_urls["retry_status"].fillna("").eq("inspected").sum()
        )
        retry_http_errors = int(
            domain_urls["retry_status"].fillna("").eq("http_error").sum()
        )
        inaccessible = int(
            domain_urls["effective_inspection_status"]
            .fillna("")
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
            reason = MANUAL_UNCERTAIN.get(
                domain,
                "Manual review required; automated checks cannot override "
                "the existing manual decision",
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
            "retry_inspected_urls": retry_inspected,
            "retry_http_error_urls": retry_http_errors,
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

    print("\nRetry-affected domains:")
    print(
        result.loc[
            result["requested_domain"].isin(["eventsadda.com", "puskomedia.net.id"]),
            [
                "requested_domain",
                "total_urls",
                "inspected_urls",
                "inaccessible_urls",
                "retry_inspected_urls",
                "retry_http_error_urls",
                "automated_domain_status",
                "approved_for_benign_training",
            ],
        ].to_string(index=False)
    )

    print("\nReviewed candidates:")
    print(
        result.loc[
            result["requested_domain"].isin(REVIEWED_CANDIDATES),
            [
                "requested_domain",
                "total_urls",
                "inspected_urls",
                "inaccessible_urls",
                "automated_domain_status",
                "automated_domain_reason",
            ]
        ].to_string(index=False)
    )

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
