
from pathlib import Path

import pandas as pd


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

DOMAIN_REVIEW_FILE = PROCESSED_DIR / "benign_domain_review.csv"
AUTOMATED_REVIEW_FILE = PROCESSED_DIR / "automated_url_review.csv"

OUTPUT_FILE = PROCESSED_DIR / "domain_triage.csv"


# Domains whose inspected content is unsuitable for our
# current benign dataset because of gambling-related content.
GAMBLING_DOMAINS = {
    "affgate.com": "Casino-related content",
    "dynamicguide.nl": "Slot-game and gambling content",
    "boldbloompulse.com": "Casino-related articles",
    "blogzapit.com": "Gaming and potentially gambling-related content",
    "blockroom.ca": "Casino-related article",
    "vipview.uk": "Slot-game content",
    "raise-365.com": "Earlier inspection showed gambling-related content",
}


def main():
    domains = pd.read_csv(DOMAIN_REVIEW_FILE)
    urls = pd.read_csv(AUTOMATED_REVIEW_FILE)

    counts = (
        urls.groupby("registered_domain")
        .agg(
            total_urls=("url", "count"),
            candidate_benign_urls=(
                "automated_review_status",
                lambda x: (x == "candidate_benign").sum()
            ),
            uncertain_urls=(
                "automated_review_status",
                lambda x: (x == "uncertain").sum()
            ),
        )
        .reset_index()
    )

    result = domains.merge(
        counts,
        left_on="requested_domain",
        right_on="registered_domain",
        how="left",
        validate="one_to_one"
    )

    result = result.drop(columns=["registered_domain"])

    for column in [
        "total_urls",
        "candidate_benign_urls",
        "uncertain_urls",
    ]:
        result[column] = result[column].fillna(0).astype(int)

    # Default decision.
    result["triage_status"] = "manual_review"
    result["triage_reason"] = (
        "Domain and individual URLs require further verification"
    )

    # Preserve the original manual rejection decisions.
    rejected = result["review_status"].eq("rejected")

    result.loc[rejected, "triage_status"] = "quarantine"
    result.loc[rejected, "triage_reason"] = (
        "Previously rejected during manual domain review: "
        + result.loc[rejected, "review_notes"].fillna("").astype(str)
    )

    # Apply additional content-based quarantine decisions.
    for domain, reason in GAMBLING_DOMAINS.items():
        mask = result["requested_domain"].eq(domain)

        result.loc[mask, "triage_status"] = "quarantine"
        result.loc[mask, "triage_reason"] = reason

    # No automatic training approval.
    result["approved_for_benign_training"] = False

    result = result.sort_values(
        ["triage_status", "candidate_benign_urls"],
        ascending=[True, False]
    )

    result.to_csv(OUTPUT_FILE, index=False)

    print("Domain triage completed.")
    print("Total domains:", len(result))

    print("\nTriage statuses:")
    print(result["triage_status"].value_counts().to_string())

    print("\nTraining approval:")
    print(
        result["approved_for_benign_training"]
        .value_counts()
        .to_string()
    )

    print("\nQuarantined domains:")
    print(
        result.loc[
            result["triage_status"] == "quarantine",
            ["requested_domain", "triage_reason"]
        ].to_string(index=False)
    )

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
