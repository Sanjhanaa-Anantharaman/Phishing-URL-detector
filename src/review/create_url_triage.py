
from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

URL_FILE = PROCESSED_DIR / "automated_url_review.csv"
DOMAIN_FILE = PROCESSED_DIR / "automated_domain_review.csv"
OUTPUT_FILE = PROCESSED_DIR / "url_triage.csv"


def determine_url_status(row):
    domain_status = row["automated_domain_status"]
    url_status = row["automated_review_status"]

    # Domain-level quarantine takes priority.
    if domain_status == "quarantine":
        return "quarantine"

    # Uncertain domains cannot contribute approved benign URLs.
    if domain_status == "uncertain":
        return "uncertain"

    # Preserve suspicious URL findings if present.
    if url_status == "suspicious":
        return "suspicious"

    if url_status == "uncertain":
        return "uncertain"

    # Candidate URLs still need individual review.
    if domain_status == "provisional_candidate":
        return "pending_url_review"

    return "uncertain"



def main():
    print("Loading review files...")

    urls = pd.read_csv(URL_FILE)
    domains = pd.read_csv(DOMAIN_FILE)

    print("URLs loaded:", len(urls))
    print("Domains loaded:", len(domains))

    required_url_columns = {
        "url",
        "registered_domain",
        "automated_review_status",
    }

    required_domain_columns = {
        "requested_domain",
        "automated_domain_status",
        "automated_domain_reason",
    }

    missing_url = required_url_columns - set(urls.columns)
    missing_domain = required_domain_columns - set(domains.columns)

    if missing_url:
        raise ValueError(f"Missing URL columns: {missing_url}")

    if missing_domain:
        raise ValueError(f"Missing domain columns: {missing_domain}")

    # Normalize join keys.
    urls["registered_domain"] = (
        urls["registered_domain"]
        .astype("string")
        .str.strip()
        .str.lower()
    )

    domains["requested_domain"] = (
        domains["requested_domain"]
        .astype("string")
        .str.strip()
        .str.lower()
    )

    if domains["requested_domain"].duplicated().any():
        raise ValueError("Duplicate domains found.")

    # Prepare domain lookup.
    domain_lookup = domains[
        [
            "requested_domain",
            "automated_domain_status",
            "automated_domain_reason",
        ]
    ].rename(
        columns={"requested_domain": "registered_domain"}
    )

    # Merge domain decisions into URL records.
    result = urls.merge(
        domain_lookup,
        on="registered_domain",
        how="left",
        validate="many_to_one",
    )

    unmatched = result["automated_domain_status"].isna()

    print("\nDomain matching:")
    print("Matched URLs:", (~unmatched).sum())
    print("Unmatched URLs:", unmatched.sum())

    # Assign URL-level status.
    result["url_triage_status"] = "uncertain"

    matched = ~unmatched

    result.loc[matched, "url_triage_status"] = (
        result.loc[matched]
        .apply(determine_url_status, axis=1)
    )

    result["url_triage_reason"] = (
        result["automated_domain_reason"]
        .fillna("No matching domain review record")
        .astype("string")
    )

    # No URLs are approved automatically.
    result["approved_for_benign_training"] = False

    result.to_csv(OUTPUT_FILE, index=False)

    print("\nURL triage completed.")
    print("Total URLs:", len(result))

    print("\nURL triage statuses:")
    print(result["url_triage_status"].value_counts())

    print("\nTraining approval:")
    print(result["approved_for_benign_training"].value_counts())

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
