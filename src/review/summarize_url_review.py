
from pathlib import Path

import pandas as pd


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

LOCAL_FILE = PROCESSED_DIR / "automated_local_review.csv"
PAGE_FILE = PROCESSED_DIR / "automated_page_review.csv"

OUTPUT_FILE = PROCESSED_DIR / "automated_url_review.csv"
SUMMARY_FILE = PROCESSED_DIR / "automated_review_summary.csv"

ANTI_BOT_TERMS = [
    "checking your browser",
    "just a moment",
    "verify you are human",
    "security check",
    "attention required",
]


def clean_text(value):
    if pd.isna(value):
        return ""
    return str(value).strip()


def classify_url(row):
    """Assign a conservative provisional review outcome."""

    reasons = []

    exact_match = bool(row["exact_phishing_match"])
    domain_match = bool(row["phishing_domain_match"])

    local_flags = clean_text(row["local_flags"])
    page_status = clean_text(row["page_inspection_status"])
    page_title = clean_text(row["page_title"]).lower()

    # 1. Exact known phishing URL match.
    if exact_match:
        return "suspicious", "Exact match in known phishing dataset"

    # 2. A known phishing domain is a warning, not proof
    # that this particular URL is malicious.
    if domain_match:
        reasons.append("Registered domain appears in phishing dataset")

    # 3. Page inspection must have succeeded.
    if page_status != "inspected":
        reasons.append(f"Page inspection status: {page_status or 'missing'}")
        return "uncertain", "; ".join(reasons)

    # 4. Detect anti-bot challenges.
    if any(term in page_title for term in ANTI_BOT_TERMS):
        reasons.append("Anti-bot or browser verification page")
        return "uncertain", "; ".join(reasons)

    # 5. Domain-level match requires further investigation.
    if domain_match:
        return "uncertain", "; ".join(reasons)

    # 6. URL heuristics are warning signals, not proof.
    if local_flags:
        reasons.append(f"URL heuristic flags: {local_flags}")
        return "uncertain", "; ".join(reasons)

    # 7. HTML was inspected and no current warning rules fired.
    # Password fields and ordinary forms are deliberately not
    # treated as standalone phishing indicators.
    reasons.append("HTML inspected; no configured warning rules triggered")

    return "candidate_benign", "; ".join(reasons)


def main():
    local = pd.read_csv(LOCAL_FILE)
    pages = pd.read_csv(PAGE_FILE)

    print("Local analysis records:", len(local))
    print("Page inspection records:", len(pages))

    if local["url"].duplicated().any():
        raise ValueError("Duplicate URLs found in local analysis file.")

    if pages["url"].duplicated().any():
        raise ValueError("Duplicate URLs found in page inspection file.")

    # Bring only the page-inspection columns into the local results.
    page_columns = [
        "url",
        "page_inspection_status",
        "http_status",
        "final_url",
        "redirect_count",
        "content_type",
        "page_title",
        "form_count",
        "password_field_count",
        "page_keyword_flags",
        "inspection_error",
    ]

    missing_columns = [
        column for column in page_columns
        if column not in pages.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing page inspection columns: {missing_columns}"
        )

    result = local.merge(
        pages[page_columns],
        on="url",
        how="left",
        validate="one_to_one"
    )

    if len(result) != len(local):
        raise ValueError("Unexpected row count after merging.")

    # Handle missing values without incompatible fillna operations.
    for column in [
        "exact_phishing_match",
        "phishing_domain_match",
    ]:
        result[column] = (
            result[column]
            .astype("string")
            .str.lower()
            .eq("true")
        )

    result["automated_review_status"] = ""
    result["automated_review_reason"] = ""

    decisions = result.apply(classify_url, axis=1)

    result["automated_review_status"] = [
        decision[0] for decision in decisions
    ]

    result["automated_review_reason"] = [
        decision[1] for decision in decisions
    ]

    result.to_csv(OUTPUT_FILE, index=False)

    summary = (
        result["automated_review_status"]
        .value_counts()
        .rename_axis("review_status")
        .reset_index(name="url_count")
    )

    summary.to_csv(SUMMARY_FILE, index=False)

    print("\nFinal automated review:")
    print(summary.to_string(index=False))

    print("\nReview reasons:")
    print(
        result.groupby(
            ["automated_review_status", "automated_review_reason"]
        ).size().to_string()
    )

    print("\nOutput files:")
    print(OUTPUT_FILE)
    print(SUMMARY_FILE)


if __name__ == "__main__":
    main()
