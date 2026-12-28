
from pathlib import Path

import pandas as pd


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

INPUT_FILE = PROCESSED_DIR / "consolidated_evidence_report.csv"

OUTPUT_DOMAIN = PROCESSED_DIR / "access_failure_summary.csv"
OUTPUT_URLS = PROCESSED_DIR / "access_failure_details.csv"


def recommend_action(row):
    status = row["page_page_inspection_status"]
    http_status = row["page_http_status"]

    if status == "inspected":
        return "already_inspected"

    if status == "not_html":
        return "retain_non_html_response"

    if status == "timeout":
        return "one_controlled_retry"

    if status == "http_error":
        if pd.isna(http_status):
            return "investigate_error"

        code = int(http_status)

        if code == 403:
            return "access_restricted_do_not_retry_aggressively"

        if code == 404:
            return "mark_url_unavailable"

        if code == 429:
            return "rate_limited_wait_before_retry"

        if 500 <= code <= 599:
            return "server_error_retry_later"

        return "review_http_error"

    return "investigate_inspection_status"


def main():
    df = pd.read_csv(INPUT_FILE)

    required_columns = [
        "registered_domain",
        "page_page_inspection_status",
        "page_http_status",
    ]

    missing = [c for c in required_columns if c not in df.columns]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    # Keep only rows with page-inspection evidence.
    df = df.dropna(
        subset=["page_page_inspection_status"]
    ).copy()

    df["recommended_action"] = df.apply(
        recommend_action,
        axis=1
    )

    # Domain-level summary.
    summary = (
        df.groupby("registered_domain", dropna=False)
        .agg(
            total_urls=("registered_domain", "size"),
            inspected_urls=(
                "page_page_inspection_status",
                lambda s: (s == "inspected").sum()
            ),
            http_error_urls=(
                "page_page_inspection_status",
                lambda s: (s == "http_error").sum()
            ),
            not_html_urls=(
                "page_page_inspection_status",
                lambda s: (s == "not_html").sum()
            ),
            timeout_urls=(
                "page_page_inspection_status",
                lambda s: (s == "timeout").sum()
            ),
        )
        .reset_index()
    )

    # Count HTTP response codes by domain.
    http_counts = (
        df[df["page_http_status"].notna()]
        .assign(
            http_code=lambda x: x["page_http_status"].astype(int).astype(str)
        )
        .pivot_table(
            index="registered_domain",
            columns="http_code",
            values="page_page_inspection_status",
            aggfunc="count",
            fill_value=0,
        )
        .reset_index()
    )

    http_counts.columns = [
        f"http_{c}" if c != "registered_domain" else c
        for c in http_counts.columns
    ]

    summary = summary.merge(
        http_counts,
        on="registered_domain",
        how="left"
    )

    count_columns = [
        c for c in summary.columns
        if c.startswith("http_")
    ]

    summary[count_columns] = summary[count_columns].fillna(0).astype(int)

    def domain_action(row):
        if row["timeout_urls"] > 0:
            return "retry_timeout_urls_only"

        if row["http_error_urls"] > 0:
            return "review_http_errors_individually"

        if row["not_html_urls"] > 0:
            return "retain_non_html_responses"

        return "no_access_followup_needed"

    summary["recommended_domain_action"] = summary.apply(
        domain_action,
        axis=1
    )

    summary = summary.sort_values(
        ["http_error_urls", "timeout_urls"],
        ascending=False
    )

    # URL-level detail.
    detail_columns = [
        "registered_domain",
        "page_normalized_url",
        "page_page_inspection_status",
        "page_http_status",
        "page_content_type",
        "page_final_url",
        "page_redirect_count",
        "page_inspection_error",
        "recommended_action",
    ]

    detail_columns = [
        c for c in detail_columns if c in df.columns
    ]

    details = df[detail_columns].copy()

    summary.to_csv(OUTPUT_DOMAIN, index=False)
    details.to_csv(OUTPUT_URLS, index=False)

    print("Access failure analysis completed.")

    print("\nTotal URLs analyzed:", len(df))

    print("\nInspection statuses:")
    print(
        df["page_page_inspection_status"]
        .value_counts(dropna=False)
        .to_string()
    )

    print("\nRecommended URL actions:")
    print(
        df["recommended_action"]
        .value_counts(dropna=False)
        .to_string()
    )

    print("\nDomain-level actions:")
    print(
        summary["recommended_domain_action"]
        .value_counts(dropna=False)
        .to_string()
    )

    print("\nSaved:")
    print(OUTPUT_DOMAIN)
    print(OUTPUT_URLS)


if __name__ == "__main__":
    main()
