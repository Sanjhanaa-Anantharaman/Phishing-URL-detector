
from pathlib import Path

import pandas as pd


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

INPUT_FILE = PROCESSED_DIR / "consolidated_evidence_report.csv"
DOMAIN_REVIEW_FILE = PROCESSED_DIR / "automated_domain_review.csv"
MANUAL_REVIEW_FILE = PROCESSED_DIR / "domain_triage.csv"

OUTPUT_FILE = PROCESSED_DIR / "domain_evidence_summary.csv"


def normalize_domain(series):
    return (
        series.astype("string")
        .str.strip()
        .str.lower()
        .str.rstrip(".")
    )


def find_domain_column(df):
    for column in [
        "registered_domain",
        "requested_domain",
        "domain",
    ]:
        if column in df.columns:
            return column

    raise ValueError("No recognizable domain column found.")


def numeric_column(df, column):
    if column not in df.columns:
        return pd.Series(0, index=df.index, dtype="int64")

    return pd.to_numeric(
        df[column],
        errors="coerce"
    ).fillna(0)


def count_positive(df, column):
    return int((numeric_column(df, column) > 0).sum())


def count_nonempty(df, column):
    if column not in df.columns:
        return 0

    return int(
        df[column]
        .astype("string")
        .fillna("")
        .str.strip()
        .ne("")
        .sum()
    )


def main():
    print("Loading consolidated URL evidence...")

    urls = pd.read_csv(INPUT_FILE)

    urls["registered_domain"] = normalize_domain(
        urls["registered_domain"]
    )

    urls = urls.dropna(
        subset=["registered_domain"]
    ).copy()

    # Create one row of evidence per registered domain.
    rows = []

    for domain, group in urls.groupby("registered_domain"):
        page_status = (
            group["page_page_inspection_status"].astype("string").str.strip()
            if "page_page_inspection_status" in group.columns
            else pd.Series(pd.NA, index=group.index, dtype="string")
        )

        retry_status = (
            group["retry_retry_status"].astype("string").str.strip()
            if "retry_retry_status" in group.columns
            else pd.Series(pd.NA, index=group.index, dtype="string")
        )

        effective_status = retry_status.combine_first(page_status)

        deep_status = (
            group["deep_deep_inspection_status"]
            if "deep_deep_inspection_status" in group.columns
            else pd.Series(dtype="string")
        )

        brand_status = (
            group["brand_brand_context_status"]
            if "brand_brand_context_status" in group.columns
            else pd.Series(dtype="string")
        )

        rows.append({
            "registered_domain": domain,
            "total_urls": len(group),

            "url_triage_uncertain": (
                group["url_triage_status"].eq("uncertain").sum()
                if "url_triage_status" in group.columns else 0
            ),
            "url_triage_pending": (
                group["url_triage_status"].eq("pending_url_review").sum()
                if "url_triage_status" in group.columns else 0
            ),
            "url_triage_quarantine": (
                group["url_triage_status"].eq("quarantine").sum()
                if "url_triage_status" in group.columns else 0
            ),

            "original_pages_inspected": (
                page_status.fillna("").eq("inspected").sum()
            ),
            "original_pages_not_inspected": (
                page_status.fillna("").ne("inspected").sum()
            ),

            "retry_attempts": retry_status.notna().sum(),
            "retry_inspected": retry_status.fillna("").eq("inspected").sum(),
            "retry_http_errors": retry_status.fillna("").eq("http_error").sum(),
            "effective_pages_inspected": (
                effective_status.fillna("").eq("inspected").sum()
            ),
            "effective_pages_not_inspected": (
                effective_status.fillna("").ne("inspected").sum()
            ),

            "deep_pages_inspected": deep_status.eq("inspected").sum(),
            "deep_snapshot_http_errors": (
                deep_status.eq("snapshot_http_error").sum()
            ),
            "deep_pages_without_snapshot": (
                deep_status.isna().sum()
                if len(deep_status) else len(group)
            ),

            "pages_with_password_fields": count_positive(
                group, "deep_password_field_count_deep"
            ),
            "pages_with_email_fields": count_positive(
                group, "deep_email_field_count"
            ),
            "pages_with_forms": count_positive(
                group, "deep_form_count_deep"
            ),
            "pages_with_post_forms": count_positive(
                group, "deep_post_form_count"
            ),
            "pages_with_external_form_actions": count_positive(
                group, "deep_external_form_action_count"
            ),
            "pages_with_suspicious_phrases": count_nonempty(
                group, "deep_suspicious_phrase_flags"
            ),

            "pages_with_brand_mentions": count_nonempty(
                group, "deep_brand_term_flags"
            ),
            "pages_with_brand_manual_review": (
                brand_status.eq("manual_review").sum()
                if len(brand_status) else 0
            ),
            "pages_with_brand_priority_review": (
                brand_status.eq("priority_manual_review").sum()
                if len(brand_status) else 0
            ),
        })

    evidence = pd.DataFrame(rows)

    print("Domains with URL evidence:", len(evidence))

    # Use the automated domain review as the master list.
    # This preserves domains that have no URL-level records.
    print("\nLoading all domain decisions...")

    domains = pd.read_csv(DOMAIN_REVIEW_FILE)
    domain_key = find_domain_column(domains)

    domains["registered_domain"] = normalize_domain(
        domains[domain_key]
    )

    domains = domains.drop(columns=[domain_key])

    if domains["registered_domain"].duplicated().any():
        raise ValueError(
            "Automated domain review contains duplicate domains."
        )

    # Attach the original manual domain decisions.
    manual = pd.read_csv(MANUAL_REVIEW_FILE)
    manual_key = find_domain_column(manual)

    manual["registered_domain"] = normalize_domain(
        manual[manual_key]
    )

    manual = manual.drop(columns=[manual_key])

    manual = manual.rename(columns={
        column: f"manual_{column}"
        for column in manual.columns
        if column != "registered_domain"
    })

    if manual["registered_domain"].duplicated().any():
        raise ValueError(
            "Manual domain review contains duplicate domains."
        )

    domains = domains.merge(
        manual,
        on="registered_domain",
        how="left",
        validate="one_to_one",
    )

    # Prefix evidence columns to avoid collisions with existing domain fields.
    evidence = evidence.rename(columns={
    column: f"url_evidence_{column}"
    for column in evidence.columns
    if column != "registered_domain"
})

    # Attach aggregated URL evidence.
    domains = domains.merge(
        evidence,
        on="registered_domain",
        how="left",
        validate="one_to_one",
    )

    # Fill only the newly added evidence counts.
    count_columns = [
        column for column in evidence.columns
        if column != "registered_domain"
    ]

    domains[count_columns] = (
        domains[count_columns]
        .fillna(0)
        .astype("int64")
)

    # Never approve domains automatically.
    # Preserve the approval fields from the review files.
    approval_columns = [
        column for column in domains.columns
        if "approved_for_benign_training" in column
    ]

    for column in approval_columns:
        domains[column] = (
            domains[column]
            .astype("string")
            .str.strip()
            .str.lower()
        )

    domains.to_csv(OUTPUT_FILE, index=False)

    print("\nDomain evidence summary created.")
    print("Total domains:", len(domains))
    print("Domains with URL evidence:", evidence["registered_domain"].nunique())
    print(
        "Domains without URL evidence:",
        domains["total_urls"].eq(0).sum()
    )

    print("\nAutomated domain statuses:")
    if "automated_domain_status" in domains.columns:
        print(
            domains["automated_domain_status"]
            .value_counts(dropna=False)
        )

    print("\nURL evidence totals:")
    for column in [
        "url_evidence_total_urls",
        "url_evidence_original_pages_inspected",
        "url_evidence_retry_attempts",
        "url_evidence_retry_inspected",
        "url_evidence_retry_http_errors",
        "url_evidence_effective_pages_inspected",
        "url_evidence_effective_pages_not_inspected",
        "url_evidence_deep_pages_inspected",
        "url_evidence_deep_snapshot_http_errors",
        "url_evidence_pages_with_password_fields",
        "url_evidence_pages_with_post_forms",
        "url_evidence_pages_with_suspicious_phrases",
        "url_evidence_pages_with_brand_mentions",
    ]:
        print(f"{column}: {domains[column].sum()}")

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
