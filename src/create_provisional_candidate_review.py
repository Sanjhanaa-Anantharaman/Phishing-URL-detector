
from pathlib import Path

import pandas as pd


ROOT_DIR = Path(__file__).resolve().parent.parent
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

DOMAIN_FILE = PROCESSED_DIR / "domain_evidence_summary.csv"
URL_FILE = PROCESSED_DIR / "consolidated_evidence_report.csv"

DOMAIN_OUTPUT = PROCESSED_DIR / "provisional_candidate_review.csv"
URL_OUTPUT = PROCESSED_DIR / "provisional_candidate_urls.csv"


def main():
    domains = pd.read_csv(DOMAIN_FILE)
    urls = pd.read_csv(URL_FILE)

    # Select only the existing provisional candidates.
    candidates = domains[
        domains["automated_domain_status"] == "provisional_candidate"
    ].copy()

    candidate_domains = set(candidates["registered_domain"].dropna())

    candidate_urls = urls[
        urls["registered_domain"].isin(candidate_domains)
    ].copy()

    # Keep useful domain-level review and evidence columns.
    domain_columns = [
        "registered_domain",
        "automated_domain_status",
        "automated_domain_reason",
        "manual_domain_review_status",
        "manual_domain_review_notes",
        "manual_domain_triage_status",
        "manual_domain_triage_reason",
        "url_evidence_total_urls",
        "url_evidence_deep_pages_inspected",
        "url_evidence_deep_snapshot_http_errors",
        "url_evidence_pages_with_password_fields",
        "url_evidence_pages_with_post_forms",
        "url_evidence_pages_with_external_form_actions",
        "url_evidence_pages_with_suspicious_phrases",
        "url_evidence_pages_with_brand_mentions",
        "manual_domain_approved_for_benign_training",
        "automated_domain_approved_for_benign_training",
    ]

    domain_columns = [
        column for column in domain_columns
        if column in candidates.columns
    ]

    candidates[domain_columns].sort_values(
        by="registered_domain"
    ).to_csv(DOMAIN_OUTPUT, index=False)

    # Keep useful URL-level evidence for those candidate domains.
    url_columns = [
        "registered_domain",
        "url",
        "url_triage_status",
        "url_triage_reason",
        "automated_review_status",
        "automated_review_reason",
        "page_page_inspection_status",
        "page_http_status",
        "page_page_title",
        "deep_deep_inspection_status",
        "deep_page_title_deep",
        "deep_snapshot_truncated",
        "deep_password_field_count_deep",
        "deep_email_field_count",
        "deep_form_count_deep",
        "deep_post_form_count",
        "deep_external_form_action_count",
        "deep_external_script_count",
        "deep_external_link_count",
        "deep_suspicious_phrase_flags",
        "deep_brand_term_flags",
        "brand_brand_context_status",
        "approved_for_benign_training",
    ]

    url_columns = [
        column for column in url_columns
        if column in candidate_urls.columns
    ]

    candidate_urls[url_columns].sort_values(
        by=["registered_domain", "url"]
    ).to_csv(URL_OUTPUT, index=False)

    print("\nProvisional candidate review created.")
    print("Candidate domains:", len(candidates))
    print("URLs belonging to candidate domains:", len(candidate_urls))

    print("\nCandidate domains with URL evidence:")
    print(
        (candidates["url_evidence_total_urls"] > 0).sum()
    )

    print("\nCandidate domains without URL evidence:")
    print(
        (candidates["url_evidence_total_urls"] == 0).sum()
    )

    print("\nTraining approval:")
    for column in [
        "manual_domain_approved_for_benign_training",
        "automated_domain_approved_for_benign_training",
    ]:
        if column in candidates.columns:
            print(f"\n{column}:")
            print(candidates[column].value_counts(dropna=False))

    print("\nSaved:")
    print(DOMAIN_OUTPUT)
    print(URL_OUTPUT)


if __name__ == "__main__":
    main()
