
import json
from pathlib import Path

import pandas as pd


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

DOMAIN_FILE = PROCESSED_DIR / "domain_evidence_summary.csv"
CONSOLIDATED_FILE = PROCESSED_DIR / "consolidated_evidence_report.csv"
ACCESS_FILE = PROCESSED_DIR / "access_failure_details.csv"

OUTPUT_FILE = PROCESSED_DIR / "domain_investigation_priority.csv"


def safe_number(row, column):
    value = pd.to_numeric(row.get(column, 0), errors="coerce")
    return 0 if pd.isna(value) else int(value)


def parse_json_list(value):
    """Convert a JSON column value into a list of dictionaries."""
    if isinstance(value, list):
        return value

    if not isinstance(value, str) or not value.strip():
        return []

    try:
        parsed = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return []

    return parsed if isinstance(parsed, list) else []


def is_true(value):
    return str(value).strip().lower() in {"true", "1", "yes"}


def inspect_form_evidence(row):
    """
    Inspect form and input details from one saved HTML page.

    Generic POST forms and ordinary login forms are not automatically
    treated as suspicious.
    """
    forms = parse_json_list(row.get("deep_form_details", ""))
    inputs = parse_json_list(row.get("deep_input_field_details", ""))

    form_by_index = {
        form.get("form_index"): form
        for form in forms
        if form.get("form_index") is not None
    }

    password_inputs = []
    otp_inputs = []

    for field in inputs:
        field_type = str(field.get("type", "")).lower()
        name = str(field.get("name", "")).lower()
        field_id = str(field.get("id", "")).lower()
        autocomplete = str(field.get("autocomplete", "")).lower()

        combined = f"{name} {field_id} {autocomplete}"

        if field_type == "password":
            password_inputs.append(field)

        if (
        autocomplete == "one-time-code"
        or "otp" in name.split("_")
        or "otp" in field_id.split("-")
        ):
            otp_inputs.append(field)

    external_credential_forms = set()
    external_otp_forms = set()
    unassociated_password_fields = 0

    for field in password_inputs:
        form_index = field.get("form_index")
        form = form_by_index.get(form_index)

        if form is None:
            unassociated_password_fields += 1
            continue

        if is_true(form.get("is_external", False)):
            external_credential_forms.add(form_index)

    for field in otp_inputs:
        form_index = field.get("form_index")
        form = form_by_index.get(form_index)

        if form and is_true(form.get("is_external", False)):
            external_otp_forms.add(form_index)

    return {
        "password_fields": len(password_inputs),
        "otp_fields": len(otp_inputs),
        "external_credential_forms": len(external_credential_forms),
        "external_otp_forms": len(external_otp_forms),
        "unassociated_password_fields": unassociated_password_fields,
        "external_forms": sum(
            1 for form in forms
            if is_true(form.get("is_external", False))
        ),
        "post_forms": sum(
            1 for form in forms
            if str(form.get("method", "get")).lower() == "post"
        ),
    }


def aggregate_form_evidence():
    df = pd.read_csv(CONSOLIDATED_FILE)

    required = [
        "registered_domain",
        "deep_form_details",
        "deep_input_field_details",
    ]

    for column in required:
        if column not in df.columns:
            raise ValueError(
                f"Missing column in consolidated report: {column}. "
                "Regenerate the consolidated evidence report first."
            )

    records = []

    for _, row in df.iterrows():
        if pd.isna(row["registered_domain"]):
            continue

        evidence = inspect_form_evidence(row)
        evidence["registered_domain"] = row["registered_domain"]
        records.append(evidence)

    if not records:
        return pd.DataFrame(columns=["registered_domain"])

    evidence_df = pd.DataFrame(records)

    count_columns = [
        "password_fields",
        "otp_fields",
        "external_credential_forms",
        "external_otp_forms",
        "unassociated_password_fields",
        "external_forms",
        "post_forms",
    ]

    return (
        evidence_df.groupby("registered_domain")[count_columns]
        .sum()
        .reset_index()
    )


def aggregate_retry_results():
    df = pd.read_csv(CONSOLIDATED_FILE)

    retried = df[df["retry_retry_status"].notna()].copy()

    if retried.empty:
        return pd.DataFrame(columns=[
            "registered_domain",
            "retry_attempts",
            "retry_successful_inspections",
            "retry_http_errors",
            "retry_timeouts",
        ])

    return (
        retried.groupby("registered_domain")
        .agg(
            retry_attempts=("retry_retry_status", "size"),
            retry_successful_inspections=(
                "retry_retry_status",
                lambda s: (s == "inspected").sum()
            ),
            retry_http_errors=(
                "retry_retry_status",
                lambda s: (s == "http_error").sum()
            ),
            retry_timeouts=(
                "retry_retry_status",
                lambda s: (s == "timeout").sum()
            ),
        )
        .reset_index()
    )


def aggregate_access_results():
    access = pd.read_csv(ACCESS_FILE)

    required = ["registered_domain", "recommended_action"]

    for column in required:
        if column not in access.columns:
            raise ValueError(f"Missing column in access file: {column}")

    return (
        access.groupby("registered_domain")
        .agg(
            access_restricted_urls=(
                "recommended_action",
                lambda s: (
                    s == "access_restricted_do_not_retry_aggressively"
                ).sum()
            ),
            non_html_urls=(
                "recommended_action",
                lambda s: (s == "retain_non_html_response").sum()
            ),
            unavailable_urls=(
                "recommended_action",
                lambda s: (s == "mark_url_unavailable").sum()
            ),
            rate_limited_urls=(
                "recommended_action",
                lambda s: (s == "rate_limited_wait_before_retry").sum()
            ),
            timeout_urls=(
                "recommended_action",
                lambda s: (s == "one_controlled_retry").sum()
            ),
        )
        .reset_index()
    )


def classify_priority(row):
    notes = str(row.get("manual_review_notes", "")).lower()

    suspicious = safe_number(
        row, "url_evidence_pages_with_suspicious_phrases"
    )
    brand_manual = safe_number(
        row, "url_evidence_pages_with_brand_manual_review"
    )
    brand_priority = safe_number(
        row, "url_evidence_pages_with_brand_priority_review"
    )

    retry_errors = (
        safe_number(row, "retry_http_errors")
        + safe_number(row, "retry_timeouts")
    )

    external_credentials = safe_number(
        row, "external_credential_forms"
    )
    external_otp = safe_number(row, "external_otp_forms")
    otp_fields = safe_number(row, "otp_fields")
    unassociated_passwords = safe_number(
        row, "unassociated_password_fields"
    )

    reasons = []

    # Content and brand concerns retain highest priority.
    if suspicious > 0:
        reasons.append("Suspicious phrases found")

    if brand_priority > 0:
        reasons.append("High-priority brand review flag")

    if brand_manual > 0:
        reasons.append("Brand context requires manual verification")

    if any(term in notes for term in [
        "gambling", "casino", "slot",
        "phishing", "impersonation", "poker",
    ]):
        reasons.append("Earlier review notes require content verification")

    if reasons:
        return "verify_content", "; ".join(reasons)

    # Credential or OTP fields submitted to an external destination.
    if external_credentials > 0 or external_otp > 0:
        return (
            "inspect_credential_destination",
            f"External credential forms: {external_credentials}; "
            f"external OTP forms: {external_otp}"
        )

    # A failed retry still needs follow-up.
    if retry_errors > 0:
        return (
            "retry_followup",
            f"{retry_errors} retry attempts returned errors"
        )

    # OTP functionality needs contextual review.
    if otp_fields > 0:
        return (
            "inspect_authentication",
            f"{otp_fields} OTP-related input fields found; "
            "authentication context requires verification"
        )

    # Password fields that could not be associated with a form
    # need a closer look because their destination is unknown.
    if unassociated_passwords > 0:
        return (
            "inspect_authentication",
            f"{unassociated_passwords} password fields could not "
            "be associated with a form"
        )

    password_fields = safe_number(row, "password_fields")

    if password_fields > 0:
        return (
            "low_priority",
            f"{password_fields} password fields found; "
            "no external credential destination detected"
        )

    return (
        "low_priority",
        "No outstanding configured content or credential-destination "
        "signals; access outcomes are documented separately and "
        "legitimacy remains unverified"
    )


def main():
    for path in [
        DOMAIN_FILE,
        CONSOLIDATED_FILE,
        ACCESS_FILE,
    ]:
        if not path.exists():
            raise FileNotFoundError(path)

    domains = pd.read_csv(DOMAIN_FILE)

    uncertain = domains[
        domains["automated_domain_status"] == "uncertain"
    ].copy()

    print("Total domains:", len(domains))
    print("Uncertain domains:", len(uncertain))

    summaries = [
        aggregate_retry_results(),
        aggregate_access_results(),
        aggregate_form_evidence(),
    ]

    for summary in summaries:
        if not summary.empty:
            uncertain = uncertain.merge(
                summary,
                on="registered_domain",
                how="left",
                validate="one_to_one",
            )

    count_columns = [
        "retry_attempts",
        "retry_successful_inspections",
        "retry_http_errors",
        "retry_timeouts",
        "access_restricted_urls",
        "non_html_urls",
        "unavailable_urls",
        "rate_limited_urls",
        "timeout_urls",
        "password_fields",
        "otp_fields",
        "external_credential_forms",
        "external_otp_forms",
        "unassociated_password_fields",
        "external_forms",
        "post_forms",
    ]

    for column in count_columns:
        if column not in uncertain.columns:
            uncertain[column] = 0
        uncertain[column] = uncertain[column].fillna(0).astype(int)

    results = uncertain.apply(
        classify_priority,
        axis=1,
        result_type="expand",
    )

    uncertain["investigation_queue"] = results[0]
    uncertain["investigation_reason"] = results[1]

    # This script never grants benign training approval.
    uncertain["approved_for_benign_training"] = False

    output_columns = [
        "registered_domain",
        "investigation_queue",
        "investigation_reason",
        "automated_domain_status",
        "approved_for_benign_training",
        *count_columns,
        "url_evidence_total_urls",
        "url_evidence_pages_with_password_fields",
        "url_evidence_pages_with_post_forms",
        "url_evidence_pages_with_suspicious_phrases",
        "manual_review_notes",
    ]

    output_columns = [
        column for column in output_columns
        if column in uncertain.columns
    ]

    uncertain = uncertain[output_columns].sort_values(
        ["investigation_queue", "registered_domain"]
    )

    uncertain.to_csv(OUTPUT_FILE, index=False)

    print("\nInvestigation queues:")
    print(uncertain["investigation_queue"].value_counts(dropna=False))

    print("\nForm evidence totals:")
    for column in [
        "password_fields",
        "otp_fields",
        "external_credential_forms",
        "external_otp_forms",
        "unassociated_password_fields",
        "external_forms",
        "post_forms",
    ]:
        print(f"{column}: {uncertain[column].sum()}")

    print("\nRetry follow-up:")
    print(
        uncertain.loc[
            uncertain["investigation_queue"] == "retry_followup",
            ["registered_domain", "retry_http_errors", "retry_timeouts"],
        ].to_string(index=False)
    )

    print("\nTraining approval:")
    print(uncertain["approved_for_benign_training"].value_counts())

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
