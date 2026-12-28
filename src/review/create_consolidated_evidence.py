
from pathlib import Path

import pandas as pd


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

OUTPUT_FILE = PROCESSED_DIR / "consolidated_evidence_report.csv"


def normalize_domain(series):
    return (
        series.astype("string")
        .str.strip()
        .str.lower()
        .str.rstrip(".")
    )


def load_csv(filename):
    path = PROCESSED_DIR / filename

    if not path.exists():
        print(f"Skipping missing file: {filename}")
        return None

    df = pd.read_csv(path)

    print(f"Loaded {filename}: {len(df)} rows")
    return df


def attach_url_evidence(base, filename, prefix, url_column="url", base_key="url"):
    evidence = load_csv(filename)

    if evidence is None:
        return base

    if url_column not in evidence.columns:
        print(f"Skipping {filename}: no {url_column} column")
        return base

    if base_key not in base.columns:
        print(f"Skipping {filename}: base has no {base_key} column")
        return base

    evidence = evidence.copy()
    join_col = "_url_join_key"
    evidence[join_col] = evidence[url_column].astype("string").str.strip()
    evidence = evidence.dropna(subset=[join_col])

    duplicate_count = evidence[join_col].duplicated().sum()

    if duplicate_count:
        print(
            f"Warning: {filename} has {duplicate_count} duplicate URLs. "
            "Keeping the last record for each URL."
        )

    evidence = evidence.drop_duplicates(
        subset=[join_col],
        keep="last"
    )

    if url_column == base_key:
        evidence = evidence.drop(columns=[url_column])

    evidence = evidence.rename(columns={
        column: f"{prefix}_{column}"
        for column in evidence.columns
        if column != join_col
    })

    base = base.copy()
    base[join_col] = base[base_key].astype("string").str.strip()

    merged = base.merge(
        evidence,
        on=join_col,
        how="left",
        validate="one_to_one",
    )

    return merged.drop(columns=[join_col])


def attach_domain_evidence(base, filename, prefix):
    evidence = load_csv(filename)

    if evidence is None:
        return base

    possible_keys = [
        "registered_domain",
        "requested_domain",
        "domain",
    ]

    source_key = next(
        (
            column
            for column in possible_keys
            if column in evidence.columns
        ),
        None,
    )

    if source_key is None:
        print(f"Skipping {filename}: no recognizable domain column")
        return base

    evidence = evidence.copy()

    evidence["_domain_join_key"] = normalize_domain(
        evidence[source_key]
    )

    base["_domain_join_key"] = normalize_domain(
        base["registered_domain"]
    )

    duplicate_count = evidence["_domain_join_key"].duplicated().sum()

    if duplicate_count:
        print(
            f"Warning: {filename} has {duplicate_count} duplicate domains. "
            "Keeping the last record for each domain."
        )

    evidence = evidence.drop_duplicates(
        subset=["_domain_join_key"],
        keep="last"
    )

    evidence = evidence.drop(columns=[source_key])

    evidence = evidence.rename(columns={
        column: f"{prefix}_{column}"
        for column in evidence.columns
        if column != "_domain_join_key"
    })

    base = base.merge(
        evidence,
        on="_domain_join_key",
        how="left",
        validate="many_to_one",
    )

    return base.drop(columns=["_domain_join_key"])


def main():
    print("Loading URL triage...")

    base = load_csv("url_triage.csv")

    if base is None:
        raise FileNotFoundError(
            "url_triage.csv is required to build the report."
        )

    if "url" not in base.columns:
        raise ValueError("url_triage.csv has no URL column.")

    if "registered_domain" not in base.columns:
        raise ValueError(
            "url_triage.csv has no registered_domain column."
        )

    base["url"] = base["url"].astype("string")

    base = base.dropna(subset=["url"])

    base = base.drop_duplicates(
        subset=["url"],
        keep="last"
    ).copy()

    print("\nAttaching URL-level evidence...")

    url_sources = [
        ("automated_local_review.csv", "local", "url", "url"),
        ("automated_url_review.csv", "automated_url", "url", "url"),
        ("automated_page_review.csv", "page", "url", "url"),
        ("deep_page_inspection.csv", "deep", "url", "url"),
        ("brand_context_review.csv", "brand", "url", "url"),
        (
            "retry_timeout_results.csv",
            "retry",
            "page_normalized_url",
            "normalized_url",
        ),
    ]

    for filename, prefix, url_column, base_key in url_sources:
        base = attach_url_evidence(
            base,
            filename,
            prefix,
            url_column,
            base_key,
        )

    print("\nAttaching domain-level evidence...")

    domain_sources = [
        ("domain_triage.csv", "manual_domain"),
        ("automated_domain_review.csv", "automated_domain"),
    ]

    for filename, prefix in domain_sources:
        base = attach_domain_evidence(
            base,
            filename,
            prefix,
        )

    # Presence indicators distinguish missing evidence
    # from a completed inspection with no warning signals.
    presence_checks = {
        "has_local_review": "local_",
        "has_automated_url_review": "automated_url_",
        "has_page_inspection": "page_page_inspection_status",
        "has_deep_inspection": "deep_deep_inspection_status",
        "has_brand_review": "brand_brand_context_status",
        "has_retry_evidence": "retry_retry_status",
        "has_manual_domain_review": "manual_domain_",
        "has_automated_domain_review": "automated_domain_",
    }

    for output_column, source_column in presence_checks.items():

        if source_column.endswith("_"):
            matching_columns = [
                column
                for column in base.columns
                if column.startswith(source_column)
            ]

            if matching_columns:
                base[output_column] = base[
                    matching_columns
                ].notna().any(axis=1)
            else:
                base[output_column] = False

        else:
            if source_column in base.columns:
                base[output_column] = base[
                    source_column
                ].notna()
            else:
                base[output_column] = False

    # Keep training approval conservative.
    # Missing approval information must never become approval.
    approval_columns = [
        column
        for column in base.columns
        if column.endswith("approved_for_benign_training")
    ]

    for column in approval_columns:
        base[column] = (
            base[column]
            .astype("string")
            .str.strip()
            .str.lower()
        )

    base.to_csv(OUTPUT_FILE, index=False)

    print("\nConsolidated evidence report created.")

    print("Total URLs:", len(base))
    print("Unique URLs:", base["url"].nunique())

    if "url_triage_status" in base.columns:
        print("\nURL triage statuses:")
        print(
            base["url_triage_status"].value_counts(
                dropna=False
            )
        )

    print("\nEvidence availability:")

    for column in presence_checks:
        print(f"{column}: {base[column].sum()}")

    if "retry_retry_status" in base.columns:
        print("\nRetry statuses:")
        print(
            base["retry_retry_status"].value_counts(
                dropna=False
            )
        )

    print("\nApproval columns:")

    for column in approval_columns:
        print(f"\n{column}:")
        print(
            base[column].value_counts(dropna=False)
        )

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
