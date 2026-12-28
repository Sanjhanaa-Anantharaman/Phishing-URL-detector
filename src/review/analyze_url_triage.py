
from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

INPUT_FILE = PROCESSED_DIR / "url_triage.csv"

DOMAIN_OUTPUT = PROCESSED_DIR / "url_triage_domain_summary.csv"
PRIORITY_OUTPUT = PROCESSED_DIR / "url_triage_priority.csv"


def get_text_column(df, column):
    if column in df.columns:
        return df[column].astype("string").fillna("")
    return pd.Series("", index=df.index, dtype="string")


def get_numeric_column(df, column):
    if column in df.columns:
        return pd.to_numeric(df[column], errors="coerce").fillna(0)
    return pd.Series(0, index=df.index)


def main():
    df = pd.read_csv(INPUT_FILE)

    print("Total URLs:", len(df))

    print("\nURL triage statuses:")
    print(df["url_triage_status"].value_counts(dropna=False))

    pending = df[
        df["url_triage_status"] == "pending_url_review"
    ].copy()

    print("\nPending URLs:", len(pending))

    if pending.empty:
        print("No pending URLs to analyze.")
        return

    # Read optional columns safely.
    flags = get_text_column(pending, "automated_url_flags")
    page_status = get_text_column(pending, "page_inspection_status")
    titles = get_text_column(pending, "page_title")

    password_fields = get_numeric_column(
        pending, "password_field_count"
    )

    forms = get_numeric_column(pending, "form_count")

    # Create helper columns for aggregation.
    pending["has_url_flags"] = flags.str.strip().ne("")
    pending["page_inspected"] = page_status.eq("inspected")
    pending["has_password_field"] = password_fields.gt(0)
    pending["has_form"] = forms.gt(0)

    summary = (
        pending.groupby("registered_domain", dropna=False)
        .agg(
            pending_urls=("url", "count"),
            flagged_urls=("has_url_flags", "sum"),
            inspected_urls=("page_inspected", "sum"),
            password_field_urls=("has_password_field", "sum"),
            form_urls=("has_form", "sum"),
        )
        .reset_index()
    )

    summary["inaccessible_urls"] = (
        summary["pending_urls"] - summary["inspected_urls"]
    )

    summary = summary.sort_values(
        ["flagged_urls", "inaccessible_urls", "pending_urls"],
        ascending=False,
    )

    summary.to_csv(DOMAIN_OUTPUT, index=False)

    print("\nPending URLs by domain:")
    print(summary.to_string(index=False))

    # Build URL-level report.
    priority = pending.copy()

    priority["automated_url_flags"] = flags
    priority["page_inspection_status"] = page_status
    priority["page_title"] = titles

    def assign_priority(row):
        flag = str(row["automated_url_flags"]).strip()
        status = str(row["page_inspection_status"]).strip()
        title = str(row["page_title"]).lower()

        if flag:
            return "high"

        if status != "inspected":
            return "medium"

        if "checking your browser" in title:
            return "medium"

        return "low"

    priority["review_priority"] = priority.apply(
        assign_priority,
        axis=1,
    )

    priority["priority_reason"] = priority[
        "review_priority"
    ].map({
        "high": "Existing URL heuristic flags require inspection",
        "medium": "Page unavailable or anti-bot challenge",
        "low": "No configured URL warning; still requires review",
    })

    priority = priority.sort_values(
        ["review_priority", "registered_domain"],
        ascending=[True, True],
        key=lambda col: (
            col.map({"high": 0, "medium": 1, "low": 2})
            if col.name == "review_priority"
            else col
        ),
    )

    priority.to_csv(PRIORITY_OUTPUT, index=False)

    print("\nReview priority distribution:")
    print(priority["review_priority"].value_counts())

    print("\nSaved domain summary:", DOMAIN_OUTPUT)
    print("Saved URL priority report:", PRIORITY_OUTPUT)


if __name__ == "__main__":
    main()
