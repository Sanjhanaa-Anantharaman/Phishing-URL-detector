
from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

INPUT_FILE = PROCESSED_DIR / "retry_timeout_results.csv"
OUTPUT_FILE = PROCESSED_DIR / "retry_domain_summary.csv"


def main():
    df = pd.read_csv(INPUT_FILE)

    summary = (
        df.groupby("registered_domain")
        .agg(
            retry_attempts=("retry_status", "size"),
            successful_inspections=(
                "retry_status",
                lambda s: (s == "inspected").sum()
            ),
            http_errors=(
                "retry_status",
                lambda s: (s == "http_error").sum()
            ),
            timeouts=(
                "retry_status",
                lambda s: (s == "timeout").sum()
            ),
            password_pages=(
                "retry_password_field_count",
                lambda s: (s > 0).sum()
            ),
            pages_with_forms=(
                "retry_form_count",
                lambda s: (s > 0).sum()
            ),
        )
        .reset_index()
    )

    summary["retry_assessment"] = summary.apply(
        lambda row: (
            "retry_successful"
            if row["successful_inspections"] == row["retry_attempts"]
            else "follow_up_required"
        ),
        axis=1
    )

    summary.to_csv(OUTPUT_FILE, index=False)

    print("Retry summary created.")
    print("\n", summary.to_string(index=False))
    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
