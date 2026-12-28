
from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]

PROCESSED_DIR = ROOT_DIR / "data" / "processed"
INTERIM_DIR = ROOT_DIR / "data" / "interim"

review_path = PROCESSED_DIR / "benign_domain_review.csv"
tranco_path = INTERIM_DIR / "tranco_formatted.csv"

# Read the file as plain text so commas inside notes are preserved.
with open(review_path, "r", encoding="utf-8") as file:
    lines = file.readlines()

rows = []

for line_number, line in enumerate(lines[1:], start=2):
    line = line.strip()

    if not line:
        continue

    # Split only at the first two commas.
    parts = line.split(",", 2)

    if len(parts) != 3:
        print(f"Skipping malformed line {line_number}: {line}")
        continue

    domain, status, notes = parts

    rows.append({
        "requested_domain": domain.strip(),
        "review_status": status.strip(),
        "review_notes": notes.strip()
    })

review = pd.DataFrame(rows)

# Restore the original Tranco ranks.
tranco = pd.read_csv(tranco_path, usecols=["domain", "rank"])

review = review.merge(
    tranco,
    left_on="requested_domain",
    right_on="domain",
    how="left"
)

review = review.drop(columns=["domain"])

# Restore the intended column order.
review = review[
    ["requested_domain", "rank", "review_status", "review_notes"]
]

# Check for missing ranks.
missing_ranks = review[review["rank"].isna()]

if not missing_ranks.empty:
    print("WARNING: Missing Tranco ranks:")
    print(missing_ranks["requested_domain"].to_list())

# Save repaired CSV.
review.to_csv(review_path, index=False)

print("Repaired CSV:", review_path)
print("Total domains:", len(review))
print("\nStatus counts:")
print(review["review_status"].value_counts(dropna=False))
print("\nPreview:")
print(review.head(10).to_string(index=False))
