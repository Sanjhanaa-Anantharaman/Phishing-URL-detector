
from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]

INTERIM_DIR = ROOT_DIR / "data" / "interim"
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

tranco = pd.read_csv(INTERIM_DIR / "tranco_formatted.csv")

collected = pd.read_csv(
    INTERIM_DIR / "sitemap_candidates_expanded.csv"
)

# Keep one row per collected domain.
domains = collected[["requested_domain"]].drop_duplicates()

# Attach Tranco rank.
domains = domains.merge(
    tranco[["domain", "rank"]],
    left_on="requested_domain",
    right_on="domain",
    how="left"
)

domains = domains.drop(columns=["domain"])

# Add manual review columns.
domains["review_status"] = "pending"
domains["review_notes"] = ""

domains = domains.sort_values("rank")

PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

output_path = PROCESSED_DIR / "benign_domain_review.csv"

domains.to_csv(output_path, index=False)

print("Review file created:", output_path)
print("Total domains:", len(domains))
print("\nPreview:")
print(domains.head(10).to_string(index=False))
