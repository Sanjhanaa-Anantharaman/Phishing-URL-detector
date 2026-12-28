
from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]

PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"
INTERIM_DIR = ROOT_DIR / "data" / "interim"

# Load collected URLs and domain review decisions.
urls = pd.read_csv(
    INTERIM_DIR / "sitemap_candidates_expanded.csv"
)

domains = pd.read_csv(
    PROCESSED_DIR / "benign_domain_review.csv"
)

# Keep only domains that haven't been rejected.
approved_for_inspection = domains[
    domains["review_status"] == "needs_review"
].copy()

# Join domain review information to collected URLs.
review_urls = urls.merge(
    approved_for_inspection[
        ["requested_domain", "rank", "review_status", "review_notes"]
    ],
    on="requested_domain",
    how="inner"
)

# Add URL-level review fields.
review_urls = review_urls.rename(
    columns={"review_status": "domain_review_status"}
)

review_urls["url_review_status"] = "pending"
review_urls["url_review_notes"] = ""

# Preserve the provisional label.
review_urls["original_label"] = review_urls["label"]

# Save separately.
output_path = PROCESSED_DIR / "benign_url_review.csv"

review_urls.to_csv(output_path, index=False)

print("URL review file created:", output_path)
print("Total URLs for inspection:", len(review_urls))
print("Unique domains:", review_urls["requested_domain"].nunique())

print("\nURL review statuses:")
print(review_urls["url_review_status"].value_counts())

print("\nPreview:")
print(
    review_urls[
        ["url", "requested_domain", "rank",
         "domain_review_status", "url_review_status"]
    ].head(10).to_string(index=False)
)
