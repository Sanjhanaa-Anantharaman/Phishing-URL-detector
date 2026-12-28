
from pathlib import Path
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

review_path = PROCESSED_DIR / "benign_url_review.csv"
flags_path = PROCESSED_DIR / "benign_url_keyword_flags.csv"

df = pd.read_csv(review_path)
flags = pd.read_csv(flags_path)

# Ensure text columns can store strings.
text_columns = [
    "url_review_status",
    "url_review_notes",
]

for column in text_columns:
    df[column] = df[column].astype("object").fillna("")

# Three URLs where no page data was available.
unavailable_urls = [
    "https://dynamicguide.nl/boost-your-bankroll-effective-money-management-in-slot-games/",
    "https://dynamicguide.nl/ramp-up-your-bankroll-insider-information-of-online-slot-gamblers/",
    "https://financetalent.ch/en/jobs/finanzbuchhalter-in-senior-accountant-80-100/details",
]

# Add separate inspection fields.
df["page_access_status"] = "not_recorded"
df["google_safe_browsing_status"] = "not_checked"

# Identify keyword-flagged URLs.
flagged_urls = set(flags["url"].dropna())

flagged_mask = df["url"].isin(flagged_urls)
unavailable_mask = df["url"].isin(unavailable_urls)
other_flagged_mask = flagged_mask & ~unavailable_mask

# Record Google Safe Browsing results.
df.loc[
    other_flagged_mask,
    "google_safe_browsing_status"
] = "not_flagged"

# Record inaccessible URLs.
df.loc[
    unavailable_mask,
    "page_access_status"
] = "no_page_data"

df.loc[
    unavailable_mask,
    "url_review_status"
] = "uncertain"

df.loc[
    unavailable_mask,
    "url_review_notes"
] = "No page data available during manual inspection."

# Other flagged URLs remain pending further verification.
df.loc[
    other_flagged_mask,
    "url_review_status"
] = "pending"

df.loc[
    other_flagged_mask,
    "url_review_notes"
] = (
    "Not flagged by Google Safe Browsing; "
    "further content verification required."
)

# Save updated review file.
df.to_csv(review_path, index=False)

print("Updated:", review_path)

print("\nFlagged URL review statuses:")
print(df.loc[flagged_mask, "url_review_status"].value_counts())

print("\nGoogle Safe Browsing results:")
print(
    df.loc[flagged_mask, "google_safe_browsing_status"].value_counts()
)

print("\nUnavailable URLs:")
print(df.loc[unavailable_mask, "url"].to_string(index=False))
