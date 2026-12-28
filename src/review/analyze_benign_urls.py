
from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

df = pd.read_csv(PROCESSED_DIR / "benign_url_review.csv")

# 1. URLs collected per domain
print("URLs per domain:")
domain_counts = df["requested_domain"].value_counts()

print(domain_counts.to_string())

# 2. Duplicate URL check
print("\nDuplicate URLs:")
print(df["url"].duplicated().sum())

# 3. URL path analysis
df["path"] = df["url"].apply(
    lambda url: urlsplit(url).path
)

df["path_length_actual"] = df["path"].str.len()

print("\nPath length distribution:")
print(df["path_length_actual"].describe())

print("\nRoot URLs:", (df["path"] == "/").sum())
print("URLs with paths:", (df["path"] != "/").sum())

# 4. Search for potentially interesting URL terms
terms = [
    "login", "signin", "verify", "account",
    "secure", "update", "password", "wallet",
    "payment", "bank", "confirm"
]

pattern = "|".join(terms)

matches = df[
    df["path"].str.lower().str.contains(
        pattern, regex=True, na=False
    )
]

print("\nURLs containing selected terms:", len(matches))

print("\nSample matches:")
print(
    matches[
        ["url", "requested_domain"]
    ].head(30).to_string(index=False)
)

# 5. Save domain summary
summary = (
    df.groupby("requested_domain")
    .agg(
        url_count=("url", "count"),
        duplicate_count=("url", lambda x: x.duplicated().sum()),
        average_path_length=("path_length_actual", "mean")
    )
    .reset_index()
)

summary.to_csv(
    PROCESSED_DIR / "benign_url_domain_summary.csv",
    index=False
)


# Save every URL containing selected terms.
matches.to_csv(
    PROCESSED_DIR / "benign_url_keyword_flags.csv",
    index=False
)

# Summarize keyword matches by domain.
flag_summary = (
    matches.groupby("requested_domain")
    .agg(
        flagged_urls=("url", "count"),
        examples=("url", lambda x: " | ".join(x.head(3)))
    )
    .reset_index()
    .sort_values("flagged_urls", ascending=False)
)

flag_summary.to_csv(
    PROCESSED_DIR / "benign_url_flag_summary.csv",
    index=False
)

print("\nFlagged URL counts by domain:")
print(flag_summary.to_string(index=False))

print("\nSaved keyword review files.")


print("\nSaved domain summary.")
