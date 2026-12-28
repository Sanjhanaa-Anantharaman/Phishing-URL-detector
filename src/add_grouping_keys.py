
from pathlib import Path
from urllib.parse import urlsplit
from ipaddress import ip_address

import pandas as pd
import tldextract


ROOT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
INTERIM_DIR = ROOT_DIR / "data" / "interim"

# These platforms use subdomains to identify separate hosted tenants.
TENANT_PLATFORMS = {
    "web.app",
    "firebaseapp.com",
    "pages.dev",
    "vercel.app",
}


def get_registered_domain(host):
    if not host:
        return None

    try:
        ip_address(host)
        return None
    except ValueError:
        pass

    result = tldextract.extract(host)
    return result.top_domain_under_public_suffix or None


def get_group_domain(host, registered_domain):
    if not host:
        return None

    host = host.lower().strip().rstrip(".")

    # IP addresses are grouped by their complete IP address.
    try:
        ip_address(host)
        return f"ip:{host}"
    except ValueError:
        pass

    if not registered_domain:
        return f"host:{host}"

    registered_domain = registered_domain.lower()

    # Separate tenants on multi-tenant hosting platforms.
    if registered_domain in TENANT_PLATFORMS:
        return f"tenant:{host}"

    # All other domains use strict registered-domain grouping.
    return f"domain:{registered_domain}"


def prepare_phishing():
    v1_path = PROCESSED_DIR / "v1_phishing.csv"
    source_path = v1_path if v1_path.exists() else PROCESSED_DIR / "normalized_phishing.csv"
    df = pd.read_csv(source_path)

    df["group_domain"] = df.apply(
        lambda row: get_group_domain(
            row["host"],
            row["registered_domain"],
        ),
        axis=1,
    )

    output_path = (
        PROCESSED_DIR / "phishing_with_groups.csv"
    )

    df.to_csv(output_path, index=False)

    print(f"\nPHISHING GROUPING (source: {source_path.name})")
    print("Total URLs:", len(df))
    print("Unique registered domains:", df["registered_domain"].nunique())
    print("Unique grouping keys:", df["group_domain"].nunique())

    print("\nLargest groups:")
    print(df["group_domain"].value_counts().head(20).to_string())

    print("\nSaved:", output_path)


def prepare_benign():
    v1_path = PROCESSED_DIR / "v1_benign_provisional.csv"
    source_path = v1_path if v1_path.exists() else INTERIM_DIR / "sitemap_candidates.csv"
    df = pd.read_csv(source_path)

    if "host" not in df.columns:
        df["host"] = df["url"].apply(
            lambda url: urlsplit(url).hostname.lower()
            if isinstance(url, str) and urlsplit(url).hostname
            else None
        )

    if "registered_domain" not in df.columns:
        df["registered_domain"] = df["host"].apply(
            get_registered_domain
        )

    df["group_domain"] = df.apply(
        lambda row: get_group_domain(
            row["host"],
            row["registered_domain"],
        ),
        axis=1,
    )

    output_path = (
        PROCESSED_DIR / "benign_with_groups.csv"
    )

    df.to_csv(output_path, index=False)

    print(f"\nBENIGN GROUPING (source: {source_path.name})")
    print("Total URLs:", len(df))
    print("Unique registered domains:", df["registered_domain"].nunique())
    print("Unique grouping keys:", df["group_domain"].nunique())

    print("\nTop 20 groups:")
    print(df["group_domain"].value_counts().head(20).to_string())

    print("\nSaved:", output_path)


def main():
    prepare_phishing()
    prepare_benign()


if __name__ == "__main__":
    main()
