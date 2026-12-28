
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
    df = pd.read_csv(
        PROCESSED_DIR / "normalized_phishing.csv"
    )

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

    print("\nPHISHING GROUPING")
    print("Total URLs:", len(df))
    print("Unique registered domains:", df["registered_domain"].nunique())
    print("Unique grouping keys:", df["group_domain"].nunique())

    print("\nLargest groups:")
    print(df["group_domain"].value_counts().head(20).to_string())

    print("\nSaved:", output_path)


def prepare_benign():
    df = pd.read_csv(
        INTERIM_DIR / "sitemap_candidates.csv"
    )

    df["host"] = df["url"].apply(
        lambda url: urlsplit(url).hostname.lower()
        if isinstance(url, str) and urlsplit(url).hostname
        else None
    )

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

    print("\nBENIGN GROUPING")
    print("Total URLs:", len(df))
    print("Unique registered domains:", df["registered_domain"].nunique())
    print("Unique grouping keys:", df["group_domain"].nunique())

    print("\nGroups:")
    print(df["group_domain"].value_counts().to_string())

    print("\nSaved:", output_path)


def main():
    prepare_phishing()
    prepare_benign()


if __name__ == "__main__":
    main()
