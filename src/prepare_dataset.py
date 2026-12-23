
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
import tldextract
import pandas as pd


ROOT_DIR = Path(__file__).resolve().parent.parent
INTERIM_DIR = ROOT_DIR / "data" / "interim"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"


def normalize_url(url):
    if pd.isna(url) or not str(url).strip():
        return None

    url = str(url).strip()

    try:
        parsed = urlsplit(url)

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname

        if not scheme or not hostname:
            return None

        hostname = hostname.lower()

        # IPv6 addresses need square brackets in a URL.
        if ":" in hostname:
            hostname = f"[{hostname}]"

        # Preserve non-default ports.
        port = parsed.port

        if port is not None:
            if not (
                (scheme == "http" and port == 80)
                or (scheme == "https" and port == 443)
            ):
                hostname = f"{hostname}:{port}"

        # Preserve user information if present.
        if parsed.username is not None:
            userinfo = parsed.username

            if parsed.password is not None:
                userinfo += f":{parsed.password}"

            hostname = f"{userinfo}@{hostname}"

        path = parsed.path or "/"

        normalized = urlunsplit(
            (scheme, hostname, path, parsed.query, "")
        )

        return normalized

    except ValueError:
        return None


from ipaddress import ip_address

def extract_registered_domain(url):
    if not url:
        return None

    extracted = tldextract.extract(url)

    if not extracted.domain or not extracted.suffix:
        return None

    return f"{extracted.domain}.{extracted.suffix}"


def extract_host(url):
    if not url:
        return None

    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def is_ip_address(host):
    if not host:
        return False

    try:
        ip_address(host)
        return True
    except ValueError:
        return False



def main():
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Load datasets
    phishtank = pd.read_csv(INTERIM_DIR / "phishtank_formatted.csv")
    openphish = pd.read_csv(INTERIM_DIR / "openphish_formatted.csv")

    print("Loaded datasets:")
    print("PhishTank:", len(phishtank))
    print("OpenPhish:", len(openphish))

    # 2. Combine datasets
    phishing = pd.concat([phishtank, openphish], ignore_index=True)

    # 3. Normalize URLs
    phishing["normalized_url"] = phishing["url"].apply(normalize_url)

    # 4. Extract host and registered domain
    phishing["host"] = phishing["normalized_url"].apply(extract_host)
    phishing["registered_domain"] = phishing["normalized_url"].apply(
        extract_registered_domain
    )
    phishing["is_ip_host"] = phishing["host"].apply(is_ip_address)

    # 5. Normalization and host analysis
    print("\nNormalization results:")
    print("Total URLs:", len(phishing))
    print("Invalid URLs:", phishing["normalized_url"].isna().sum())
    print("Missing registered domains:", phishing["registered_domain"].isna().sum())

    print("\nHost analysis:")
    print("Total IP-based URLs:", phishing["is_ip_host"].sum())
    print(
        "Missing domains that are not IPs:",
        (
            phishing["registered_domain"].isna()
            & ~phishing["is_ip_host"]
        ).sum()
    )

    # 6. Deduplication and conflict resolution
    # Deduplication analysis
    duplicate_count = phishing.duplicated(
        subset=["normalized_url"]
    ).sum()

    print("\nDeduplication analysis:")
    print("Duplicate URLs:", duplicate_count)

    # Find conflicting labels
    label_counts = phishing.groupby(
        "normalized_url"
    )["label"].nunique()

    conflicting_urls = label_counts[label_counts > 1].index

    print("URLs with conflicting labels:", len(conflicting_urls))

    # Save conflicting records
    conflicts = phishing[
        phishing["normalized_url"].isin(conflicting_urls)
    ]

    conflicts.to_csv(
        PROCESSED_DIR / "conflicting_urls.csv",
        index=False
    )

    # Remove duplicate URL-label pairs
    phishing = phishing.drop_duplicates(
        subset=["normalized_url", "label"]
    )

    print(
        "Records after removing duplicate URL-label pairs:",
        len(phishing)
    )
    phishing["path"] = phishing["normalized_url"].apply(
    lambda url: urlsplit(url).path
)

    phishing["path_length"] = phishing["path"].str.len()

    print("\nPhishing path-length distribution:")
    print(phishing["path_length"].describe())

    print("\nPhishing URLs with empty/root paths:")
    print(
        (phishing["path_length"] <= 1).sum()
    )
    print("\nPath-length distribution by source:")

    print(
        phishing.groupby("source")["path_length"]
        .describe()
    )

    print("\nRoot-path percentage by source:")

    print(
        phishing.assign(
            is_root_path=phishing["path_length"] <= 1
        )
        .groupby("source")["is_root_path"]
        .mean()
        .mul(100)
    )

    #7. Registered-domain analysis
    valid_domains = phishing["registered_domain"].dropna()

    print("\nRegistered-domain analysis:")
    print("Unique registered domains:", valid_domains.nunique())

    domain_counts = valid_domains.value_counts()

    print("Domains with multiple URLs:", (domain_counts > 1).sum())
    print("Maximum URLs from one domain:", domain_counts.max())

    print("\nTop 10 domains by URL count:")
    print(domain_counts.head(10))
    
    print("\nSample URLs from top 5 domains:")

    # 8. Get top 5 domains by URL count
    top_domains = domain_counts.head(5).index

    for domain in top_domains:
        print(f"\nDomain: {domain}")

        samples = phishing[
            phishing["registered_domain"] == domain
        ]["normalized_url"].head(5)

        for url in samples:
            print(url)
            
    # 9. Inspect actual hosts within top registered domains
    print("\nActual host distribution:")

    for domain in top_domains:
        print(f"\nRegistered domain: {domain}")

        host_counts = phishing[
            phishing["registered_domain"] == domain
        ]["host"].value_counts()

        print(host_counts.head(10))
        
    # 10. Load and inspect Tranco dataset
    tranco = pd.read_csv(
        INTERIM_DIR / "tranco_formatted.csv"
    )

    print("\nTranco analysis:")
    print("Total Tranco domains:", len(tranco))

    # Normalize domain strings
    tranco["domain"] = (
        tranco["domain"]
        .astype(str)
        .str.strip()
        .str.lower()
        .str.rstrip(".")
    )

    # Get registered domains present in the phishing dataset
    phishing_domains = set(
        phishing["registered_domain"].dropna().unique()
    )

    # Find overlap
    overlapping_domains = set(tranco["domain"]) & phishing_domains

    print(
        "Domains appearing in both datasets:",
        len(overlapping_domains)
    )

    # Save overlapping domains for inspection
    overlap_df = tranco[
        tranco["domain"].isin(overlapping_domains)
    ]

    overlap_file = PROCESSED_DIR / "tranco_phishing_overlap.csv"

    overlap_df.to_csv(overlap_file, index=False)

    print("Saved overlapping domains:", overlap_file)

    # Candidate benign domains after removing overlap
    tranco_candidates = tranco[
        ~tranco["domain"].isin(overlapping_domains)
    ].copy()

    # Sample candidate benign domains
    tranco_sample = tranco_candidates.head(20000).copy()

    print("\nBenign candidate sample:")
    print("Sample size:", len(tranco_sample))
    print("\nSample domains:")
    print(tranco_sample[["domain", "rank"]].head(20).to_string(index=False))

    print("\nRank distribution:")
    print(tranco_sample["rank"].describe())
    
    print(
        "Remaining candidate benign domains:",
        len(tranco_candidates)
    )
    
    print("\nFirst 30 overlapping domains:")

    print(
        sorted(overlapping_domains)[:30]
    )

    print("\nTop 20 overlapping domains by Tranco rank:")

    print(
        overlap_df[["domain", "rank"]]
        .sort_values("rank")
        .head(20)
        .to_string(index=False)
    )
    # 11. Save processed dataset
    output_file = PROCESSED_DIR / "normalized_phishing.csv"
    phishing.to_csv(output_file, index=False)

    print("\nSaved:", output_file)


if __name__ == "__main__":
    main()

