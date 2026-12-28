
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from ipaddress import ip_address
import re

import pandas as pd
import tldextract


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

CANDIDATE_FILE = PROCESSED_DIR / "benign_url_review.csv"
PHISHING_FILE = ROOT_DIR / "data" / "processed" / "normalized_phishing.csv"
OUTPUT_FILE = PROCESSED_DIR / "automated_local_review.csv"

# Prevent tldextract from downloading a suffix list.
extract_domain = tldextract.TLDExtract(suffix_list_urls=None)

SUSPICIOUS_TERMS = [
    "login", "signin", "verify", "account", "secure",
    "update", "password", "wallet", "payment", "bank",
    "confirm", "credential", "authenticate", "reset"
]


def normalize_url(url):
    """Normalize a URL for exact comparison."""

    if pd.isna(url):
        return ""

    try:
        parsed = urlsplit(str(url).strip())

        if parsed.scheme.lower() not in {"http", "https"}:
            return ""

        if not parsed.hostname:
            return ""

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname.lower().rstrip(".")

        # Preserve IPv6 brackets.
        try:
            ip_address(hostname)
            if ":" in hostname:
                hostname = f"[{hostname}]"
        except ValueError:
            pass

        port = parsed.port

        if port and not (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)
        ):
            netloc = f"{hostname}:{port}"
        else:
            netloc = hostname

        path = parsed.path or "/"

        return urlunsplit((
            scheme,
            netloc,
            path,
            parsed.query,
            ""  # Ignore URL fragments.
        ))

    except (ValueError, TypeError):
        return ""


def get_registered_domain(hostname):
    if not hostname:
        return ""

    try:
        ip_address(hostname)
        return hostname
    except ValueError:
        pass

    result = extract_domain(hostname)

    return result.registered_domain or ""


def analyze_url(url):
    """Extract local URL features and rule-based warning signals."""

    normalized = normalize_url(url)
    flags = []

    if not normalized:
        return {
            "normalized_url": "",
            "host": "",
            "registered_domain": "",
            "url_length": 0,
            "path_length": 0,
            "subdomain_count": 0,
            "is_ip_host": False,
            "has_at_symbol": False,
            "has_punycode": False,
            "suspicious_terms": "",
            "local_flags": "invalid_url",
        }

    parsed = urlsplit(normalized)
    host = parsed.hostname or ""

    try:
        ip_address(host)
        is_ip = True
        flags.append("ip_address_host")
    except ValueError:
        is_ip = False

    if "@" in parsed.netloc:
        flags.append("at_symbol_in_authority")

    if any(part.startswith("xn--") for part in host.split(".")):
        flags.append("punycode_hostname")

    domain = get_registered_domain(host)

    if domain:
        subdomain = host.removesuffix("." + domain)
        subdomain_count = len(subdomain.split(".")) if subdomain else 0
    else:
        subdomain_count = 0

    if subdomain_count >= 3:
        flags.append("many_subdomains")

    if len(normalized) > 200:
        flags.append("very_long_url")

    if len(normalized) > 500:
        flags.append("extremely_long_url")

    matched_terms = [
        term for term in SUSPICIOUS_TERMS
        if term in normalized.lower()
    ]

    if matched_terms:
        flags.append("suspicious_terms_present")

    return {
        "normalized_url": normalized,
        "host": host,
        "registered_domain": domain,
        "url_length": len(normalized),
        "path_length": len(parsed.path),
        "subdomain_count": subdomain_count,
        "is_ip_host": is_ip,
        "has_at_symbol": "@" in parsed.netloc,
        "has_punycode": any(
            part.startswith("xn--") for part in host.split(".")
        ),
        "suspicious_terms": "|".join(matched_terms),
        "local_flags": "|".join(flags),
    }


def main():
    candidates = pd.read_csv(CANDIDATE_FILE)
    phishing = pd.read_csv(PHISHING_FILE)

    print("Loaded candidate URLs:", len(candidates))
    print("Loaded phishing URLs:", len(phishing))

    # Build exact URL lookup.
    phishing_url_column = (
        "normalized_url"
        if "normalized_url" in phishing.columns
        else "url"
    )

    phishing_urls = {
        normalize_url(url)
        for url in phishing[phishing_url_column].dropna()
    }

    phishing_urls.discard("")

    # Build registered-domain lookup.
    if "registered_domain" in phishing.columns:
        domain_column = "registered_domain"
    elif "domain" in phishing.columns:
        domain_column = "domain"
    else:
        domain_column = None

    phishing_domains = set()

    if domain_column:
        for value in phishing[domain_column].dropna():
            domain = str(value).strip().lower()

            if domain:
                phishing_domains.add(domain)

    # Analyze each candidate.
    feature_rows = [
        analyze_url(url)
        for url in candidates["url"]
    ]

    features = pd.DataFrame(feature_rows)
    result = pd.concat(
        [candidates.reset_index(drop=True), features],
        axis=1
    )

    result["exact_phishing_match"] = (
        result["normalized_url"].isin(phishing_urls)
    )

    result["phishing_domain_match"] = (
        result["registered_domain"].isin(phishing_domains)
    )

    # Keep this as a review signal, not a final classification.
    result["automated_local_status"] = "no_local_match"

    result.loc[
        result["local_flags"] != "",
        "automated_local_status"
    ] = "review_required"

    result.loc[
        result["phishing_domain_match"],
        "automated_local_status"
    ] = "known_phishing_domain"

    result.loc[
        result["exact_phishing_match"],
        "automated_local_status"
    ] = "known_phishing_url"

    result.to_csv(OUTPUT_FILE, index=False)

    print("\nExact phishing URL matches:",
          result["exact_phishing_match"].sum())

    print("Phishing domain matches:",
          result["phishing_domain_match"].sum())

    print("\nAutomated local review statuses:")
    print(result["automated_local_status"].value_counts())

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
