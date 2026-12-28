
from pathlib import Path
from urllib.parse import urlsplit
import random
import time
import gzip
import xml.etree.ElementTree as ET

import pandas as pd
import requests
import tldextract


# --------------------------------------------------
# PATHS AND SETTINGS
# --------------------------------------------------

ROOT_DIR = Path(__file__).resolve().parents[1]

INTERIM_DIR = ROOT_DIR / "data" / "interim"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

TRANCO_FILE = INTERIM_DIR / "tranco_formatted.csv"
EXISTING_BENIGN_FILE = INTERIM_DIR / "sitemap_candidates.csv"
PHISHING_FILE = PROCESSED_DIR / "normalized_phishing.csv"

OUTPUT_FILE = INTERIM_DIR / "sitemap_candidates_expanded.csv"
PROGRESS_FILE = INTERIM_DIR / "sitemap_progress.csv"

TARGET_TOTAL_DOMAINS = 100
MAX_URLS_PER_DOMAIN = 30

# Try this many Tranco candidates to reach the target.
MAX_DOMAINS_TO_ATTEMPT = 300

REQUEST_DELAY = 2
REQUEST_TIMEOUT = 20
MAX_RETRIES = 2
MAX_CHILD_SITEMAPS = 5

RANDOM_STATE = 42

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (compatible; "
        "BenignURLResearchBot/1.0)"
    )
}

# Avoid downloading the public suffix list at runtime.
extract_domain = tldextract.TLDExtract(
    suffix_list_urls=None
)


# --------------------------------------------------
# URL AND DOMAIN HELPERS
# --------------------------------------------------

def get_registered_domain(value):
    if not isinstance(value, str):
        return None

    value = value.strip().lower()

    if not value:
        return None

    result = extract_domain(value)

    return result.top_domain_under_public_suffix or None


def get_url_domain(url):
    try:
        parsed = urlsplit(url)

        if parsed.scheme not in {"http", "https"}:
            return None

        if not parsed.hostname:
            return None

        return get_registered_domain(parsed.hostname)

    except Exception:
        return None


def normalize_url(url):
    try:
        parsed = urlsplit(url.strip())

        if parsed.scheme not in {"http", "https"}:
            return None

        if not parsed.hostname:
            return None

        return url.strip()

    except Exception:
        return None


# --------------------------------------------------
# HTTP REQUESTS
# --------------------------------------------------

def fetch_url(url):
    for attempt in range(MAX_RETRIES + 1):
        try:
            response = requests.get(
                url,
                headers=HEADERS,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=True,
            )

            if response.status_code in {403, 404, 410}:
                print(
                    f"Skipped HTTP {response.status_code}: {url}"
                )
                return None

            if response.status_code == 429 or response.status_code >= 500:
                if attempt < MAX_RETRIES:
                    wait = 3 * (attempt + 1)
                    print(
                        f"HTTP {response.status_code}. "
                        f"Retrying in {wait}s."
                    )
                    time.sleep(wait)
                    continue

                return None

            response.raise_for_status()
            return response

        except requests.RequestException as error:
            if attempt < MAX_RETRIES:
                wait = 3 * (attempt + 1)
                print(f"Request failed: {error}")
                print(f"Retrying in {wait}s.")
                time.sleep(wait)
            else:
                print(f"Giving up: {url}")

    return None


# --------------------------------------------------
# SITEMAP DISCOVERY
# --------------------------------------------------

def discover_sitemaps(domain):
    robots_url = f"https://{domain}/robots.txt"

    response = fetch_url(robots_url)

    if response is None:
        return []

    sitemap_urls = []

    for line in response.text.splitlines():
        line = line.strip()

        if line.lower().startswith("sitemap:"):
            sitemap_url = line.split(":", 1)[1].strip()

            if sitemap_url.startswith(("http://", "https://")):
                sitemap_urls.append(sitemap_url)

    return list(dict.fromkeys(sitemap_urls))


# --------------------------------------------------
# XML PARSING
# --------------------------------------------------

def parse_sitemap(response):
    content = response.content

    # Handle gzip-compressed sitemap files.
    if response.url.endswith(".gz") or content[:2] == b"\x1f\x8b":
        try:
            content = gzip.decompress(content)
        except OSError:
            return "invalid", []

    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        return "invalid", []

    root_type = root.tag.split("}")[-1].lower()

    locations = []

    for element in root.iter():
        if element.tag.split("}")[-1].lower() == "loc":
            if element.text:
                locations.append(element.text.strip())

    if root_type == "sitemapindex":
        return "index", locations

    if root_type == "urlset":
        return "urls", locations

    return "invalid", []


# --------------------------------------------------
# COLLECT URLS FROM A DOMAIN
# --------------------------------------------------

def collect_domain_urls(domain):
    sitemap_urls = discover_sitemaps(domain)

    print("Sitemaps discovered:", len(sitemap_urls))

    if not sitemap_urls:
        return []

    collected_urls = set()
    child_sitemaps_checked = 0

    for sitemap_url in sitemap_urls:
        if len(collected_urls) >= MAX_URLS_PER_DOMAIN:
            break

        print("Checking sitemap:", sitemap_url)

        response = fetch_url(sitemap_url)

        if response is None:
            continue

        sitemap_type, locations = parse_sitemap(response)

        if sitemap_type == "invalid":
            print("Invalid or unsupported sitemap.")
            continue

        # If this is a sitemap index, inspect a limited
        # number of child sitemaps.
        if sitemap_type == "index":

            for child_url in locations:
                if child_sitemaps_checked >= MAX_CHILD_SITEMAPS:
                    break

                if len(collected_urls) >= MAX_URLS_PER_DOMAIN:
                    break

                child_sitemaps_checked += 1

                print("Checking child sitemap:", child_url)

                child_response = fetch_url(child_url)

                if child_response is None:
                    continue

                child_type, child_locations = parse_sitemap(
                    child_response
                )

                if child_type != "urls":
                    continue

                for url in child_locations:
                    url = normalize_url(url)

                    if not url:
                        continue

                    # Only keep URLs belonging to the
                    # intended registered domain.
                    if get_url_domain(url) != domain:
                        continue

                    collected_urls.add(url)

                    if len(collected_urls) >= MAX_URLS_PER_DOMAIN:
                        break

                time.sleep(REQUEST_DELAY)

        elif sitemap_type == "urls":

            for url in locations:
                url = normalize_url(url)

                if not url:
                    continue

                if get_url_domain(url) != domain:
                    continue

                collected_urls.add(url)

                if len(collected_urls) >= MAX_URLS_PER_DOMAIN:
                    break

        time.sleep(REQUEST_DELAY)

    return list(collected_urls)[:MAX_URLS_PER_DOMAIN]


# --------------------------------------------------
# DATASET PREPARATION
# --------------------------------------------------

def load_existing_domains():
    if not EXISTING_BENIGN_FILE.exists():
        return set()

    df = pd.read_csv(EXISTING_BENIGN_FILE)

    return set(
        df["requested_domain"].dropna().str.lower()
    )


def load_phishing_domains():
    phishing = pd.read_csv(PHISHING_FILE)

    return set(
        phishing["registered_domain"]
        .dropna()
        .str.lower()
    )


def select_candidate_domains(existing_domains, phishing_domains):
    tranco = pd.read_csv(TRANCO_FILE)

    candidates = (
        tranco["domain"]
        .dropna()
        .astype(str)
        .str.lower()
        .str.strip()
        .drop_duplicates()
    )

    candidates = [
        domain
        for domain in candidates
        if get_registered_domain(domain) == domain
        and domain not in existing_domains
        and domain not in phishing_domains
    ]

    # Sample across the Tranco list instead of always
    # selecting only the highest-ranked domains.
    rng = random.Random(RANDOM_STATE)
    rng.shuffle(candidates)

    return candidates[:MAX_DOMAINS_TO_ATTEMPT]


# --------------------------------------------------
# PROGRESS AND OUTPUT
# --------------------------------------------------

def load_progress():
    if not PROGRESS_FILE.exists():
        return {}

    df = pd.read_csv(PROGRESS_FILE)

    return {
        row["domain"]: row["status"]
        for _, row in df.iterrows()
    }


def save_progress(progress):
    df = pd.DataFrame(
        [
            {"domain": domain, "status": status}
            for domain, status in progress.items()
        ]
    )

    df.to_csv(PROGRESS_FILE, index=False)


def load_collected_results():
    if not OUTPUT_FILE.exists():
        return []

    df = pd.read_csv(OUTPUT_FILE)

    return df.to_dict("records")


def save_collected_results(records):
    if not records:
        return

    df = pd.DataFrame(records)

    if OUTPUT_FILE.exists():
        old = pd.read_csv(OUTPUT_FILE)
        df = pd.concat([old, df], ignore_index=True)

    df = df.drop_duplicates(subset=["url"])

    df.to_csv(OUTPUT_FILE, index=False)


# --------------------------------------------------
# MAIN
# --------------------------------------------------

def main():
    existing_domains = load_existing_domains()
    phishing_domains = load_phishing_domains()

    target_new_domains = max(
        0,
        TARGET_TOTAL_DOMAINS - len(existing_domains),
    )

    print("Existing benign domains:", len(existing_domains))
    print("Target additional domains:", target_new_domains)

    candidates = select_candidate_domains(
        existing_domains,
        phishing_domains,
    )

    progress = load_progress()
    all_records = load_collected_results()

    successful_domains = set(
        record["requested_domain"]
        for record in all_records
    )

    successful_domains.update(existing_domains)

    print("Candidate domains:", len(candidates))
    print("Already successful:", len(successful_domains))

    for index, domain in enumerate(candidates, start=1):

        if len(successful_domains) >= TARGET_TOTAL_DOMAINS:
            break

        if progress.get(domain) == "completed":
            continue

        if domain in successful_domains:
            continue

        print(f"\n[{index}/{len(candidates)}] Checking {domain}")

        try:
            urls = collect_domain_urls(domain)

            new_records = []

            for url in urls:
                new_records.append({
                    "url": url,
                    "requested_domain": domain,
                    "label": 0,
                    "source": "sitemap",
                    "collection_date": pd.Timestamp.now().date().isoformat(),
                    "verification_status": "provisional",
                    "path_length": len(urlsplit(url).path),
                })

            if new_records:
                save_collected_results(new_records)
                all_records.extend(new_records)

                successful_domains.add(domain)
                progress[domain] = "completed"

                print("URLs retrieved:", len(new_records))

            else:
                progress[domain] = "no_urls"
                print("URLs retrieved: 0")

        except Exception as error:
            progress[domain] = "failed"
            print("Domain collection failed:", error)

        save_progress(progress)

        print(
            "Successful domains so far:",
            len(successful_domains),
            "/",
            TARGET_TOTAL_DOMAINS,
        )

        time.sleep(REQUEST_DELAY)

    print("\nCOLLECTION FINISHED")
    print("Existing domains:", len(existing_domains))
    print(
        "New domains collected:",
        len(successful_domains) - len(existing_domains),
    )
    print("Total domains:", len(successful_domains))

    if OUTPUT_FILE.exists():
        final_df = pd.read_csv(OUTPUT_FILE)

        print("New URLs collected:", len(final_df))
        print("\nURLs per new domain:")
        print(
            final_df["requested_domain"]
            .value_counts()
            .to_string()
        )

    print("\nOutput:", OUTPUT_FILE)
    print("Progress:", PROGRESS_FILE)


if __name__ == "__main__":
    main()
