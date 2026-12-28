
from pathlib import Path
from urllib.parse import urlsplit
import json
import re
import time

import pandas as pd
import requests
import tldextract


ROOT_DIR = Path(__file__).resolve().parent.parent
INTERIM_DIR = ROOT_DIR / "data" / "interim"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

TRANCO_FILE = INTERIM_DIR / "tranco_formatted.csv"
OVERLAP_FILE = PROCESSED_DIR / "tranco_phishing_overlap.csv"

OUTPUT_FILE = INTERIM_DIR / "commoncrawl_candidates.csv"
PROGRESS_FILE = INTERIM_DIR / "commoncrawl_progress.csv"

BASE_URL = "https://index.commoncrawl.org"
USER_AGENT = "PhishingURLResearchProject/1.0 (educational research)"

MAX_URLS_PER_DOMAIN = 25
REQUEST_DELAY = 3
MAX_RETRIES = 3

# Curated websites for the initial experiment.
PREFERRED_DOMAINS = [
    "wikipedia.org",
    "bbc.com",
    "bbc.co.uk",
    "cnn.com",
    "nytimes.com",
    "theguardian.com",
    "reuters.com",
    "npr.org",
    "nationalgeographic.com",
    "britannica.com",
    "imdb.com",
    "rottentomatoes.com",
    "goodreads.com",
    "stackoverflow.com",
    "github.com",
    "mozilla.org",
    "python.org",
    "w3.org",
    "mit.edu",
    "harvard.edu",
    "stanford.edu",
    "coursera.org",
    "khanacademy.org",
    "edx.org",
    "wikipedia.com",
    "amazon.com",
    "ebay.com",
    "etsy.com",
    "walmart.com",
    "ikea.com",
    "adidas.com",
    "nike.com",
    "booking.com",
    "airbnb.com",
    "tripadvisor.com",
    "spotify.com",
    "soundcloud.com",
    "medium.com",
    "wordpress.com",
    "dropbox.com",
    "slack.com",
    "zoom.us",
    "notion.so",
    "canva.com",
    "figma.com",
    "salesforce.com",
    "hubspot.com",
    "shopify.com",
    "samsung.com",
    "sony.com",
    "dell.com",
    "hp.com",
    "lenovo.com",
    "intel.com",
    "nvidia.com",
    "tesla.com",
    "netflix.com",
    "disney.com",
    "hulu.com",
    "weather.com",
    "accuweather.com",
    "webmd.com",
    "mayoclinic.org",
    "healthline.com",
    "investopedia.com",
    "forbes.com",
    "businessinsider.com",
    "economist.com",
    "time.com",
    "wired.com",
    "arstechnica.com",
    "techcrunch.com",
    "engadget.com",
    "tomsguide.com",
    "allrecipes.com",
    "foodnetwork.com",
    "seriouseats.com",
    "zillow.com",
    "realtor.com",
    "indeed.com",
    "glassdoor.com",
    "linkedin.com",
    "duolingo.com",
    "unsplash.com",
    "pexels.com",
    "flickr.com",
    "deviantart.com",
    "archive.org",
    "openstreetmap.org",
    "yelp.com",
    "target.com",
    "bestbuy.com",
    "homedepot.com",
    "lowes.com",
    "costco.com",
]


def save_csv_safely(dataframe, output_file):
    """Write a CSV without leaving a partially written output file."""

    temporary_file = output_file.with_suffix(
        output_file.suffix + ".tmp"
    )

    dataframe.to_csv(temporary_file, index=False)
    temporary_file.replace(output_file)


def make_request_with_retries(session, url, params=None):
    """Retry temporary network and server errors."""

    retryable_statuses = {429, 500, 502, 503, 504}

    for attempt in range(MAX_RETRIES):
        try:
            response = session.get(
                url,
                params=params,
                timeout=60
            )

            # A 404 means no matching records for this query.
            if response.status_code == 404:
                return None

            if response.status_code in retryable_statuses:
                response.raise_for_status()

            response.raise_for_status()
            return response

        except requests.RequestException as error:

            if attempt == MAX_RETRIES - 1:
                raise

            if (
                isinstance(error, requests.HTTPError)
                and error.response is not None
                and error.response.status_code not in retryable_statuses
            ):
                raise

            wait_time = 5 * (2 ** attempt)

            print(
                f"Request failed: {error}. "
                f"Retrying in {wait_time} seconds..."
            )

            time.sleep(wait_time)

    return None


def get_latest_crawl(session):
    response = make_request_with_retries(
        session,
        f"{BASE_URL}/collinfo.json"
    )

    if response is None:
        raise RuntimeError(
            "Could not retrieve Common Crawl collection information."
        )

    collections = response.json()
    valid_collections = []

    for collection in collections:
        collection_id = collection.get("id", "")

        match = re.fullmatch(
            r"CC-MAIN-(\d{4})-(\d+)",
            collection_id
        )

        if match is None:
            continue

        year = int(match.group(1))
        week = int(match.group(2))

        valid_collections.append(
            ((year, week), collection)
        )

    if not valid_collections:
        raise RuntimeError(
            "No valid CC-MAIN collections found."
        )

    valid_collections.sort(
        key=lambda item: item[0],
        reverse=True
    )

    latest = valid_collections[0][1]

    print("Selected crawl:", latest["id"])

    return latest


def select_domains():
    tranco = pd.read_csv(TRANCO_FILE)
    overlap = pd.read_csv(OVERLAP_FILE)

    excluded_domains = set(
        overlap["domain"]
        .dropna()
        .astype(str)
        .str.lower()
        .str.strip()
    )

    tranco["domain"] = (
        tranco["domain"]
        .astype(str)
        .str.lower()
        .str.strip()
        .str.rstrip(".")
    )

    tranco_domains = set(tranco["domain"])

    selected = [
        domain
        for domain in PREFERRED_DOMAINS
        if domain in tranco_domains
        and domain not in excluded_domains
    ]

    # Spread the selection across the curated list.
    if len(selected) > 20:
        positions = [
            round(i * (len(selected) - 1) / 19)
            for i in range(20)
        ]

        selected = [
            selected[position]
            for position in positions
        ]

    print("\nSelected domains:")

    for domain in selected:
        print(domain)

    print("\nTotal selected:", len(selected))

    return selected


def get_query_prefixes(domain):
    """
    Search the HTTPS apex hostname and its www hostname.

    This intentionally does not search every subdomain.
    """

    return [
        f"https://{domain}/",
        f"https://www.{domain}/",
    ]


def retrieve_prefix(session, crawl, domain, prefix):
    """Retrieve URLs matching one HTTPS URL prefix."""

    endpoint = crawl["cdx-api"]

    params = [
        ("url", prefix),
        ("matchType", "prefix"),
        ("output", "json"),
        ("filter", "status:200"),
        ("filter", "mime:text/html"),
        ("fl", "url,timestamp,status,mime"),
        ("limit", str(MAX_URLS_PER_DOMAIN)),
    ]

    response = make_request_with_retries(
        session,
        endpoint,
        params=params
    )

    # No matching records.
    if response is None:
        return []

    records = []

    for line in response.text.splitlines():

        if not line.strip():
            continue

        try:
            record = json.loads(line)
        except ValueError:
            continue

        url = record.get("url")
        timestamp = record.get("timestamp")

        if not url or not timestamp:
            continue

        parsed = urlsplit(url)

        if parsed.scheme not in {"http", "https"}:
            continue

        extracted = tldextract.extract(url)

        registered_domain = (
            extracted.top_domain_under_public_suffix
        )

        if not registered_domain:
            continue

        records.append({
            "url": url,
            "domain": registered_domain.lower(),
            "requested_domain": domain,
            "label": 0,
            "source": "commoncrawl",
            "source_timestamp": timestamp,
            "crawl_id": crawl["id"],
            "path_length": len(parsed.path),
        })

    return records


def retrieve_domain(session, crawl, domain):
    """Retrieve URLs from the apex and www HTTPS prefixes."""

    all_records = []

    prefixes = get_query_prefixes(domain)

    for prefix_index, prefix in enumerate(prefixes, start=1):

        print(
            f"  Prefix {prefix_index}/{len(prefixes)}: {prefix}"
        )

        records = retrieve_prefix(
            session,
            crawl,
            domain,
            prefix
        )

        print("  URLs found:", len(records))

        all_records.extend(records)

        # Pause between prefix queries.
        if prefix_index < len(prefixes):
            time.sleep(REQUEST_DELAY)

    return all_records


def load_progress():
    """Load the domain-level progress file."""

    if PROGRESS_FILE.exists():
        return pd.read_csv(PROGRESS_FILE)

    return pd.DataFrame(
        columns=["domain", "status", "urls_found"]
    )


def save_progress(progress):
    save_csv_safely(progress, PROGRESS_FILE)


def save_results(all_records):
    if not all_records:
        return

    results = pd.DataFrame(all_records)

    results = results.drop_duplicates(
        subset=["url"]
    )

    save_csv_safely(results, OUTPUT_FILE)


def main():
    INTERIM_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    session = requests.Session()

    session.headers.update({
        "User-Agent": USER_AGENT
    })

    domains = select_domains()

    if not domains:
        print("No eligible domains selected.")
        return

    crawl = get_latest_crawl(session)

    # Load existing URL records.
    if OUTPUT_FILE.exists():
        existing = pd.read_csv(OUTPUT_FILE)
        all_records = existing.to_dict("records")
    else:
        all_records = []

    # Load previous domain-level progress.
    progress = load_progress()

    # Only completed domains in the current selection count.
    completed_domains = set(
        progress.loc[
            progress["status"] == "completed",
            "domain"
        ].dropna()
    ) & set(domains)

    pending_domains = [
        domain
        for domain in domains
        if domain not in completed_domains
    ]

    print("\nAlready completed:", len(completed_domains))
    print("Remaining:", len(pending_domains))

    for index, domain in enumerate(pending_domains, start=1):

        print(
            f"\n[{index}/{len(pending_domains)}] "
            f"Checking {domain}"
        )

        try:
            records = retrieve_domain(
                session,
                crawl,
                domain
            )

            print("Total URLs found:", len(records))

            all_records.extend(records)

            # Save successful records immediately.
            save_results(all_records)

            # Mark the domain completed, even if it returned zero URLs.
            new_entry = pd.DataFrame([{
                "domain": domain,
                "status": "completed",
                "urls_found": len(records),
            }])

            progress = progress[
                progress["domain"] != domain
            ]

            progress = pd.concat(
                [progress, new_entry],
                ignore_index=True
            )

            save_progress(progress)

        except requests.RequestException as error:

            print("Domain retrieval failed:", error)

            # Do not mark this domain completed.
            # It will be retried on the next execution.
            new_entry = pd.DataFrame([{
                "domain": domain,
                "status": "failed",
                "urls_found": 0,
            }])

            progress = progress[
                progress["domain"] != domain
            ]

            progress = pd.concat(
                [progress, new_entry],
                ignore_index=True
            )

            save_progress(progress)

        if index < len(pending_domains):
            time.sleep(REQUEST_DELAY)

    # Final save.
    if all_records:
        save_results(all_records)

    completed_now = set(
        progress.loc[
            progress["status"] == "completed",
            "domain"
        ].dropna()
    ) & set(domains)

    failed_now = set(
        progress.loc[
            progress["status"] == "failed",
            "domain"
        ].dropna()
    ) & set(domains)

    print("\n========== RETRIEVAL SUMMARY ==========")
    print("Selected domains:", len(domains))
    print("Completed domains:", len(completed_now))
    print("Failed domains:", len(failed_now))
    print("Unique URLs retrieved:", len(all_records))

    if all_records:
        results = pd.DataFrame(all_records)

        print(
            "Domains represented:",
            results["domain"].nunique()
        )

        print("Output:", OUTPUT_FILE)

        print("\nPath-length distribution:")
        print(results["path_length"].describe())

    print("Progress file:", PROGRESS_FILE)


if __name__ == "__main__":
    main()
