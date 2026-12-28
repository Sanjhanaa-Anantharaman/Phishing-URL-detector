
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from ipaddress import ip_address
import hashlib
import socket
import time

import pandas as pd
import requests


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

TRIAGE_FILE = PROCESSED_DIR / "url_triage.csv"
OUTPUT_DIR = ROOT_DIR / "data" / "interim" / "page_html"
INDEX_FILE = PROCESSED_DIR / "page_html_snapshot_index.csv"

TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_BYTES = 500_000
REQUEST_DELAY = 0.5
CHECKPOINT_EVERY = 25

USER_AGENT = "Mozilla/5.0 (compatible; URLResearchBot/1.0)"


def is_public_hostname(hostname):
    if not hostname:
        return False

    try:
        addresses = {
            result[4][0]
            for result in socket.getaddrinfo(
                hostname, None, type=socket.SOCK_STREAM
            )
        }

        if not addresses:
            return False

        return all(ip_address(address).is_global for address in addresses)

    except (socket.gaierror, ValueError, OSError):
        return False


def validate_url(url):
    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in {"http", "https"}:
            return False

        if not parsed.hostname:
            return False

        if parsed.username is not None or parsed.password is not None:
            return False

        return is_public_hostname(parsed.hostname)

    except ValueError:
        return False


def snapshot_filename(url):
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
    return f"{digest}.html"


def fetch_html(session, original_url):
    current_url = original_url
    redirect_count = 0

    try:
        for redirect_number in range(MAX_REDIRECTS + 1):

            if not validate_url(current_url):
                return {
                    "snapshot_status": "blocked_or_unreachable",
                    "snapshot_error": "URL failed public destination validation",
                    "final_url": current_url,
                    "redirect_count": redirect_count,
                }

            with session.get(
                current_url,
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True,
                headers={"User-Agent": USER_AGENT},
            ) as response:

                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get("Location")

                    if not location:
                        return {
                            "snapshot_status": "redirect_error",
                            "snapshot_error": "Missing Location header",
                            "final_url": current_url,
                            "redirect_count": redirect_count,
                        }

                    if redirect_number == MAX_REDIRECTS:
                        return {
                            "snapshot_status": "too_many_redirects",
                            "snapshot_error": "Redirect limit reached",
                            "final_url": current_url,
                            "redirect_count": redirect_count,
                        }

                    current_url = urljoin(current_url, location)
                    redirect_count += 1
                    continue

                if response.status_code >= 400:
                    return {
                        "snapshot_status": "http_error",
                        "snapshot_error": f"HTTP {response.status_code}",
                        "http_status": response.status_code,
                        "final_url": current_url,
                        "redirect_count": redirect_count,
                    }

                content_type = response.headers.get(
                    "Content-Type", ""
                ).lower()

                if "text/html" not in content_type:
                    return {
                        "snapshot_status": "not_html",
                        "snapshot_error": "Response is not HTML",
                        "http_status": response.status_code,
                        "content_type": content_type,
                        "final_url": current_url,
                        "redirect_count": redirect_count,
                    }

                chunks = []
                total_bytes = 0
                truncated = False

                for chunk in response.iter_content(chunk_size=8192):
                    if not chunk:
                        continue

                    remaining = MAX_BYTES - total_bytes

                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total_bytes += remaining
                        truncated = True
                        break

                    chunks.append(chunk)
                    total_bytes += len(chunk)

                    if total_bytes >= MAX_BYTES:
                        truncated = True
                        break

                html_bytes = b"".join(chunks)

                return {
                    "snapshot_status": "saved",
                    "snapshot_error": "",
                    "http_status": response.status_code,
                    "content_type": content_type,
                    "final_url": current_url,
                    "redirect_count": redirect_count,
                    "html_bytes": html_bytes,
                    "snapshot_size": len(html_bytes),
                    "truncated": truncated,
                }

    except requests.exceptions.Timeout:
        error = "Request timed out"
        status = "timeout"

    except requests.exceptions.SSLError:
        error = "SSL certificate error"
        status = "ssl_error"

    except requests.exceptions.RequestException as exc:
        error = str(exc)[:300]
        status = "request_error"

    except Exception as exc:
        error = str(exc)[:300]
        status = "inspection_error"

    return {
        "snapshot_status": status,
        "snapshot_error": error,
        "final_url": current_url,
        "redirect_count": redirect_count,
    }


def save_index(records):
    pd.DataFrame(records).to_csv(INDEX_FILE, index=False)


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    triage = pd.read_csv(TRIAGE_FILE)

    pending = triage[
        triage["url_triage_status"] == "pending_url_review"
    ].copy()

    print("Pending URLs:", len(pending))

    # Load previous snapshot records for resume support.
    if INDEX_FILE.exists():
        previous = pd.read_csv(INDEX_FILE)
        records = previous.to_dict("records")

        completed_urls = set(
            previous.loc[
                previous["snapshot_status"].isin(
                    ["saved", "not_html", "http_error",
                     "blocked_or_unreachable", "too_many_redirects",
                     "redirect_error"]
                ),
                "url",
            ].dropna()
        )

        print("Previously processed URLs:", len(completed_urls))

    else:
        records = []
        completed_urls = set()

    session = requests.Session()
    session.trust_env = False

    processed_this_run = 0

    for index, row in pending.iterrows():
        url = row["url"]

        if url in completed_urls:
            continue

        print(
            f"Fetching {processed_this_run + 1}: {url}"
        )

        result = fetch_html(session, url)

        html_bytes = result.pop("html_bytes", None)

        record = {
            "url": url,
            "registered_domain": row["registered_domain"],
            "snapshot_status": result.get("snapshot_status"),
            "snapshot_error": result.get("snapshot_error", ""),
            "http_status": result.get("http_status"),
            "content_type": result.get("content_type", ""),
            "final_url": result.get("final_url", ""),
            "redirect_count": result.get("redirect_count", 0),
            "snapshot_size": result.get("snapshot_size", 0),
            "truncated": result.get("truncated", False),
            "snapshot_path": "",
        }

        if html_bytes is not None:
            filename = snapshot_filename(url)
            file_path = OUTPUT_DIR / filename

            file_path.write_bytes(html_bytes)

            record["snapshot_path"] = str(file_path)

        records.append(record)
        completed_urls.add(url)
        processed_this_run += 1

        if processed_this_run % CHECKPOINT_EVERY == 0:
            save_index(records)
            print("Checkpoint saved.")

        time.sleep(REQUEST_DELAY)

    save_index(records)

    print("\nHTML snapshot collection finished.")
    print("New URLs processed:", processed_this_run)
    print("Total records:", len(records))

    print("\nSnapshot statuses:")
    print(
        pd.DataFrame(records)["snapshot_status"]
        .value_counts(dropna=False)
    )

    print("\nSaved index:", INDEX_FILE)
    print("HTML directory:", OUTPUT_DIR)


if __name__ == "__main__":
    main()
