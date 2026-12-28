
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from ipaddress import ip_address
from html.parser import HTMLParser
import socket
import time

import pandas as pd
import requests


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

INPUT_FILE = PROCESSED_DIR / "automated_local_review.csv"
OUTPUT_FILE = PROCESSED_DIR / "automated_page_review.csv"

TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_BYTES = 1_000_000
REQUEST_DELAY = 0.5
CHECKPOINT_EVERY = 25

USER_AGENT = "Mozilla/5.0 (compatible; URLResearchBot/1.0)"

SUSPICIOUS_PAGE_TERMS = [
    "verify your account",
    "confirm your password",
    "account suspended",
    "unusual activity",
    "update your credentials",
    "verify your identity",
]


class PageParser(HTMLParser):
    """Extract basic information from HTML without executing JavaScript."""

    def __init__(self):
        super().__init__()
        self.title = ""
        self.in_title = False
        self.forms = 0
        self.password_fields = 0
        self.input_fields = 0
        self.text_parts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "title":
            self.in_title = True

        if tag == "form":
            self.forms += 1

        if tag == "input":
            self.input_fields += 1
            if attrs.get("type", "").lower() == "password":
                self.password_fields += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        text = data.strip()

        if not text:
            return

        if self.in_title:
            self.title += text + " "

        self.text_parts.append(text)


def is_public_hostname(hostname):
    """Reject private, local and non-public IP destinations."""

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

        for address in addresses:
            parsed = ip_address(address)

            if not parsed.is_global:
                return False

        return True

    except (socket.gaierror, ValueError, OSError):
        return False


def validate_url(url):
    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in {"http", "https"}:
            return False

        if not parsed.hostname:
            return False

        # Reject URLs containing username/password information.
        if parsed.username is not None or parsed.password is not None:
            return False

        return is_public_hostname(parsed.hostname)

    except ValueError:
        return False


def inspect_page(session, original_url):
    result = {
        "page_inspection_status": "not_inspected",
        "http_status": None,
        "final_url": "",
        "redirect_count": 0,
        "content_type": "",
        "page_title": "",
        "form_count": 0,
        "password_field_count": 0,
        "input_field_count": 0,
        "page_keyword_flags": "",
        "inspection_error": "",
    }

    current_url = original_url

    try:
        for redirect_number in range(MAX_REDIRECTS + 1):

            if not validate_url(current_url):
                result["page_inspection_status"] = "blocked_or_unreachable"
                result["inspection_error"] = (
                    "Invalid URL, private destination or DNS resolution failed"
                )
                return result

            with session.get(
                current_url,
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True,
                headers={"User-Agent": USER_AGENT},
            ) as response:

                result["http_status"] = response.status_code
                result["content_type"] = response.headers.get(
                    "Content-Type", ""
                )
                result["final_url"] = current_url

                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get("Location")

                    if not location:
                        result["inspection_error"] = (
                            "Redirect without a Location header"
                        )
                        result["page_inspection_status"] = "redirect_error"
                        return result

                    if redirect_number == MAX_REDIRECTS:
                        result["page_inspection_status"] = "too_many_redirects"
                        return result

                    current_url = urljoin(current_url, location)
                    result["redirect_count"] += 1
                    continue

                if response.status_code >= 400:
                    result["page_inspection_status"] = "http_error"
                    return result

                content_type = result["content_type"].lower()

                if "text/html" not in content_type:
                    result["page_inspection_status"] = "not_html"
                    return result

                chunks = []
                total_bytes = 0

                for chunk in response.iter_content(chunk_size=8192):
                    if not chunk:
                        continue

                    total_bytes += len(chunk)

                    if total_bytes > MAX_BYTES:
                        remaining = MAX_BYTES - (total_bytes - len(chunk))
                        chunks.append(chunk[:remaining])
                        break

                    chunks.append(chunk)

                html = b"".join(chunks).decode(
                    response.encoding or "utf-8",
                    errors="replace"
                )

            parser = PageParser()
            parser.feed(html)

            page_text = " ".join(parser.text_parts).lower()

            matched_terms = [
                term for term in SUSPICIOUS_PAGE_TERMS
                if term in page_text
            ]

            result.update({
                "page_inspection_status": "inspected",
                "page_title": parser.title.strip()[:300],
                "form_count": parser.forms,
                "password_field_count": parser.password_fields,
                "input_field_count": parser.input_fields,
                "page_keyword_flags": "|".join(matched_terms),
            })

            return result

    except requests.exceptions.Timeout:
        result["page_inspection_status"] = "timeout"
        result["inspection_error"] = "Request timed out"

    except requests.exceptions.SSLError:
        result["page_inspection_status"] = "ssl_error"
        result["inspection_error"] = "SSL certificate error"

    except requests.exceptions.RequestException as error:
        result["page_inspection_status"] = "request_error"
        result["inspection_error"] = str(error)[:300]

    except Exception as error:
        result["page_inspection_status"] = "inspection_error"
        result["inspection_error"] = str(error)[:300]

    return result


def main():
    candidates = pd.read_csv(INPUT_FILE)

    # Resume safely from the previous checkpoint.
    if OUTPUT_FILE.exists():
        previous = pd.read_csv(OUTPUT_FILE)

        completed_urls = set(
            previous.loc[
                previous["page_inspection_status"] != "not_inspected",
                "url"
            ].dropna()
        )

        results = previous.to_dict("records")
        print("Previously inspected:", len(completed_urls))

    else:
        completed_urls = set()
        results = []

    session = requests.Session()
    session.trust_env = False

    for index, row in candidates.iterrows():
        url = row["url"]

        if url in completed_urls:
            continue

        print(f"Inspecting {index + 1}/{len(candidates)}: {url}")

        inspection = inspect_page(session, url)

        record = row.to_dict()
        record.update(inspection)
        results.append(record)

        completed_urls.add(url)

        if len(results) % CHECKPOINT_EVERY == 0:
            pd.DataFrame(results).to_csv(
                OUTPUT_FILE, index=False
            )
            print("Checkpoint saved.")

        time.sleep(REQUEST_DELAY)

    pd.DataFrame(results).to_csv(OUTPUT_FILE, index=False)

    print("\nInspection finished.")
    print("Total records:", len(results))
    print("\nPage inspection statuses:")
    print(
        pd.DataFrame(results)[
            "page_inspection_status"
        ].value_counts(dropna=False)
    )

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
