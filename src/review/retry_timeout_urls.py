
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

INPUT_FILE = PROCESSED_DIR / "access_failure_details.csv"
OUTPUT_FILE = PROCESSED_DIR / "retry_timeout_results.csv"

TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_BYTES = 1_000_000
REQUEST_DELAY = 2.0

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
            if not ip_address(address).is_global:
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

        if parsed.username is not None or parsed.password is not None:
            return False

        return is_public_hostname(parsed.hostname)

    except (ValueError, TypeError):
        return False


def inspect_page(session, original_url):
    result = {
        "retry_status": "not_inspected",
        "retry_http_status": None,
        "retry_final_url": "",
        "retry_redirect_count": 0,
        "retry_content_type": "",
        "retry_page_title": "",
        "retry_form_count": 0,
        "retry_password_field_count": 0,
        "retry_input_field_count": 0,
        "retry_keyword_flags": "",
        "retry_error": "",
    }

    current_url = original_url

    try:
        for redirect_number in range(MAX_REDIRECTS + 1):

            if not validate_url(current_url):
                result["retry_status"] = "blocked_or_unreachable"
                result["retry_error"] = (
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

                result["retry_http_status"] = response.status_code
                result["retry_content_type"] = response.headers.get(
                    "Content-Type", ""
                )
                result["retry_final_url"] = current_url

                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get("Location")

                    if not location:
                        result["retry_status"] = "redirect_error"
                        result["retry_error"] = (
                            "Redirect without a Location header"
                        )
                        return result

                    if redirect_number == MAX_REDIRECTS:
                        result["retry_status"] = "too_many_redirects"
                        return result

                    current_url = urljoin(current_url, location)
                    result["retry_redirect_count"] += 1
                    continue

                if response.status_code >= 400:
                    result["retry_status"] = "http_error"
                    return result

                if "text/html" not in result["retry_content_type"].lower():
                    result["retry_status"] = "not_html"
                    return result

                chunks = []
                total_bytes = 0

                for chunk in response.iter_content(chunk_size=8192):
                    if not chunk:
                        continue

                    remaining = MAX_BYTES - total_bytes

                    if remaining <= 0:
                        break

                    chunks.append(chunk[:remaining])
                    total_bytes += min(len(chunk), remaining)

                    if total_bytes >= MAX_BYTES:
                        break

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
                "retry_status": "inspected",
                "retry_page_title": parser.title.strip()[:300],
                "retry_form_count": parser.forms,
                "retry_password_field_count": parser.password_fields,
                "retry_input_field_count": parser.input_fields,
                "retry_keyword_flags": "|".join(matched_terms),
            })

            return result

    except requests.exceptions.Timeout:
        result["retry_status"] = "timeout"
        result["retry_error"] = "Request timed out again"

    except requests.exceptions.SSLError:
        result["retry_status"] = "ssl_error"
        result["retry_error"] = "SSL certificate error"

    except requests.exceptions.RequestException as error:
        result["retry_status"] = "request_error"
        result["retry_error"] = str(error)[:300]

    except Exception as error:
        result["retry_status"] = "inspection_error"
        result["retry_error"] = str(error)[:300]

    return result


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(INPUT_FILE)

    df = pd.read_csv(INPUT_FILE)

    required_columns = [
        "registered_domain",
        "page_normalized_url",
        "recommended_action",
    ]

    missing = [c for c in required_columns if c not in df.columns]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    candidates = df[
        df["recommended_action"] == "one_controlled_retry"
    ].copy()

    candidates = candidates.dropna(
        subset=["page_normalized_url"]
    )

    candidates = candidates.drop_duplicates(
        subset=["page_normalized_url"]
    )

    print("Timeout URLs selected:", len(candidates))

    if candidates.empty:
        print("No timeout URLs require a retry.")
        return

    session = requests.Session()
    session.trust_env = False

    results = []

    try:
        for index, (_, row) in enumerate(candidates.iterrows(), start=1):
            url = row["page_normalized_url"]

            print(f"\nRetrying {index}/{len(candidates)}: {url}")

            inspection = inspect_page(session, url)

            record = row.to_dict()
            record["retry_attempt"] = 1
            record.update(inspection)

            results.append(record)

            # Save after each URL so completed retries are not lost.
            pd.DataFrame(results).to_csv(
                OUTPUT_FILE,
                index=False
            )

            print("Result:", inspection["retry_status"])

            if index < len(candidates):
                time.sleep(REQUEST_DELAY)

    finally:
        session.close()

    results_df = pd.DataFrame(results)

    print("\nRetry completed.")
    print("Total retry attempts:", len(results_df))

    print("\nRetry statuses:")
    print(results_df["retry_status"].value_counts(dropna=False))

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
