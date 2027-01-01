
from pathlib import Path
from datetime import date
import csv
import gzip
import io

import requests


# Project directory
ROOT_DIR = Path(__file__).resolve().parent.parent

RAW_DIR = ROOT_DIR / "data" / "raw"

# Download URLs
PHISHTANK_URL = "https://data.dev.phishtank.com/data/online-valid.csv.gz"
OPENPHISH_URL = "https://openphish.com/feed.txt"
USER_AGENT = "Phishing-URL-Detector/0.1.0"

# Today's date
TODAY = date.today().isoformat()


def download_file(url):
    print(f"\nDownloading: {url}")
    try:
        response = requests.get(
            url,
            headers={"User-Agent": USER_AGENT},
            timeout=60,
        )
        response.raise_for_status()
        if not response.content:
            print("Download failed: the response body is empty.")
            return None
        return response.content
    except requests.RequestException as error:
        print(f"Download failed: {error}")
        return None


def save_snapshot(content, latest_file, snapshot_file):
    latest_file.parent.mkdir(parents=True, exist_ok=True)
    latest_file.write_bytes(content)
    print(f"Saved latest feed: {latest_file} ({len(content)} bytes)")

    if snapshot_file.exists():
        print(f"Keeping existing dated snapshot unchanged: {snapshot_file}")
        return
    snapshot_file.write_bytes(content)
    print(f"Saved dated snapshot: {snapshot_file}")


def collect_phishtank():
    folder = RAW_DIR / "phishtank"
    latest_file = folder / "online-valid.csv.gz"
    snapshot_file = folder / f"online-valid_{TODAY}.csv.gz"
    content = download_file(PHISHTANK_URL)
    if content is None:
        return False
    try:
        with gzip.open(io.BytesIO(content), "rt", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames or "url" not in reader.fieldnames:
                raise ValueError("Downloaded PhishTank data has no URL column.")
            valid_rows = sum(
                1
                for row in reader
                if (row.get("url") or "").startswith(("http://", "https://"))
            )
            if not valid_rows:
                raise ValueError("Downloaded PhishTank feed contains no valid URL records.")
    except (OSError, EOFError, UnicodeDecodeError, csv.Error, ValueError) as error:
        print(f"Invalid PhishTank feed; snapshot not saved: {error}")
        return False
    save_snapshot(content, latest_file, snapshot_file)
    return True


def collect_openphish():
    folder = RAW_DIR / "openphish"
    latest_file = folder / "feed.txt"
    snapshot_file = folder / f"feed_{TODAY}.txt"
    content = download_file(OPENPHISH_URL)
    if content is None:
        return False
    try:
        urls = [
            line.strip()
            for line in content.decode("utf-8").splitlines()
            if line.strip()
        ]
    except UnicodeDecodeError as error:
        print(f"Invalid OpenPhish feed; snapshot not saved: {error}")
        return False
    if not urls or any(not url.startswith(("http://", "https://")) for url in urls):
        print("Invalid OpenPhish feed; expected a non-empty list of HTTP(S) URLs.")
        return False
    save_snapshot(content, latest_file, snapshot_file)
    return True


def main():
    print("Starting data collection...")
    results = [collect_phishtank(), collect_openphish()]
    print("\nData collection completed.")
    if not all(results):
        raise SystemExit("One or more feeds failed validation or download.")


if __name__ == "__main__":
    main()
