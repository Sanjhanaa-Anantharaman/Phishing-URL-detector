
from pathlib import Path
from datetime import date
import requests


# Project directory
ROOT_DIR = Path(__file__).resolve().parent.parent

RAW_DIR = ROOT_DIR / "data" / "raw"

# Download URLs
PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.csv.gz"
OPENPHISH_URL = "https://openphish.com/feed.txt"

# Today's date
TODAY = date.today().isoformat()


def download_file(url, output_path):

    print(f"\nDownloading: {url}")

    try:
        response = requests.get(
            url,
            timeout=60
        )

        response.raise_for_status()

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        output_path.write_bytes(response.content)

        print(f"Saved: {output_path}")
        print(f"Size: {len(response.content)} bytes")

    except requests.RequestException as error:

        print(f"Download failed: {error}")


def collect_phishtank():

    folder = RAW_DIR / "phishtank"

    latest_file = folder / "online-valid.csv.gz"

    snapshot_file = folder / f"online-valid_{TODAY}.csv.gz"

    download_file(
        PHISHTANK_URL,
        latest_file
    )

    if latest_file.exists():

        snapshot_file.write_bytes(
            latest_file.read_bytes()
        )

        print(f"PhishTank snapshot saved: {snapshot_file}")


def collect_openphish():

    folder = RAW_DIR / "openphish"

    latest_file = folder / "feed.txt"

    snapshot_file = folder / f"feed_{TODAY}.txt"

    download_file(
        OPENPHISH_URL,
        latest_file
    )

    if latest_file.exists():

        snapshot_file.write_bytes(
            latest_file.read_bytes()
        )

        print(f"OpenPhish snapshot saved: {snapshot_file}")


def main():

    print("Starting data collection...")

    collect_phishtank()

    collect_openphish()

    print("\nData collection completed.")


if __name__ == "__main__":
    main()
