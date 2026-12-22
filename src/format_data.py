
from pathlib import Path
from datetime import date

import pandas as pd


# Project directories
ROOT_DIR = Path(__file__).resolve().parent.parent

RAW_DIR = ROOT_DIR / "data" / "raw"
OUTPUT_DIR = ROOT_DIR / "data" / "interim"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

DOWNLOAD_DATE = date.today().isoformat()


# Common columns for all three datasets
COMMON_COLUMNS = [
    "url",
    "domain",
    "label",
    "source",
    "source_timestamp",
    "download_date",
    "verified",
    "online",
    "target",
    "rank"
]


def format_phishtank():

    file_path = RAW_DIR / "phishtank" / "online-valid.csv.gz"

    print("Reading PhishTank...")

    df = pd.read_csv(
        file_path,
        compression="gzip",
        encoding="utf-8-sig"
    )

    formatted = pd.DataFrame()

    formatted["url"] = df["url"]
    formatted["domain"] = pd.NA

    # PhishTank records are phishing examples
    formatted["label"] = 1

    formatted["source"] = "phishtank"
    formatted["source_timestamp"] = df["submission_time"]
    formatted["download_date"] = DOWNLOAD_DATE

    formatted["verified"] = df["verified"]
    formatted["online"] = df["online"]
    formatted["target"] = df["target"]

    formatted["rank"] = pd.NA

    formatted = formatted[COMMON_COLUMNS]

    output_path = OUTPUT_DIR / "phishtank_formatted.csv"

    formatted.to_csv(output_path, index=False)

    print(f"PhishTank saved: {len(formatted)} records")


def format_openphish():

    file_path = RAW_DIR / "openphish" / "feed.txt"

    print("Reading OpenPhish...")

    # Each line contains one phishing URL
    urls = file_path.read_text(
        encoding="utf-8"
    ).splitlines()

    formatted = pd.DataFrame()

    formatted["url"] = urls
    formatted["domain"] = pd.NA

    # OpenPhish feed records are phishing examples
    formatted["label"] = 1

    formatted["source"] = "openphish"
    formatted["source_timestamp"] = pd.NA
    formatted["download_date"] = DOWNLOAD_DATE

    formatted["verified"] = pd.NA
    formatted["online"] = pd.NA
    formatted["target"] = pd.NA

    formatted["rank"] = pd.NA

    formatted = formatted[COMMON_COLUMNS]

    output_path = OUTPUT_DIR / "openphish_formatted.csv"

    formatted.to_csv(output_path, index=False)

    print(f"OpenPhish saved: {len(formatted)} records")


def format_tranco():

    file_path = RAW_DIR / "tranco" / "tranco.csv"

    print("Reading Tranco...")

    # Tranco CSV normally has no header.
    # Column 1 = rank, Column 2 = domain.
    df = pd.read_csv(
        file_path,
        header=None,
        names=["rank", "domain"]
    )

    formatted = pd.DataFrame()

    # Tranco provides domains, not complete URLs.
    # Therefore, leave the URL column empty for now.
    formatted["url"] = pd.NA
    formatted["domain"] = df["domain"]

    # Provisional benign label, not a verified-safe label
    formatted["label"] = 0

    formatted["source"] = "tranco"
    formatted["source_timestamp"] = pd.NA
    formatted["download_date"] = DOWNLOAD_DATE

    formatted["verified"] = pd.NA
    formatted["online"] = pd.NA
    formatted["target"] = pd.NA

    formatted["rank"] = df["rank"]

    formatted = formatted[COMMON_COLUMNS]

    output_path = OUTPUT_DIR / "tranco_formatted.csv"

    formatted.to_csv(output_path, index=False)

    print(f"Tranco saved: {len(formatted)} records")


def main():

    format_phishtank()
    format_openphish()
    format_tranco()

    print("\nAll datasets have been formatted.")
    print(f"Output directory: {OUTPUT_DIR}")


if __name__ == "__main__":
    main()
