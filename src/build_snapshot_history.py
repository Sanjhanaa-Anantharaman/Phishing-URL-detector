"""Build a snapshot-aware phishing observation table from dated raw files.

Does NOT claim first_observed_date is the true first-seen date on the internet.
"""

from pathlib import Path
import hashlib
import re

import pandas as pd

from prepare_dataset import normalize_url, extract_host, extract_registered_domain, is_ip_address

ROOT_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT_DIR / "data" / "raw"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

MANIFEST_OUTPUT = PROCESSED_DIR / "phishing_snapshot_manifest.csv"
HISTORY_OUTPUT = PROCESSED_DIR / "phishing_snapshot_history.csv"

DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_snapshot_date(filename: str) -> str | None:
    m = DATE_RE.search(filename)
    return m.group(1) if m else None


def load_dated_snapshots():
    manifest_rows = []
    obs_frames = []

    # OpenPhish dated files
    op_dir = RAW_DIR / "openphish"
    seen_hashes = {}
    for path in sorted(op_dir.glob("feed_*.txt")):
        snap_date = extract_snapshot_date(path.name)
        if not snap_date:
            continue
        digest = sha256_file(path)
        urls = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        df = pd.DataFrame({
            "url": urls,
            "source": "openphish",
            "snapshot_date": snap_date,
            "source_timestamp": pd.NA,
        })
        df["normalized_url"] = df["url"].apply(normalize_url)
        df = df.dropna(subset=["normalized_url"]).drop_duplicates(subset=["normalized_url"])
        obs_frames.append(df[["normalized_url", "source", "snapshot_date", "source_timestamp"]])

        is_dup = digest in seen_hashes
        manifest_rows.append({
            "source": "openphish",
            "filename": path.name,
            "snapshot_date": snap_date,
            "byte_size": path.stat().st_size,
            "sha256": digest,
            "unique_normalized_urls": len(df),
            "identical_to_earlier_file": seen_hashes.get(digest, ""),
            "is_distinct_snapshot": not is_dup,
        })
        if not is_dup:
            seen_hashes[digest] = path.name

    # PhishTank dated files
    pt_dir = RAW_DIR / "phishtank"
    seen_hashes = {}
    for path in sorted(pt_dir.glob("online-valid_*.csv.gz")):
        snap_date = extract_snapshot_date(path.name)
        if not snap_date:
            continue
        digest = sha256_file(path)
        raw_df = pd.read_csv(path, compression="gzip", encoding="utf-8-sig")
        df = pd.DataFrame({
            "url": raw_df["url"],
            "source": "phishtank",
            "snapshot_date": snap_date,
            "source_timestamp": raw_df["submission_time"],
        })
        df["normalized_url"] = df["url"].apply(normalize_url)
        df = df.dropna(subset=["normalized_url"]).drop_duplicates(subset=["normalized_url"])
        obs_frames.append(df[["normalized_url", "source", "snapshot_date", "source_timestamp"]])

        is_dup = digest in seen_hashes
        manifest_rows.append({
            "source": "phishtank",
            "filename": path.name,
            "snapshot_date": snap_date,
            "byte_size": path.stat().st_size,
            "sha256": digest,
            "unique_normalized_urls": len(df),
            "identical_to_earlier_file": seen_hashes.get(digest, ""),
            "is_distinct_snapshot": not is_dup,
        })
        if not is_dup:
            seen_hashes[digest] = path.name

    manifest = pd.DataFrame(manifest_rows)
    observations = pd.concat(obs_frames, ignore_index=True) if obs_frames else pd.DataFrame()
    return manifest, observations


def main():
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    manifest, observations = load_dated_snapshots()

    manifest.to_csv(MANIFEST_OUTPUT, index=False)
    print("SNAPSHOT MANIFEST")
    print(manifest[["source", "filename", "snapshot_date", "byte_size", "unique_normalized_urls", "is_distinct_snapshot", "identical_to_earlier_file"]].to_string(index=False))

    if observations.empty:
        print("No dated snapshots found.")
        return

    history = (
        observations.groupby(["normalized_url", "source"], as_index=False)
        .agg(
            first_observed_date=("snapshot_date", "min"),
            last_observed_date=("snapshot_date", "max"),
            observation_days=("snapshot_date", "nunique"),
            source_timestamp=("source_timestamp", "first"),
        )
    )
    history["host"] = history["normalized_url"].apply(extract_host)
    history["registered_domain"] = history["normalized_url"].apply(extract_registered_domain)
    history["is_ip_host"] = history["host"].apply(is_ip_address)
    history["timestamp_type"] = history["source"].map({
        "openphish": "snapshot_observed_only",
        "phishtank": "submission_time_plus_snapshot_observed",
    })
    history["label"] = 1

    history.to_csv(HISTORY_OUTPUT, index=False)

    print("\nSNAPSHOT HISTORY SUMMARY")
    print("Total (normalized_url, source) rows:", len(history))
    print("Unique normalized_url across all dated snapshots:", history["normalized_url"].nunique())
    print("\nBy source and first_observed_date:")
    print(pd.crosstab(history["source"], history["first_observed_date"], margins=True).to_string())
    print("\nDistinct snapshot count per source:")
    print(manifest.groupby("source")["is_distinct_snapshot"].sum().to_string())

    print("\nSaved:")
    print(MANIFEST_OUTPUT)
    print(HISTORY_OUTPUT)


if __name__ == "__main__":
    main()
