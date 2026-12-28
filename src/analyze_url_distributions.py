
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
INTERIM_DIR = ROOT_DIR / "data" / "interim"


def calculate_path_length(url):
    if pd.isna(url):
        return None

    return len(urlsplit(url).path)


def main():
    phishing = pd.read_csv(
        PROCESSED_DIR / "normalized_phishing.csv"
    )

    benign = pd.read_csv(
        INTERIM_DIR / "sitemap_candidates.csv"
    )

    # Calculate path length using the same method for both classes.
    phishing["path_length"] = phishing["normalized_url"].apply(
        calculate_path_length
    )

    benign["path_length"] = benign["url"].apply(
        calculate_path_length
    )

    # Remove duplicate URLs.
    phishing = phishing.drop_duplicates(
        subset=["normalized_url"]
    )

    benign = benign.drop_duplicates(
        subset=["url"]
    )

    print("DATASET COUNTS")
    print("Phishing URLs:", len(phishing))
    print("Benign candidates:", len(benign))

    print("\nBENIGN URL COUNTS BY DOMAIN")
    print(benign["requested_domain"].value_counts())

    print("\nPATH LENGTH DISTRIBUTION")

    for name, dataframe in [
        ("Phishing", phishing),
        ("Benign candidates", benign),
    ]:
        print(f"\n{name}:")
        print(
            dataframe["path_length"].describe(
                percentiles=[0.25, 0.50, 0.75, 0.90]
            )
        )

        root_count = (
            dataframe["path_length"] <= 1
        ).sum()

        print("Root URLs:", root_count)
        print("URLs with paths:", len(dataframe) - root_count)

    # Save the comparison data.
    phishing["dataset_class"] = "phishing"
    benign["dataset_class"] = "benign_candidate"

    comparison = pd.concat(
        [
            phishing[["path_length", "dataset_class"]],
            benign[["path_length", "dataset_class"]],
        ],
        ignore_index=True,
    )

    comparison.to_csv(
        PROCESSED_DIR / "url_path_distribution.csv",
        index=False,
    )

    print(
        "\nSaved:",
        PROCESSED_DIR / "url_path_distribution.csv",
    )


if __name__ == "__main__":
    main()
