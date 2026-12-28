
from pathlib import Path

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit


ROOT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

TEST_SIZE = 0.20
RANDOM_STATE = 42


def assign_group_split(df, group_column):
    """
    Split each class separately while keeping every group
    entirely within either train or test.
    """
    result = df.copy()
    result["split"] = None

    for label in sorted(result["label"].unique()):
        class_indices = result.index[
            result["label"] == label
        ]

        class_data = result.loc[class_indices]

        splitter = GroupShuffleSplit(
            n_splits=1,
            test_size=TEST_SIZE,
            random_state=RANDOM_STATE,
        )

        train_positions, test_positions = next(
            splitter.split(
                class_data,
                groups=class_data[group_column],
            )
        )

        train_indices = class_data.index[train_positions]
        test_indices = class_data.index[test_positions]

        result.loc[train_indices, "split"] = "train"
        result.loc[test_indices, "split"] = "test"

    return result


def check_leakage(df, group_column):
    train_groups = set(
        df.loc[df["split"] == "train", group_column].dropna()
    )

    test_groups = set(
        df.loc[df["split"] == "test", group_column].dropna()
    )

    overlap = train_groups & test_groups

    print(f"\nLeakage check for {group_column}:")
    print("Train groups:", len(train_groups))
    print("Test groups:", len(test_groups))
    print("Overlapping groups:", len(overlap))

    return len(overlap)


def print_split_summary(df, strategy):
    print(f"\n{'=' * 45}")
    print(strategy.upper())
    print("=" * 45)

    print("\nURL counts:")
    print(
        pd.crosstab(
            df["split"],
            df["label"],
            margins=True,
        )
    )

    print("\nUnique groups:")
    print(
        df.groupby("split")["group_column"].nunique()
    )


def main():
    phishing = pd.read_csv(
        PROCESSED_DIR / "phishing_with_groups.csv"
    )

    benign = pd.read_csv(
        PROCESSED_DIR / "benign_with_groups.csv"
    )

    # Both datasets use the same grouping column names.
    phishing["label"] = 1
    benign["label"] = 0

    phishing["strict_group"] = phishing[
        "registered_domain"
    ].fillna("ip:" + phishing["host"].fillna("unknown"))

    benign["strict_group"] = benign[
        "registered_domain"
    ].fillna("ip:" + benign["host"].fillna("unknown"))

    combined = pd.concat(
        [phishing, benign],
        ignore_index=True,
        sort=False,
    )

    # Strategy 1: strict registered-domain grouping.
    strict = assign_group_split(
        combined,
        "strict_group",
    )

    strict_overlap = check_leakage(
        strict,
        "strict_group",
    )

    strict_path = (
        PROCESSED_DIR / "strict_group_split.csv"
    )

    strict.to_csv(strict_path, index=False)

    # Strategy 2: hosting-aware grouping.
    hosting = assign_group_split(
        combined,
        "group_domain",
    )

    hosting_overlap = check_leakage(
        hosting,
        "group_domain",
    )

    hosting_path = (
        PROCESSED_DIR / "hosting_aware_group_split.csv"
    )

    hosting.to_csv(hosting_path, index=False)

    print("\nSPLIT SUMMARY")
    print("Total URLs:", len(combined))
    print("Strict grouping leakage:", strict_overlap)
    print("Hosting-aware grouping leakage:", hosting_overlap)

    print("\nStrict split counts:")
    print(pd.crosstab(strict["split"], strict["label"]))

    print("\nHosting-aware split counts:")
    print(pd.crosstab(hosting["split"], hosting["label"]))

    print("\nSaved:")
    print(strict_path)
    print(hosting_path)


if __name__ == "__main__":
    main()
