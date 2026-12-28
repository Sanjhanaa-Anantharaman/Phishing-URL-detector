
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


def check_leakage(df, group_column, strategy):
    train_df = df[df["split"] == "train"]
    test_df = df[df["split"] == "test"]

    train_groups = set(train_df[group_column].dropna())
    test_groups = set(test_df[group_column].dropna())
    overlap = train_groups & test_groups

    train_classes = sorted(train_df["label"].unique().tolist())
    test_classes = sorted(test_df["label"].unique().tolist())
    both_classes_present = (train_classes == [0, 1]) and (test_classes == [0, 1])

    row = {
        "strategy": strategy,
        "group_column": group_column,
        "test_size_target": TEST_SIZE,
        "random_state": RANDOM_STATE,
        "total_urls": len(df),
        "train_urls": len(train_df),
        "test_urls": len(test_df),
        "train_benign_urls": int((train_df["label"] == 0).sum()),
        "train_phishing_urls": int((train_df["label"] == 1).sum()),
        "test_benign_urls": int((test_df["label"] == 0).sum()),
        "test_phishing_urls": int((test_df["label"] == 1).sum()),
        "train_benign_pct": round(100.0 * (train_df["label"] == 0).mean(), 2),
        "test_benign_pct": round(100.0 * (test_df["label"] == 0).mean(), 2),
        "train_groups_total": len(train_groups),
        "test_groups_total": len(test_groups),
        "train_benign_groups": int(train_df.loc[train_df["label"] == 0, group_column].nunique()),
        "train_phishing_groups": int(train_df.loc[train_df["label"] == 1, group_column].nunique()),
        "test_benign_groups": int(test_df.loc[test_df["label"] == 0, group_column].nunique()),
        "test_phishing_groups": int(test_df.loc[test_df["label"] == 1, group_column].nunique()),
        "overlapping_groups": len(overlap),
        "both_classes_in_train_and_test": both_classes_present,
        "is_temporally_independent": False,
        "temporal_note": "GroupShuffleSplit uses a random seed over a single snapshot; NOT a chronological/temporal evaluation.",
    }

    print(f"\nLeakage check for {group_column} ({strategy}):")
    print("  Train groups:", len(train_groups), f"(benign={row['train_benign_groups']}, phishing={row['train_phishing_groups']})")
    print("  Test groups:", len(test_groups), f"(benign={row['test_benign_groups']}, phishing={row['test_phishing_groups']})")
    print("  Overlapping groups:", len(overlap))
    print("  Both classes in train and test:", both_classes_present)
    print("  Temporally independent:", False)

    return row


def print_split_summary(df, group_column, strategy):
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

    print(f"\nUnique groups ({group_column}):")
    print(
        df.groupby(["split", "label"])[group_column].nunique()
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

    strict_report = check_leakage(
        strict,
        "strict_group",
        "strict_registered_domain",
    )
    print_split_summary(strict, "strict_group", "strict_registered_domain")

    strict_path = (
        PROCESSED_DIR / "strict_group_split.csv"
    )

    strict.to_csv(strict_path, index=False)

    # Strategy 2: hosting-aware grouping.
    hosting = assign_group_split(
        combined,
        "group_domain",
    )

    hosting_report = check_leakage(
        hosting,
        "group_domain",
        "hosting_aware",
    )
    print_split_summary(hosting, "group_domain", "hosting_aware")

    hosting_path = (
        PROCESSED_DIR / "hosting_aware_group_split.csv"
    )

    hosting.to_csv(hosting_path, index=False)

    report_path = PROCESSED_DIR / "group_split_leakage_report.csv"
    pd.DataFrame([strict_report, hosting_report]).to_csv(report_path, index=False)

    print("\nSPLIT SUMMARY")
    print(f"Total URLs: {len(combined)} | Random state: {RANDOM_STATE} | Test size: {TEST_SIZE}")
    print("Strict grouping leakage:", strict_report["overlapping_groups"])
    print("Hosting-aware grouping leakage:", hosting_report["overlapping_groups"])
    print("NOTE: GroupShuffleSplit is NOT a temporal split.")

    print("\nSaved:")
    print(strict_path)
    print(hosting_path)
    print(report_path)


if __name__ == "__main__":
    main()
