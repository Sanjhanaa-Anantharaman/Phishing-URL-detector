from pathlib import Path

import pandas as pd


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

INPUT_FILE = PROCESSED_DIR / "deep_page_inspection.csv"
OUTPUT_FILE = PROCESSED_DIR / "brand_context_review.csv"


BRANDS = [
    "facebook",
    "google",
    "instagram",
    "linkedin",
    "whatsapp",
    "microsoft",
    "amazon",
    "apple",
    "adobe",
    "netflix",
    "paypal",
]


def main():
    df = pd.read_csv(INPUT_FILE)

    for column in [
        "brand_term_flags",
        "page_title_deep",
        "registered_domain",
    ]:
        df[column] = df[column].astype("string").fillna("")

    df["password_field_count_deep"] = (
        pd.to_numeric(df["password_field_count_deep"], errors="coerce")
        .fillna(0)
    )

    df["post_form_count"] = (
        pd.to_numeric(df["post_form_count"], errors="coerce")
        .fillna(0)
    )

    df["suspicious_phrase_flags"] = (
        df["suspicious_phrase_flags"]
        .astype("string")
        .fillna("")
    )

    review_rows = []

    for _, row in df.iterrows():
        mentioned_brands = [
            brand
            for brand in BRANDS
            if brand in row["brand_term_flags"].split("|")
        ]

        if not mentioned_brands:
            continue

        title = row["page_title_deep"].lower()
        domain = row["registered_domain"].lower()

        title_brands = [
            brand for brand in mentioned_brands
            if brand in title
        ]

        # A domain substring match is only a weak relevance check.
        domain_matches = [
            brand for brand in mentioned_brands
            if brand in domain
        ]

        password_present = (
            row["password_field_count_deep"] > 0
        )

        post_form_present = (
            row["post_form_count"] > 0
        )

        suspicious_language = bool(
            row["suspicious_phrase_flags"]
        )

        if (
            title_brands
            and not domain_matches
            and password_present
        ):
            status = "priority_manual_review"
        elif (
            title_brands
            and not domain_matches
        ):
            status = "manual_review"
        else:
            status = "brand_mention_only"

        review_rows.append({
            "url": row["url"],
            "registered_domain": row["registered_domain"],
            "page_title": row["page_title_deep"],
            "mentioned_brands": "|".join(mentioned_brands),
            "title_brand_matches": "|".join(title_brands),
            "domain_brand_matches": "|".join(domain_matches),
            "password_field_present": password_present,
            "post_form_present": post_form_present,
            "suspicious_language_present": suspicious_language,
            "brand_context_status": status,
        })

    result = pd.DataFrame(review_rows)

    result.to_csv(OUTPUT_FILE, index=False)

    print("Brand context analysis completed.")
    print("Pages with brand mentions:", len(result))

    print("\nReview statuses:")
    print(result["brand_context_status"].value_counts())

    print("\nPriority manual review:")
    print(
        result[
            result["brand_context_status"] == "priority_manual_review"
        ][
            [
                "registered_domain",
                "url",
                "page_title",
                "mentioned_brands",
            ]
        ].head(30).to_string(index=False)
    )

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()