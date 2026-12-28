
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
import json
import re

import pandas as pd


ROOT_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT_DIR / "data" / "processed" / "review"

TRIAGE_FILE = PROCESSED_DIR / "url_triage.csv"
SNAPSHOT_INDEX_FILE = PROCESSED_DIR / "page_html_snapshot_index.csv"

OUTPUT_FILE = PROCESSED_DIR / "deep_page_inspection.csv"

SUSPICIOUS_PHRASES = [
    "verify your account",
    "confirm your password",
    "account suspended",
    "unusual activity",
    "update your credentials",
    "verify your identity",
    "account will be closed",
    "confirm your identity",
    "reset your password",
    "login to continue",
]

# These are indicators to investigate, not proof of impersonation.
BRAND_TERMS = [
    "google",
    "microsoft",
    "apple",
    "paypal",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "linkedin",
    "dropbox",
    "adobe",
]


class DeepPageParser(HTMLParser):
    """Extract structural and visible-text evidence from static HTML."""

    def __init__(self, page_url):
        super().__init__()

        self.page_url = page_url
        self.page_host = (urlsplit(page_url).hostname or "").lower()

        self.title = ""
        self.in_title = False
        self.skip_text = 0
        self.text_parts = []

        self.form_count = 0
        self.post_form_count = 0
        self.external_form_action_count = 0

        self.password_field_count = 0
        self.email_field_count = 0
        self.username_field_count = 0

        self.external_script_count = 0
        self.external_link_count = 0

        # Detailed form and input information.
        self.forms = []
        self.input_fields = []
        self.current_form_index = None

    def is_external(self, value):
        if not value:
            return False

        try:
            absolute_url = urljoin(self.page_url, value)
            parsed = urlsplit(absolute_url)

            if parsed.scheme not in {"http", "https"}:
                return False

            host = (parsed.hostname or "").lower()

            return bool(host and host != self.page_host)

        except ValueError:
            return False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag in {"script", "style", "noscript"}:
            self.skip_text += 1

        if tag == "title":
            self.in_title = True

        if tag == "form":
            method = attrs.get("method", "get").strip().lower()
            action = attrs.get("action", "").strip()

            absolute_action = (
                urljoin(self.page_url, action)
                if action
                else self.page_url
            )

            parsed_action = urlsplit(absolute_action)

            form_details = {
                "form_index": len(self.forms) + 1,
                "method": method,
                "action": absolute_action,
                "action_host": parsed_action.hostname or "",
                "is_external": self.is_external(action),
                "enctype": attrs.get("enctype", ""),
                "target": attrs.get("target", ""),
            }

            self.forms.append(form_details)
            self.current_form_index = len(self.forms) - 1

            self.form_count += 1

            if method == "post":
                self.post_form_count += 1

            if action and self.is_external(action):
                self.external_form_action_count += 1

        if tag in {"input", "textarea", "select"}:
            input_type = attrs.get("type", "text").strip().lower()

            if tag == "textarea":
                input_type = "textarea"
            elif tag == "select":
                input_type = "select"

            field_name = attrs.get("name", "").strip()
            field_id = attrs.get("id", "").strip()
            autocomplete = attrs.get("autocomplete", "").strip().lower()

            field_details = {
                "tag": tag,
                "type": input_type,
                "name": field_name,
                "id": field_id,
                "autocomplete": autocomplete,
                "placeholder": attrs.get("placeholder", ""),
                "required": "required" in attrs,
                "form_index": (
                    self.current_form_index + 1
                    if self.current_form_index is not None
                    else None
                ),
            }

            self.input_fields.append(field_details)

            if input_type == "password":
                self.password_field_count += 1

            if input_type == "email":
                self.email_field_count += 1

            username_indicators = [
                field_name.lower(),
                field_id.lower(),
                autocomplete,
            ]

            if any(
                indicator in {
                    "username",
                    "user",
                    "login",
                    "user_name",
                }
                for indicator in username_indicators
            ):
                self.username_field_count += 1

        if tag == "script":
            if self.is_external(attrs.get("src", "")):
                self.external_script_count += 1

        if tag == "a":
            if self.is_external(attrs.get("href", "")):
                self.external_link_count += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

        if tag == "form":
            self.current_form_index = None

        if tag in {"script", "style", "noscript"} and self.skip_text > 0:
            self.skip_text -= 1

    def handle_data(self, data):
        text = data.strip()

        if not text or self.skip_text:
            return

        if self.in_title:
            self.title += text + " "

        self.text_parts.append(text)


def find_matches(text, terms):
    matches = []

    for term in terms:
        pattern = r"(?<!\w)" + re.escape(term) + r"(?!\w)"

        if re.search(pattern, text, flags=re.IGNORECASE):
            matches.append(term)

    return matches


def inspect_snapshot(row):
    result = {
        "deep_inspection_status": "not_inspected",
        "deep_inspection_error": "",
        "snapshot_truncated": None,
        "page_title_deep": "",
        "visible_text_length": 0,

        "form_count_deep": 0,
        "post_form_count": 0,
        "external_form_action_count": 0,

        "password_field_count_deep": 0,
        "email_field_count": 0,
        "username_field_count": 0,

        "external_script_count": 0,
        "external_link_count": 0,

        "form_details": "[]",
        "input_field_details": "[]",

        "suspicious_phrase_flags": "",
        "brand_term_flags": "",
    }

    status = row.get("snapshot_status")

    if status != "saved":
        result["deep_inspection_status"] = (
            "snapshot_" + str(status or "missing")
        )
        result["deep_inspection_error"] = (
            "No saved HTML snapshot is available"
        )
        return result

    snapshot_path = row.get("snapshot_path")

    if pd.isna(snapshot_path) or not str(snapshot_path).strip():
        result["deep_inspection_status"] = "snapshot_path_missing"
        result["deep_inspection_error"] = "Snapshot path is empty"
        return result

    path = Path(str(snapshot_path))

    if not path.is_absolute():
        path = ROOT_DIR / path

    if not path.is_file():
        result["deep_inspection_status"] = "snapshot_file_missing"
        result["deep_inspection_error"] = "HTML snapshot file not found"
        return result

    try:
        html = path.read_bytes().decode("utf-8", errors="replace")

        # Resolve relative links and form actions against the final URL.
        page_url = row.get("final_url")

        if pd.isna(page_url) or not str(page_url).strip():
            page_url = row.get("url")

        parser = DeepPageParser(str(page_url))
        parser.feed(html)
        parser.close()

        visible_text = " ".join(parser.text_parts)
        normalized_text = visible_text.lower()

        suspicious_matches = find_matches(
            normalized_text,
            SUSPICIOUS_PHRASES
        )

        brand_matches = find_matches(
            normalized_text,
            BRAND_TERMS
        )

        result.update({
            "deep_inspection_status": "inspected",
            "snapshot_truncated": row.get("truncated"),
            "page_title_deep": parser.title.strip()[:300],
            "visible_text_length": len(visible_text),

            "form_count_deep": parser.form_count,
            "post_form_count": parser.post_form_count,
            "external_form_action_count": (
                parser.external_form_action_count
            ),

            "password_field_count_deep": (
                parser.password_field_count
            ),
            "email_field_count": parser.email_field_count,
            "username_field_count": parser.username_field_count,

            "external_script_count": parser.external_script_count,
            "external_link_count": parser.external_link_count,

            "form_details": json.dumps(
                parser.forms,
                ensure_ascii=False
            ),

            "input_field_details": json.dumps(
                parser.input_fields,
                ensure_ascii=False
            ),

            "suspicious_phrase_flags": "|".join(suspicious_matches),
            "brand_term_flags": "|".join(brand_matches),
        })

    except Exception as error:
        result["deep_inspection_status"] = "inspection_error"
        result["deep_inspection_error"] = str(error)[:300]

    return result


def main():
    print("Loading URL triage records...")
    triage = pd.read_csv(TRIAGE_FILE)

    pending = triage[
        triage["url_triage_status"] == "pending_url_review"
    ].copy()

    print("Pending URLs:", len(pending))

    print("\nLoading HTML snapshot index...")
    snapshots = pd.read_csv(SNAPSHOT_INDEX_FILE)

    print("Snapshot records:", len(snapshots))

    # Keep one snapshot record per URL.
    snapshots = snapshots.drop_duplicates(
        subset=["url"],
        keep="last"
    )

    # Join snapshot information to pending URL records.
    combined = pending.merge(
        snapshots,
        on="url",
        how="left",
        suffixes=("", "_snapshot"),
        validate="one_to_one",
    )

    print("\nInspecting saved HTML...")

    results = []

    for _, row in combined.iterrows():
        result = inspect_snapshot(row)

        record = {
            "url": row["url"],
            "registered_domain": row.get("registered_domain"),
            "url_triage_status": row.get("url_triage_status"),
            "snapshot_status": row.get("snapshot_status"),
            "snapshot_path": row.get("snapshot_path"),
        }

        record.update(result)
        results.append(record)

        if len(results) % 100 == 0:
            print(f"Processed {len(results)}/{len(combined)} URLs")

    output = pd.DataFrame(results)
    output.to_csv(OUTPUT_FILE, index=False)

    print("\nDeep inspection completed.")
    print("Total pending URLs:", len(output))

    print("\nInspection statuses:")
    print(output["deep_inspection_status"].value_counts(dropna=False))

    inspected = output[
        output["deep_inspection_status"] == "inspected"
    ]

    if not inspected.empty:
        print("\nEvidence summary:")

        print(
            "Pages with password fields:",
            (inspected["password_field_count_deep"] > 0).sum()
        )

        print(
            "Pages with email fields:",
            (inspected["email_field_count"] > 0).sum()
        )

        print(
            "Pages with username fields:",
            (inspected["username_field_count"] > 0).sum()
        )

        print(
            "Pages with forms:",
            (inspected["form_count_deep"] > 0).sum()
        )

        print(
            "Pages with POST forms:",
            (inspected["post_form_count"] > 0).sum()
        )

        print(
            "Pages with external form actions:",
            (inspected["external_form_action_count"] > 0).sum()
        )

        print(
            "Pages with suspicious phrases:",
            (inspected["suspicious_phrase_flags"] != "").sum()
        )

        print(
            "Pages with brand terms:",
            (inspected["brand_term_flags"] != "").sum()
        )

    print("\nSaved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
