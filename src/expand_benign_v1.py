"""Collect additional independent benign candidate domains with real sitemap + homepage URLs.

Non-destructive: writes to data/interim/sitemap_candidates_v1_extra.csv.
- Excludes all phishing registered domains (from phishing_snapshot_history.csv & normalized_phishing.csv).
- Excludes domains already in sitemap_candidates.csv and sitemap_candidates_expanded.csv.
- Pre-filters obvious gambling/adult/hosting domain names before fetching.
- Verifies homepage reachability (records actual URL, never invents paths).
- Tags all records as provisional_benign_v1 (NOT verified safe).
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlsplit
import gzip
import random
import re
import xml.etree.ElementTree as ET

import pandas as pd
import requests
import tldextract

ROOT_DIR = Path(__file__).resolve().parents[1]
INTERIM_DIR = ROOT_DIR / "data" / "interim"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

TRANCO_FILE = INTERIM_DIR / "tranco_formatted.csv"
EXISTING_ORIG = INTERIM_DIR / "sitemap_candidates.csv"
EXISTING_EXP = INTERIM_DIR / "sitemap_candidates_expanded.csv"
PHISH_NORM = PROCESSED_DIR / "normalized_phishing.csv"
PHISH_HIST = PROCESSED_DIR / "phishing_snapshot_history.csv"

OUTPUT_FILE = INTERIM_DIR / "sitemap_candidates_v1_extra.csv"

# Target total additional NEW domains (on top of the existing 11 + ~60 non-quarantined).
TARGET_NEW_DOMAINS = 190
MAX_URLS_PER_DOMAIN = 25
MAX_CANDIDATES_TO_TRY = 900
MAX_WORKERS = 10
REQUEST_TIMEOUT = 7
MAX_CHILD_SITEMAPS = 3
RANDOM_STATE = 2026

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; BenignURLResearchBot/1.0)"
}

EXCLUDED_DOMAIN_RE = re.compile(
    r"(slot|casino|kasino|poker|gambl|roulette|jackpot|betting|lotto|loto|"
    r"toto|judi|gacor|porn|xxx|adult|escort|hentai|nsfw|sex|hosting|webhost|"
    r"vps|proxy|vpn-free|crack|warez|keygen)",
    re.IGNORECASE,
)

extract_domain = tldextract.TLDExtract(suffix_list_urls=None)


def get_registered_domain(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    v = value.strip().lower().rstrip(".")
    if not v:
        return None
    return extract_domain(v).top_domain_under_public_suffix or None


def get_url_domain(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        return get_registered_domain(parsed.hostname)
    except Exception:
        return None


def fetch_url(url: str, session: requests.Session) -> requests.Response | None:
    try:
        r = session.get(
            url,
            headers=HEADERS,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
        if r.status_code != 200:
            return None
        if len(r.content) > 5_000_000:
            return None
        return r
    except requests.RequestException:
        return None


def parse_sitemap(response: requests.Response) -> tuple[str, list[str]]:
    content = response.content
    if response.url.endswith(".gz") or content[:2] == b"\x1f\x8b":
        try:
            content = gzip.decompress(content)
        except OSError:
            return "invalid", []
    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        return "invalid", []

    root_type = root.tag.split("}")[-1].lower()
    locs = []
    for elem in root.iter():
        if elem.tag.split("}")[-1].lower() == "loc" and elem.text:
            locs.append(elem.text.strip())

    if root_type == "sitemapindex":
        return "index", locs
    if root_type == "urlset":
        return "urls", locs
    return "invalid", []


def is_suspicious_homepage_title(html_text: str) -> bool:
    m = re.search(r"<title[^>]*>(.*?)</title>", html_text[:20000], re.IGNORECASE | re.DOTALL)
    if not m:
        return False
    title = re.sub(r"\s+", " ", m.group(1)).strip().lower()
    bad_terms = (
        "checking your browser",
        "just a moment",
        "attention required",
        "access denied",
        "403 forbidden",
        "slot ",
        "casino",
        "kasino",
        "poker",
        "judi",
        "gacor",
        "porn",
        "xxx",
    )
    return any(t in title for t in bad_terms)


def collect_one_domain(domain: str, today: str) -> list[dict]:
    session = requests.Session()
    # 1. Verify homepage first (gives us a genuine root/homepage URL & filters challenges/spam).
    home_url = f"https://{domain}/"
    home_resp = fetch_url(home_url, session)
    if home_resp is None:
        return []
    final_home = home_resp.url.strip()
    if get_url_domain(final_home) != domain:
        return []
    ctype = (home_resp.headers.get("Content-Type") or "").lower()
    if "text/html" not in ctype:
        return []
    if is_suspicious_homepage_title(home_resp.text):
        return []

    records = [{
        "url": final_home,
        "requested_domain": domain,
        "label": 0,
        "source": "homepage",
        "collection_date": today,
        "verification_status": "provisional_benign_v1",
        "path_length": len(urlsplit(final_home).path or "/"),
    }]
    seen = {final_home}

    # 2. Discover sitemaps via robots.txt
    sitemap_urls = []
    robots_resp = fetch_url(f"https://{domain}/robots.txt", session)
    if robots_resp is not None:
        for line in robots_resp.text.splitlines():
            s = line.strip()
            if s.lower().startswith("sitemap:"):
                sm = s.split(":", 1)[1].strip()
                if sm.startswith(("http://", "https://")):
                    sitemap_urls.append(sm)
    if not sitemap_urls:
        sitemap_urls = [f"https://{domain}/sitemap.xml"]

    sitemap_urls = list(dict.fromkeys(sitemap_urls))[:3]

    collected: list[str] = []
    child_checked = 0

    for sm_url in sitemap_urls:
        if len(collected) >= (MAX_URLS_PER_DOMAIN - 1):
            break
        resp = fetch_url(sm_url, session)
        if resp is None:
            continue
        sm_type, locs = parse_sitemap(resp)
        if sm_type == "urls":
            random.Random(f"{RANDOM_STATE}-{domain}").shuffle(locs)
            for u in locs:
                if u in seen:
                    continue
                if get_url_domain(u) != domain:
                    continue
                seen.add(u)
                collected.append(u)
                if len(collected) >= (MAX_URLS_PER_DOMAIN - 1):
                    break
        elif sm_type == "index":
            for child in locs:
                if child_checked >= MAX_CHILD_SITEMAPS or len(collected) >= (MAX_URLS_PER_DOMAIN - 1):
                    break
                child_checked += 1
                c_resp = fetch_url(child, session)
                if c_resp is None:
                    continue
                c_type, c_locs = parse_sitemap(c_resp)
                if c_type != "urls":
                    continue
                random.Random(f"{RANDOM_STATE}-{domain}-{child_checked}").shuffle(c_locs)
                for u in c_locs:
                    if u in seen:
                        continue
                    if get_url_domain(u) != domain:
                        continue
                    seen.add(u)
                    collected.append(u)
                    if len(collected) >= (MAX_URLS_PER_DOMAIN - 1):
                        break

    # Require at least 3 sitemap URLs so each domain contributes meaningful path diversity.
    if len(collected) < 3:
        return []

    for u in collected[: MAX_URLS_PER_DOMAIN - 1]:
        records.append({
            "url": u,
            "requested_domain": domain,
            "label": 0,
            "source": "sitemap",
            "collection_date": today,
            "verification_status": "provisional_benign_v1",
            "path_length": len(urlsplit(u).path or "/"),
        })

    return records


def load_domain_set(path: Path, col: str) -> set[str]:
    if not path.exists():
        return set()
    df = pd.read_csv(path, usecols=[col], low_memory=False)
    return set(df[col].dropna().astype(str).str.strip().str.lower().str.rstrip("."))


def main():
    today = pd.Timestamp.now().date().isoformat()
    existing = (
        load_domain_set(EXISTING_ORIG, "requested_domain")
        | load_domain_set(EXISTING_EXP, "requested_domain")
    )
    phishing = (
        load_domain_set(PHISH_NORM, "registered_domain")
        | load_domain_set(PHISH_HIST, "registered_domain")
    )

    tranco = pd.read_csv(TRANCO_FILE, usecols=["rank", "domain"], low_memory=False)
    # Mix top-50k (higher reliability) with mid-tail (diverse real-world sites)
    top = tranco.iloc[:50000]["domain"].dropna().astype(str).str.lower().str.strip()
    mid = tranco.iloc[50000:500000]["domain"].dropna().astype(str).str.lower().str.strip()

    rng = random.Random(RANDOM_STATE)
    top_list = top.drop_duplicates().tolist()
    mid_list = mid.drop_duplicates().tolist()
    rng.shuffle(top_list)
    rng.shuffle(mid_list)

    # Interleave 60% top-50k, 40% mid-tail to avoid only mega-sites or only obscure blogs.
    combined_raw = []
    ti = mi = 0
    while len(combined_raw) < MAX_CANDIDATES_TO_TRY * 2 and (ti < len(top_list) or mi < len(mid_list)):
        if ti < len(top_list):
            combined_raw.extend(top_list[ti : ti + 3])
            ti += 3
        if mi < len(mid_list):
            combined_raw.extend(mid_list[mi : mi + 2])
            mi += 2

    candidates = []
    seen_c = set()
    for d in combined_raw:
        if d in seen_c or d in existing or d in phishing:
            continue
        if EXCLUDED_DOMAIN_RE.search(d):
            continue
        if get_registered_domain(d) != d:
            continue
        seen_c.add(d)
        candidates.append(d)
        if len(candidates) >= MAX_CANDIDATES_TO_TRY:
            break

    print(f"Excluded existing={len(existing)}, phishing={len(phishing)}")
    print(f"Attempting up to {len(candidates)} Tranco candidates (target {TARGET_NEW_DOMAINS} new domains)...")

    all_records = []
    success_domains = 0
    attempted = 0

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        batch_size = 40
        idx = 0
        while idx < len(candidates) and success_domains < TARGET_NEW_DOMAINS:
            batch = candidates[idx : idx + batch_size]
            idx += batch_size
            futures = {pool.submit(collect_one_domain, d, today): d for d in batch}
            for fut in as_completed(futures):
                attempted += 1
                try:
                    recs = fut.result()
                except Exception:
                    recs = []
                if recs:
                    all_records.extend(recs)
                    success_domains += 1
                    if success_domains % 20 == 0 or success_domains == TARGET_NEW_DOMAINS:
                        print(f"  Progress: {success_domains}/{TARGET_NEW_DOMAINS} domains ({len(all_records)} URLs) after {attempted} attempted")

    df = pd.DataFrame(all_records)
    if not df.empty:
        df = df.drop_duplicates(subset=["url"])
    df.to_csv(OUTPUT_FILE, index=False)

    print("\nEXPANSION COMPLETE")
    print("Attempted:", attempted)
    print("New domains collected:", df["requested_domain"].nunique() if not df.empty else 0)
    print("New URLs collected:", len(df))
    if not df.empty:
        print("By source:\n", df["source"].value_counts().to_string())
        print("Root URL count (path_length <= 1):", int((df["path_length"] <= 1).sum()))
    print("Saved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
