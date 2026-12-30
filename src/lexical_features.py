"""Lexical and structural URL feature extraction (zero network access).

Extracts purely lexical/structural signals from a URL string:
  - lengths & path/query structure
  - digit & special character ratios
  - Shannon entropy (URL, host, path)
  - subdomain count, IP host, non-default port, punycode, '@' userinfo
  - TLD & shortener / multi-tenant platform indicators
  - brand & suspicious keyword counts

Does NOT use source name, timestamps, HTML, or specific registered-domain strings.
"""

from collections import Counter
from ipaddress import ip_address
from urllib.parse import urlsplit, unquote
import math
import re

import pandas as pd
import tldextract

# Bundled Public Suffix List snapshot only — no runtime network downloads.
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None)

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "log-in", "verify", "verification",
    "account", "update", "secure", "security", "confirm", "password",
    "passwd", "credential", "webscr", "banking", "wallet", "suspend",
    "suspended", "locked", "unlock", "billing", "invoice", "auth",
    "authenticate", "reset", "recover", "support", "alert", "urgent",
    "claim", "bonus", "gift", "otp", "token",
)

BRAND_TOKENS = (
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook",
    "onedrive", "google", "gmail", "amazon", "netflix", "meta",
    "facebook", "instagram", "whatsapp", "bank", "chase", "wellsfargo",
    "citibank", "hsbc", "barclays", "coinbase", "binance", "metamask",
    "dhl", "fedex", "ups", "usps", "adobe", "dropbox", "docusign",
    "steam", "roblox", "telegram",
)

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click",
    "link", "buzz", "vip", "shop", "club", "icu", "cfd", "sbs",
    "cyou", "rest", "zip", "mov", "quest", "cam", "support",
}

COMMON_TLDS = {"com", "org", "net", "edu", "gov", "io", "co", "uk", "de", "fr"}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "qrco.de", "q-r.to", "ead.me", "wl.co",
    "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in",
}

MULTI_TENANT_PLATFORMS = {
    "web.app", "firebaseapp.com", "pages.dev", "vercel.app",
    "netlify.app", "github.io", "gitlab.io", "weebly.com",
    "blogspot.com", "r2.dev", "workers.dev", "surge.sh",
    "glitch.me", "repl.co", "duckdns.org", "ngrok.io",
    "start.page", "webwave.dev", "eu.cc",
}

_LONG_RANDOM_TOKEN_RE = re.compile(r"[a-f0-9]{12,}|[a-z0-9]{20,}", re.IGNORECASE)

FEATURE_COLUMNS = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "reg_domain_length",
    "tld_length",
    "subdomain_count",
    "subdomain_length",
    "path_depth",
    "query_param_count",
    "is_https",
    "is_ip_host",
    "is_ipv6_host",
    "has_at_symbol",
    "has_userinfo",
    "has_non_default_port",
    "has_punycode",
    "has_double_slash_path",
    "is_root_path",
    "has_query",
    "has_fragment",
    "is_suspicious_tld",
    "is_common_tld",
    "is_url_shortener",
    "is_multi_tenant_host",
    "dot_count",
    "hyphen_count_host",
    "hyphen_count_path",
    "underscore_count",
    "slash_count",
    "percent_count",
    "digit_count_url",
    "digit_count_host",
    "digit_ratio_url",
    "digit_ratio_host",
    "special_char_count",
    "url_entropy",
    "host_entropy",
    "path_entropy",
    "max_label_length",
    "avg_label_length",
    "suspicious_kw_count",
    "suspicious_kw_host",
    "suspicious_kw_path",
    "brand_in_subdomain",
    "brand_in_path",
    "brand_in_reg_domain",
    "has_hex_or_long_token",
]

# Ablation subset without direct path-length / root-URL shortcuts.
NO_PATH_LENGTH_FEATURES = [
    col for col in FEATURE_COLUMNS
    if col not in {"path_length", "is_root_path", "path_depth", "slash_count"}
]


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy H = -sum(p * log2(p)) in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_url_features(url: str) -> dict[str, float]:
    """Extract numeric lexical features from a single URL string."""
    s = "" if pd.isna(url) else str(url).strip()
    try:
        parsed = urlsplit(s)
    except ValueError:
        parsed = urlsplit("")

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or "/"
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    decoded_path = unquote(path).lower()
    decoded_query = unquote(query).lower()

    # IP address detection
    is_ip = 0
    is_ipv6 = 0
    if host:
        try:
            ip_obj = ip_address(host)
            is_ip = 1
            is_ipv6 = 1 if ip_obj.version == 6 else 0
        except ValueError:
            pass

    # Registered domain, subdomain, TLD
    if is_ip or not host:
        subdomain = ""
        reg_domain = ""
        tld = ""
    else:
        ext = _EXTRACTOR(host)
        subdomain = ext.subdomain.lower() if ext.subdomain else ""
        reg_domain = (
            ext.top_domain_under_public_suffix.lower()
            if ext.top_domain_under_public_suffix
            else ""
        )
        tld = ext.suffix.lower().split(".")[-1] if ext.suffix else ""

    sub_labels = [lbl for lbl in subdomain.split(".") if lbl]
    host_labels = [lbl for lbl in host.split(".") if lbl]
    path_segments = [seg for seg in path.split("/") if seg]
    query_params = [p for p in query.split("&") if p]

    has_non_default_port = 0
    try:
        port = parsed.port
        if port is not None and not (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)
        ):
            has_non_default_port = 1
    except ValueError:
        has_non_default_port = 1

    kw_host = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in host)
    kw_path = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in decoded_path or kw in decoded_query)
    kw_total = len(
        {kw for kw in SUSPICIOUS_KEYWORDS if kw in host or kw in decoded_path or kw in decoded_query}
    )

    digit_url = sum(ch.isdigit() for ch in s)
    digit_host = sum(ch.isdigit() for ch in host)
    special_chars = sum(s.count(ch) for ch in ("?", "=", "&", "%", "_", "-", "@", "!", "~", "*"))

    return {
        "url_length": float(len(s)),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "reg_domain_length": float(len(reg_domain)),
        "tld_length": float(len(tld)),
        "subdomain_count": float(len(sub_labels)),
        "subdomain_length": float(len(subdomain)),
        "path_depth": float(len(path_segments)),
        "query_param_count": float(len(query_params)),
        "is_https": float(scheme == "https"),
        "is_ip_host": float(is_ip),
        "is_ipv6_host": float(is_ipv6),
        "has_at_symbol": float("@" in s),
        "has_userinfo": float(parsed.username is not None),
        "has_non_default_port": float(has_non_default_port),
        "has_punycode": float("xn--" in host),
        "has_double_slash_path": float("//" in path),
        "is_root_path": float(len(path) <= 1 and not query),
        "has_query": float(bool(query)),
        "has_fragment": float(bool(fragment)),
        "is_suspicious_tld": float(tld in SUSPICIOUS_TLDS),
        "is_common_tld": float(tld in COMMON_TLDS),
        "is_url_shortener": float(reg_domain in URL_SHORTENERS),
        "is_multi_tenant_host": float(reg_domain in MULTI_TENANT_PLATFORMS and bool(subdomain)),
        "dot_count": float(s.count(".")),
        "hyphen_count_host": float(host.count("-")),
        "hyphen_count_path": float(path.count("-")),
        "underscore_count": float(s.count("_")),
        "slash_count": float(s.count("/")),
        "percent_count": float(s.count("%")),
        "digit_count_url": float(digit_url),
        "digit_count_host": float(digit_host),
        "digit_ratio_url": digit_url / max(len(s), 1),
        "digit_ratio_host": digit_host / max(len(host), 1),
        "special_char_count": float(special_chars),
        "url_entropy": shannon_entropy(s),
        "host_entropy": shannon_entropy(host),
        "path_entropy": shannon_entropy(path),
        "max_label_length": float(max((len(lbl) for lbl in host_labels), default=0)),
        "avg_label_length": sum(len(lbl) for lbl in host_labels) / max(len(host_labels), 1),
        "suspicious_kw_count": float(kw_total),
        "suspicious_kw_host": float(kw_host),
        "suspicious_kw_path": float(kw_path),
        "brand_in_subdomain": float(sum(1 for b in BRAND_TOKENS if b in subdomain)),
        "brand_in_path": float(sum(1 for b in BRAND_TOKENS if b in decoded_path or b in decoded_query)),
        "brand_in_reg_domain": float(sum(1 for b in BRAND_TOKENS if b in reg_domain)),
        "has_hex_or_long_token": float(bool(_LONG_RANDOM_TOKEN_RE.search(f"{path}?{query}"))),
    }


def extract_feature_matrix(urls) -> pd.DataFrame:
    """Vectorized wrapper returning a DataFrame with columns in FEATURE_COLUMNS order."""
    rows = [extract_url_features(u) for u in urls]
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS)


def extract_domain_for_stats(url: str) -> str:
    """Return only the registered domain (or IP address) for privacy-safe aggregate stats."""
    s = "" if pd.isna(url) else str(url).strip()
    try:
        host = (urlsplit(s).hostname or "").lower().rstrip(".")
    except ValueError:
        return "invalid"
    if not host:
        return "unknown"
    try:
        ip_address(host)
        return f"ip:{host}"
    except ValueError:
        pass
    ext = _EXTRACTOR(host)
    return ext.top_domain_under_public_suffix.lower() if ext.top_domain_under_public_suffix else host


_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def extract_top_reasons(url: str, features: dict[str, float] | None = None, max_reasons: int = 5) -> list[dict[str, str]]:
    """Return top human-readable lexical indicators explaining a URL's risk signals."""
    s = "" if pd.isna(url) else str(url).strip()
    if features is None:
        features = extract_url_features(s)

    try:
        parsed = urlsplit(s)
    except ValueError:
        return []

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or "/"
    query = parsed.query or ""
    decoded_path = unquote(path).lower()
    decoded_query = unquote(query).lower()

    if features["is_ip_host"]:
        subdomain = ""
        reg_domain = ""
        tld = ""
    else:
        ext = _EXTRACTOR(host)
        subdomain = ext.subdomain.lower() if ext.subdomain else ""
        reg_domain = ext.top_domain_under_public_suffix.lower() if ext.top_domain_under_public_suffix else ""
        tld = ext.suffix.lower().split(".")[-1] if ext.suffix else ""

    reasons: list[dict[str, str]] = []

    if features["is_ip_host"]:
        reasons.append({"code": "ip_host", "severity": "high", "message": "Uses a raw IP address instead of a domain name."})
    if features["has_at_symbol"] or features["has_userinfo"]:
        reasons.append({"code": "userinfo_at", "severity": "high", "message": "Contains '@' / userinfo syntax that can mask the real destination host."})
    if features["has_punycode"]:
        reasons.append({"code": "punycode", "severity": "high", "message": "Uses Punycode (xn--), which can spoof lookalike domains."})

    brand_sub = [b for b in BRAND_TOKENS if b in subdomain]
    brand_path = [b for b in BRAND_TOKENS if b in decoded_path or b in decoded_query]
    if brand_sub and not features["brand_in_reg_domain"]:
        reasons.append({"code": "brand_in_subdomain", "severity": "high", "message": f"Mentions brand token(s) ({', '.join(brand_sub[:3])}) in a subdomain rather than the registered domain."})
    if brand_path and not features["brand_in_reg_domain"]:
        reasons.append({"code": "brand_in_path", "severity": "medium", "message": f"Mentions brand token(s) ({', '.join(brand_path[:3])}) in the path/query of an unrelated domain."})

    if features["is_url_shortener"]:
        reasons.append({"code": "url_shortener", "severity": "medium", "message": f"Uses a URL shortener ({reg_domain}) that hides the final destination."})
    if features["is_multi_tenant_host"]:
        reasons.append({"code": "multi_tenant_host", "severity": "medium", "message": f"Hosted on a multi-tenant platform ({reg_domain}) frequently abused for phishing."})
    if features["has_non_default_port"]:
        reasons.append({"code": "non_default_port", "severity": "medium", "message": "Uses a non-standard network port."})
    if features["has_double_slash_path"]:
        reasons.append({"code": "double_slash_path", "severity": "medium", "message": "Contains '//' inside the URL path (possible redirect trick)."})

    kw_host = [kw for kw in SUSPICIOUS_KEYWORDS if kw in host]
    kw_path = [kw for kw in SUSPICIOUS_KEYWORDS if kw in decoded_path or kw in decoded_query]
    if kw_host:
        reasons.append({"code": "keyword_in_host", "severity": "medium", "message": f"Hostname contains sensitive term(s): {', '.join(kw_host[:3])}."})
    elif kw_path:
        reasons.append({"code": "keyword_in_path", "severity": "low", "message": f"Path/query contains account/action term(s): {', '.join(kw_path[:3])}."})

    if features["subdomain_count"] >= 3:
        reasons.append({"code": "deep_subdomain", "severity": "medium", "message": f"Has {int(features['subdomain_count'])} subdomain levels, which can obscure the real domain."})
    if features["has_hex_or_long_token"]:
        reasons.append({"code": "long_random_token", "severity": "low", "message": "Contains a long hex or random-looking token in the path/query."})
    if features["host_entropy"] >= 3.8 and not features["is_ip_host"]:
        reasons.append({"code": "high_host_entropy", "severity": "low", "message": f"High hostname randomness (entropy {features['host_entropy']:.2f} bits/char)."})
    if features["digit_ratio_host"] >= 0.25:
        reasons.append({"code": "high_host_digits", "severity": "low", "message": f"High proportion of digits in hostname ({features['digit_ratio_host']:.0%})."})
    if features["is_suspicious_tld"]:
        reasons.append({"code": "suspicious_tld", "severity": "low", "message": f"Uses a frequently abused top-level domain (.{tld})."})
    if scheme == "http":
        reasons.append({"code": "http_only", "severity": "low", "message": "Uses unencrypted HTTP instead of HTTPS."})
    if features["url_length"] >= 100:
        reasons.append({"code": "long_url", "severity": "low", "message": f"Unusually long URL ({int(features['url_length'])} characters)."})

    reasons.sort(key=lambda r: _SEVERITY_ORDER.get(r["severity"], 99))
    return reasons[:max_reasons]
