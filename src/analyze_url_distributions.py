from pathlib import Path
from urllib.parse import urlsplit
import math

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
INTERIM_DIR = ROOT_DIR / "data" / "interim"
DOCS_DIR = ROOT_DIR / "docs"

SUMMARY_OUTPUT = PROCESSED_DIR / "url_path_distribution_summary.csv"
DETAIL_OUTPUT = PROCESSED_DIR / "url_path_distribution.csv"
PLOT_OUTPUT = DOCS_DIR / "url_path_distribution.svg"


def calculate_path_length(url):
    if pd.isna(url):
        return None
    return len(urlsplit(str(url)).path)


def summarize_series(name, df):
    lengths = df["path_length"].dropna()
    total = len(lengths)
    root_count = int((lengths <= 1).sum())
    non_empty_count = total - root_count
    return {
        "dataset": name,
        "url_count": total,
        "unique_domains": (
            int(df["registered_domain"].nunique())
            if "registered_domain" in df.columns
            else int(df["requested_domain"].nunique())
            if "requested_domain" in df.columns
            else None
        ),
        "mean": round(float(lengths.mean()), 2),
        "median": round(float(lengths.median()), 2),
        "p25": round(float(lengths.quantile(0.25)), 2),
        "p75": round(float(lengths.quantile(0.75)), 2),
        "p90": round(float(lengths.quantile(0.90)), 2),
        "max": int(lengths.max()),
        "root_count": root_count,
        "root_pct": round(100.0 * root_count / total, 2) if total else 0.0,
        "non_empty_count": non_empty_count,
        "non_empty_pct": round(100.0 * non_empty_count / total, 2) if total else 0.0,
    }


def write_distribution_svg(series_dict, output_path):
    """Write a standalone SVG comparing path-length distributions (clipped at 150 chars for readability)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    width, height = 860, 440
    margin_l, margin_r, margin_t, margin_b = 70, 30, 55, 70
    plot_w = width - margin_l - margin_r
    plot_h = height - margin_t - margin_b

    bins = list(range(0, 151, 10))
    n_bins = len(bins) - 1

    palette = ["#d9534f", "#2b6cb0", "#2f855a"]
    colors = {
        label: palette[idx % len(palette)]
        for idx, label in enumerate(series_dict.keys())
    }

    hist_data = {}
    max_pct = 0.0
    for label, lengths in series_dict.items():
        clipped = lengths.clip(upper=150)
        counts = [0] * n_bins
        for val in clipped:
            idx = min(int(val // 10), n_bins - 1)
            counts[idx] += 1
        total = max(len(clipped), 1)
        pcts = [100.0 * c / total for c in counts]
        hist_data[label] = pcts
        max_pct = max(max_pct, max(pcts))

    y_max = math.ceil(max_pct / 10.0) * 10.0 or 10.0

    def x_pos(bin_idx, offset_frac=0.0):
        return margin_l + (bin_idx + offset_frac) * (plot_w / n_bins)

    def y_pos(pct):
        return margin_t + plot_h - (pct / y_max) * plot_h

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<style>text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; fill: #1f2937; }</style>',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{width/2}" y="26" text-anchor="middle" font-size="16" font-weight="600">URL Path Length Distribution Comparison (clipped at 150 chars)</text>',
        f'<text x="{width/2}" y="44" text-anchor="middle" font-size="11" fill="#4b5563">Normalized percentage of URLs per 10-character bin (benign sets are provisional/unapproved)</text>',
    ]

    # Grid lines and y ticks
    for tick in range(0, int(y_max) + 1, 10):
        y = y_pos(tick)
        lines.append(
            f'<line x1="{margin_l}" y1="{y:.1f}" x2="{width - margin_r}" y2="{y:.1f}" stroke="#e5e7eb" stroke-width="1"/>'
        )
        lines.append(
            f'<text x="{margin_l - 8}" y="{y + 4:.1f}" text-anchor="end" font-size="11" fill="#4b5563">{tick}%</text>'
        )

    # Grouped bars
    n_series = len(hist_data)
    group_w = plot_w / n_bins
    bar_w = (group_w * 0.82) / n_series
    pad = group_w * 0.09

    for s_idx, (label, pcts) in enumerate(hist_data.items()):
        color = colors.get(label, "#6b7280")
        for b_idx, pct in enumerate(pcts):
            bx = margin_l + b_idx * group_w + pad + s_idx * bar_w
            by = y_pos(pct)
            bh = (margin_t + plot_h) - by
            lines.append(
                f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w - 1:.1f}" height="{bh:.1f}" fill="{color}" opacity="0.88">'
                f'<title>{label} [{bins[b_idx]}-{bins[b_idx+1]}{"+" if b_idx == n_bins-1 else ""} chars]: {pct:.1f}%</title></rect>'
            )

    # Axes
    lines.append(
        f'<line x1="{margin_l}" y1="{margin_t + plot_h}" x2="{width - margin_r}" y2="{margin_t + plot_h}" stroke="#374151" stroke-width="1.2"/>'
    )
    lines.append(
        f'<line x1="{margin_l}" y1="{margin_t}" x2="{margin_l}" y2="{margin_t + plot_h}" stroke="#374151" stroke-width="1.2"/>'
    )

    # X ticks
    for b_idx in range(n_bins):
        tx = x_pos(b_idx, 0.5)
        lbl = f"{bins[b_idx]}+" if b_idx == n_bins - 1 else f"{bins[b_idx]}"
        lines.append(
            f'<text x="{tx:.1f}" y="{margin_t + plot_h + 18}" text-anchor="middle" font-size="10" fill="#4b5563">{lbl}</text>'
        )

    lines.append(
        f'<text x="{margin_l + plot_w / 2}" y="{height - 28}" text-anchor="middle" font-size="12" font-weight="500">URL Path Length (characters, 10-char bins; last bin is 140+)</text>'
    )
    lines.append(
        f'<text x="18" y="{margin_t + plot_h / 2}" text-anchor="middle" font-size="12" font-weight="500" transform="rotate(-90 18 {margin_t + plot_h / 2})">Percentage of URLs (%)</text>'
    )

    # Legend
    lx = margin_l + 10
    ly = margin_t + 12
    for idx, label in enumerate(hist_data.keys()):
        color = colors.get(label, "#6b7280")
        y_off = ly + idx * 18
        lines.append(
            f'<rect x="{width - margin_r - 280}" y="{y_off - 9}" width="12" height="12" fill="{color}" opacity="0.88"/>'
        )
        lines.append(
            f'<text x="{width - margin_r - 262}" y="{y_off + 1}" font-size="11">{label}</text>'
        )

    lines.append("</svg>")
    output_path.write_text("\n".join(lines), encoding="utf-8")


def main():
    v1_phish_path = PROCESSED_DIR / "v1_phishing.csv"
    v1_benign_path = PROCESSED_DIR / "v1_benign_provisional.csv"

    phishing = pd.read_csv(v1_phish_path if v1_phish_path.exists() else PROCESSED_DIR / "normalized_phishing.csv")
    phishing = phishing.drop_duplicates(subset=["normalized_url"]).copy()
    phishing["path_length"] = phishing["normalized_url"].apply(calculate_path_length)

    src_col = "sources" if "sources" in phishing.columns else "source"

    benign_orig = pd.read_csv(INTERIM_DIR / "sitemap_candidates.csv")
    benign_orig = benign_orig.drop_duplicates(subset=["url"]).copy()
    benign_orig["path_length"] = benign_orig["url"].apply(calculate_path_length)

    # Provisional reviewed benign candidates (3 reviewed domains, excluding HTTP 500 URL)
    cer = pd.read_csv(PROCESSED_DIR / "review" / "consolidated_evidence_report.csv", low_memory=False)
    provisional_rev = cer[
        (cer["automated_domain_automated_domain_status"] == "provisional_candidate")
        & (cer["retry_retry_status"].fillna("") != "http_error")
    ].drop_duplicates(subset=["url"]).copy()
    provisional_rev["path_length"] = provisional_rev["url"].apply(calculate_path_length)

    summary_rows = [
        summarize_series("phishing_v1_all", phishing),
        summarize_series("phishing_phishtank", phishing[phishing[src_col].astype("string").str.contains("phishtank", na=False)]),
        summarize_series("phishing_openphish", phishing[phishing[src_col].astype("string").str.contains("openphish", na=False)]),
        summarize_series("benign_sitemap_original", benign_orig),
        summarize_series("benign_provisional_reviewed", provisional_rev),
    ]

    svg_series = {
        "Phishing (all)": phishing["path_length"].dropna(),
        "Benign original (sitemap_candidates.csv)": benign_orig["path_length"].dropna(),
    }

    if v1_benign_path.exists():
        benign_v1 = pd.read_csv(v1_benign_path)
        benign_v1 = benign_v1.drop_duplicates(subset=["normalized_url"]).copy()
        benign_v1["path_length"] = benign_v1["normalized_url"].apply(calculate_path_length)
        summary_rows.append(summarize_series("benign_v1_provisional_all", benign_v1))
        svg_series["Provisional benign (89 reviewed URLs)"] = benign_v1["path_length"].dropna()
        svg_series = {
            "Phishing (all)": phishing["path_length"].dropna(),
            "Benign original (sitemap_candidates.csv)": benign_orig["path_length"].dropna(),
            f"Benign v1 provisional ({len(benign_v1)} URLs)": benign_v1["path_length"].dropna(),
        }
        print("DATASET COUNTS")
        print("Phishing v1 URLs:", len(phishing))
        print("Benign original (sitemap_candidates.csv):", len(benign_orig))
        print("Benign provisional reviewed (3 domains):", len(provisional_rev))
        print("Benign v1 provisional (expanded):", len(benign_v1))
    else:
        svg_series["Provisional benign (89 reviewed URLs)"] = provisional_rev["path_length"].dropna()

    summary_df = pd.DataFrame(summary_rows)
    summary_df.to_csv(SUMMARY_OUTPUT, index=False)

    print("\nPATH LENGTH DISTRIBUTION SUMMARY")
    print(summary_df.to_string(index=False))

    # Save row-level comparison data
    parts = [
        phishing[["path_length"]].assign(dataset_class="phishing"),
        benign_orig[["path_length"]].assign(dataset_class="benign_original"),
        provisional_rev[["path_length"]].assign(dataset_class="benign_provisional_reviewed"),
    ]
    if v1_benign_path.exists():
        parts.append(benign_v1[["path_length"]].assign(dataset_class="benign_v1_provisional"))
    comparison = pd.concat(parts, ignore_index=True)
    comparison.to_csv(DETAIL_OUTPUT, index=False)

    # Update color map dynamically so all 3 series render in distinct colors
    write_distribution_svg(svg_series, PLOT_OUTPUT)

    print("\nSaved:")
    print(SUMMARY_OUTPUT)
    print(DETAIL_OUTPUT)
    print(PLOT_OUTPUT)


if __name__ == "__main__":
    main()
