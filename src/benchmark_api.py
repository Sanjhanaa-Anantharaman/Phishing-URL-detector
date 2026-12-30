"""Measure cold (uncached) and warm (cached) /score latency percentiles.

Runs against FastAPI's in-process TestClient using real test URLs from
data/processed/strict_group_split.csv and saves data/processed/api_latency_benchmark.csv.
"""

from pathlib import Path
import tempfile
import time

from fastapi.testclient import TestClient
import numpy as np
import pandas as pd

from api import create_app

ROOT_DIR = Path(__file__).resolve().parent.parent
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
OUTPUT_CSV = PROCESSED_DIR / "api_latency_benchmark.csv"


def summarize(mode: str, latencies_ms: list[float]) -> dict:
    arr = np.array(latencies_ms, dtype=np.float64)
    return {
        "mode": mode,
        "requests": len(arr),
        "mean_ms": round(float(arr.mean()), 3),
        "p50_ms": round(float(np.percentile(arr, 50)), 3),
        "p95_ms": round(float(np.percentile(arr, 95)), 3),
        "p99_ms": round(float(np.percentile(arr, 99)), 3),
        "max_ms": round(float(arr.max()), 3),
    }


def main():
    df = pd.read_csv(PROCESSED_DIR / "strict_group_split.csv", low_memory=False)
    sample_urls = (
        df.loc[df["split"] == "test", "normalized_url"]
        .drop_duplicates()
        .sample(n=200, random_state=42)
        .tolist()
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        test_app = create_app(
            db_path=Path(tmpdir) / "bench.db",
            rate_limit_score=10_000,
        )
        with TestClient(test_app) as client:
            key = client.post("/register").json()["api_key"]
            headers = {"X-API-Key": key}

            # Warm up model/allocator once (not counted)
            client.post("/score", json={"url": "https://example.com/"}, headers=headers)

            # 1. Cold (all cache misses)
            cold_ms = []
            for url in sample_urls:
                t0 = time.perf_counter()
                resp = client.post("/score", json={"url": url}, headers=headers)
                elapsed = (time.perf_counter() - t0) * 1000.0
                assert resp.status_code == 200, f"Unexpected {resp.status_code}: {resp.text}"
                assert resp.json()["cached"] is False
                cold_ms.append(elapsed)

            # 2. Warm (all cache hits)
            warm_ms = []
            for url in sample_urls:
                t0 = time.perf_counter()
                resp = client.post("/score", json={"url": url}, headers=headers)
                elapsed = (time.perf_counter() - t0) * 1000.0
                assert resp.status_code == 200
                assert resp.json()["cached"] is True
                warm_ms.append(elapsed)

    summary = pd.DataFrame([
        summarize("cold_uncached", cold_ms),
        summarize("warm_cached", warm_ms),
    ])
    summary.to_csv(OUTPUT_CSV, index=False)

    print("SCORING API LATENCY BENCHMARK (200 real test URLs)")
    print(summary.to_string(index=False))
    print("\nSaved:", OUTPUT_CSV)


if __name__ == "__main__":
    main()
