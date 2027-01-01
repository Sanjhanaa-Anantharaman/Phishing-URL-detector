"""Tests for the Phishing URL Detector Scoring API.

Covers:
  - /health status and model loading
  - /register per-install API key issuance & hashed storage
  - X-API-Key enforcement (missing / invalid -> 401)
  - Strict Pydantic URL validation (invalid URLs rejected with 422)
  - /score response shape (score, label, domain, top_reasons, cached, latency_ms)
  - In-memory TTL cache hit/miss and expiration behavior
  - Sliding-window rate limiting (429 + Retry-After)
  - Privacy guarantee: SQLite score_stats stores ONLY domain, score, label, recorded_at
  - p95 latency measurement (cold uncached and warm cached)
"""

from pathlib import Path
import sqlite3
import sys
import time

from fastapi.testclient import TestClient
import numpy as np
import pytest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from api import create_app  # noqa: E402


@pytest.fixture()
def api_client(tmp_path):
    db_path = tmp_path / "test_stats.db"
    app = create_app(
        db_path=db_path,
        cache_ttl_seconds=10,
        rate_limit_score=500,
        rate_limit_register=50,
        rate_limit_window_seconds=60,
    )
    with TestClient(
        app,
        base_url="http://127.0.0.1:8000",
        client=("127.0.0.1", 50000),
    ) as client:
        key = client.post("/register").json()["api_key"]
        yield client, {"X-API-Key": key}, db_path, app


def test_health_endpoint(api_client):
    client, _, _, _ = api_client
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["model_loaded"] is True
    assert body["model_version"] == "1.0.0"


def test_api_key_required_and_hashed_at_rest(api_client):
    client, headers, db_path, _ = api_client
    raw_key = headers["X-API-Key"]

    # Missing key
    assert client.post("/score", json={"url": "https://example.com/"}).status_code == 401
    assert client.get("/stats").status_code == 401
    # Wrong key
    assert client.post("/score", json={"url": "https://example.com/"}, headers={"X-API-Key": "pud_wrong"}).status_code == 401

    # Raw key must never be stored in plaintext inside SQLite
    conn = sqlite3.connect(str(db_path))
    stored = conn.execute("SELECT key_hash FROM install_keys").fetchall()
    conn.close()
    assert len(stored) == 1
    assert stored[0][0] != raw_key
    assert len(stored[0][0]) == 64  # SHA-256 hex digest


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "not-a-url",
        "ftp://example.com/file.txt",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "http://",
        "https://",
        "https://ex ample.com/login",
        "https://example.com/bad\npath",
        "https://example..com/login",
        "https://example.com:99999/login",
        "https://example.com/" + ("a" * 2050),
    ],
)
def test_invalid_urls_rejected_cleanly(api_client, bad_url):
    client, headers, _, _ = api_client
    resp = client.post("/score", json={"url": bad_url}, headers=headers)
    assert resp.status_code == 422, f"Expected 422 for {bad_url!r}, got {resp.status_code}: {resp.text}"


def test_score_returns_score_label_and_reasons(api_client):
    client, headers, _, _ = api_client
    phish_url = "http://paypal.verify-account.tk/login?id=123456"
    resp = client.post("/score", json={"url": phish_url}, headers=headers)
    assert resp.status_code == 200
    assert "X-Process-Time-Ms" in resp.headers
    assert resp.headers["X-Cache"] == "MISS"

    body = resp.json()
    assert 0.0 <= body["score"] <= 1.0
    assert body["label"] in {"low", "medium", "high"}
    assert body["domain"] == "verify-account.tk"
    assert body["cached"] is False
    assert body["latency_ms"] >= 0.0
    assert len(body["top_reasons"]) >= 1
    codes = {r["code"] for r in body["top_reasons"]}
    assert "brand_in_subdomain" in codes
    assert "suspicious_tld" in codes


def test_ttl_cache_hit_and_expiration(tmp_path):
    app = create_app(
        db_path=tmp_path / "cache.db",
        cache_ttl_seconds=1,
        rate_limit_score=100,
    )
    with TestClient(app) as client:
        key = client.post("/register").json()["api_key"]
        headers = {"X-API-Key": key}
        url = "https://www.example.com/about"

        r1 = client.post("/score", json={"url": url}, headers=headers)
        assert r1.status_code == 200
        assert r1.json()["cached"] is False
        assert r1.headers["X-Cache"] == "MISS"

        r2 = client.post("/score", json={"url": url}, headers=headers)
        assert r2.status_code == 200
        assert r2.json()["cached"] is True
        assert r2.headers["X-Cache"] == "HIT"
        assert r2.json()["score"] == r1.json()["score"]

        # Wait past TTL and verify cache entry expires
        time.sleep(1.1)
        r3 = client.post("/score", json={"url": url}, headers=headers)
        assert r3.status_code == 200
        assert r3.json()["cached"] is False


def test_rate_limiting_returns_429_with_retry_after(tmp_path):
    app = create_app(
        db_path=tmp_path / "rl.db",
        rate_limit_score=3,
        rate_limit_window_seconds=60,
    )
    with TestClient(app) as client:
        key = client.post("/register").json()["api_key"]
        headers = {"X-API-Key": key}

        for _ in range(3):
            assert client.post("/score", json={"url": "https://example.com/"}, headers=headers).status_code == 200

        blocked = client.post("/score", json={"url": "https://example.com/"}, headers=headers)
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


def test_stats_store_only_domain_and_score(api_client):
    client, headers, db_path, _ = api_client
    secret_url = "https://example.org/private/reset-password?token=SUPER_SECRET_TOKEN_12345"
    resp = client.post("/score", json={"url": secret_url}, headers=headers)
    assert resp.status_code == 200

    # Check API response
    stats = client.get("/stats", headers=headers).json()
    assert stats["total_scored"] == 1
    assert stats["top_domains"][0]["domain"] == "example.org"

    # Inspect raw SQLite schema & rows directly
    conn = sqlite3.connect(str(db_path))
    cols = [row[1] for row in conn.execute("PRAGMA table_info(score_stats)").fetchall()]
    assert cols == ["id", "recorded_at", "domain", "score", "label"]
    rows = conn.execute("SELECT * FROM score_stats").fetchall()
    conn.close()

    serialized = str(rows)
    assert "example.org" in serialized
    assert "SUPER_SECRET_TOKEN_12345" not in serialized
    assert "reset-password" not in serialized
    assert secret_url not in serialized


def test_dashboard_aggregates_and_evaluation_report(api_client):
    client, _, _, app = api_client
    store = app.state.detector["store"]
    store.record_stat("phish.example", 0.99, "high")
    store.record_stat("phish.example", 0.91, "high")
    store.record_stat("benign.example", 0.25, "low")
    store.record_stat("review.example", 0.45, "medium")

    stats_response = client.get("/dashboard/stats")
    assert stats_response.status_code == 200
    stats = stats_response.json()
    assert stats["total_scanned"] == 4
    assert stats["label_counts"] == {"low": 1, "medium": 1, "high": 2}
    assert stats["daily_scan_counts"][-1]["count"] == 4
    assert stats["top_flagged_domains"][0] == {
        "domain": "phish.example",
        "count": 2,
        "avg_score": 0.95,
    }
    buckets = {item["range"]: item["count"] for item in stats["score_distribution"]}
    assert buckets["0.9-1.0"] == 2
    assert buckets["0.2-0.3"] == 1
    assert buckets["0.4-0.5"] == 1

    evaluation_response = client.get("/dashboard/evaluation")
    assert evaluation_response.status_code == 200
    evaluation = evaluation_response.json()
    assert evaluation["model_name"] == "hgb_lexical_no_path_len"
    assert evaluation["metrics"]["pr_auc"] == 0.9955
    assert client.get("/dashboard/").status_code == 200
    assert client.get("/dashboard/evaluation.html").status_code == 200


def test_dashboard_endpoints_reject_remote_and_cross_origin_requests(tmp_path):
    remote_app = create_app(db_path=tmp_path / "dashboard_remote.db")
    with TestClient(
        remote_app,
        base_url="http://127.0.0.1:8000",
        client=("192.0.2.10", 50000),
    ) as remote_client:
        assert remote_client.get("/dashboard/stats").status_code == 403

    local_app = create_app(db_path=tmp_path / "dashboard_local.db")
    with TestClient(
        local_app,
        base_url="http://127.0.0.1:8000",
        client=("127.0.0.1", 50000),
    ) as local_client:
        response = local_client.get(
            "/dashboard/stats",
            headers={"Origin": "http://attacker.example"},
        )
        assert response.status_code == 403


def test_p95_latency_within_budget(api_client):
    client, headers, _, _ = api_client

    # Warm up
    client.post("/score", json={"url": "https://example.com/"}, headers=headers)

    cold_latencies = []
    for i in range(60):
        t0 = time.perf_counter()
        r = client.post("/score", json={"url": f"https://site-{i}.example.com/page/{i}"}, headers=headers)
        cold_latencies.append((time.perf_counter() - t0) * 1000.0)
        assert r.status_code == 200
        assert r.json()["cached"] is False

    warm_latencies = []
    for i in range(60):
        t0 = time.perf_counter()
        r = client.post("/score", json={"url": f"https://site-{i}.example.com/page/{i}"}, headers=headers)
        warm_latencies.append((time.perf_counter() - t0) * 1000.0)
        assert r.status_code == 200
        assert r.json()["cached"] is True

    cold_p95 = float(np.percentile(cold_latencies, 95))
    warm_p95 = float(np.percentile(warm_latencies, 95))
    assert cold_p95 < 100.0, f"Cold p95 latency too high: {cold_p95:.2f} ms"
    assert warm_p95 < 25.0, f"Warm p95 latency too high: {warm_p95:.2f} ms"
