# Scoring API

The FastAPI Scoring API serves the trained lexical model (`hgb_lexical_no_path_len` v`1.0.0`) using the **exact same feature extraction module** as training ([lexical_features.py](../src/lexical_features.py)), eliminating training-serving skew.

---

## 1. Endpoints

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | None | Returns API status, model loaded flag, model version, and current cache size. |
| `POST /register` | None (IP rate-limited) | Issues a fresh per-install API key (`pud_...`). Returned **once**; only its SHA-256 hash is stored. |
| `POST /score` | `X-API-Key` | Validates URL, checks TTL cache, runs lexical feature extraction + model, returns `score`, `label`, `domain`, `top_reasons`, `cached`, `latency_ms`, and `model_version`. |
| `GET /stats` | `X-API-Key` | Returns aggregate counts, label breakdown, average score, top domains by count, and cache hit rate. |
| `GET /dashboard/stats` | Loopback only | Returns 30-day scan counts, high-risk domains, score buckets, and label counts for the local dashboard. |
| `GET /dashboard/evaluation` | Loopback only | Serves strict-group offline metrics from `models/model_metadata.json`. |
| `GET /dashboard/` | Loopback only for data | Local dashboard UI; static assets with stats restricted to localhost. |

---

## 2. Core Design Concepts

1. **Strict Pydantic URL Validation (`ScoreRequest`):**
   - Rejects empty strings, whitespace/control characters, URLs over `2048` characters, non-`http`/`https` schemes (`ftp:`, `javascript:`, `data:`, `file:`), missing hostnames, consecutive dots (`..`), and invalid ports (`>65535`) with clean HTTP `422` JSON responses.
2. **In-Memory TTL + LRU Cache (`TTLCache`):**
   - Thread-safe `OrderedDict` cache (`default TTL = 300s`, `max_size = 4096`).
   - Keyed by **SHA-256 hash** of the URL so raw sensitive URLs are not held as dict keys in memory.
   - Sets `X-Cache: HIT` or `X-Cache: MISS` response headers.
3. **Per-Install API Keys:**
   - Generated via `secrets.token_urlsafe(32)`, stored only as SHA-256 digests in SQLite (`install_keys`), and verified in constant time with `secrets.compare_digest` (prevents timing attacks).
   - Also accepts comma-separated keys via `PHISHING_API_KEYS` environment variable for stateless testing/deployments.
4. **Sliding-Window Rate Limiting:**
   - Default: `60` `/score` requests per `60s` per API key (`10` `/register` requests per `60s` per IP).
   - Returns HTTP `429 Too Many Requests` with a `Retry-After` header.
5. **Privacy-Preserving Stats (`data/api_stats.db`):**
   - `score_stats` schema is strictly `(id, recorded_at, domain, score, label)`.
   - Full URLs, paths, query strings, tokens, and API keys are **never** stored or logged.
6. **Latency Measurement:**
   - Every response reports `latency_ms` (endpoint time via `time.perf_counter()`) and an `X-Process-Time-Ms` HTTP header (full middleware time).

---

## 3. Verified Latency Benchmark (200 Real Test URLs)

Measured by [benchmark_api.py](../src/benchmark_api.py) -> `data/processed/api_latency_benchmark.csv`:

| Mode | Requests | Mean | p50 | **p95** | p99 | Max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `cold_uncached` | 200 | 13.578 ms | 11.489 ms | **29.340 ms** | 34.618 ms | 83.212 ms |
| `warm_cached` | 200 | 2.730 ms | 2.483 ms | **3.584 ms** | 4.148 ms | 4.431 ms |

- Warm cache reduces **p95 latency by `8.2×`** (`29.340 ms` -> `3.584 ms`).
- Note: in-process `TestClient` latency excludes real network RTT / TLS overhead; deploy behind HTTPS in production.

---

## 4. Running Locally

```bash
# 1. Train & serialize the scoring model bundle (models/scoring_model.joblib)
uv run python src/train_scoring_model.py

# 2. Start the API server (disable access logs if you want zero request metadata)
uv run uvicorn --app-dir src api:app --host 127.0.0.1 --port 8000

# 3. Register a per-install API key
curl -s -X POST http://127.0.0.1:8000/register

# 4. Score a URL
curl -s -X POST http://127.0.0.1:8000/score \
  -H "Content-Type: application/json" \
  -H "X-API-Key: pud_YOUR_KEY_HERE" \
  -d '{"url":"http://paypal.verify-account.tk/login"}'

# 5. View aggregate domain-only stats
curl -s http://127.0.0.1:8000/stats -H "X-API-Key: pud_YOUR_KEY_HERE"
```

## 5. Tests & Benchmark

```bash
uv run pytest -v
uv run python src/benchmark_api.py
```

The tests cover auth, invalid URL rejection (`14` bad URL cases), score and
label shape, cache behavior, rate limiting, SQLite privacy, dashboard
aggregation/access controls, and snapshot collection safety. The latency
budget test is host-load-sensitive; interpret failures alongside the measured
latencies rather than treating one noisy run as a model regression.

## 6. Local Dashboard

Run the API bound to loopback, then open `http://127.0.0.1:8000/dashboard/`.
The scan page refreshes its aggregates every 30 seconds; the evaluation page
reads the saved model metadata. Dashboard endpoints reject non-loopback clients
and cross-origin requests. Do not bind this local dashboard to a public
interface.
