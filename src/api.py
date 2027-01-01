"""FastAPI Scoring API for the Phishing URL Detector.

Features:
  - Strict Pydantic URL validation (rejects invalid/non-HTTP(S)/oversized URLs cleanly).
  - Exact same lexical feature module as training (src/lexical_features.py).
  - Returns risk score (0.0–1.0), risk label (low/medium/high), and top lexical reasons.
  - Thread-safe in-memory TTL + LRU cache keyed by SHA-256 hash of the URL.
  - Per-install API key auth (X-API-Key header, constant-time compare, hashed at rest).
  - Sliding-window rate limiting (429 Too Many Requests + Retry-After).
  - Privacy-preserving SQLite stats storing ONLY (recorded_at, domain, score, label).
  - Per-request latency measurement (latency_ms field + X-Process-Time-Ms header).
"""

from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.staticfiles import StaticFiles
import joblib
import numpy as np
from pydantic import BaseModel, Field, field_validator

from lexical_features import (
    extract_domain_for_stats,
    extract_top_reasons,
    extract_url_features,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_PATH = ROOT_DIR / "models" / "scoring_model.joblib"
DEFAULT_DB_PATH = ROOT_DIR / "data" / "api_stats.db"

MAX_URL_LENGTH = 2048
CACHE_TTL_SECONDS = int(os.getenv("PHISHING_CACHE_TTL_SECONDS", "300"))
CACHE_MAX_SIZE = int(os.getenv("PHISHING_CACHE_MAX_SIZE", "4096"))
RATE_LIMIT_SCORE = int(os.getenv("PHISHING_RATE_LIMIT_SCORE", "60"))
RATE_LIMIT_REGISTER = int(os.getenv("PHISHING_RATE_LIMIT_REGISTER", "10"))
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("PHISHING_RATE_LIMIT_WINDOW", "60"))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def score_to_label(score: float, threshold_medium: float, threshold_high: float) -> Literal["low", "medium", "high"]:
    if score >= threshold_high:
        return "high"
    if score >= threshold_medium:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------

class ScoreRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=MAX_URL_LENGTH, description="HTTP/HTTPS URL to score.")

    @field_validator("url")
    @classmethod
    def validate_http_url(cls, raw: str) -> str:
        cleaned = raw.strip()
        if not cleaned:
            raise ValueError("URL cannot be empty or whitespace.")
        if len(cleaned) > MAX_URL_LENGTH:
            raise ValueError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.")
        if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
            raise ValueError("URL must not contain whitespace or control characters.")
        try:
            parsed = urlsplit(cleaned)
        except ValueError as exc:
            raise ValueError("URL is malformed and could not be parsed.") from exc

        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError("Only http:// and https:// URLs are supported.")
        if not parsed.hostname:
            raise ValueError("URL must include a valid hostname.")
        if ".." in parsed.hostname:
            raise ValueError("URL hostname contains invalid consecutive dots.")
        # Validate explicit port range if present.
        try:
            port = parsed.port
            if port is not None and not (1 <= port <= 65535):
                raise ValueError("URL port must be between 1 and 65535.")
        except ValueError as exc:
            raise ValueError("URL contains an invalid port.") from exc

        return cleaned


class ReasonItem(BaseModel):
    code: str
    severity: Literal["low", "medium", "high"]
    message: str


class ScoreResponse(BaseModel):
    score: float = Field(..., ge=0.0, le=1.0)
    label: Literal["low", "medium", "high"]
    domain: str
    top_reasons: list[ReasonItem]
    cached: bool
    latency_ms: float
    model_version: str


class RegisterResponse(BaseModel):
    api_key: str
    note: str = "Store this key locally; only its SHA-256 hash is kept on the server."


class StatsResponse(BaseModel):
    total_scored: int
    label_counts: dict[str, int]
    avg_score: float
    top_domains: list[dict[str, object]]
    cache_hits: int
    cache_misses: int
    cache_hit_rate: float
    cache_size: int
    privacy_note: str = "Only registered domain, score, label, and timestamp are stored."


# ---------------------------------------------------------------------------
# Thread-safe TTL + LRU Cache (keyed by SHA-256 hash of URL)
# ---------------------------------------------------------------------------

class TTLCache:
    def __init__(self, ttl_seconds: int = 300, max_size: int = 4096):
        self.ttl_seconds = ttl_seconds
        self.max_size = max_size
        self._store: OrderedDict[str, tuple[float, dict]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> dict | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self.misses += 1
                return None
            expires_at, value = entry
            if now >= expires_at:
                del self._store[key]
                self.misses += 1
                return None
            self._store.move_to_end(key)
            self.hits += 1
            return value

    def set(self, key: str, value: dict) -> None:
        expires_at = time.monotonic() + self.ttl_seconds
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (expires_at, value)
            while len(self._store) > self.max_size:
                self._store.popitem(last=False)

    def size(self) -> int:
        with self._lock:
            return len(self._store)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
            self.hits = 0
            self.misses = 0


# ---------------------------------------------------------------------------
# Sliding-Window Rate Limiter
# ---------------------------------------------------------------------------

class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int, window_seconds: int):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


# ---------------------------------------------------------------------------
# Privacy-Preserving SQLite Store (API key hashes + domain-only stats)
# ---------------------------------------------------------------------------

class StatsAndKeyStore:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS install_keys (
                    key_hash TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL
                )
            """)
            # Strictly stores ONLY timestamp, registered domain, score, and label.
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS score_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recorded_at TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    score REAL NOT NULL,
                    label TEXT NOT NULL
                )
            """)
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_score_stats_domain ON score_stats(domain)")
            self._conn.commit()

    def issue_api_key(self) -> str:
        raw_key = f"pud_{secrets.token_urlsafe(32)}"
        key_hash = hash_value(raw_key)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "INSERT INTO install_keys (key_hash, created_at) VALUES (?, ?)",
                (key_hash, now),
            )
            self._conn.commit()
        return raw_key

    def is_valid_key_hash(self, candidate_hash: str) -> bool:
        with self._lock:
            rows = self._conn.execute("SELECT key_hash FROM install_keys").fetchall()
        matched = False
        for (stored_hash,) in rows:
            if secrets.compare_digest(candidate_hash, stored_hash):
                matched = True
        return matched

    def record_stat(self, domain: str, score: float, label: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "INSERT INTO score_stats (recorded_at, domain, score, label) VALUES (?, ?, ?, ?)",
                (now, domain, float(score), label),
            )
            self._conn.commit()

    def get_stats(self, top_n: int = 10) -> dict:
        with self._lock:
            total, avg_score = self._conn.execute(
                "SELECT COUNT(*), COALESCE(AVG(score), 0.0) FROM score_stats"
            ).fetchone()
            label_rows = self._conn.execute(
                "SELECT label, COUNT(*) FROM score_stats GROUP BY label"
            ).fetchall()
            domain_rows = self._conn.execute(
                """
                SELECT domain, COUNT(*) AS cnt, ROUND(AVG(score), 4) AS avg_score
                FROM score_stats
                GROUP BY domain
                ORDER BY cnt DESC, domain ASC
                LIMIT ?
                """,
                (top_n,),
            ).fetchall()

        label_counts = {"low": 0, "medium": 0, "high": 0}
        for lbl, cnt in label_rows:
            label_counts[lbl] = cnt

        return {
            "total_scored": int(total),
            "label_counts": label_counts,
            "avg_score": round(float(avg_score), 4),
            "top_domains": [
                {"domain": d, "count": int(c), "avg_score": float(a)}
                for d, c, a in domain_rows
            ],
        }

    def get_dashboard_stats(self, days: int = 30) -> dict:
        today = datetime.now(timezone.utc).date()
        first_day = today - timedelta(days=days - 1)
        end_day = today + timedelta(days=1)
        with self._lock:
            total, avg_score = self._conn.execute(
                "SELECT COUNT(*), COALESCE(AVG(score), 0.0) FROM score_stats"
            ).fetchone()
            label_rows = self._conn.execute(
                "SELECT label, COUNT(*) FROM score_stats GROUP BY label"
            ).fetchall()
            daily_rows = self._conn.execute(
                """
                SELECT date(recorded_at), COUNT(*)
                FROM score_stats
                WHERE recorded_at >= ? AND recorded_at < ?
                GROUP BY date(recorded_at)
                ORDER BY date(recorded_at)
                """,
                (first_day.isoformat(), end_day.isoformat()),
            ).fetchall()
            flagged_rows = self._conn.execute(
                """
                SELECT domain, COUNT(*) AS cnt, ROUND(AVG(score), 4) AS avg_score
                FROM score_stats
                WHERE label = 'high'
                GROUP BY domain
                ORDER BY cnt DESC, domain ASC
                LIMIT 10
                """
            ).fetchall()
            distribution_rows = self._conn.execute(
                """
                SELECT MIN(CAST(score * 10 AS INTEGER), 9) AS bucket, COUNT(*)
                FROM score_stats
                GROUP BY bucket
                ORDER BY bucket
                """
            ).fetchall()

        label_counts = {"low": 0, "medium": 0, "high": 0}
        label_counts.update({label: int(count) for label, count in label_rows})
        daily_counts = dict(daily_rows)
        score_distribution = dict(distribution_rows)
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_scanned": int(total),
            "avg_score": round(float(avg_score), 4),
            "label_counts": label_counts,
            "daily_scan_counts": [
                {
                    "date": (first_day + timedelta(days=offset)).isoformat(),
                    "count": int(daily_counts.get((first_day + timedelta(days=offset)).isoformat(), 0)),
                }
                for offset in range(days)
            ],
            "top_flagged_domains": [
                {"domain": domain, "count": int(count), "avg_score": float(score)}
                for domain, count, score in flagged_rows
            ],
            "score_distribution": [
                {
                    "range": f"{bucket / 10:.1f}-{(bucket + 1) / 10:.1f}",
                    "count": int(score_distribution.get(bucket, 0)),
                }
                for bucket in range(10)
            ],
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def require_local_dashboard(request: Request) -> None:
    try:
        client_ip = ip_address(request.client.host) if request.client else None
    except ValueError:
        client_ip = None
    if not client_ip or not client_ip.is_loopback:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Dashboard data is available only from this machine.",
        )

    local_hosts = {"127.0.0.1", "localhost", "::1"}
    if request.url.hostname not in local_hosts:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Use localhost or 127.0.0.1 to open the dashboard.",
        )

    origin = request.headers.get("origin")
    if origin:
        origin_url = urlsplit(origin)
        if (
            origin_url.scheme != "http"
            or origin_url.hostname not in local_hosts
            or origin_url.netloc != request.url.netloc
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin dashboard requests are not allowed.",
            )


# ---------------------------------------------------------------------------
# App Factory
# ---------------------------------------------------------------------------

def create_app(
    model_path: Path | None = None,
    db_path: Path | None = None,
    cache_ttl_seconds: int = CACHE_TTL_SECONDS,
    cache_max_size: int = CACHE_MAX_SIZE,
    rate_limit_score: int = RATE_LIMIT_SCORE,
    rate_limit_register: int = RATE_LIMIT_REGISTER,
    rate_limit_window_seconds: int = RATE_LIMIT_WINDOW_SECONDS,
) -> FastAPI:
    resolved_model_path = Path(model_path or os.getenv("PHISHING_MODEL_PATH", str(DEFAULT_MODEL_PATH)))
    resolved_db_path = Path(db_path or os.getenv("PHISHING_DB_PATH", str(DEFAULT_DB_PATH)))

    env_key_hashes = [
        hash_value(k.strip())
        for k in os.getenv("PHISHING_API_KEYS", "").split(",")
        if k.strip()
    ]

    state: dict = {
        "bundle": None,
        "cache": TTLCache(ttl_seconds=cache_ttl_seconds, max_size=cache_max_size),
        "score_limiter": SlidingWindowRateLimiter(rate_limit_score, rate_limit_window_seconds),
        "register_limiter": SlidingWindowRateLimiter(rate_limit_register, rate_limit_window_seconds),
        "store": StatsAndKeyStore(resolved_db_path),
        "env_key_hashes": env_key_hashes,
    }

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if resolved_model_path.exists():
            state["bundle"] = joblib.load(resolved_model_path)
        yield
        state["store"].close()

    app = FastAPI(
        title="Phishing URL Detector — Scoring API",
        version="1.0.0",
        description="Privacy-first lexical URL phishing scoring API (no raw URL logging or storage).",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def add_process_time_header(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.3f}"
        return response

    def require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> str:
        if not x_api_key or not x_api_key.strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-API-Key header. Call POST /register to obtain a per-install key.",
            )
        candidate_hash = hash_value(x_api_key.strip())
        env_match = False
        for expected in state["env_key_hashes"]:
            if secrets.compare_digest(candidate_hash, expected):
                env_match = True
        if not (env_match or state["store"].is_valid_key_hash(candidate_hash)):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key.",
            )
        return candidate_hash

    @app.get("/health")
    def health():
        bundle = state["bundle"]
        return {
            "status": "ok" if bundle is not None else "model_missing",
            "model_loaded": bundle is not None,
            "model_name": bundle["model_name"] if bundle else None,
            "model_version": bundle["model_version"] if bundle else None,
            "cache_size": state["cache"].size(),
        }

    @app.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
    def register_install(request: Request):
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = state["register_limiter"].allow(client_ip)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Registration rate limit exceeded.",
                headers={"Retry-After": str(retry_after)},
            )
        api_key = state["store"].issue_api_key()
        return RegisterResponse(api_key=api_key)

    @app.post("/score", response_model=ScoreResponse)
    def score_url(
        payload: ScoreRequest,
        response: Response,
        key_hash: str = Depends(require_api_key),
    ):
        t0 = time.perf_counter()

        allowed, retry_after = state["score_limiter"].allow(key_hash)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Slow down and retry later.",
                headers={"Retry-After": str(retry_after)},
            )

        bundle = state["bundle"]
        if bundle is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Model bundle not loaded. Run src/train_scoring_model.py first.",
            )

        url = payload.url
        cache_key = hash_value(url)
        cached_result = state["cache"].get(cache_key)

        if cached_result is not None:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            state["store"].record_stat(
                cached_result["domain"],
                cached_result["score"],
                cached_result["label"],
            )
            response.headers["X-Cache"] = "HIT"
            return ScoreResponse(
                **cached_result,
                cached=True,
                latency_ms=round(elapsed_ms, 3),
            )

        # Extract features using the EXACT same module used during training.
        features = extract_url_features(url)
        feature_cols = bundle["feature_columns"]
        X_row = np.array([[features[c] for c in feature_cols]], dtype=np.float64)
        raw_score = float(bundle["model"].predict_proba(X_row)[0, 1])
        score = round(raw_score, 4)
        label = score_to_label(
            raw_score,
            bundle["threshold_medium"],
            bundle["threshold_high"],
        )
        domain = extract_domain_for_stats(url)
        top_reasons = extract_top_reasons(url, features=features, max_reasons=5)

        result = {
            "score": score,
            "label": label,
            "domain": domain,
            "top_reasons": top_reasons,
            "model_version": bundle["model_version"],
        }
        state["cache"].set(cache_key, result)
        state["store"].record_stat(domain, score, label)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        response.headers["X-Cache"] = "MISS"
        return ScoreResponse(
            **result,
            cached=False,
            latency_ms=round(elapsed_ms, 3),
        )

    @app.get("/stats", response_model=StatsResponse)
    def get_stats(_key_hash: str = Depends(require_api_key)):
        stats = state["store"].get_stats(top_n=10)
        cache = state["cache"]
        total_lookups = cache.hits + cache.misses
        hit_rate = round(cache.hits / total_lookups, 4) if total_lookups else 0.0
        return StatsResponse(
            **stats,
            cache_hits=cache.hits,
            cache_misses=cache.misses,
            cache_hit_rate=hit_rate,
            cache_size=cache.size(),
        )

    @app.get("/dashboard/stats")
    def dashboard_stats(request: Request):
        require_local_dashboard(request)
        return state["store"].get_dashboard_stats(days=30)

    @app.get("/dashboard/evaluation")
    def dashboard_evaluation(request: Request):
        require_local_dashboard(request)
        metadata_path = ROOT_DIR / "models" / "model_metadata.json"
        if not metadata_path.exists():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Offline evaluation metadata is unavailable.",
            )
        with metadata_path.open(encoding="utf-8") as metadata_file:
            metadata = json.load(metadata_file)
        metrics = metadata.get("metrics_strict_group")
        if not isinstance(metrics, dict):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Offline evaluation metrics are unavailable.",
            )
        return {
            "model_name": metadata["model_name"],
            "model_version": metadata["model_version"],
            "trained_at_utc": metadata["trained_at_utc"],
            "train_rows": metadata["train_rows"],
            "test_rows": metadata["test_rows"],
            "feature_count": metadata["feature_count"],
            "metrics": metrics,
            "label_caveat": metadata["label_caveat"],
        }

    app.mount(
        "/dashboard",
        StaticFiles(directory=ROOT_DIR / "dashboard", html=True),
        name="dashboard-ui",
    )

    app.state.detector = state
    return app


app = create_app()
