"""Tests for dated snapshot collection and protection against stale copies."""

from pathlib import Path
import gzip
import sys

import requests

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import collect_data  # noqa: E402


class FakeResponse:
    def __init__(self, content: bytes):
        self.content = content

    def raise_for_status(self):
        return None


def setup_collector(monkeypatch, tmp_path):
    monkeypatch.setattr(collect_data, "RAW_DIR", tmp_path / "raw")
    monkeypatch.setattr(collect_data, "TODAY", "2027-01-01")


def test_failed_download_does_not_copy_previous_feed_as_today(monkeypatch, tmp_path):
    setup_collector(monkeypatch, tmp_path)
    latest = tmp_path / "raw" / "openphish" / "feed.txt"
    latest.parent.mkdir(parents=True)
    latest.write_text("https://old.example/login\n", encoding="utf-8")

    def fail_download(_url, **_kwargs):
        raise requests.ConnectionError("feed is unavailable")

    monkeypatch.setattr(collect_data.requests, "get", fail_download)

    assert collect_data.collect_openphish() is False
    assert latest.read_text(encoding="utf-8") == "https://old.example/login\n"
    assert not (latest.parent / "feed_2027-01-01.txt").exists()


def test_valid_download_saves_snapshot_without_overwriting_existing_date(monkeypatch, tmp_path):
    setup_collector(monkeypatch, tmp_path)
    content = b"https://new.example/login\n"
    monkeypatch.setattr(
        collect_data.requests,
        "get",
        lambda _url, **_kwargs: FakeResponse(content),
    )

    assert collect_data.collect_openphish() is True
    latest = tmp_path / "raw" / "openphish" / "feed.txt"
    snapshot = tmp_path / "raw" / "openphish" / "feed_2027-01-01.txt"
    assert latest.read_bytes() == content
    assert snapshot.read_bytes() == content

    snapshot.write_bytes(b"first snapshot is immutable")
    updated_content = b"https://another.example/account\n"
    monkeypatch.setattr(
        collect_data.requests,
        "get",
        lambda _url, **_kwargs: FakeResponse(updated_content),
    )
    assert collect_data.collect_openphish() is True
    assert latest.read_bytes() == updated_content
    assert snapshot.read_bytes() == b"first snapshot is immutable"


def test_invalid_phishtank_download_is_not_saved(monkeypatch, tmp_path):
    setup_collector(monkeypatch, tmp_path)
    monkeypatch.setattr(
        collect_data.requests,
        "get",
        lambda _url, **_kwargs: FakeResponse(b"not a gzip feed"),
    )

    assert collect_data.collect_phishtank() is False
    assert not (tmp_path / "raw" / "phishtank" / "online-valid.csv.gz").exists()
    assert not (tmp_path / "raw" / "phishtank" / "online-valid_2027-01-01.csv.gz").exists()


def test_valid_phishtank_download_saves_gzip_snapshot(monkeypatch, tmp_path):
    setup_collector(monkeypatch, tmp_path)
    content = gzip.compress(b"url,submission_time\nhttps://phish.example/login,2027-01-01\n")
    monkeypatch.setattr(
        collect_data.requests,
        "get",
        lambda _url, **_kwargs: FakeResponse(content),
    )

    assert collect_data.collect_phishtank() is True
    latest = tmp_path / "raw" / "phishtank" / "online-valid.csv.gz"
    snapshot = tmp_path / "raw" / "phishtank" / "online-valid_2027-01-01.csv.gz"
    assert latest.read_bytes() == content
    assert snapshot.read_bytes() == content


def test_empty_phishtank_feed_is_not_saved(monkeypatch, tmp_path):
    setup_collector(monkeypatch, tmp_path)
    content = gzip.compress(b"phish_id,url,phish_detail_url,submission_time\n")
    monkeypatch.setattr(
        collect_data.requests,
        "get",
        lambda _url, **_kwargs: FakeResponse(content),
    )

    assert collect_data.collect_phishtank() is False
    assert not (tmp_path / "raw" / "phishtank" / "online-valid.csv.gz").exists()
    assert not (tmp_path / "raw" / "phishtank" / "online-valid_2027-01-01.csv.gz").exists()
