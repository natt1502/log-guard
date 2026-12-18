"""Kiểm thử API Web Dashboard FastAPI và các giới hạn bảo mật."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from log_guard import web

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"
client = TestClient(web.app)


def test_home_and_favicon() -> None:
    res = client.get("/")
    assert res.status_code == 200
    assert "LogGuard" in res.text
    assert 'data-sample-id="web_attack"' in res.text
    assert 'data-sample-id="ssh_attack"' in res.text

    fav = client.get("/favicon.ico")
    assert fav.status_code == 204


@pytest.mark.parametrize("sample_id", ["normal", "web_attack", "ssh_attack"])
def test_sample_endpoints(sample_id: str) -> None:
    res = client.get(f"/api/sample/{sample_id}")
    assert res.status_code == 200
    body = res.json()
    assert "report" in body and "report_html" in body
    assert body["report"]["total_events"] > 0
    assert "<!DOCTYPE html>" in body["report_html"]


def test_unknown_sample_and_traversal_blocked() -> None:
    assert client.get("/api/sample/nonexistent").status_code == 404
    assert client.get("/api/sample/..%2FREADME.md").status_code == 404


def test_upload_valid_log_and_reject_bad_files() -> None:
    sample_bytes = (SAMPLES_DIR / "02_web_attack_sqli_xss_dirscan.log").read_bytes()
    res = client.post("/api/analyze", files={"file": ("access.log", sample_bytes, "text/plain")})
    assert res.status_code == 200
    rules = {a["rule_id"] for a in res.json()["report"]["alerts"]}
    assert "WEB_ATTACK_SIGNATURE" in rules

    empty_res = client.post("/api/analyze", files={"file": ("empty.log", b"", "text/plain")})
    assert empty_res.status_code == 400

    png_res = client.post("/api/analyze", files={"file": ("img.png", b"\x89PNG\r\n\x1a\n0000", "image/png")})
    assert png_res.status_code == 400

    junk_res = client.post("/api/analyze", files={"file": ("notes.txt", b"just random text", "text/plain")})
    assert junk_res.status_code == 400


def test_upload_exceeding_size_limit_returns_413(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web, "MAX_UPLOAD_BYTES", 1024)
    monkeypatch.setattr(web, "_CHUNK_SIZE", 512)
    oversized = b'192.168.1.1 - - [06/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1" 200 10\n' * 30
    res = client.post("/api/analyze", files={"file": ("huge.log", oversized, "text/plain")})
    assert res.status_code == 413
