"""Ứng dụng Web FastAPI kéo-thả file log và chạy thử 3 kịch bản mẫu."""

from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.templating import Jinja2Templates

from log_guard.analyzer import analyze_events
from log_guard.parser import InvalidLogError, parse_logs
from log_guard.reporter import MAX_DISPLAY_EVENTS, format_duration, render_html_report

MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # Giới hạn an toàn 50 MB tránh tràn RAM
_CHUNK_SIZE = 1024 * 1024

SAMPLES_ALLOWLIST: dict[str, tuple[str, str]] = {
    "normal": ("01_normal_web_traffic.log", "01. Lưu lượng Web bình thường (An toàn)"),
    "web_attack": ("02_web_attack_sqli_xss_dirscan.log", "02. Tấn công Web (SQLi, XSS, Dir Scan, Login Brute-force)"),
    "ssh_attack": ("03_ssh_bruteforce_and_offhours.log", "03. Tấn công SSH (Brute-force, Chiếm quyền & Đăng nhập đêm)"),
}

_BASE_DIR = Path(__file__).resolve().parent
_TEMPLATES = Jinja2Templates(directory=str(_BASE_DIR / "templates"))

app = FastAPI(title="LogGuard", version="1.0.0")


def _find_samples_dir() -> Path:
    candidates = [
        Path.cwd() / "samples",
        _BASE_DIR.parents[1] / "samples",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]


def _build_api_payload(report: Any) -> dict[str, Any]:
    data = report.to_dict(max_events=MAX_DISPLAY_EVENTS)
    data["duration_fmt"] = format_duration(report.duration_seconds)
    return {
        "report": data,
        "report_html": render_html_report(report),
    }


@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> Response:
    return Response(status_code=204)


@app.get("/", response_class=HTMLResponse)
async def home(request: Request) -> HTMLResponse:
    samples = [
        {"id": sid, "file_name": fname, "label": label}
        for sid, (fname, label) in SAMPLES_ALLOWLIST.items()
    ]
    return _TEMPLATES.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"samples": samples, "max_mb": MAX_UPLOAD_BYTES // (1024 * 1024)},
    )


@app.post("/api/analyze")
async def analyze_upload(file: UploadFile = File(...)) -> JSONResponse:
    chunks: list[bytes] = []
    total_size = 0
    try:
        while True:
            chunk = await file.read(_CHUNK_SIZE)
            if not chunk:
                break
            total_size += len(chunk)
            if total_size > MAX_UPLOAD_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="File vượt quá giới hạn tối đa 50 MB.",
                )
            chunks.append(chunk)
    finally:
        await file.close()

    raw_bytes = b"".join(chunks)
    safe_name = Path(file.filename or "server.log").name or "server.log"
    try:
        parsed = parse_logs(raw_bytes)
    except InvalidLogError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    report = analyze_events(parsed, file_name=safe_name)
    return JSONResponse(content=_build_api_payload(report))


@app.get("/api/sample/{sample_id}")
async def analyze_sample(sample_id: str) -> JSONResponse:
    if sample_id not in SAMPLES_ALLOWLIST:
        raise HTTPException(status_code=404, detail="Không tìm thấy kịch bản mẫu yêu cầu.")
    fname, _ = SAMPLES_ALLOWLIST[sample_id]
    sample_path = _find_samples_dir() / fname
    if not sample_path.is_file():
        raise HTTPException(
            status_code=404,
            detail=f"Chưa có file mẫu '{fname}'. Hãy chạy 'python scripts/generate_samples.py' trước.",
        )
    try:
        parsed = parse_logs(sample_path)
    except InvalidLogError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    report = analyze_events(parsed, file_name=fname)
    return JSONResponse(content=_build_api_payload(report))
