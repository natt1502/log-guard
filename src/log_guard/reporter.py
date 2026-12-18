"""Bộ kết xuất báo cáo HTML độc lập (0 phụ thuộc mạng ngoài, chống XSS)."""

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from log_guard.models import AnalysisReport, select_display_events

MAX_DISPLAY_EVENTS = 200
_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
_JINJA_ENV = Environment(
    loader=FileSystemLoader(str(_TEMPLATE_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def format_duration(seconds: float) -> str:
    """Định dạng khoảng thời gian log dễ đọc (giây, phút, giờ)."""
    if seconds < 60:
        return f"{seconds:.1f} s"
    total_sec = int(round(seconds))
    if total_sec < 3600:
        mins, secs = divmod(total_sec, 60)
        return f"{mins}m {secs:02d}s"
    hours, rem = divmod(total_sec, 3600)
    mins = rem // 60
    return f"{hours}h {mins:02d}m"


def build_report_context(report: AnalysisReport) -> dict[str, Any]:
    """Chuẩn bị dữ liệu an toàn để đưa vào template báo cáo HTML tĩnh."""
    total_ev = report.total_events or 1
    statuses = [
        {
            "name": label,
            "count": count,
            "percent": round((count / total_ev) * 100, 1),
        }
        for label, count in report.status_breakdown.items()
    ]

    displayed = select_display_events(report.events, report.event_flags, MAX_DISPLAY_EVENTS)
    event_rows = []
    for ev in displayed:
        flag = report.event_flags.get(ev.index, "")
        ts_str = ev.timestamp.strftime("%m-%d %H:%M:%S")
        method_or_user = ev.method if ev.source == "WEB" else (ev.username or "-")
        status_or_event = str(ev.status_code) if ev.status_code is not None else ev.event_type
        search_blob = " ".join(
            part
            for part in (
                str(ev.index),
                str(ev.line_number),
                ts_str,
                ev.source,
                ev.src_ip or "",
                method_or_user,
                status_or_event,
                ev.url,
                ev.detail,
                flag,
            )
            if part
        ).lower()
        event_rows.append(
            {
                "index": ev.index,
                "timestamp": ts_str,
                "source": ev.source,
                "src_ip": ev.src_ip or "-",
                "method_or_user": method_or_user,
                "status_or_event": status_or_event,
                "detail": ev.detail,
                "flag": flag,
                "search_blob": search_blob,
            }
        )

    high_count = sum(1 for a in report.alerts if a.severity == "HIGH")
    medium_count = sum(1 for a in report.alerts if a.severity == "MEDIUM")
    suspicious_displayed = sum(1 for row in event_rows if row["flag"])

    return {
        "file_name": report.file_name,
        "log_format": report.log_format,
        "analyzed_at": report.analyzed_at.strftime("%Y-%m-%d %H:%M:%S (UTC+7)"),
        "total_events": report.total_events,
        "total_lines": report.total_lines,
        "skipped_lines": report.skipped_lines,
        "unique_ips": report.unique_ips,
        "duration_fmt": format_duration(report.duration_seconds),
        "time_range_fmt": report.time_range_fmt,
        "alert_count": len(report.alerts),
        "high_count": high_count,
        "medium_count": medium_count,
        "statuses": statuses,
        "top_ips": report.top_ips,
        "top_targets": report.top_targets,
        "alerts": report.alerts,
        "events": event_rows,
        "displayed_count": len(event_rows),
        "suspicious_displayed": suspicious_displayed,
        "warnings": report.warnings,
    }


def render_html_report(report: AnalysisReport) -> str:
    """Kết xuất AnalysisReport thành chuỗi HTML hoàn chỉnh hoạt động offline."""
    template = _JINJA_ENV.get_template("report.html")
    return template.render(**build_report_context(report))


def write_html_report(report: AnalysisReport, output_path: Path | str) -> Path:
    """Ghi báo cáo HTML tĩnh ra đĩa bằng UTF-8 không BOM."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html_report(report), encoding="utf-8")
    return target
