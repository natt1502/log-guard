"""Kiểm thử xuất báo cáo HTML độc lập, giới hạn hiển thị và chống XSS."""

from datetime import datetime
import re

from log_guard.analyzer import analyze_events
from log_guard.models import LogEvent, ParsedLog, VN_TIMEZONE
from log_guard.reporter import MAX_DISPLAY_EVENTS, format_duration, render_html_report

T0 = datetime(2026, 12, 6, 9, 0, 0, tzinfo=VN_TIMEZONE)


def test_html_report_escapes_xss_payloads_and_stays_offline() -> None:
    evs = [
        LogEvent(
            index=1,
            line_number=1,
            timestamp=T0,
            source="WEB",
            event_type="HTTP_REQUEST",
            src_ip="192.168.1.99",
            method="GET",
            url="/search?q=<script>alert('xss')</script>",
            path="/search",
            status_code=200,
            bytes_sent=200,
            user_agent='"><img src=x onerror=alert(2)>',
            detail='GET /search?q=<script>alert("xss")</script> -> 200',
        ),
    ]
    report = analyze_events(ParsedLog(evs, 1, 0, "Nginx/Apache Access Log"), file_name="<script>bad.log")
    html_out = render_html_report(report)

    assert "<script>alert(" not in html_out
    assert "<img src=x" not in html_out
    assert "&lt;script&gt;alert(" in html_out
    assert not re.search(r'<(?:script|link|img)[^>]+\b(?:src|href)=["\']https?://', html_out, re.IGNORECASE)


def test_html_report_caps_table_at_max_display_events() -> None:
    evs = [
        LogEvent(
            index=i,
            line_number=i,
            timestamp=T0,
            source="WEB",
            event_type="HTTP_REQUEST",
            src_ip="192.168.1.10",
            method="GET",
            url=f"/page/{i}",
            path=f"/page/{i}",
            status_code=200,
            bytes_sent=100,
            detail=f"GET /page/{i} -> 200",
        )
        for i in range(1, MAX_DISPLAY_EVENTS + 45)
    ]
    report = analyze_events(ParsedLog(evs, len(evs), 0, "Nginx/Apache Access Log"), file_name="many.log")
    html_out = render_html_report(report)
    assert f"Hiển thị {MAX_DISPLAY_EVENTS} / {MAX_DISPLAY_EVENTS + 44} sự kiện" in html_out


def test_format_duration_units() -> None:
    assert format_duration(12.34) == "12.3 s"
    assert format_duration(125) == "2m 05s"
    assert format_duration(3725) == "1h 02m"


def test_html_report_prioritizes_suspicious_events_within_display_cap() -> None:
    normal_evs = [
        LogEvent(
            index=i,
            line_number=i,
            timestamp=T0,
            source="WEB",
            event_type="HTTP_REQUEST",
            src_ip="192.168.1.10",
            method="GET",
            url=f"/page/{i}",
            path=f"/page/{i}",
            status_code=200,
            bytes_sent=100,
            detail=f"GET /page/{i} -> 200",
        )
        for i in range(1, MAX_DISPLAY_EVENTS + 21)
    ]
    attack_idx = MAX_DISPLAY_EVENTS + 21
    attack_ev = LogEvent(
        index=attack_idx,
        line_number=attack_idx,
        timestamp=T0,
        source="WEB",
        event_type="HTTP_REQUEST",
        src_ip="45.33.32.156",
        method="GET",
        url="/products?id=1%27%20OR%201%3D1--",
        path="/products",
        status_code=200,
        bytes_sent=500,
        detail="GET /products?id=1%27%20OR%201%3D1-- -> 200",
    )
    evs = normal_evs + [attack_ev]
    report = analyze_events(ParsedLog(evs, len(evs), 0, "Nginx/Apache Access Log"), file_name="late_attack.log")
    html_out = render_html_report(report)
    assert f"Hiển thị {MAX_DISPLAY_EVENTS} / {len(evs)} sự kiện" in html_out
    assert "Chỉ dòng đáng ngờ (1)" in html_out
    assert f'data-flag="SQLi"' in html_out
    api_dict = report.to_dict(max_events=MAX_DISPLAY_EVENTS)
    assert len(api_dict["events"]) == MAX_DISPLAY_EVENTS
    assert any(e["flag"] == "SQLi" for e in api_dict["events"])
