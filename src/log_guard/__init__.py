"""LogGuard — Công cụ phân tích nhật ký máy chủ Web/SSH và cảnh báo tấn công."""

from log_guard.analyzer import analyze_events
from log_guard.models import AnalysisReport, LogEvent, ParsedLog, SecurityAlert
from log_guard.parser import InvalidLogError, merge_parsed_logs, parse_logs
from log_guard.reporter import render_html_report, write_html_report

__all__ = [
    "AnalysisReport",
    "InvalidLogError",
    "LogEvent",
    "ParsedLog",
    "SecurityAlert",
    "analyze_events",
    "merge_parsed_logs",
    "parse_logs",
    "render_html_report",
    "write_html_report",
]
__version__ = "1.0.0"
