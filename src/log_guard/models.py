"""Định nghĩa cấu trúc dữ liệu chuẩn dùng chung cho toàn bộ LogGuard."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

# Múi giờ Việt Nam (UTC+7), dùng timezone cố định để không lệ thuộc gói tzdata trên Windows
VN_TIMEZONE = timezone(timedelta(hours=7))

Severity = Literal["HIGH", "MEDIUM", "INFO"]
LogSource = Literal["WEB", "SSH"]


@dataclass(frozen=True)
class LogEvent:
    """Bản ghi sự kiện chuẩn hóa từ một dòng access.log hoặc auth.log."""

    index: int
    line_number: int
    timestamp: datetime
    source: LogSource
    event_type: str
    src_ip: str | None = None
    src_port: int | None = None
    method: str = ""
    url: str = ""
    path: str = ""
    status_code: int | None = None
    bytes_sent: int = 0
    username: str | None = None
    auth_method: str = ""
    user_agent: str = ""
    detail: str = ""
    raw_line: str = ""

    def to_dict(self, flag: str = "") -> dict[str, Any]:
        return {
            "index": self.index,
            "line_number": self.line_number,
            "timestamp": self.timestamp.strftime("%m-%d %H:%M:%S"),
            "timestamp_iso": self.timestamp.isoformat(),
            "source": self.source,
            "event_type": self.event_type,
            "src_ip": self.src_ip or "-",
            "src_port": self.src_port,
            "method_or_user": self.method if self.source == "WEB" else (self.username or "-"),
            "status_or_event": str(self.status_code) if self.status_code is not None else self.event_type,
            "url": self.url,
            "path": self.path,
            "status_code": self.status_code,
            "bytes_sent": self.bytes_sent,
            "username": self.username,
            "user_agent": self.user_agent,
            "detail": self.detail,
            "flag": flag,
        }


@dataclass(frozen=True)
class SecurityAlert:
    """Cảnh báo tấn công hoặc bất thường phát hiện từ nhật ký máy chủ."""

    rule_id: str
    severity: Severity
    title: str
    evidence: str
    recommendation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


@dataclass(frozen=True)
class IpStat:
    """Thống kê mức độ hoạt động và lỗi theo địa chỉ IP nguồn."""

    ip: str
    events: int
    error_events: int
    share_percent: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "events": self.events,
            "error_events": self.error_events,
            "share_percent": self.share_percent,
        }


@dataclass(frozen=True)
class EndpointStat:
    """Thống kê đường dẫn URL hoặc tài khoản SSH bị nhắm tới nhiều nhất."""

    target: str
    kind: str
    count: int
    error_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "kind": self.kind,
            "count": self.count,
            "error_count": self.error_count,
        }


@dataclass(frozen=True)
class ParsedLog:
    """Kết quả thô từ bộ đọc file nhật ký văn bản thuần."""

    events: list[LogEvent]
    total_lines: int
    skipped_lines: int
    log_format: str
    warnings: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    """Báo cáo tổng hợp dùng chung cho CLI, Web API và HTML Reporter."""

    file_name: str
    log_format: str
    analyzed_at: datetime
    total_events: int
    total_lines: int
    skipped_lines: int
    unique_ips: int
    duration_seconds: float
    time_range_fmt: str
    status_breakdown: dict[str, int]
    top_ips: list[IpStat]
    top_targets: list[EndpointStat]
    alerts: list[SecurityAlert]
    events: list[LogEvent]
    event_flags: dict[int, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self, max_events: int = 200) -> dict[str, Any]:
        displayed = select_display_events(self.events, self.event_flags, max_events)
        return {
            "file_name": self.file_name,
            "log_format": self.log_format,
            "analyzed_at": self.analyzed_at.strftime("%Y-%m-%d %H:%M:%S (UTC+7)"),
            "total_events": self.total_events,
            "total_lines": self.total_lines,
            "skipped_lines": self.skipped_lines,
            "unique_ips": self.unique_ips,
            "duration_seconds": self.duration_seconds,
            "time_range_fmt": self.time_range_fmt,
            "status_breakdown": self.status_breakdown,
            "top_ips": [ip.to_dict() for ip in self.top_ips],
            "top_targets": [t.to_dict() for t in self.top_targets],
            "alerts": [a.to_dict() for a in self.alerts],
            "events": [e.to_dict(flag=self.event_flags.get(e.index, "")) for e in displayed],
            "displayed_events": len(displayed),
            "total_suspicious": len(self.event_flags),
            "warnings": list(self.warnings),
        }


def select_display_events(
    events: list[LogEvent],
    event_flags: dict[int, str],
    max_events: int,
) -> list[LogEvent]:
    """Chọn tối đa max_events dòng hiển thị, ưu tiên giữ các dòng bị gắn cờ đáng ngờ."""
    if max_events <= 0:
        return []
    if len(events) <= max_events:
        return list(events)
    flagged = [ev for ev in events if ev.index in event_flags]
    if len(flagged) >= max_events:
        return flagged[:max_events]
    remaining = max_events - len(flagged)
    normals = [ev for ev in events if ev.index not in event_flags][:remaining]
    combined = flagged + normals
    combined.sort(key=lambda ev: ev.index)
    return combined
