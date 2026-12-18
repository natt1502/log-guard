"""Bộ đọc log văn bản thuần cho Nginx/Apache (access.log) và Linux SSH (auth.log)."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path
import re

from log_guard.models import LogEvent, ParsedLog, VN_TIMEZONE

MAX_LINE_LENGTH = 16384
MAX_RSYSLOG_REPEAT = 500

_BINARY_SIGNATURES = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
    b"\x89PNG",
    b"%PDF",
    b"PK\x03\x04",
    b"\x7fELF",
)

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4,
    "may": 5, "jun": 6, "jul": 7, "aug": 8,
    "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

_HTTP_METHODS = {
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD",
    "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "MKCOL",
}

_ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^\r\n]*?)"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>(?:\\.|[^"\\])*)"\s+"(?P<ua>(?:\\.|[^"\\])*)")?(?:\s+.*)?$'
)
_ACCESS_TIME_RE = re.compile(
    r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})$"
)

_SYSLOG_3164_RE = re.compile(
    r"^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)
_SYSLOG_5424_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)

_SSH_FAILED_RE = re.compile(
    r"^Failed (?:password|keyboard-interactive(?:/pam)?|publickey|none) for "
    r"(?P<inv>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)\b"
)
_SSH_INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?\b"
)
_SSH_PAM_AUTH_ERR_RE = re.compile(
    r"^error: PAM: Authentication failure for (?:illegal|invalid) user (?P<user>\S*) from (?P<ip>\S+)"
)
_SSH_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)\b"
)
_SSH_PAM_FAIL_RE = re.compile(
    r"^pam_unix\([^)]+\): authentication failure;.*?\brhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?"
)
_SSH_DISCONNECT_RE = re.compile(
    r"^(?:Disconnected from|Connection (?:closed|reset) by)\s+"
    r"(?:(?:authenticating|invalid)\s+user\s+(?P<user>\S+)\s+)?(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SSH_PROBE_RE = re.compile(
    r"^Did not receive identification string from (?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_SSH_SESSION_RE = re.compile(
    r"^pam_unix\([^)]+\): session (?P<action>opened|closed) for user (?P<user>[^\s(]+)"
)
_SUDO_INCORRECT_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*(?P<attempts>\d+)\s+incorrect password attempts\b"
)
_SUDO_PAM_FAIL_RE = re.compile(
    r"^pam_unix\([^)]+\): authentication failure;.*?\buser=(?P<user>\S+)"
)
_SUDO_RHOST_RE = re.compile(r"\brhost=(\S+)")
_SUDO_CMD_RE = re.compile(r"^\s*(?P<user>\S+)\s*:.*?\bCOMMAND=(?P<cmd>.+)$")
_RSYSLOG_REPEAT_RE = re.compile(r"^message repeated (?P<count>\d+) times:\s*\[\s*(?P<inner>.+?)\s*\]$")


class InvalidLogError(ValueError):
    """Lỗi khi file không phải log văn bản hợp lệ hoặc không đọc được."""


def _parse_ip(raw: str) -> str | None:
    cleaned = raw.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return str(ip_obj.ipv4_mapped)
    return str(ip_obj)


def _parse_access_time(raw: str) -> datetime | None:
    m = _ACCESS_TIME_RE.match(raw.strip())
    if not m:
        return None
    day, mon_str, year, hour, minute, second, tz_str = m.groups()
    month = _MONTHS.get(mon_str.lower())
    if month is None:
        return None
    sign = 1 if tz_str[0] == "+" else -1
    tz_hours = int(tz_str[1:3])
    tz_mins = int(tz_str[3:5])
    tz = timezone(timedelta(hours=sign * tz_hours, minutes=sign * tz_mins))
    try:
        dt = datetime(int(year), month, int(day), int(hour), int(minute), int(second), tzinfo=tz)
    except ValueError:
        return None
    return dt.astimezone(VN_TIMEZONE)


def _parse_syslog_time(
    m_3164: re.Match[str] | None,
    m_5424: re.Match[str] | None,
    year_state: list[int | None],
) -> datetime | None:
    if m_5424 is not None:
        iso_raw = m_5424.group("iso")
        if iso_raw.endswith("Z"):
            iso_raw = iso_raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(iso_raw)
        except ValueError:
            return None
        return dt.replace(tzinfo=VN_TIMEZONE) if dt.tzinfo is None else dt.astimezone(VN_TIMEZONE)

    if m_3164 is not None:
        month = _MONTHS.get(m_3164.group("month").lower())
        if month is None:
            return None
        cur_year = year_state[0]
        assert cur_year is not None
        prev_month = year_state[1]
        if prev_month == 12 and month == 1:
            cur_year += 1
        day = int(m_3164.group("day"))
        hh, mm, ss = (int(part) for part in m_3164.group("hms").split(":"))
        try:
            dt = datetime(cur_year, month, day, hh, mm, ss, tzinfo=VN_TIMEZONE)
        except ValueError:
            return None
        year_state[0] = cur_year
        year_state[1] = month
        return dt
    return None


def _split_http_request(request: str) -> tuple[str, str, str]:
    req = request.strip()
    if not req or req == "-":
        return "-", "-", "-"
    parts = req.split()
    if len(parts) >= 2 and parts[0].upper() in _HTTP_METHODS:
        method = parts[0].upper()
        if len(parts) >= 3 and parts[-1].upper().startswith("HTTP/"):
            url = " ".join(parts[1:-1])
        else:
            url = parts[1]
    else:
        method = "RAW"
        url = req
    path = url.split("?", 1)[0]
    return method, url, path


def _parse_access_line(line: str, index: int, line_number: int) -> LogEvent | None:
    m = _ACCESS_LOG_RE.match(line)
    src_ip = _parse_ip(m.group("ip")) if m else None
    if m is None or src_ip is None:
        # Hỗ trợ Apache/Nginx VHost Combined Log: "<vhost> <ip> - user [time] ..."
        parts = line.split(None, 2)
        if len(parts) < 3 or _parse_ip(parts[0]) is not None or _parse_ip(parts[1]) is None:
            return None
        m = _ACCESS_LOG_RE.match(line[len(parts[0]):].lstrip())
        if not m:
            return None
        src_ip = _parse_ip(m.group("ip"))
        if src_ip is None:
            return None
    ts = _parse_access_time(m.group("time"))
    if ts is None:
        return None
    status = int(m.group("status"))
    if not (100 <= status <= 599):
        return None
    raw_bytes = m.group("bytes")
    bytes_sent = 0 if raw_bytes == "-" else int(raw_bytes)
    raw_user = m.group("user")
    username = None if raw_user == "-" else raw_user
    method, url, path = _split_http_request(m.group("request"))
    ua = (m.group("ua") or "").replace('\\"', '"').strip()
    detail = f"{method} {url} -> {status} ({bytes_sent} B)"
    return LogEvent(
        index=index,
        line_number=line_number,
        timestamp=ts,
        source="WEB",
        event_type="HTTP_REQUEST",
        src_ip=src_ip,
        method=method,
        url=url,
        path=path,
        status_code=status,
        bytes_sent=bytes_sent,
        username=username,
        user_agent=ua,
        detail=detail,
        raw_line=line,
    )


def _parse_sshd_msg(
    msg: str, ts: datetime, index: int, line_number: int, raw_line: str
) -> LogEvent | None:
    def _mk(
        event_type: str, ip: str | None = None, *,
        port: int | None = None, user: str | None = None, auth_method: str = "", detail: str = "",
    ) -> LogEvent:
        return LogEvent(
            index=index, line_number=line_number, timestamp=ts, source="SSH",
            event_type=event_type, src_ip=ip, src_port=port, username=user,
            auth_method=auth_method, detail=detail, raw_line=raw_line,
        )

    if (mf := _SSH_FAILED_RE.match(msg)) and (ip := _parse_ip(mf.group("ip"))) is not None:
        u, p = mf.group("user"), int(mf.group("port"))
        inv = " (tài khoản không tồn tại)" if mf.group("inv") else ""
        return _mk("SSH_FAILED", ip, port=p, user=u, detail=f"SSH thất bại user='{u}' từ {ip}:{p}{inv}")
    if (mi := _SSH_INVALID_USER_RE.match(msg)) and (ip := _parse_ip(mi.group("ip"))) is not None:
        u = mi.group("user") or "(empty)"
        p = int(mi.group("port")) if mi.group("port") else None
        return _mk("SSH_INVALID_USER", ip, port=p, user=u, detail=f"Thử user không tồn tại '{u}' từ {ip}")
    if (mpe := _SSH_PAM_AUTH_ERR_RE.match(msg)) and (ip := _parse_ip(mpe.group("ip"))) is not None:
        u = mpe.group("user") or "(empty)"
        return _mk("SSH_FAILED", ip, user=u, detail=f"PAM SSH authentication failure user='{u}' từ {ip}")
    if (ma := _SSH_ACCEPTED_RE.match(msg)) and (ip := _parse_ip(ma.group("ip"))) is not None:
        u, p, mth = ma.group("user"), int(ma.group("port")), ma.group("method")
        return _mk("SSH_ACCEPTED", ip, port=p, user=u, auth_method=mth, detail=f"SSH thành công ({mth}) user='{u}' từ {ip}:{p}")
    if (mp := _SSH_PAM_FAIL_RE.match(msg)) and (ip := _parse_ip(mp.group("ip"))) is not None:
        u = mp.group("user") or "unknown"
        return _mk("SSH_FAILED", ip, user=u, detail=f"PAM SSH authentication failure user='{u}' từ {ip}")
    if (md := _SSH_DISCONNECT_RE.match(msg)) and (ip := _parse_ip(md.group("ip"))) is not None:
        p = int(md.group("port"))
        return _mk("SSH_DISCONNECT", ip, port=p, user=md.group("user"), detail=f"Ngắt kết nối SSH từ {ip}:{p}")
    if (mpr := _SSH_PROBE_RE.match(msg)) and (ip := _parse_ip(mpr.group("ip"))) is not None:
        p = int(mpr.group("port")) if mpr.group("port") else None
        return _mk("SSH_INFO", ip, port=p, detail=f"Thăm dò cổng SSH (không gửi banner) từ {ip}")
    if ms := _SSH_SESSION_RE.match(msg):
        u = ms.group("user")
        act = "mở" if ms.group("action") == "opened" else "đóng"
        return _mk("SSH_INFO", user=u, detail=f"Phiên SSH {act} cho user='{u}'")
    return None


def _parse_auth_line(
    line: str, index: int, line_number: int, year_state: list[int | None]
) -> list[LogEvent]:
    m_5424 = _SYSLOG_5424_RE.match(line)
    m_3164 = None if m_5424 is not None else _SYSLOG_3164_RE.match(line)
    m = m_5424 or m_3164
    if not m:
        return []
    ts = _parse_syslog_time(m_3164, m_5424, year_state)
    if ts is None:
        return []

    proc = m.group("proc").lower()
    msg = m.group("msg").strip()

    if proc == "sshd" or proc.startswith("sshd-"):
        ev = _parse_sshd_msg(msg, ts, index, line_number, line)
        return [ev] if ev is not None else []

    if proc == "rsyslogd":
        if mr := _RSYSLOG_REPEAT_RE.match(msg):
            repeat_n = min(max(int(mr.group("count")), 1), MAX_RSYSLOG_REPEAT)
            inner = mr.group("inner").strip()
            sample_ev = _parse_sshd_msg(inner, ts, index, line_number, line)
            if sample_ev is not None:
                suffix = f" [rsyslog lặp {mr.group('count')} lần]"
                return [
                    replace(
                        sample_ev,
                        index=index + offset,
                        detail=sample_ev.detail + (suffix if offset == 0 else ""),
                    )
                    for offset in range(repeat_n)
                ]
        return []

    if proc == "sudo":
        if msi := _SUDO_INCORRECT_RE.match(msg):
            user = msi.group("user")
            attempts = msi.group("attempts")
            return [LogEvent(
                index=index, line_number=line_number, timestamp=ts, source="SSH",
                event_type="SUDO_FAILED", username=user,
                detail=f"sudo sai mật khẩu {attempts} lần (user='{user}')", raw_line=line,
            )]
        if msp := _SUDO_PAM_FAIL_RE.match(msg):
            user = msp.group("user")
            rhost_m = _SUDO_RHOST_RE.search(msg)
            ip = _parse_ip(rhost_m.group(1)) if rhost_m else None
            return [LogEvent(
                index=index, line_number=line_number, timestamp=ts, source="SSH",
                event_type="SUDO_FAILED", src_ip=ip, username=user,
                detail=f"sudo pam_unix authentication failure (user='{user}')", raw_line=line,
            )]
        if msu := _SUDO_CMD_RE.match(msg):
            user = msu.group("user")
            cmd = msu.group("cmd").strip()
            return [LogEvent(
                index=index, line_number=line_number, timestamp=ts, source="SSH",
                event_type="SUDO_EXEC", username=user,
                detail=f"sudo ({user}): {cmd[:140]}", raw_line=line,
            )]

    return []


def _detect_format_label(sources: set[str]) -> str:
    if sources == {"WEB"}:
        return "Nginx/Apache Access Log"
    if sources == {"SSH"}:
        return "Linux SSH Auth Log"
    return "Hỗn hợp (Access + Auth Log)"


def parse_log_bytes(raw: bytes, default_year: int | None = None) -> ParsedLog:
    """Phân tích dữ liệu byte của file log văn bản thuần."""
    if not raw:
        raise InvalidLogError("File rỗng (0 byte), không có dữ liệu nhật ký.")

    head = raw[:8192]
    if b"\x00" in head or any(head.startswith(sig) for sig in _BINARY_SIGNATURES):
        raise InvalidLogError(
            "File có vẻ là dữ liệu nhị phân (binary). LogGuard chỉ hỗ trợ file log văn bản thuần như access.log / auth.log."
        )

    text = raw.decode("utf-8-sig", errors="replace")
    return parse_log_text(text, default_year=default_year)


def parse_log_text(text: str, default_year: int | None = None) -> ParsedLog:
    """Phân tích chuỗi văn bản log (tự nhận diện từng dòng Access Log hoặc Auth Log)."""
    year = default_year or datetime.now(tz=VN_TIMEZONE).year
    year_state: list[int | None] = [year, None]
    events: list[LogEvent] = []
    sources: set[str] = set()
    total_lines = 0
    skipped_lines = 0
    too_long_count = 0

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.lstrip("\ufeff").strip()
        if not line:
            continue
        total_lines += 1
        if len(line) > MAX_LINE_LENGTH:
            skipped_lines += 1
            too_long_count += 1
            continue

        next_idx = len(events) + 1
        ev = _parse_access_line(line, next_idx, line_no)
        if ev is not None:
            events.append(ev)
            sources.add(ev.source)
            continue

        auth_evs = _parse_auth_line(line, next_idx, line_no, year_state)
        if not auth_evs:
            skipped_lines += 1
            continue

        events.extend(auth_evs)
        sources.update(e.source for e in auth_evs)

    if total_lines == 0:
        raise InvalidLogError("File log không chứa dòng dữ liệu nào.")
    if not events:
        raise InvalidLogError(
            "Không nhận diện được dòng log hợp lệ nào (hỗ trợ Nginx/Apache access.log và Linux auth.log/syslog)."
        )

    warnings: list[str] = []
    if skipped_lines > 0:
        warnings.append(f"Đã bỏ qua {skipped_lines} dòng không đúng định dạng hoặc syslog hệ thống khác.")
    if too_long_count > 0:
        warnings.append(f"Có {too_long_count} dòng vượt quá {MAX_LINE_LENGTH} ký tự đã được bỏ qua để tránh quá tải.")

    return ParsedLog(
        events=events,
        total_lines=total_lines,
        skipped_lines=skipped_lines,
        log_format=_detect_format_label(sources),
        warnings=warnings,
    )


def parse_logs(source: Path | str | bytes, default_year: int | None = None) -> ParsedLog:
    """Đọc file log từ đường dẫn (Path/str) hoặc dữ liệu bytes."""
    if isinstance(source, (bytes, bytearray)):
        return parse_log_bytes(bytes(source), default_year=default_year)

    path = Path(source)
    if not path.is_file():
        raise InvalidLogError(f"Không tìm thấy file log: {path}")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise InvalidLogError(f"Không thể đọc file log '{path}': {exc}") from exc
    return parse_log_bytes(raw, default_year=default_year)


def merge_parsed_logs(parsed_list: list[ParsedLog]) -> ParsedLog:
    """Gộp nhiều file log đã đọc thành một ParsedLog thống nhất, đánh lại index tuần tự."""
    if not parsed_list:
        raise InvalidLogError("Không có file log nào để phân tích.")
    if len(parsed_list) == 1:
        return parsed_list[0]

    raw_events: list[LogEvent] = []
    sources: set[str] = set()
    total_lines = 0
    skipped_lines = 0
    warnings: list[str] = []

    for parsed in parsed_list:
        total_lines += parsed.total_lines
        skipped_lines += parsed.skipped_lines
        warnings.extend(parsed.warnings)
        raw_events.extend(parsed.events)

    raw_events.sort(key=lambda ev: ev.timestamp)
    merged_events: list[LogEvent] = []
    for ev in raw_events:
        sources.add(ev.source)
        merged_events.append(replace(ev, index=len(merged_events) + 1))

    return ParsedLog(
        events=merged_events,
        total_lines=total_lines,
        skipped_lines=skipped_lines,
        log_format=_detect_format_label(sources),
        warnings=warnings,
    )
