"""Bộ tổng hợp thống kê nhật ký và 6 luật phát hiện tấn công/bất thường Web & SSH."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
import re
from urllib.parse import unquote_plus

from log_guard.models import (
    AnalysisReport,
    EndpointStat,
    IpStat,
    LogEvent,
    ParsedLog,
    SecurityAlert,
    VN_TIMEZONE,
)

# Các ngưỡng phát hiện cấu hình rõ ràng để dễ hiệu chỉnh trong thực tế SOC
WINDOW_SECONDS = 300                 # Cửa sổ trượt 5 phút (300 giây)
SSH_BRUTE_FORCE_THRESHOLD = 10       # >= 10 lần SSH thất bại từ 1 IP trong 5 phút
SSH_COMPROMISE_MIN_FAILS = 5         # >= 5 lần thất bại trước khi đăng nhập SSH thành công
COMPROMISE_LOOKBACK_SECONDS = 3600   # Giới hạn liên kết fail -> success trong 1 giờ
WEB_LOGIN_BRUTE_FORCE_THRESHOLD = 10 # >= 10 lần POST /login trả 401/403 trong 5 phút
DIR_SCAN_404_THRESHOLD = 15          # >= 15 đường dẫn 404 khác nhau trong 5 phút
OFF_HOURS_START = 22                 # Giờ bắt đầu ngoài giờ hành chính (22:00 UTC+7)
OFF_HOURS_END = 6                    # Giờ kết thúc ngoài giờ hành chính (05:59 UTC+7)
MAX_SIGNATURE_INPUT_LEN = 4096

_LOGIN_PATH_RE = re.compile(
    r"(?:^|/)(?:login|signin|wp-login\.php|xmlrpc\.php)(?:\.(?:php|aspx|jsp|html))?$"
    r"|/(?:oauth|auth)/token$",
    re.IGNORECASE,
)

SCANNER_USER_AGENTS = (
    "gobuster", "dirbuster", "ffuf", "nikto", "sqlmap",
    "wpscan", "nuclei", "hydra", "masscan", "nmap",
)

_SQLI_PATTERNS = (
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE),
    re.compile(r"(?:'|\")\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|'[^']*'\s*=\s*'[^']*'|true\b)", re.IGNORECASE),
    re.compile(r"\b(?:or|and)\s+(?:1\s*=\s*1|0\s*=\s*0)\b", re.IGNORECASE),
    re.compile(r"\binformation_schema\b", re.IGNORECASE),
    re.compile(r"\b(?:sleep|benchmark)\s*\(\s*\d+\s*\)", re.IGNORECASE),
    re.compile(r"\bwaitfor\s+delay\b", re.IGNORECASE),
    re.compile(r";\s*(?:drop|delete|insert|update|alter|exec)\s+(?:table|from|into)\b", re.IGNORECASE),
    re.compile(r"'\s*(?:--|#|/\*)", re.IGNORECASE),
)

_XSS_PATTERNS = (
    re.compile(r"<\s*/?\s*script\b", re.IGNORECASE),
    re.compile(r"\bon(?:error|load|mouseover|focus|click|toggle)\s*=", re.IGNORECASE),
    re.compile(r"\bjavascript\s*:", re.IGNORECASE),
    re.compile(r"<\s*(?:img|svg|iframe|body|object)\b[^>]*(?:onerror|onload|src\s*=\s*x)", re.IGNORECASE),
    re.compile(r"\b(?:alert|confirm|prompt)\s*\(", re.IGNORECASE),
    re.compile(r"\bdocument\.(?:cookie|domain|location)\b", re.IGNORECASE),
)

_TRAVERSAL_PATTERNS = (
    re.compile(r"(?:\.\./|\.\.\\|\.\.;/)"),
    re.compile(r"/etc/(?:passwd|shadow|hosts)\b", re.IGNORECASE),
    re.compile(r"(?:windows[/\\]win\.ini|boot\.ini|/proc/self/environ)\b", re.IGNORECASE),
    re.compile(r"\bphp://(?:filter|input)\b", re.IGNORECASE),
)


def _round_half_up_1(value: float) -> float:
    return float(Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def _safe_url_decode(raw_url: str) -> str:
    sample = raw_url[:MAX_SIGNATURE_INPUT_LEN]
    decoded = sample
    for _ in range(2):
        nxt = unquote_plus(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    return decoded


def _classify_web_attacks(raw_url: str) -> list[str]:
    if not raw_url or raw_url == "-":
        return []
    decoded = _safe_url_decode(raw_url)
    targets = (decoded, raw_url[:MAX_SIGNATURE_INPUT_LEN])
    hits: list[str] = []
    if any(p.search(t) for t in targets for p in _SQLI_PATTERNS):
        hits.append("SQL Injection (SQLi)")
    if any(p.search(t) for t in targets for p in _XSS_PATTERNS):
        hits.append("Cross-Site Scripting (XSS)")
    if any(p.search(t) for t in targets for p in _TRAVERSAL_PATTERNS):
        hits.append("Path Traversal / LFI")
    return hits


def _is_login_path(path: str) -> bool:
    p = path.lower().rstrip("/") or "/"
    return bool(_LOGIN_PATH_RE.search(p))


def _is_off_hours(ts: datetime) -> bool:
    local = ts.astimezone(VN_TIMEZONE)
    return local.hour >= OFF_HOURS_START or local.hour < OFF_HOURS_END


def _max_in_sliding_window(timestamps: list[datetime], window_sec: int) -> tuple[int, datetime | None, datetime | None]:
    if not timestamps:
        return 0, None, None
    ordered = sorted(timestamps)
    dq: deque[datetime] = deque()
    best_count = 0
    best_start: datetime | None = None
    best_end: datetime | None = None
    for ts in ordered:
        dq.append(ts)
        while dq and (ts - dq[0]).total_seconds() > window_sec:
            dq.popleft()
        if len(dq) > best_count:
            best_count = len(dq)
            best_start = dq[0]
            best_end = ts
    return best_count, best_start, best_end


def _max_distinct_paths_in_window(items: list[tuple[datetime, str]], window_sec: int) -> tuple[int, list[str]]:
    if not items:
        return 0, []
    ordered = sorted(items, key=lambda x: x[0])
    dq: deque[tuple[datetime, str]] = deque()
    path_counts: Counter[str] = Counter()
    best_distinct = 0
    best_paths: list[str] = []
    for ts, path in ordered:
        dq.append((ts, path))
        path_counts[path] += 1
        while dq and (ts - dq[0][0]).total_seconds() > window_sec:
            _, old_path = dq.popleft()
            path_counts[old_path] -= 1
            if path_counts[old_path] <= 0:
                del path_counts[old_path]
        if len(path_counts) > best_distinct:
            best_distinct = len(path_counts)
            best_paths = sorted(path_counts.keys())
    return best_distinct, best_paths


def analyze_events(parsed: ParsedLog, file_name: str = "server.log") -> AnalysisReport:
    """Chạy thống kê tổng hợp và 6 luật phát hiện tấn công/bất thường trên ParsedLog."""
    events = parsed.events
    total_events = len(events)
    timestamps = [ev.timestamp for ev in events]
    duration = 0.0
    time_range_fmt = "-"
    if timestamps:
        t_min = min(timestamps)
        t_max = max(timestamps)
        duration = round((t_max - t_min).total_seconds(), 3)
        time_range_fmt = f"{t_min.strftime('%d/%m %H:%M:%S')} → {t_max.strftime('%d/%m %H:%M:%S')} (UTC+7)"

    status_counter: Counter[str] = Counter()
    ip_total: Counter[str] = Counter()
    ip_errors: Counter[str] = Counter()
    url_counts: Counter[str] = Counter()
    url_errors: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()
    user_errors: Counter[str] = Counter()

    # Thu thập dữ liệu cho 6 luật
    ssh_failed_port_times: dict[tuple[str, int], list[float]] = defaultdict(list)
    ssh_fail_events_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    ssh_accept_events_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    web_login_fail_by_ip: dict[str, list[datetime]] = defaultdict(list)
    web_404_by_ip: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    scanner_uas_by_ip: dict[str, set[str]] = defaultdict(set)
    web_sig_hits: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    event_flags: dict[int, str] = {}

    # Bước 1: Ghi nhận các cặp (ip, port) đã có SSH_FAILED để không đếm trùng Invalid user
    for ev in events:
        if ev.event_type == "SSH_FAILED" and ev.src_ip and ev.src_port is not None:
            ssh_failed_port_times[(ev.src_ip, ev.src_port)].append(ev.timestamp.timestamp())

    # Bước 2: Thống kê và đánh dấu sự kiện
    for ev in events:
        if ev.src_ip:
            ip_total[ev.src_ip] += 1

        if ev.source == "WEB":
            code = ev.status_code or 0
            if 100 <= code < 200:
                status_counter["HTTP 1xx (Thông tin)"] += 1
            elif 200 <= code < 300:
                status_counter["HTTP 2xx (Thành công)"] += 1
            elif 300 <= code < 400:
                status_counter["HTTP 3xx (Chuyển hướng)"] += 1
            elif 400 <= code < 500:
                status_counter["HTTP 4xx (Lỗi Client)"] += 1
            elif code >= 500:
                status_counter["HTTP 5xx (Lỗi Server)"] += 1

            is_err = code >= 400
            if is_err and ev.src_ip:
                ip_errors[ev.src_ip] += 1

            if ev.path and ev.path != "-":
                url_counts[ev.path] += 1
                if is_err:
                    url_errors[ev.path] += 1

            if ev.user_agent:
                ua_low = ev.user_agent.lower()
                for tool in SCANNER_USER_AGENTS:
                    if tool in ua_low:
                        if ev.src_ip:
                            scanner_uas_by_ip[ev.src_ip].add(ev.user_agent[:80])
                        break

            attack_kinds = _classify_web_attacks(ev.url)
            if attack_kinds and ev.src_ip:
                short_tags: list[str] = []
                for kind in attack_kinds:
                    web_sig_hits[(ev.src_ip, kind)].append(ev)
                    short_tags.append(
                        "SQLi" if "SQL" in kind else ("XSS" if "XSS" in kind else "Path Traversal")
                    )
                event_flags[ev.index] = " / ".join(short_tags)
            elif code == 404:
                event_flags[ev.index] = "404"
            elif code in (401, 403):
                event_flags[ev.index] = f"HTTP {code}"
            elif code >= 500:
                event_flags[ev.index] = f"HTTP {code}"

            if ev.src_ip:
                if ev.method == "POST" and _is_login_path(ev.path) and code in (401, 403):
                    web_login_fail_by_ip[ev.src_ip].append(ev.timestamp)
                if code == 404 and ev.path and ev.path != "-":
                    web_404_by_ip[ev.src_ip].append((ev.timestamp, ev.path))

        elif ev.source == "SSH":
            if ev.username:
                user_counts[ev.username] += 1
            if ev.event_type == "SSH_FAILED":
                status_counter["SSH Thất bại"] += 1
                if ev.src_ip:
                    ip_errors[ev.src_ip] += 1
                    ssh_fail_events_by_ip[ev.src_ip].append(ev)
                if ev.username:
                    user_errors[ev.username] += 1
                event_flags[ev.index] = "SSH Fail"
            elif ev.event_type == "SSH_INVALID_USER":
                # Chỉ tính là lần thất bại độc lập nếu cùng (ip, port) chưa có dòng Failed password sát cạnh
                dup = False
                if ev.src_ip and ev.src_port is not None:
                    ev_epoch = ev.timestamp.timestamp()
                    dup = any(abs(ev_epoch - t) <= 10.0 for t in ssh_failed_port_times.get((ev.src_ip, ev.src_port), ()))
                if not dup:
                    status_counter["SSH Thất bại"] += 1
                    if ev.src_ip:
                        ip_errors[ev.src_ip] += 1
                        ssh_fail_events_by_ip[ev.src_ip].append(ev)
                    if ev.username:
                        user_errors[ev.username] += 1
                else:
                    status_counter["SSH Khác / Sudo"] += 1
                event_flags[ev.index] = "Invalid User"
            elif ev.event_type == "SSH_ACCEPTED":
                status_counter["SSH Thành công"] += 1
                if ev.src_ip:
                    ssh_accept_events_by_ip[ev.src_ip].append(ev)
            elif ev.event_type == "SUDO_FAILED":
                status_counter["SSH Khác / Sudo"] += 1
                if ev.src_ip:
                    ip_errors[ev.src_ip] += 1
                if ev.username:
                    user_errors[ev.username] += 1
                event_flags[ev.index] = "Sudo Fail"
            else:
                status_counter["SSH Khác / Sudo"] += 1

    alerts = _build_alerts(
        ssh_fail_events_by_ip=ssh_fail_events_by_ip,
        ssh_accept_events_by_ip=ssh_accept_events_by_ip,
        web_login_fail_by_ip=web_login_fail_by_ip,
        web_404_by_ip=web_404_by_ip,
        scanner_uas_by_ip=scanner_uas_by_ip,
        web_sig_hits=web_sig_hits,
        event_flags=event_flags,
    )

    top_ips = [
        IpStat(
            ip=ip,
            events=cnt,
            error_events=ip_errors[ip],
            share_percent=_round_half_up_1((cnt / total_events) * 100) if total_events else 0.0,
        )
        for ip, cnt in sorted(ip_total.items(), key=lambda x: (-x[1], -ip_errors[x[0]], x[0]))[:10]
    ]

    top_targets: list[EndpointStat] = []
    for path, cnt in sorted(url_counts.items(), key=lambda x: (-x[1], -url_errors[x[0]], x[0]))[:8]:
        top_targets.append(EndpointStat(target=path, kind="URL", count=cnt, error_count=url_errors[path]))
    for user, cnt in sorted(user_counts.items(), key=lambda x: (-x[1], -user_errors[x[0]], x[0]))[:6]:
        top_targets.append(EndpointStat(target=user, kind="USER", count=cnt, error_count=user_errors[user]))

    ordered_status = dict(sorted(status_counter.items(), key=lambda x: (-x[1], x[0])))

    return AnalysisReport(
        file_name=file_name,
        log_format=parsed.log_format,
        analyzed_at=datetime.now(tz=VN_TIMEZONE),
        total_events=total_events,
        total_lines=parsed.total_lines,
        skipped_lines=parsed.skipped_lines,
        unique_ips=len(ip_total),
        duration_seconds=duration,
        time_range_fmt=time_range_fmt,
        status_breakdown=ordered_status,
        top_ips=top_ips,
        top_targets=top_targets,
        alerts=alerts,
        events=events,
        event_flags=event_flags,
        warnings=list(parsed.warnings),
    )


def _build_alerts(
    *,
    ssh_fail_events_by_ip: dict[str, list[LogEvent]],
    ssh_accept_events_by_ip: dict[str, list[LogEvent]],
    web_login_fail_by_ip: dict[str, list[datetime]],
    web_404_by_ip: dict[str, list[tuple[datetime, str]]],
    scanner_uas_by_ip: dict[str, set[str]],
    web_sig_hits: dict[tuple[str, str], list[LogEvent]],
    event_flags: dict[int, str],
) -> list[SecurityAlert]:
    alerts: list[SecurityAlert] = []

    # 1. SSH_BRUTE_FORCE
    for ip, fail_evs in sorted(ssh_fail_events_by_ip.items()):
        max_win, win_start, win_end = _max_in_sliding_window([e.timestamp for e in fail_evs], WINDOW_SECONDS)
        if max_win >= SSH_BRUTE_FORCE_THRESHOLD:
            users = sorted({e.username for e in fail_evs if e.username})[:5]
            user_str = ", ".join(users) if users else "không rõ"
            span = (
                f"từ {win_start.strftime('%H:%M:%S')} đến {win_end.strftime('%H:%M:%S')}"
                if win_start and win_end
                else "trong phiên"
            )
            alerts.append(
                SecurityAlert(
                    rule_id="SSH_BRUTE_FORCE",
                    severity="HIGH",
                    title="Cảnh báo Dò mật khẩu SSH hàng loạt (SSH Brute-Force)",
                    evidence=(
                        f"IP {ip} thử đăng nhập SSH thất bại {max_win} lần trong cửa sổ 5 phút "
                        f"({span}; tổng {len(fail_evs)} lần), nhắm vào tài khoản: {user_str}."
                    ),
                    recommendation=(
                        f"Chặn ngay IP nguồn bằng Firewall (ufw deny from {ip}), cài đặt Fail2ban tự động khóa IP, "
                        "tắt PasswordAuthentication trong /etc/ssh/sshd_config để dùng SSH Key và đổi cổng mặc định nếu phù hợp."
                    ),
                )
            )

    # 2. SSH_COMPROMISE (Brute-force rồi đăng nhập thành công) + 6. OFF_HOURS_LOGIN
    off_hours_by_pair: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for ip, accept_evs in sorted(ssh_accept_events_by_ip.items()):
        fail_epochs = sorted(e.timestamp.timestamp() for e in ssh_fail_events_by_ip.get(ip, ()))
        compromise_hits: list[tuple[LogEvent, int]] = []
        for acc in sorted(accept_evs, key=lambda e: e.timestamp):
            acc_epoch = acc.timestamp.timestamp()
            lo = bisect_left(fail_epochs, acc_epoch - COMPROMISE_LOOKBACK_SECONDS)
            hi = bisect_right(fail_epochs, acc_epoch)
            prior_fails = hi - lo
            if prior_fails >= SSH_COMPROMISE_MIN_FAILS:
                compromise_hits.append((acc, prior_fails))
                event_flags[acc.index] = "SSH Compromise"
            if _is_off_hours(acc.timestamp):
                off_hours_by_pair[(ip, acc.username or "unknown")].append(acc)
                if acc.index not in event_flags:
                    event_flags[acc.index] = "Off-hours SSH"

        if compromise_hits:
            first_acc, fail_cnt = compromise_hits[0]
            alerts.append(
                SecurityAlert(
                    rule_id="SSH_COMPROMISE",
                    severity="HIGH",
                    title="Nghi vấn Chiếm quyền SSH sau dò mật khẩu (Credential Compromise)",
                    evidence=(
                        f"IP {ip} có {fail_cnt} lần đăng nhập SSH thất bại trước đó, sau đó đã đăng nhập THÀNH CÔNG "
                        f"({first_acc.auth_method}) vào tài khoản '{first_acc.username}' lúc {first_acc.timestamp.strftime('%Y-%m-%d %H:%M:%S')} (UTC+7)."
                    ),
                    recommendation=(
                        "Cô lập hoặc kiểm tra ngay phiên SSH đang mở (who / w / ss -tp), đổi mật khẩu/thu hồi SSH key tài khoản bị xâm nhập, "
                        "rà soát ~/.ssh/authorized_keys, crontab và lịch sử lệnh sudo để phát hiện backdoor."
                    ),
                )
            )

    for (ip, user), evs in sorted(off_hours_by_pair.items()):
        times = ", ".join(e.timestamp.strftime("%H:%M:%S") for e in evs[:4])
        root_note = " Lưu ý: đăng nhập trực tiếp tài khoản đặc quyền root." if user == "root" else ""
        alerts.append(
            SecurityAlert(
                rule_id="OFF_HOURS_LOGIN",
                severity="MEDIUM",
                title="Đăng nhập SSH thành công ngoài giờ hành chính (Off-Hours Login)",
                evidence=(
                    f"Tài khoản '{user}' đăng nhập SSH thành công từ IP {ip} lúc {times} (UTC+7, thuộc khung 22:00–05:59).{root_note}"
                ),
                recommendation=(
                    "Đối chiếu với lịch trực vận hành hoặc phiếu yêu cầu thay đổi (Change Ticket). "
                    "Nếu không có kế hoạch bảo trì hợp lệ, thu hồi phiên, đổi thông tin xác thực và kiểm tra dấu hiệu rò rỉ tài khoản."
                ),
            )
        )

    # 3. WEB_LOGIN_BRUTE_FORCE
    for ip, fail_times in sorted(web_login_fail_by_ip.items()):
        max_win, win_start, win_end = _max_in_sliding_window(fail_times, WINDOW_SECONDS)
        if max_win >= WEB_LOGIN_BRUTE_FORCE_THRESHOLD:
            span = (
                f"từ {win_start.strftime('%H:%M:%S')} đến {win_end.strftime('%H:%M:%S')}"
                if win_start and win_end
                else ""
            )
            alerts.append(
                SecurityAlert(
                    rule_id="WEB_LOGIN_BRUTE_FORCE",
                    severity="HIGH",
                    title="Tấn công Dò mật khẩu Trang Đăng nhập Web (Web Login Brute-Force)",
                    evidence=(
                        f"IP {ip} gửi {max_win} yêu cầu POST tới trang đăng nhập bị trả về 401/403 trong 5 phút "
                        f"({span}; tổng {len(fail_times)} lần)."
                    ),
                    recommendation=(
                        "Bật giới hạn tần suất (Nginx limit_req_zone), khóa tạm thời tài khoản sau nhiều lần sai, "
                        "áp dụng CAPTCHA hoặc xác thực đa yếu tố (MFA) cho cổng quản trị."
                    ),
                )
            )

    # 4. WEB_ATTACK_SIGNATURE (SQLi, XSS, Path Traversal)
    sig_recommendations = {
        "SQL Injection (SQLi)": "Sử dụng truy vấn tham số hóa (Parameterized Queries / Prepared Statements), lọc đầu vào và bật luật WAF chặn SQLi.",
        "Cross-Site Scripting (XSS)": "Áp dụng Output Encoding theo ngữ cảnh (HTML/JS), bật Content-Security-Policy (CSP) và kiểm tra tham số đầu vào tại backend.",
        "Path Traversal / LFI": "Chuẩn hóa đường dẫn (realpath) và kiểm tra nằm trong thư mục gốc cho phép, không truyền trực tiếp tên file từ URL vào hàm đọc file.",
    }
    for (ip, kind), hit_evs in sorted(web_sig_hits.items()):
        samples = ", ".join(ev.url[:90] for ev in hit_evs[:3])
        ua_note = ""
        if ip in scanner_uas_by_ip:
            ua_note = f" (User-Agent rà quét: {', '.join(sorted(scanner_uas_by_ip[ip]))})"
        alerts.append(
            SecurityAlert(
                rule_id="WEB_ATTACK_SIGNATURE",
                severity="HIGH",
                title=f"Phát hiện Chữ ký Tấn công Web: {kind}",
                evidence=f"IP {ip} gửi {len(hit_evs)} yêu cầu chứa dấu hiệu {kind}. Mẫu URL: {samples}{ua_note}.",
                recommendation=sig_recommendations[kind],
            )
        )

    # 5. DIR_SCAN_404
    for ip, items in sorted(web_404_by_ip.items()):
        max_distinct, distinct_paths = _max_distinct_paths_in_window(items, WINDOW_SECONDS)
        if max_distinct >= DIR_SCAN_404_THRESHOLD:
            sample_paths = ", ".join(distinct_paths[:6])
            suffix = "..." if len(distinct_paths) > 6 else ""
            ua_note = ""
            if ip in scanner_uas_by_ip:
                ua_note = f" Phát hiện User-Agent công cụ quét: {', '.join(sorted(scanner_uas_by_ip[ip]))}."
            alerts.append(
                SecurityAlert(
                    rule_id="DIR_SCAN_404",
                    severity="MEDIUM",
                    title="Dấu hiệu Quét thư mục & Tệp ẩn (404 Directory Scanning)",
                    evidence=(
                        f"IP {ip} truy cập {max_distinct} đường dẫn khác nhau trả về HTTP 404 trong 5 phút "
                        f"(VD: {sample_paths}{suffix}).{ua_note}"
                    ),
                    recommendation=(
                        "Rà soát xem các tệp nhạy cảm (/.env, /.git, /backup.zip, /phpmyadmin) có lộ ra ngoài không; "
                        "chặn IP quét tại WAF/Nginx hoặc giới hạn tốc độ truy vấn 404 bằng Fail2ban (nginx-botsearch)."
                    ),
                )
            )

    severity_rank = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    alerts.sort(key=lambda a: (severity_rank[a.severity], a.rule_id, a.title))
    return alerts
