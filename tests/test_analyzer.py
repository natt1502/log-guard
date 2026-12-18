"""Kiểm thử 6 luật phát hiện tấn công/bất thường và biên chống báo giả (false positive)."""

from datetime import datetime, timedelta
from pathlib import Path
import time

from log_guard.analyzer import analyze_events
from log_guard.models import LogEvent, ParsedLog, VN_TIMEZONE
from log_guard.parser import parse_logs

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"
T0 = datetime(2026, 12, 6, 9, 0, 0, tzinfo=VN_TIMEZONE)


def _web_ev(
    idx: int,
    ip: str = "45.33.32.156",
    method: str = "GET",
    url: str = "/",
    status: int = 200,
    dt: datetime | None = None,
    ua: str = "Mozilla/5.0",
) -> LogEvent:
    path = url.split("?", 1)[0]
    return LogEvent(
        index=idx,
        line_number=idx,
        timestamp=dt or (T0 + timedelta(seconds=idx)),
        source="WEB",
        event_type="HTTP_REQUEST",
        src_ip=ip,
        method=method,
        url=url,
        path=path,
        status_code=status,
        bytes_sent=128,
        user_agent=ua,
        detail=f"{method} {url} -> {status}",
    )


def _ssh_ev(
    idx: int,
    event_type: str = "SSH_FAILED",
    ip: str = "203.0.113.77",
    port: int = 50000,
    user: str = "admin",
    dt: datetime | None = None,
    auth_method: str = "password",
) -> LogEvent:
    return LogEvent(
        index=idx,
        line_number=idx,
        timestamp=dt or (T0 + timedelta(seconds=idx)),
        source="SSH",
        event_type=event_type,
        src_ip=ip,
        src_port=port,
        username=user,
        auth_method=auth_method,
        detail=f"{event_type} {user} from {ip}",
    )


def test_sample_01_normal_has_zero_alerts_and_balanced_status_counts() -> None:
    parsed = parse_logs(SAMPLES_DIR / "01_normal_web_traffic.log")
    report = analyze_events(parsed, "01_normal_web_traffic.log")
    assert report.alerts == []
    assert sum(report.status_breakdown.values()) == report.total_events


def test_sample_02_web_attack_detects_all_web_rules() -> None:
    parsed = parse_logs(SAMPLES_DIR / "02_web_attack_sqli_xss_dirscan.log")
    report = analyze_events(parsed, "02_web_attack_sqli_xss_dirscan.log")
    rules = {a.rule_id for a in report.alerts}
    assert {"DIR_SCAN_404", "WEB_ATTACK_SIGNATURE", "WEB_LOGIN_BRUTE_FORCE"}.issubset(rules)
    titles = " | ".join(a.title for a in report.alerts)
    assert "SQL Injection" in titles
    assert "XSS" in titles
    assert "Path Traversal" in titles


def test_sample_03_ssh_attack_detects_bruteforce_compromise_and_offhours() -> None:
    parsed = parse_logs(SAMPLES_DIR / "03_ssh_bruteforce_and_offhours.log", default_year=2026)
    report = analyze_events(parsed, "03_ssh_bruteforce_and_offhours.log")
    rules = {a.rule_id for a in report.alerts}
    assert {"SSH_BRUTE_FORCE", "SSH_COMPROMISE", "OFF_HOURS_LOGIN"}.issubset(rules)
    assert sum(report.status_breakdown.values()) == report.total_events
    # Đăng nhập hợp lệ ban ngày của devops không được gắn cờ off-hours
    assert all("devops" not in a.evidence for a in report.alerts if a.rule_id == "OFF_HOURS_LOGIN")


def test_ssh_bruteforce_threshold_sliding_window_and_dedup() -> None:
    # 9 cặp Invalid user + Failed password trên cùng (ip, port) -> chỉ là 9 lần, KHÔNG kích hoạt ngưỡng 10
    evs_9: list[LogEvent] = []
    idx = 1
    for i in range(9):
        dt = T0 + timedelta(seconds=i * 5)
        evs_9.append(_ssh_ev(idx, "SSH_INVALID_USER", port=50000 + i, dt=dt))
        idx += 1
        evs_9.append(_ssh_ev(idx, "SSH_FAILED", port=50000 + i, dt=dt))
        idx += 1
    res_9 = analyze_events(ParsedLog(evs_9, len(evs_9), 0, "Linux SSH Auth Log"))
    assert all(a.rule_id != "SSH_BRUTE_FORCE" for a in res_9.alerts)
    assert sum(res_9.status_breakdown.values()) == res_9.total_events

    # 10 lần thất bại rải đều mỗi 40 phút -> KHÔNG nằm trong cửa sổ 5 phút -> KHÔNG báo brute-force
    evs_spread = [_ssh_ev(i, dt=T0 + timedelta(minutes=i * 40)) for i in range(1, 11)]
    res_spread = analyze_events(ParsedLog(evs_spread, 10, 0, "Linux SSH Auth Log"))
    assert all(a.rule_id != "SSH_BRUTE_FORCE" for a in res_spread.alerts)

    # 10 lần thất bại trong 2 phút -> BÁO SSH_BRUTE_FORCE
    evs_10 = [_ssh_ev(i, dt=T0 + timedelta(seconds=i * 10)) for i in range(1, 11)]
    res_10 = analyze_events(ParsedLog(evs_10, 10, 0, "Linux SSH Auth Log"))
    assert any(a.rule_id == "SSH_BRUTE_FORCE" and a.severity == "HIGH" for a in res_10.alerts)


def test_ssh_compromise_requires_prior_failures_before_success() -> None:
    # Thành công TRƯỚC khi có các lần thất bại -> KHÔNG báo SSH_COMPROMISE
    evs_reverse = [_ssh_ev(1, "SSH_ACCEPTED", dt=T0)] + [
        _ssh_ev(i + 1, "SSH_FAILED", dt=T0 + timedelta(seconds=i * 5)) for i in range(1, 7)
    ]
    res_rev = analyze_events(ParsedLog(evs_reverse, len(evs_reverse), 0, "Linux SSH Auth Log"))
    assert all(a.rule_id != "SSH_COMPROMISE" for a in res_rev.alerts)

    # 5 lần thất bại TRƯỚC khi thành công -> BÁO SSH_COMPROMISE
    evs_ok = [_ssh_ev(i, "SSH_FAILED", dt=T0 + timedelta(seconds=i * 5)) for i in range(1, 6)] + [
        _ssh_ev(6, "SSH_ACCEPTED", dt=T0 + timedelta(seconds=40))
    ]
    res_ok = analyze_events(ParsedLog(evs_ok, 6, 0, "Linux SSH Auth Log"))
    assert any(a.rule_id == "SSH_COMPROMISE" for a in res_ok.alerts)


def test_web_login_bruteforce_boundary() -> None:
    # 9 POST /login 401 -> không báo
    evs_9 = [_web_ev(i, method="POST", url="/login", status=401) for i in range(1, 10)]
    assert all(a.rule_id != "WEB_LOGIN_BRUTE_FORCE" for a in analyze_events(ParsedLog(evs_9, 9, 0, "Web")).alerts)

    # 10 POST /login trả 200 -> không báo
    evs_200 = [_web_ev(i, method="POST", url="/login", status=200) for i in range(1, 11)]
    assert all(a.rule_id != "WEB_LOGIN_BRUTE_FORCE" for a in analyze_events(ParsedLog(evs_200, 10, 0, "Web")).alerts)

    # 10 POST /admin/login trả 401 trong 5 phút -> BÁO
    evs_10 = [_web_ev(i, method="POST", url="/admin/login", status=401) for i in range(1, 11)]
    res_10 = analyze_events(ParsedLog(evs_10, 10, 0, "Web"))
    assert any(a.rule_id == "WEB_LOGIN_BRUTE_FORCE" and a.severity == "HIGH" for a in res_10.alerts)


def test_dir_scan_distinct_paths_and_window_boundary() -> None:
    # 20 lần 404 cùng 1 đường dẫn /favicon.ico -> chỉ 1 đường dẫn duy nhất -> KHÔNG báo DIR_SCAN_404
    same_path = [_web_ev(i, url="/favicon.ico", status=404) for i in range(1, 21)]
    assert all(a.rule_id != "DIR_SCAN_404" for a in analyze_events(ParsedLog(same_path, 20, 0, "Web")).alerts)

    # 14 đường dẫn khác nhau -> KHÔNG báo
    p14 = [_web_ev(i, url=f"/probe_{i}", status=404) for i in range(1, 15)]
    assert all(a.rule_id != "DIR_SCAN_404" for a in analyze_events(ParsedLog(p14, 14, 0, "Web")).alerts)

    # 15 đường dẫn khác nhau trong 5 phút -> BÁO DIR_SCAN_404
    p15 = [_web_ev(i, url=f"/probe_{i}", status=404) for i in range(1, 16)]
    res_15 = analyze_events(ParsedLog(p15, 15, 0, "Web"))
    assert any(a.rule_id == "DIR_SCAN_404" and a.severity == "MEDIUM" for a in res_15.alerts)


def test_web_attack_signatures_encoded_and_no_false_positives() -> None:
    normal_urls = [
        "/blog/union-of-states",
        "/products?category=laptop&sort=asc",
        "/docs/news..html",
        "/api/v1/users/99",
    ]
    normal_evs = [_web_ev(i, url=u, status=200) for i, u in enumerate(normal_urls, start=1)]
    assert analyze_events(ParsedLog(normal_evs, len(normal_evs), 0, "Web")).alerts == []

    attack_evs = [
        _web_ev(1, url="/item?id=1%27%20OR%201%3D1--"),
        _web_ev(2, url="/search?q=%3Csvg%20onload%3Dalert(1)%3E"),
        _web_ev(3, url="/file?p=%252e%252e%252f%252e%252e%252fetc%252fpasswd"),
    ]
    res = analyze_events(ParsedLog(attack_evs, 3, 0, "Web"))
    titles = " | ".join(a.title for a in res.alerts if a.rule_id == "WEB_ATTACK_SIGNATURE")
    assert "SQL Injection" in titles
    assert "XSS" in titles
    assert "Path Traversal" in titles


def test_off_hours_login_exact_hour_boundaries() -> None:
    day_end = datetime(2026, 12, 6, 21, 59, 59, tzinfo=VN_TIMEZONE)
    day_start = datetime(2026, 12, 6, 6, 0, 0, tzinfo=VN_TIMEZONE)
    night_start = datetime(2026, 12, 6, 22, 0, 0, tzinfo=VN_TIMEZONE)
    night_end = datetime(2026, 12, 6, 5, 59, 59, tzinfo=VN_TIMEZONE)

    evs_day = [
        _ssh_ev(1, "SSH_ACCEPTED", user="devops", dt=day_end),
        _ssh_ev(2, "SSH_ACCEPTED", user="devops", dt=day_start),
    ]
    assert analyze_events(ParsedLog(evs_day, 2, 0, "SSH")).alerts == []

    evs_night = [
        _ssh_ev(1, "SSH_ACCEPTED", ip="10.0.0.5", user="devops", dt=night_start),
        _ssh_ev(2, "SSH_ACCEPTED", ip="10.0.0.6", user="ops", dt=night_end),
    ]
    res_night = analyze_events(ParsedLog(evs_night, 2, 0, "SSH"))
    off_alerts = [a for a in res_night.alerts if a.rule_id == "OFF_HOURS_LOGIN"]
    assert len(off_alerts) == 2


def test_ssh_compromise_fast_on_large_event_volume() -> None:
    evs = [
        _ssh_ev(i, "SSH_FAILED", ip="198.51.100.77", port=40000 + i, user="ops", dt=T0 + timedelta(seconds=i))
        for i in range(1, 10001)
    ] + [
        _ssh_ev(10000 + i, "SSH_ACCEPTED", ip="198.51.100.77", port=50000 + i, user="ops", dt=T0 + timedelta(seconds=10000 + i))
        for i in range(1, 1001)
    ]
    t0 = time.perf_counter()
    report = analyze_events(ParsedLog(evs, len(evs), 0, "Linux SSH Auth Log"))
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.0
    assert any(a.rule_id == "SSH_COMPROMISE" for a in report.alerts)


def test_web_login_php_bruteforce_tomcat_traversal_and_no_blog_false_positive() -> None:
    # /blog/how-to-login trả 401 x12 KHÔNG kích hoạt WEB_LOGIN_BRUTE_FORCE
    blog_401 = [_web_ev(i, ip="10.0.0.2", method="POST", url="/blog/how-to-login", status=401) for i in range(1, 13)]
    assert all(a.rule_id != "WEB_LOGIN_BRUTE_FORCE" for a in analyze_events(ParsedLog(blog_401, 12, 0, "Web")).alerts)

    # POST /account/login.php 401 x10 + Tomcat ..;/ traversal -> ĐỀU phát hiện
    evs = [
        _web_ev(i, ip="185.220.101.9", method="POST", url="/account/login.php", status=401)
        for i in range(1, 11)
    ] + [
        _web_ev(11, ip="45.33.32.156", url="/..;/..;/secret.txt", status=403)
    ]
    res = analyze_events(ParsedLog(evs, len(evs), 0, "Web"))
    rules = {a.rule_id for a in res.alerts}
    assert {"WEB_LOGIN_BRUTE_FORCE", "WEB_ATTACK_SIGNATURE"}.issubset(rules)
    assert "Path Traversal" in res.event_flags[11]


def test_rfc3164_rollover_detects_ssh_compromise() -> None:
    raw = (
        "\n".join(
            f"Dec 31 23:59:{10 + i:02d} srv sshd[{100 + i}]: Failed password for ops from 203.0.113.9 port {40000 + i} ssh2"
            for i in range(6)
        )
        + "\nJan  1 00:01:00 srv sshd[200]: Accepted password for ops from 203.0.113.9 port 40099 ssh2\n"
    ).encode("utf-8")
    parsed = parse_logs(raw, default_year=2026)
    report = analyze_events(parsed)
    assert any(a.rule_id == "SSH_COMPROMISE" for a in report.alerts)
    assert report.duration_seconds < 300
