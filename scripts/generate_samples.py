"""Sinh 3 file nhật ký máy chủ mẫu (access.log & auth.log) vào thư mục samples/."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

VN_TZ = timezone(timedelta(hours=7))


def _fmt_nginx_ts(dt: datetime) -> str:
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    return f"{dt.day:02d}/{months[dt.month - 1]}/{dt.year:04d}:{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d} +0700"


def _fmt_syslog_ts(dt: datetime) -> str:
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    return f"{months[dt.month - 1]} {dt.day:2d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"


def _access_line(ip: str, dt: datetime, method: str, url: str, status: int, size: int, ua: str = "Mozilla/5.0") -> str:
    return f'{ip} - - [{_fmt_nginx_ts(dt)}] "{method} {url} HTTP/1.1" {status} {size} "-" "{ua}"'


def generate_normal_web(out_path: Path) -> None:
    t0 = datetime(2026, 12, 6, 9, 0, 0, tzinfo=VN_TZ)
    entries = [
        ("192.168.1.20", 0, "GET", "/", 200, 4210),
        ("192.168.1.20", 1, "GET", "/assets/app.css", 200, 18420),
        ("192.168.1.20", 2, "GET", "/assets/logo.png", 304, 0),
        ("192.168.1.20", 3, "GET", "/favicon.ico", 404, 162),
        ("192.168.1.35", 10, "GET", "/blog/union-of-networks", 200, 6120),
        ("192.168.1.35", 14, "GET", "/products?category=switch&sort=asc", 200, 8450),
        ("192.168.1.35", 20, "POST", "/login", 200, 512),
        ("192.168.1.42", 30, "GET", "/robots.txt", 404, 162),
        ("192.168.1.42", 32, "GET", "/api/v1/health", 200, 94),
        ("192.168.1.50", 45, "GET", "/dashboard", 200, 5320),
        ("192.168.1.50", 52, "GET", "/docs/getting-started", 200, 3890),
        ("192.168.1.20", 65, "GET", "/api/v1/profile", 200, 480),
    ]
    lines = [_access_line(ip, t0 + timedelta(seconds=sec), m, url, st, sz) for ip, sec, m, url, st, sz in entries]
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_web_attack(out_path: Path) -> None:
    t0 = datetime(2026, 12, 6, 10, 15, 0, tzinfo=VN_TZ)
    lines: list[str] = []

    # Lưu lượng người dùng hợp lệ xen kẽ
    normal = [
        ("192.168.1.25", 0, "GET", "/", 200, 4210, "Mozilla/5.0"),
        ("192.168.1.25", 5, "GET", "/products?category=router", 200, 7120, "Mozilla/5.0"),
        ("10.0.0.15", 12, "GET", "/api/v1/status", 200, 128, "curl/8.5.0"),
    ]
    for ip, sec, m, url, st, sz, ua in normal:
        lines.append(_access_line(ip, t0 + timedelta(seconds=sec), m, url, st, sz, ua))

    # Kẻ tấn công 1 (45.33.32.156): Quét 20 thư mục nhạy cảm trả 404 (Gobuster)
    scan_paths = [
        "/.env", "/.git/config", "/wp-admin", "/phpmyadmin", "/backup.zip",
        "/config.php.bak", "/admin.bak", "/server-status", "/api/swagger.json", "/.htaccess",
        "/db.sql", "/dump.sql", "/actuator/env", "/v1/secret", "/test.php",
        "/info.php", "/console", "/jenkins", "/kibana", "/metrics",
    ]
    for i, path in enumerate(scan_paths):
        lines.append(_access_line("45.33.32.156", t0 + timedelta(seconds=20 + i), "GET", path, 404, 162, "gobuster/3.6"))

    # Tiếp tục dò SQLi, XSS và Path Traversal từ 45.33.32.156
    web_payloads = [
        (45, "GET", "/products?id=1%27%20OR%201%3D1--", 200, 9820, "sqlmap/1.8"),
        (47, "GET", "/items?cat=1+UNION+SELECT+username,password+FROM+users--", 500, 540, "sqlmap/1.8"),
        (49, "GET", "/search?q=admin%27%3B%20DROP%20TABLE%20users--", 403, 310, "sqlmap/1.8"),
        (52, "GET", "/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E", 200, 2150, "Mozilla/5.0"),
        (54, "GET", "/comment?msg=<img+src=x+onerror=alert(1)>", 400, 290, "Mozilla/5.0"),
        (58, "GET", "/download?file=../../../../etc/passwd", 403, 310, "Mozilla/5.0"),
        (60, "GET", "/static/%252e%252e%252f%252e%252e%252fetc%252fshadow", 404, 162, "Mozilla/5.0"),
    ]
    for sec, m, url, st, sz, ua in web_payloads:
        lines.append(_access_line("45.33.32.156", t0 + timedelta(seconds=sec), m, url, st, sz, ua))

    # Kẻ tấn công 2 (185.220.101.45): Brute-force trang đăng nhập quản trị
    for i in range(14):
        lines.append(
            _access_line("185.220.101.45", t0 + timedelta(seconds=70 + i * 3), "POST", "/admin/login", 401, 248, "python-requests/2.31.0")
        )

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_ssh_attack(out_path: Path) -> None:
    # Khung giờ ban đêm 02:10 - 02:15 (ngoài giờ hành chính) + 1 phiên hợp lệ ban ngày 09:30
    night = datetime(2026, 12, 6, 2, 10, 0, tzinfo=VN_TZ)
    day = datetime(2026, 12, 6, 9, 30, 0, tzinfo=VN_TZ)
    lines: list[str] = []

    # Kẻ tấn công 1 (203.0.113.77): Brute-force SSH 16 lần trong ~1 phút
    users = ["admin", "ubuntu", "deploy", "postgres", "test", "oracle", "git", "www-data"]
    for i in range(16):
        dt = night + timedelta(seconds=i * 4)
        port = 51000 + i
        if i < 12:
            user = users[i % len(users)]
            lines.append(f"{_fmt_syslog_ts(dt)} prod-web-01 sshd[{2400 + i}]: Invalid user {user} from 203.0.113.77 port {port}")
            lines.append(f"{_fmt_syslog_ts(dt)} prod-web-01 sshd[{2400 + i}]: Failed password for invalid user {user} from 203.0.113.77 port {port} ssh2")
        else:
            lines.append(f"{_fmt_syslog_ts(dt)} prod-web-01 sshd[{2400 + i}]: Failed password for root from 203.0.113.77 port {port} ssh2")

    # Kẻ tấn công 2 (198.51.100.24): Dò sai 7 lần rồi đăng nhập thành công lúc 02:14:09
    for i in range(7):
        dt = night + timedelta(minutes=3, seconds=i * 6)
        lines.append(f"{_fmt_syslog_ts(dt)} prod-web-01 sshd[{2500 + i}]: Failed password for ops from 198.51.100.24 port {49200 + i} ssh2")
    dt_acc = night + timedelta(minutes=4, seconds=9)
    lines.append(f"{_fmt_syslog_ts(dt_acc)} prod-web-01 sshd[2520]: Accepted password for ops from 198.51.100.24 port 49210 ssh2")
    lines.append(f"{_fmt_syslog_ts(dt_acc)} prod-web-01 sshd[2520]: pam_unix(sshd:session): session opened for user ops(uid=1002) by (uid=0)")

    # Quản trị viên hợp lệ đăng nhập bằng SSH Key lúc 09:30 sáng
    lines.append(f"{_fmt_syslog_ts(day)} prod-web-01 sshd[3100]: Accepted publickey for devops from 10.10.1.15 port 58220 ssh2: ED25519 SHA256:demoKey123")
    lines.append(f"{_fmt_syslog_ts(day + timedelta(seconds=12))} prod-web-01 sudo:   devops : TTY=pts/0 ; PWD=/home/devops ; USER=root ; COMMAND=/usr/bin/systemctl status nginx")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    if hasattr(sys.stdout, "reconfigure") and (sys.stdout.encoding or "").lower() != "utf-8":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    root = Path(__file__).resolve().parents[1] / "samples"
    root.mkdir(parents=True, exist_ok=True)
    generate_normal_web(root / "01_normal_web_traffic.log")
    generate_web_attack(root / "02_web_attack_sqli_xss_dirscan.log")
    generate_ssh_attack(root / "03_ssh_bruteforce_and_offhours.log")
    print(f"Đã tạo 3 file log mẫu trong: {root}")


if __name__ == "__main__":
    main()
