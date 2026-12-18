"""Kiểm thử bộ đọc log văn bản thuần (Nginx/Apache access.log & Linux auth.log)."""

from pathlib import Path
import time

import pytest

from log_guard.parser import InvalidLogError, MAX_LINE_LENGTH, merge_parsed_logs, parse_logs


def test_parse_access_log_combined_common_ipv6_and_timezone_conversion() -> None:
    raw = (
        '\ufeff'
        '192.168.1.10 - alice [06/Dec/2026:01:30:00 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"\r\n'
        '::1 - - [06/Dec/2026:09:00:05 +0700] "HEAD /health HTTP/1.1" 304 -\n'
        '::ffff:10.0.0.5 - - [06/Dec/2026:09:01:00 +0700] "POST /login HTTP/1.1" 401 180\n'
    ).encode("utf-8")

    parsed = parse_logs(raw)
    assert parsed.log_format == "Nginx/Apache Access Log"
    assert len(parsed.events) == 3
    assert parsed.skipped_lines == 0

    # +0000 lúc 01:30 -> UTC+7 là 08:30
    e0 = parsed.events[0]
    assert e0.src_ip == "192.168.1.10"
    assert e0.username == "alice"
    assert e0.timestamp.hour == 8 and e0.timestamp.minute == 30
    assert e0.status_code == 200 and e0.bytes_sent == 1024

    e1 = parsed.events[1]
    assert e1.src_ip == "::1"
    assert e1.status_code == 304 and e1.bytes_sent == 0

    e2 = parsed.events[2]
    assert e2.src_ip == "10.0.0.5"
    assert e2.method == "POST" and e2.path == "/login"


def test_parse_auth_log_rfc3164_and_iso8601() -> None:
    raw = (
        "Dec  6 02:14:09 srv01 sshd[1001]: Invalid user admin from 203.0.113.77 port 50001\n"
        "Dec  6 02:14:09 srv01 sshd[1001]: Failed password for invalid user admin from 203.0.113.77 port 50001 ssh2\n"
        "2026-12-06T02:15:00Z srv01 sshd[1002]: Accepted publickey for devops from 10.10.1.15 port 51200 ssh2\n"
        "Dec 16 10:00:00 srv01 sshd[1002]: pam_unix(sshd:session): session opened for user ops(uid=1002) by (uid=0)\n"
        "Dec 16 10:00:10 srv01 sudo:   devops : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id\n"
    ).encode("utf-8")

    parsed = parse_logs(raw, default_year=2026)
    assert parsed.log_format == "Linux SSH Auth Log"
    assert len(parsed.events) == 5
    assert parsed.events[0].event_type == "SSH_INVALID_USER"
    assert parsed.events[1].event_type == "SSH_FAILED"
    # 02:15:00Z -> 09:15:00 UTC+7
    assert parsed.events[2].event_type == "SSH_ACCEPTED"
    assert parsed.events[2].timestamp.hour == 9 and parsed.events[2].timestamp.minute == 15
    assert parsed.events[3].event_type == "SSH_INFO"
    assert parsed.events[3].username == "ops"
    assert parsed.events[4].event_type == "SUDO_EXEC"


def test_partial_malformed_and_oversized_lines_warn_but_succeed() -> None:
    huge = "x" * (MAX_LINE_LENGTH + 50)
    raw = (
        '192.168.1.5 - - [06/Dec/2026:09:00:00 +0700] "GET /ok HTTP/1.1" 200 100 "-" "curl/8.0"\n'
        "day la dong rac khong dung dinh dang\n"
        f"{huge}\n"
    ).encode("utf-8")

    parsed = parse_logs(raw)
    assert len(parsed.events) == 1
    assert parsed.skipped_lines == 2
    assert len(parsed.warnings) == 2


def test_reject_binary_empty_garbage_and_missing_file(tmp_path: Path) -> None:
    with pytest.raises(InvalidLogError):
        parse_logs(b"")
    with pytest.raises(InvalidLogError):
        parse_logs(b"   \r\n  \n")
    with pytest.raises(InvalidLogError):
        parse_logs(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00pcap_binary")
    with pytest.raises(InvalidLogError):
        parse_logs(b"\x89PNG\r\n\x1a\n0000")
    with pytest.raises(InvalidLogError):
        parse_logs(b"hello world\njust plain text without log format\n")
    with pytest.raises(InvalidLogError):
        parse_logs(tmp_path / "missing.log")


def test_regex_linear_performance_on_quote_heavy_malformed_line() -> None:
    evil = '192.168.1.1 - - [06/Dec/2026:09:00:00 +0700] "' + ('a"b' * 2000)
    t0 = time.perf_counter()
    with pytest.raises(InvalidLogError):
        parse_logs(evil.encode("utf-8"))
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.25


def test_merge_parsed_logs_combines_formats_and_reindexes() -> None:
    web = parse_logs(b'192.168.1.1 - - [06/Dec/2026:10:15:00 +0700] "GET / HTTP/1.1" 200 50 "-" "ua"\n')
    ssh = parse_logs(b"Dec  6 02:10:00 h sshd[1]: Accepted publickey for devops from 10.0.0.1 port 50000 ssh2\n", default_year=2026)
    merged = merge_parsed_logs([web, ssh])
    assert merged.log_format == "Hỗn hợp (Access + Auth Log)"
    assert [e.index for e in merged.events] == [1, 2]
    assert [e.source for e in merged.events] == ["SSH", "WEB"]


def test_parse_real_world_ubuntu_openssh98_sudo_and_rsyslog_repeat() -> None:
    raw = (
        "Dec  6 02:10:01 srv sshd-session[4101]: Invalid user admin from 203.0.113.77 port 51000\n"
        "Dec  6 02:10:01 srv sshd-session[4101]: Failed keyboard-interactive/pam for invalid user admin from 203.0.113.77 port 51000 ssh2\n"
        "Dec  6 02:10:05 srv sshd[4102]: Failed none for invalid user test from 203.0.113.77 port 51001 ssh2\n"
        "Dec  6 02:10:07 srv sshd[4104]: error: PAM: Authentication failure for illegal user guest from 203.0.113.77\n"
        "Dec  6 02:10:08 srv sshd[4105]: Invalid user  from 203.0.113.77 port 51005\n"
        "Dec  6 02:10:09 srv sudo: pam_unix(sudo:auth): authentication failure; logname=devops uid=1000 tty=/dev/pts/0 ruser=devops rhost=  user=devops\n"
        "Dec  6 02:10:10 srv sudo:   devops : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/devops ; USER=root ; COMMAND=/bin/bash\n"
        "Dec  6 02:10:15 srv rsyslogd: message repeated 5 times: [ Failed password for root from 203.0.113.77 port 51010 ssh2 ]\n"
    ).encode("utf-8")

    parsed = parse_logs(raw, default_year=2026)
    assert parsed.skipped_lines == 0
    assert len(parsed.events) == 12
    assert parsed.events[0].event_type == "SSH_INVALID_USER"
    assert parsed.events[1].event_type == "SSH_FAILED"
    assert parsed.events[4].username == "(empty)"
    assert parsed.events[5].event_type == "SUDO_FAILED"
    assert parsed.events[6].event_type == "SUDO_FAILED"
    assert all(ev.event_type == "SSH_FAILED" for ev in parsed.events[7:])


def test_rfc3164_december_to_january_year_rollover() -> None:
    raw = (
        "Dec 31 23:59:00 srv sshd[1]: Failed password for ops from 203.0.113.9 port 40001 ssh2\n"
        "Jan  1 00:01:00 srv sshd[2]: Accepted password for ops from 203.0.113.9 port 40002 ssh2\n"
    ).encode("utf-8")
    parsed = parse_logs(raw, default_year=2026)
    assert parsed.events[0].timestamp.year == 2026
    assert parsed.events[1].timestamp.year == 2027
    assert (parsed.events[1].timestamp - parsed.events[0].timestamp).total_seconds() == 120


def test_parse_vhost_combined_and_escaped_quotes_in_ua() -> None:
    raw = (
        'example.com:443 198.51.100.5 - - [06/Dec/2026:10:00:00 +0700] "GET / HTTP/2.0" 200 1024 "-" "Mozilla/5.0 \\"Custom\\""\n'
    ).encode("utf-8")
    parsed = parse_logs(raw)
    assert len(parsed.events) == 1
    assert parsed.events[0].src_ip == "198.51.100.5"
    assert parsed.events[0].user_agent == 'Mozilla/5.0 "Custom"'


def test_regex_linear_performance_on_backslash_quote_malformed_line() -> None:
    evil = '192.168.1.1 - - [06/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1" 200 10 "-" "' + ('\\"a' * 4000)
    t0 = time.perf_counter()
    parsed = parse_logs(evil.encode("utf-8"))
    elapsed = time.perf_counter() - t0
    assert len(parsed.events) == 1
    assert elapsed < 0.25
