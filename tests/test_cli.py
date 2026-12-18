"""Kiểm thử giao diện dòng lệnh (CLI) cho LogGuard."""

import os
from pathlib import Path
import subprocess
import sys

from log_guard.cli import main

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def test_cli_generates_html_report_for_single_and_merged_logs(tmp_path: Path) -> None:
    out_file = tmp_path / "sub" / "report.html"
    code = main([
        str(SAMPLES_DIR / "02_web_attack_sqli_xss_dirscan.log"),
        str(SAMPLES_DIR / "03_ssh_bruteforce_and_offhours.log"),
        "--year",
        "2026",
        "--out",
        str(out_file),
    ])
    assert code == 0
    assert out_file.is_file()
    content = out_file.read_text(encoding="utf-8")
    assert "SSH_BRUTE_FORCE" in content
    assert "WEB_ATTACK_SIGNATURE" in content
    assert "DIR_SCAN_404" in content
    assert "OFF_HOURS_LOGIN" in content


def test_cli_missing_file_and_no_args_return_nonzero(tmp_path: Path) -> None:
    assert main([str(tmp_path / "missing.log")]) == 1
    assert main([]) == 1


def test_cli_works_without_pythonutf8_env(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    out_file = tmp_path / "out.html"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "log_guard",
            str(SAMPLES_DIR / "02_web_attack_sqli_xss_dirscan.log"),
            "--out",
            str(out_file),
        ],
        env=env,
        capture_output=True,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert out_file.is_file()

    help_proc = subprocess.run(
        [sys.executable, "-m", "log_guard", "--help"],
        env=env,
        capture_output=True,
    )
    assert help_proc.returncode == 0, help_proc.stderr.decode("utf-8", errors="replace")


def test_cli_handles_rich_markup_characters_without_crashing(tmp_path: Path) -> None:
    log_file = tmp_path / "weird[red]name.log"
    log_file.write_text(
        '45.33.32.156 - - [06/Dec/2026:10:00:00 +0700] '
        '"GET /search?q=1%27%20OR%201%3D1--[/bold][red]pwn[/red] HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n',
        encoding="utf-8",
    )
    out_file = tmp_path / "out.html"
    rc = main([str(log_file), "--out", str(out_file)])
    assert rc == 0
    assert out_file.is_file()
    html_out = out_file.read_text(encoding="utf-8")
    assert "[/bold][red]pwn[/red]" in html_out
