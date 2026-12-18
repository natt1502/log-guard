"""Giao diện dòng lệnh (CLI) cho LogGuard với bảng tóm tắt Rich."""

import argparse
from pathlib import Path
import sys

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table
import uvicorn

from log_guard.analyzer import analyze_events
from log_guard.parser import InvalidLogError, merge_parsed_logs, parse_logs
from log_guard.reporter import format_duration, write_html_report


def _ensure_utf8_stdio() -> None:
    """Đảm bảo stdout/stderr trên Windows dùng UTF-8 để không lỗi UnicodeEncodeError."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        encoding = getattr(stream, "encoding", "") or ""
        if callable(reconfigure) and encoding.lower() != "utf-8":
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, OSError, ValueError):
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-guard",
        description="LogGuard — Phân tích nhật ký máy chủ Web (access.log) và Linux SSH (auth.log).",
    )
    parser.add_argument(
        "log_files",
        nargs="*",
        help="Đường dẫn một hoặc nhiều file .log/.txt cần phân tích (hoặc nhập 'serve' để bật Web UI).",
    )
    parser.add_argument(
        "--out",
        "-o",
        type=Path,
        default=None,
        help="Đường dẫn xuất file báo cáo HTML độc lập (VD: docs/demo_report.html).",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=None,
        help="Năm mặc định cho dòng syslog RFC 3164 thiếu năm (mặc định: năm hiện tại).",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Khởi chạy giao diện Web kéo-thả tại http://127.0.0.1:8000.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ host khi bật Web UI.")
    parser.add_argument("--port", type=int, default=8000, help="Cổng chạy Web UI (mặc định 8000).")
    return parser


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    console = Console()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.web or (len(args.log_files) == 1 and args.log_files[0] == "serve"):
        console.print(f"[bold blue]LogGuard Web UI[/] đang chạy tại http://{rich_escape(args.host)}:{args.port}")
        uvicorn.run("log_guard.web:app", host=args.host, port=args.port, reload=False)
        return 0

    if not args.log_files:
        parser.print_help()
        return 1

    parsed_list = []
    names = []
    for raw_path in args.log_files:
        target = Path(raw_path)
        try:
            parsed_list.append(parse_logs(target, default_year=args.year))
            names.append(target.name)
        except InvalidLogError as exc:
            console.print(f"[bold red]Lỗi đọc file ({rich_escape(str(target))}):[/] {rich_escape(str(exc))}")
            return 1

    merged = merge_parsed_logs(parsed_list)
    display_name = " + ".join(names)
    report = analyze_events(merged, file_name=display_name)

    summary = (
        f"File: [bold]{rich_escape(report.file_name)}[/] ({rich_escape(report.log_format)})\n"
        f"Sự kiện hợp lệ: [bold]{report.total_events}[/] / {report.total_lines} dòng | "
        f"Bỏ qua: {report.skipped_lines} | IP duy nhất: [bold]{report.unique_ips}[/] | "
        f"Thời lượng: [bold]{format_duration(report.duration_seconds)}[/]"
    )
    console.print(Panel(summary, title="LogGuard — Tóm tắt Phân tích Nhật ký", border_style="blue"))

    if report.status_breakdown:
        status_table = Table(title="Phân bổ Trạng thái & Sự kiện")
        status_table.add_column("Nhóm sự kiện", style="cyan")
        status_table.add_column("Số lượng", justify="right")
        for label, cnt in report.status_breakdown.items():
            status_table.add_row(rich_escape(label), str(cnt))
        console.print(status_table)

    if report.top_ips:
        ip_table = Table(title="Top IP Nguồn Hoạt động Nhiều nhất")
        ip_table.add_column("Địa chỉ IP", style="cyan")
        ip_table.add_column("Số dòng log", justify="right")
        ip_table.add_column("Lỗi / Thất bại", justify="right")
        ip_table.add_column("Tỷ lệ", justify="right")
        for item in report.top_ips[:5]:
            ip_table.add_row(rich_escape(item.ip), str(item.events), str(item.error_events), f"{item.share_percent}%")
        console.print(ip_table)

    if report.alerts:
        alert_table = Table(title=f"Cảnh báo Phát hiện ({len(report.alerts)})", show_lines=True)
        alert_table.add_column("Mức độ", style="bold")
        alert_table.add_column("Mã luật")
        alert_table.add_column("Tiêu đề & Bằng chứng")
        for alert in report.alerts:
            color = "red" if alert.severity == "HIGH" else "yellow"
            alert_table.add_row(
                f"[{color}]{rich_escape(alert.severity)}[/{color}]",
                rich_escape(alert.rule_id),
                f"[bold]{rich_escape(alert.title)}[/]\n{rich_escape(alert.evidence)}",
            )
        console.print(alert_table)
    else:
        console.print("[bold green]An toàn (CLEAN):[/] Không phát hiện dấu hiệu tấn công Web hay Brute-force SSH.")

    if args.out is not None:
        try:
            out_path = write_html_report(report, args.out)
        except OSError as exc:
            console.print(f"[bold red]Lỗi ghi báo cáo HTML:[/] {rich_escape(str(exc))}")
            return 1
        console.print(f"[bold green]Đã xuất báo cáo HTML:[/] {rich_escape(str(out_path))}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
