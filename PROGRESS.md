# PROGRESS

## Đã xong
- Hoàn thiện toàn bộ mã nguồn LogGuard (`models.py`, `parser.py`, `analyzer.py`, `reporter.py`, `web.py`, `cli.py`, `__main__.py`, `templates/dashboard.html`, `templates/report.html`).
- Viết script `scripts/generate_samples.py` và sinh 3 file log mẫu trong `samples/`.
- Xuất báo cáo tĩnh mẫu `docs/demo_report.html` (gộp kịch bản tấn công Web + SSH).
- Viết tài liệu hướng dẫn `README.md` và tài liệu ôn phỏng vấn `INTERVIEW_NOTES.md`.
- Xanh 28/28 test `pytest` và vượt qua kiểm chứng Playwright trên `1440x900`, `768x1024`, `375x812` (0 lỗi console, 0 page error, 0 tràn ngang, đã test bộ lọc mức độ, nút `Chỉ dòng đáng ngờ`, tìm kiếm, tải file HTML và kéo-thả DataTransfer).

## Tiếp theo (theo thứ tự)
- Người dùng mở `docs/demo_report.html` kiểm tra báo cáo tĩnh hoặc chạy `python -m log_guard --web` để trải nghiệm Web UI.
- Đưa `log-guard` và `packet-guard` lên GitHub và bật GitHub Pages cho `/docs` để gắn link demo vào CV.

## Đang kẹt và bằng chứng
- Không có.

## Quyết định đã chốt (kèm lý do)
- Dùng sliding window 5 phút (`300s`) cho phát hiện Brute-force SSH/Web và 404 Directory Scan thay vì đếm cộng dồn toàn file để tránh báo nhầm lỗi rải rác nhiều ngày.
- Dùng bản đồ tháng tĩnh thay vì `datetime.strptime("%b")` để parser `access.log` và `auth.log` chạy chuẩn xác 100% bất kể locale hệ điều hành Windows/Linux.
- Chống đếm trùng `Invalid user` + `Failed password` trên cùng `(src_ip, src_port)` trong vòng ±10 giây và vẫn giữ bất biến `sum(status_breakdown.values()) == total_events`.
- Giải mã URL tối đa 2 vòng (`unquote_plus`, giới hạn 4096 ký tự) để phát hiện payload URL-encoded / double-encoded mà vẫn giữ độ phức tạp tuyến tính tránh ReDoS.
