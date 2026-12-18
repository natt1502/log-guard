# LogGuard — SPEC

## Mục tiêu V1 (1 câu)
Xây dựng công cụ phân tích file nhật ký máy chủ văn bản thuần (`access.log` của Nginx/Apache và `auth.log`/`syslog` của Linux SSH) bằng Python thuần (`re` + `ipaddress` + `urllib.parse`), phát hiện 6 nhóm tấn công/bất thường Web & SSH, chạy qua CLI, Web FastAPI kéo-thả và xuất báo cáo `report.html` tĩnh độc lập 0 đồng server.

## Người dùng và luồng cốt lõi
- **Đối tượng sử dụng:** Sinh viên MMT&TTDL / ứng viên SOC Tier 1, System & Network Support muốn thực hành đọc log điều tra sự cố và trình bày dự án thực tế cho nhà tuyển dụng.
- **Luồng 1 (Web kéo-thả):** Mở trang chủ Web -> Kéo thả file `.log`/`.txt` (<= 50 MB) hoặc bấm 1 trong 3 kịch bản mẫu -> Xem thống kê tổng quan, cảnh báo bảo mật, phân bổ trạng thái/sự kiện, Top IP nguồn, bảng sự kiện -> Lọc theo mức độ / dòng bất thường / từ khóa -> Tải về file `report.html` độc lập.
- **Luồng 2 (CLI & Static Report):** Chạy `python -m log_guard <file.log...> --out docs/demo_report.html` -> In bảng tóm tắt `rich` ra terminal và xuất file HTML tĩnh để đưa lên GitHub Pages / Netlify.

## Thuật ngữ (Glossary)
- **`access.log` (Combined / Common Log Format):** Nhật ký truy cập HTTP của Nginx/Apache ghi lại IP nguồn, thời gian, phương thức, URL, mã trạng thái HTTP, dung lượng và `User-Agent`.
- **`auth.log` (Syslog RFC 3164 / RFC 5424):** Nhật ký xác thực Linux ghi lại các lần đăng nhập SSH thành công/thất bại (`sshd`), tài khoản không tồn tại (`Invalid user`) và lệnh `sudo`.
- **`LogEvent`:** Bản ghi sự kiện đã chuẩn hóa từ một dòng log (timestamp UTC+7, loại nguồn `WEB`/`SSH`, `event_type`, `src_ip`, `status_code`, `method`, `path`, `username`, `user_agent`, `suspicious`, `raw_line`).
- **`SecurityAlert`:** Cảnh báo phát hiện từ 6 bộ luật (`SSH_BRUTE_FORCE`, `SSH_COMPROMISE`, `WEB_LOGIN_BRUTE_FORCE`, `WEB_ATTACK_SIGNATURE`, `DIR_SCAN_404`, `OFF_HOURS_LOGIN`) kèm mức độ (`HIGH`, `MEDIUM`, `INFO`), bằng chứng và khuyến nghị xử lý.
- **`AnalysisReport`:** Kết quả tổng hợp dùng chung cho CLI, Web API và HTML Reporter.

## Nguồn chân lý dữ liệu (Single Source of Truth)
- Một luồng xử lý stateless duy nhất: `text/files -> parse_logs() -> analyze_events() -> AnalysisReport`.
- Không dùng database ngoài, không lưu session server; báo cáo HTML tĩnh xuất trực tiếp từ `AnalysisReport` qua `render_html_report()`.

## API Contract (FastAPI)
- `GET /`: Trả giao diện Web dashboard HTML.
- `POST /api/analyze`: Nhận `multipart/form-data` trường `file` (tối đa 50 MB). Trả JSON `{ "report": {...}, "report_html": "..." }`. File nhị phân/rỗng/không có dòng log hợp lệ trả `400`; vượt quá 50 MB trả `413`.
- `GET /api/sample/{sample_id}`: Phân tích 1 trong 3 file mẫu trong allowlist (`normal`, `web_attack`, `ssh_attack`). Trả JSON giống `/api/analyze`. ID ngoài allowlist trả `404`.

## Ma trận màn hình × state × lỗi
| Màn hình / Khu vực | Dữ liệu | Hành động | Trạng thái rỗng / đang tải / lỗi |
| :--- | :--- | :--- | :--- |
| Khu tải file & mẫu | Danh sách 3 kịch bản mẫu | Kéo-thả hoặc chọn file `.log`/`.txt`; bấm chọn mẫu | Đang tải: banner trạng thái đang phân tích; Lỗi: banner đỏ rõ lý do (file nhị phân/rỗng/không nhận diện được/quá 50 MB) |
| Thanh chỉ số (KPI) | Số sự kiện, IP nguồn duy nhất, khoảng thời gian, số cảnh báo | Tự cập nhật sau phân tích | Trước khi phân tích: hiển thị hướng dẫn bắt đầu |
| Danh sách cảnh báo | Danh sách `SecurityAlert` | Lọc theo mức độ (`Tất cả`, `Nguy hiểm`, `Cảnh báo`) | 0 cảnh báo: banner xanh CLEAN; lọc 0 kết quả: thông báo không có mục khớp |
| Biểu đồ & Bảng | Phân bổ mã HTTP/sự kiện, Top 10 IP nguồn, URL/Tài khoản mục tiêu, tối đa 200 dòng log | Tìm kiếm nhanh + nút lọc `Chỉ dòng đáng ngờ`; tải `report.html` | Tìm kiếm không khớp: dòng thông báo trống không xô lệch bảng |

## Ngoài phạm vi (để V2)
- Đọc log real-time dạng `tail -f` / SIEM agent đẩy về máy chủ tập trung.
- Tra cứu danh tiếng IP (Threat Intelligence API) qua Internet (V1 ưu tiên 100% offline).
- Giải nén và phân tích chuỗi file xoay vòng `.gz` dung lượng hàng GB.

## Tiêu chí nghiệm thu
1. Bộ test `pytest tests/` xanh 100% (bao gồm Access Log Combined/Common, Auth Log RFC 3164 & ISO-8601, 6 luật phát hiện + test chống false positive, biên file rỗng/nhị phân/BOM/rác, chống XSS, API Web, CLI không cần `PYTHONUTF8`).
2. Sinh thành công 3 file `.log` mẫu và xuất được `docs/demo_report.html` hoạt động độc lập khi mở offline.
3. Giao diện Web vượt qua kiểm tra Playwright trên `1440x900`, `768x1024` và `375x812` với 0 lỗi console và 0 tràn ngang.
