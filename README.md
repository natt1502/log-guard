# LogGuard — Công cụ Soi Nhật Ký Máy Chủ & Cảnh Báo Tấn Công Web/SSH

**LogGuard** là công cụ phân tích nhật ký máy chủ văn bản thuần (`access.log` của Nginx/Apache và `auth.log`/`syslog` của Linux SSH) viết bằng **Python 3.13 thuần** (`re` + `ipaddress` + `urllib.parse`), giúp phát hiện nhanh 6 nhóm tấn công/bất thường phổ biến, kèm giao diện Web kéo-thả và khả năng xuất báo cáo HTML tĩnh hoạt động 100% offline.

Đây là dự án ghép đôi hoàn hảo với **PacketGuard** (phân tích gói tin `.pcap`/`.pcapng` tầng mạng) để tạo thành bộ công cụ giám sát **Network + Host/Web Log** đầy đủ cho ứng viên **SOC Tier 1 / System & Network Support**.

---

## 1. Tính năng nổi bật

- **Tự nhận diện và gộp nhiều định dạng log:**
  - **Nginx/Apache Access Log** (Combined & Common Log Format, hỗ trợ IPv4/IPv6, byte `-`, quy đổi múi giờ về `UTC+7`).
  - **Linux SSH Auth Log** (hỗ trợ cả Syslog chuẩn cũ RFC 3164 `Dec  6 ...` và rsyslog ISO-8601 RFC 5424 `2026-12-06T...`, kèm dòng `sudo`).
  - Hỗ trợ phân tích **1 file đơn lẻ** hoặc **gộp nhiều file (`access.log` + `auth.log`)** trong một báo cáo đối chiếu thời gian duy nhất.
- **6 luật phát hiện thực tế cho SOC Tier 1 & System Support:**
  1. `SSH_BRUTE_FORCE` (`HIGH`): Phát hiện dò mật khẩu SSH hàng loạt (`>= 10` lần thất bại từ 1 IP trong cửa sổ trượt 5 phút, có chống đếm trùng cặp `Invalid user` + `Failed password`).
  2. `SSH_COMPROMISE` (`HIGH`): Phát hiện IP vừa thử sai SSH liên tiếp (`>= 5` lần) vừa đăng nhập thành công (`Accepted`) ngay sau đó — dấu hiệu chiếm quyền thành công.
  3. `WEB_LOGIN_BRUTE_FORCE` (`HIGH`): Phát hiện tấn công dò mật khẩu cổng đăng nhập Web (`>= 10` yêu cầu `POST` tới `/login`, `/admin/login`, `/wp-login.php`... bị trả về `401`/`403` trong 5 phút).
  4. `WEB_ATTACK_SIGNATURE` (`HIGH`): Giải mã URL 2 vòng (chống né tránh bằng URL-encoding/double-encoding) để phát hiện **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)** và **Path Traversal / LFI**.
  5. `DIR_SCAN_404` (`MEDIUM`): Phát hiện quét thư mục/tệp ẩn kiểu Gobuster/Dirb/FFUF (`>= 15` đường dẫn **khác nhau** trả về `404` trong 5 phút, tránh báo nhầm khi người dùng F5 một link lỗi).
  6. `OFF_HOURS_LOGIN` (`MEDIUM`): Phát hiện đăng nhập SSH thành công ngoài giờ hành chính (`22:00 – 05:59 UTC+7`) để đối chiếu với lịch trực/Change Ticket.
- **Chống XSS & ReDoS khi phân tích log không tin cậy:** Chuẩn hóa dữ liệu trước khi hiển thị (`html.escape` / Jinja2 autoescape + `textContent`), giới hạn độ dài dòng, dùng regex tuyến tính.
- **Xuất báo cáo HTML độc lập (`report.html`):** Một file HTML duy nhất chứa sẵn CSS, biểu đồ thanh, bộ lọc mức độ cảnh báo, nút **"Chỉ dòng đáng ngờ"** và ô tìm kiếm sự kiện — đưa lên GitHub Pages / Netlify miễn phí 0 đồng để gắn vào CV.

---

## 2. Cấu trúc thư mục

```text
log-guard/
├── src/log_guard/
│   ├── models.py          # Cấu trúc dữ liệu LogEvent, SecurityAlert, IpStat, AnalysisReport
│   ├── parser.py          # Bộ đọc & chuẩn hóa access.log + auth.log (RFC 3164 & ISO-8601)
│   ├── analyzer.py        # Thống kê lưu lượng & 6 luật phát hiện (sliding window + URL decode)
│   ├── reporter.py        # Kết xuất báo cáo HTML tĩnh độc lập chống XSS
│   ├── web.py             # Ứng dụng Web FastAPI kéo-thả & 3 kịch bản mẫu
│   ├── cli.py             # Giao diện dòng lệnh Rich (hỗ trợ phân tích đơn hoặc gộp nhiều file)
│   └── templates/         # Template dashboard.html và report.html
├── scripts/
│   └── generate_samples.py # Script sinh 3 file nhật ký mẫu thực tế
├── samples/               # 3 file log mẫu (Web an toàn, Tấn công Web, Tấn công SSH)
├── docs/
│   └── demo_report.html   # Báo cáo mẫu xuất sẵn để mở trực tiếp trên trình duyệt
├── tests/                 # Bộ kiểm thử tự động pytest
├── INTERVIEW_NOTES.md     # "Phao phỏng vấn" SOC Tier 1 / System & Network Support
└── SPEC.md / DESIGN.md / CONSTRAINTS.md
```

---

## 3. Hướng dẫn chạy nhanh (Windows PowerShell)

### Bước 1: Cài đặt ở chế độ phát triển (từ thư mục `log-guard`)
```powershell
$env:PYTHONUTF8=1
python -m pip install -e . --no-build-isolation --no-deps
```

### Bước 2: Sinh lại 3 file log mẫu (tùy chọn, đã có sẵn trong `samples/`)
```powershell
$env:PYTHONUTF8=1
python scripts/generate_samples.py
```

### Bước 3A: Chạy qua dòng lệnh (CLI) & xuất báo cáo HTML tĩnh
Phân tích 1 file hoặc gộp cả `access.log` và `auth.log`:
```powershell
$env:PYTHONUTF8=1
python -m log_guard samples/02_web_attack_sqli_xss_dirscan.log samples/03_ssh_bruteforce_and_offhours.log --year 2026 --out docs/demo_report.html
```

### Bước 3B: Chạy giao diện Web kéo-thả trên trình duyệt
```powershell
$env:PYTHONUTF8=1
python -m log_guard --web
```
Sau đó mở trình duyệt tại `http://127.0.0.1:8000` để kéo-thả file `.log`/`.txt` hoặc bấm chọn ngay 1 trong 3 kịch bản mẫu.

### Bước 4: Chạy bộ kiểm thử tự động
```powershell
$env:PYTHONUTF8=1
python -m pytest tests/ -v
```

---

## 4. Đưa báo cáo mẫu lên Web miễn phí 0 đồng để gắn CV (3 bước)

1. Tạo file báo cáo mẫu:
   ```powershell
   python -m log_guard samples/02_web_attack_sqli_xss_dirscan.log samples/03_ssh_bruteforce_and_offhours.log --year 2026 --out docs/demo_report.html
   ```
2. Đẩy mã nguồn lên GitHub (bao gồm thư mục `docs/`), hoặc kéo-thả file `docs/demo_report.html` (đổi tên thành `index.html`) trực tiếp vào **Netlify Drop** (`app.netlify.com/drop`).
3. Nếu dùng **GitHub Pages**: vào **Settings -> Pages -> Deploy from a branch -> chọn nhánh `main`, thư mục `/docs` -> Save**. Link demo tĩnh dạng `https://<ten-github>.github.io/log-guard/demo_report.html` sẽ chạy 24/7 hoàn toàn miễn phí.

---

## 5. Phạm vi sử dụng hợp pháp
Chỉ sử dụng LogGuard để phân tích nhật ký máy chủ trên hệ thống bạn sở hữu, lab thực hành cá nhân hoặc được cấp quyền kiểm thử hợp lệ.
