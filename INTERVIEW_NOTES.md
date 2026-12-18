# INTERVIEW_NOTES — Phao Phỏng Vấn LogGuard (SOC Tier 1 & System/Network Support)

Tài liệu này giúp bạn nắm chắc **logic phân tích log trong code**, tự tin **trình bày dự án trong 2 phút** và trả lời sắc bén **8 câu hỏi thực tế** hay gặp khi phỏng vấn vị trí SOC Tier 1, System Admin hoặc Network Support.

---

## 1. Dữ liệu nhật ký đi qua LogGuard như thế nào?

```text
[ File log thô: access.log / auth.log / hỗn hợp ]
   │  (Kiểm tra nhị phân, bóc UTF-8 BOM, bỏ qua dòng vượt quá 16 KB)
   ▼
[ parser.py ] ──► Nhận diện từng dòng bằng Regex tuyến tính O(n):
   ├─ Nginx/Apache Combined & Common: IPv4/IPv6, múi giờ -> UTC+7, Method, URL, Status, UA
   └─ Linux Syslog (RFC 3164 & ISO-8601): sshd (Failed, Invalid user, Accepted), sudo
   ▼
[ analyzer.py ]
   ├─ Giải mã URL 2 vòng (unquote_plus) -> So chữ ký SQLi / XSS / Path Traversal
   ├─ Cửa sổ trượt 5 phút (Sliding Window 300s) -> SSH Brute-force, Web Login Brute-force, 404 Scan
   ├─ Chống đếm trùng OpenSSH (Invalid user + Failed password cùng IP:Port)
   ├─ Đối chiếu chuỗi thời gian (Chronological Correlation) -> SSH Compromise (Fail -> Accepted)
   └─ Kiểm tra giờ địa phương UTC+7 -> Off-Hours Login (22:00 – 05:59)
   ▼
[ cli.py / web.py / reporter.py ]
   └─ Bảng Rich trên Terminal / FastAPI Dashboard / report.html độc lập chống XSS
```

**Điểm cộng khi phỏng vấn:** Nhấn mạnh rằng bạn **không dùng `datetime.strptime("%b")` phụ thuộc Locale** (tránh sập khi Windows đặt ngôn ngữ tiếng Việt) mà dùng bảng ánh xạ tháng tĩnh, và **không dùng regex quantifier lồng nhau** để tránh lỗ hổng treo CPU (ReDoS) khi đọc log chứa chuỗi dị thường từ hacker.

---

## 2. Giới thiệu dự án trong 2 phút (Mẫu câu trả lời tự nhiên)

> *"Song song với PacketGuard ở tầng gói tin mạng, em xây dựng thêm LogGuard bằng Python thuần để tự động điều tra nhật ký máy chủ Web (`access.log`) và Linux SSH (`auth.log`), hướng đúng vào công việc hằng ngày của SOC Tier 1 và System Support.*
> *Parser tự nhận diện và chuẩn hóa cả hai định dạng log về cùng trục thời gian UTC+7, cho phép gộp chung log Web và log SSH trong một lần phân tích.*
> *Sau đó `analyzer.py` chạy 6 luật phát hiện với độ chính xác cao nhờ cửa sổ trượt 5 phút và chống báo giả: phát hiện Brute-force SSH, phát hiện chiếm quyền thành công ngay sau Brute-force (`SSH_COMPROMISE`), Brute-force trang `/login`, quét thư mục ẩn 404 theo số đường dẫn duy nhất, giải mã URL 2 vòng để bắt SQLi/XSS/Path Traversal, và cảnh báo đăng nhập SSH ngoài giờ hành chính.*
> *Cuối cùng, LogGuard xuất ra một file HTML tĩnh hoàn toàn độc lập, đã escape toàn bộ dữ liệu log để chống XSS khi mở báo cáo trên trình duyệt."*

---

## 3. 8 câu hỏi phỏng vấn thực tế & cách trả lời ngắn gọn

### Câu 1: Tại sao em dùng cửa sổ trượt 5 phút (`Sliding Window 300s`) cho Brute-force thay vì đếm tổng số lần lỗi trong toàn file log?
- **Đáp:** Vì một file log sản xuất có thể kéo dài cả tháng. Nếu một nhân viên gõ sai mật khẩu 1 lần mỗi tuần trong 3 tháng thì tổng số lỗi là 12 lần — nhưng đó không phải tấn công Brute-force!
- Dùng `collections.deque` trượt trong cửa sổ 300 giây (sau khi sắp xếp theo thời gian) giúp bắt chính xác các đợt tấn công dồn dập (burst) chỉ với độ phức tạp $O(N)$ cho bước trượt, giảm hẳn báo giả (False Positive).

### Câu 2: Nếu trình duyệt người dùng bị lỗi và tự tải lại `/favicon.ico` 30 lần trả về mã `404` trong 1 phút, công cụ của em có báo nhầm là quét thư mục (Dir Scan) không?
- **Đáp:** **Không.** Trong `DIR_SCAN_404`, em không đếm tổng số dòng `404`, mà dùng `Counter` trong cửa sổ trượt 5 phút để đếm **số đường dẫn URL khác nhau (`distinct paths >= 15`)**.
- F5 một đường dẫn `/favicon.ico` 30 lần thì số đường dẫn duy nhất vẫn là `1 < 15`, nên không bao giờ báo nhầm. Ngược lại, công cụ như Gobuster/Dirb/FFUF sẽ thử hàng loạt đường dẫn khác nhau (`/.env`, `/.git`, `/admin`...) nên chạm ngưỡng ngay lập tức.

### Câu 3: Trong `auth.log` của OpenSSH, khi hacker thử một username không tồn tại (ví dụ `admin`), OpenSSH thường ghi cả `Invalid user admin` lẫn `Failed password for invalid user admin`. Nếu đếm cả 2 thì có bị nhân đôi số lần thất bại không?
- **Đáp:** **Có nếu đếm ngây thơ!** Để tránh đếm trùng 1 lần thử thành 2, trong `analyzer.py`, em ghi nhận trước cặp `(src_ip, src_port)` và timestamp của các dòng `Failed password`. Khi gặp `Invalid user`, hệ thống kiểm tra xem cùng `(ip, port)` đó đã có dòng `Failed password` trong khoảng `±10 giây` chưa — nếu có rồi thì chỉ tính là 1 lần thất bại duy nhất.

### Câu 4: Tại sao trước khi so khớp chữ ký SQLi / XSS / Path Traversal, em lại giải mã URL (`unquote_plus`) tới 2 lượt?
- **Đáp:** Vì kẻ tấn công thường né luật phát hiện tĩnh (WAF/Log Regex Bypass) bằng cách mã hóa URL một lần (`%27%20OR%201%3D1--`) hoặc mã hóa kép (Double URL Encoding, ví dụ `%252e%252e%252f` giải mã lần 1 ra `%2e%2e%2f`, giải mã lần 2 mới ra `../`).
- Tuy nhiên cần cắt độ dài chuỗi đầu vào (ví dụ tối đa 4096 ký tự) trước khi giải mã để tránh tiêu tốn CPU với URL dài bất thường. Ngoài thực tế, giải pháp gốc rễ vẫn là **Parameterized Queries** cho SQLi, **Output Encoding + CSP** cho XSS và **chuẩn hóa `realpath`** cho Path Traversal chứ không chỉ dựa vào regex trên log.

### Câu 5: Trong lúc trực SOC Tier 1, nếu thấy cảnh báo `SSH_COMPROMISE` (IP thử sai 7 lần rồi `Accepted password`), 4 bước xử lý đầu tiên của em là gì?
- **Đáp:** Đây là mức ưu tiên cao nhất vì kẻ tấn công rất có thể đã dò trúng mật khẩu:
  1. **Kiểm tra phiên đang hoạt động & cô lập tạm thời:** Chạy `who`, `w`, `ss -tp` xem IP lạ còn kết nối không; chặn IP nguồn tại Firewall/Security Group nếu trái phép.
  2. **Khóa/đổi thông tin xác thực:** Đổi mật khẩu tài khoản bị xâm nhập, kiểm tra và xóa khóa lạ trong `~/.ssh/authorized_keys`.
  3. **Rà soát duy trì quyền truy cập (Persistence):** Kiểm tra `last`, lịch sử lệnh `.bash_history`, `auth.log` xem có tạo user mới hay đặt `crontab` / `systemd service` độc hại không.
  4. **Báo cáo & Escalate:** Mở ticket sự cố kèm toàn bộ timeline log liên quan để báo SOC Tier 2 / System Owner xử lý triệt để.

### Câu 6: Khi nhìn vào `access.log`, làm sao phân biệt được một cuộc tấn công SQLi hay Path Traversal chỉ mới đang "gõ cửa thăm dò" với trường hợp "có khả năng đã thành công"?
- **Đáp:** Dựa vào bộ ba thông tin trên dòng log: **Mã trạng thái HTTP (`status_code`)**, **Kích thước phản hồi (`bytes_sent`)** và **Thời gian phản hồi**:
  - Nếu payload `../../../../etc/passwd` trả về `403` hoặc `404` với kích thước cố định `162 B` -> nhiều khả năng đã bị chặn hoặc không tìm thấy.
  - Nếu trả về `200 OK` với kích thước bất thường (ví dụ `bytes_sent` nhảy vọt lên vài chục KB so với trang bình thường, hoặc các truy vấn SQLi `SLEEP(5)` làm response time tăng đúng 5 giây) -> cần điều tra khẩn cấp ngay vì payload có thể đã xuyên qua được ứng dụng!

### Câu 7: Dòng `auth.log` chuẩn RFC 3164 (`Dec  6 02:14:09`) thiếu cả năm lẫn múi giờ, còn `access.log` thì có đủ (`+0000` / `+0700`). Em xử lý vấn đề này thế nào khi gộp 2 file log để điều tra (Log Correlation)?
- **Đáp:** Trong `parser.py`, mọi mốc thời gian từ `access.log` đều đọc offset múi giờ thực (ví dụ `+0000` tự cộng 7 tiếng thành `UTC+7`), còn `auth.log` chuẩn RFC 3164 cho phép truyền `--year` (mặc định năm hiện tại) và hỗ trợ thêm chuẩn `rsyslog` hiện đại RFC 5424 ISO-8601 (`2026-12-06T02:14:09+07:00`). Quan trọng nhất ngoài vận hành thực tế là phải cấu hình **NTP đồng bộ thời gian** giữa các server và thống nhất múi giờ (UTC hoặc UTC+7) trên hệ thống SIEM.

### Câu 8: Nếu Web Server chạy sau Nginx Reverse Proxy hoặc Cloudflare, cột IP đầu tiên trong `access.log` toàn hiện `127.0.0.1` hoặc IP của Proxy. Em khắc phục thế nào và cần cảnh giác điều gì?
- **Đáp:** Phải cấu hình Web Server đọc IP thật từ header `X-Forwarded-For` hoặc `CF-Connecting-IP` (ví dụ module `ngx_http_realip_module` của Nginx với `set_real_ip_from` chỉ định đúng dải IP tin cậy của Proxy).
- **Rủi ro bảo mật quan trọng:** Nếu không giới hạn `set_real_ip_from`, hacker có thể tự giả mạo header `X-Forwarded-For: 127.0.0.1` hoặc IP giả ngẫu nhiên để **qua mặt bộ đếm Brute-force / Rate-limit theo IP** và làm nhiễu log điều tra!
