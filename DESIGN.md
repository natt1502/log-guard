# LogGuard — DESIGN

## Hướng thẩm mỹ
- **Flat Hairline Technical Dashboard** đồng bộ ngôn ngữ thiết kế với PacketGuard (Clean & Linear/Vercel technical clarity): nền xám nhạt tách card trắng bằng viền mảnh `1px`, không đổ bóng nặng, không gradient trang trí, ưu tiên đọc nhanh dòng log và bằng chứng tấn công.
- **Một nguồn HTML/CSS thuần không lệ thuộc CDN ngoài:** Cả giao diện Web và file xuất `report.html` đều nhúng CSS/JS gọn nhẹ trực tiếp để chạy 100% offline.

## Token màu (WCAG AA >= 4.5:1)
- `--bg`: `#f4f4f6` (nền trang)
- `--surface`: `#ffffff` (nền card, bảng, ô nhập)
- `--surface-hover`: `#f8f8fa` (nền hover dòng bảng)
- `--fg`: `#18181b` (chữ chính)
- `--muted`: `#52525b` (chữ phụ, nhãn cột — tương phản > 6:1 trên trắng)
- `--border`: `#e4e4e7` (viền phân tách card/bảng)
- `--border-strong`: `#d4d4d8` (viền control nút/input)
- `--primary`: `#2563eb` / hover `#1d4ed8` (nút hành động chính và thanh biểu đồ)
- **Màu trạng thái:**
  - `HIGH` (Nguy hiểm): nền `#fef2f2`, viền `#fecaca`, chữ `#b91c1c`
  - `MEDIUM` (Cảnh báo): nền `#fffbeb`, viền `#fde68a`, chữ `#b45309`
  - `INFO` (Thông tin): nền `#eff6ff`, viền `#bfdbfe`, chữ `#1d4ed8`
  - `CLEAN` (An toàn): nền `#ecfdf5`, viền `#a7f3d0`, chữ `#047857`

## Typography và khoảng cách
- Font hệ thống sạch dấu tiếng Việt: `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`.
- Font monospace cho IP, timestamp, HTTP status, method, đường dẫn URL và tên user: `"Cascadia Code", "JetBrains Mono", Consolas, "Courier New", monospace`.
- Số liệu thống kê luôn bật `font-variant-numeric: tabular-nums`.

## Layout và Breakpoint (1440 / 768 / 375)
- **Desktop (`1440px`):** Container tối đa `1200px`, hàng KPI 4 ô chia hairline trên 1 khối, lưới 2 cột cho Biểu đồ phân bổ trạng thái/sự kiện + Top 10 IP nguồn, thẻ URL/User mục tiêu và bảng sự kiện rộng tối đa.
- **Tablet (`768px`):** Lưới 2 cột co gọn linh hoạt, các nút mẫu và chip lọc xuống hàng tự nhiên.
- **Mobile (`375px`):** Hàng KPI xếp `2×2`, lưới thành `1 cột`, mọi phần tử con có `min-width: 0`, URL/evidence dài dùng `overflow-wrap: anywhere`, bảng bọc trong `.table-wrap { overflow-x: auto }` để `scrollWidth <= innerWidth` (0 tràn ngang).

## Component chính và trạng thái
- Nút chính (`Tải báo cáo HTML độc lập`): nền `--primary`, chữ trắng, hover rõ màu, trạng thái disabled giảm opacity.
- Nút phụ (3 kịch bản mẫu, chip lọc mức độ, nút lọc dòng bất thường): nền `--surface`, viền `--border-strong`, trạng thái `.active` nổi bật rõ ràng (`--fg` nền tối chữ trắng).
- Khung kéo-thả file: toàn bộ `<label>` bấm được, đổi viền và nền khi kéo file vào, không phóng đại hay làm nhảy layout.
