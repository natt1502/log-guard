# CONSTRAINTS

## Lệnh phải xanh trước khi bàn giao
- `test`: `$env:PYTHONUTF8=1; C:\Users\Phuc\AppData\Local\Programs\Python\Python313\python.exe -m pytest tests/ -v`
- `samples`: `$env:PYTHONUTF8=1; C:\Users\Phuc\AppData\Local\Programs\Python\Python313\python.exe scripts/generate_samples.py`
- `cli`: `$env:PYTHONUTF8=1; C:\Users\Phuc\AppData\Local\Programs\Python\Python313\python.exe -m log_guard samples/02_web_attack_sqli_xss_dirscan.log samples/03_ssh_bruteforce_and_offhours.log --out docs/demo_report.html`
- `visual`: Kiểm thử Playwright trên `1440x900`, `768x1024`, `375x812` — 0 lỗi console/runtime, 0 tràn ngang.

## Không được hạ chuẩn
- Không thêm `@pytest.mark.skip`, không xóa assertion, không sửa test cho khớp code sai.
- Không ghép chuỗi HTML/DOM chưa escape từ nội dung log (luôn chống XSS qua `html.escape` / Jinja2 autoescape và `textContent`).
- Không dùng regex có nguy cơ ReDoS (không dùng quantifier lồng nhau trên input tự do); giới hạn độ dài dòng và chuỗi URL trước khi kiểm tra chữ ký.
- Không đọc toàn bộ file upload không giới hạn vào RAM (giữ trần 50 MB).
- Mỗi file trong `src/log_guard/` tập trung đúng 1 trách nhiệm, code rõ ràng gọn nhẹ.
