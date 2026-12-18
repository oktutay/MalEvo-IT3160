# vendor/capa — MITRE ATT&CK bằng capa (Mandiant/FLARE)

MalEvo dùng [capa](https://github.com/mandiant/capa) để ánh xạ khả năng của file PE sang
**MITRE ATT&CK** + **MBC**. capa chạy **CÔ LẬP** (môi trường riêng, gọi qua subprocess) để
KHÔNG xung đột dependency với env torch/PyG của engine chính (`vivisect`/`smda`).

**An toàn**: capa phân tích **tĩnh** (disassemble bằng vivisect, KHÔNG thực thi file) —
khớp quy tắc an toàn của dự án (chỉ phân tích tĩnh).

Backend: `backend/engine/attack.py` (gọi capa) + endpoint `POST /api/analyze-attack` (nút
"🎯 Map MITRE ATT&CK" trong UI, theo yêu cầu). Cờ `/api/health` → `attack: true/false`.

## Cài đặt (cả `rules/` và `sigs/` bị gitignore — tải lại như dưới)

```bash
# 1) capa binary — môi trường CÔ LẬP (KHÔNG cài vào .venv torch)
uv tool install flare-capa            # tạo ~/.local/share/uv/tools/flare-capa (có thể nằm trong snap)
#   engine tự dò binary; hoặc ép: export MALEVO_CAPA_BIN=/duong/dan/capa

# 2) rules (khớp version capa; ví dụ 9.4.0)
cd malevo-prototype/vendor/capa
curl -sL https://github.com/mandiant/capa-rules/archive/refs/tags/v9.4.0.tar.gz -o r.tgz
tar xzf r.tgz && mv capa-rules-9.4.0 rules && rm r.tgz

# 3) sigs: thư mục rỗng cũng chạy được (không lọc lib-func, chỉ ồn hơn chút).
#    engine tự tạo vendor/capa/sigs nếu thiếu. Muốn chính xác hơn thì đặt FLIRT sigs vào đây.
```

Kiểm tra: `.venv/bin/python -c "import sys; sys.path.insert(0,'.'); from backend.engine import attack; print(attack.available())"` → `True`.

## Cấu hình (env, đều có mặc định)
| Env | Mặc định | |
|---|---|---|
| `MALEVO_CAPA_BIN` | tự dò (uv-tools/PATH/~/.local) | đường dẫn binary capa |
| `MALEVO_CAPA_RULES` | `vendor/capa/rules` | thư mục rules |
| `MALEVO_CAPA_SIGS` | `vendor/capa/sigs` | thư mục FLIRT sigs (rỗng OK) |
| `MALEVO_CAPA_TIMEOUT` | `120` | giây tối đa mỗi lần chạy |

## Giới hạn
- File **đóng gói (packed)** → capa cũng chỉ thấy lớp vỏ (như Ghidra) → ít technique. Demo
  ATT&CK nên dùng mẫu malware **chưa đóng gói** để ra nhiều behavior.
- Thời gian ~5-10s/file (benign nhỏ); file lớn lâu hơn (có timeout).
