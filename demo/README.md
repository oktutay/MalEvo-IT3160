# demo/ — bộ file & hướng dẫn demo MalEvo

> **Repo công khai:** `benign/*.exe` (PE lành, Ghidra bundle) và `malware/{known,zeroday}/*.pt` (32 tensor mã độc **đã encode**, dữ liệu số thuần — KHÔNG phải file thực thi được) được đưa lên để mọi người tự demo. File `.exe`/`.dll` mã độc thật **không** có trong repo này (xem `malware/MANIFEST.csv` cho mã băm SHA-256, tự tải về từ MalwareBazaar trong môi trường cô lập nếu cần). Không bao giờ thực thi các file này.


Bộ công cụ demo nhanh: file test sẵn + script chạy model thật. **Nội dung file bị gitignore**
(PE lành copy từ Ghidra bundle, tensor mã độc đã encode) — chỉ `README.md` + `run_demo.py`
được commit.

## ⚠ An toàn (đọc trước)

Theo quy tắc an toàn của dự án (chỉ phân tích tĩnh): **không bao giờ copy mẫu mã độc thực thi ra khỏi corpus** /
vào cây làm việc. Vì vậy ở đây:
- File `.exe`/`.dll` đều là **PE LÀNH** (từ Ghidra bundle) — an toàn.
- Muốn demo mã độc thật → dùng **tensor `.pt` đã encode** (phi thực thi) qua `run_demo.py`.
- Demo end-to-end từ `.exe` mã độc thật chỉ làm trong **VM cô lập**, không đặt ở repo.

## Cấu trúc — 2 folder rõ ràng: `benign/` và `malware/`

| Đường dẫn | Là gì | Dùng để |
|---|---|---|
| **`benign/*.exe`** | 8 **PE LÀNH** (4 tool đơn giản + 4 installer/tool unpacked giàu capa) | Cổng benign tầng 1 + tốc độ + ⭐ **MITRE ATT&CK** (installer-A = 9 techniques). Xem `benign/README.md` |
| **`malware/known/*.pt`** | 18 mẫu **mã độc thật** đã encode = **6 họ × 3** (bazaar, **phi thực thi**) | Demo phân loại họ: 18/18 đúng họ, 92-100%. Xem `malware/README.md` |
| **`malware/zeroday/*.pt`** | 14 mẫu = **7 họ MalwareDrift × 2** (họ model CHƯA train) | ⚠ **ĐỪNG dùng để demo zero-day nữa** — encode bằng SAI encoder (`aed_drift`) nên novelty 0.96 là ảo; đường sản phẩm chỉ ra 0.21-0.46 → 0/14 bật cờ. Xem `malware/README.md` (đính chính 24/7) + `docs/reports/Report nghien cuu lai nguong zero-day 24_7_2026.md` §7 |
| **`live/{known,zeroday}/*.sample`** | 32 **symlink** trỏ vào PE thật trong corpus (0 byte nằm ở đây), tên trung tính `k01`/`z01` | ⭐ **Kéo-thả vào web UI** để demo đủ 2 tầng + ATT&CK + AI. Xem `live/README.md` |
| `malware/MANIFEST.csv` | bảng chốt: họ, sha256, cỡ, số node, **kết quả 2 tầng đã xác minh**, tên link, đường dẫn PE trong corpus | tra cứu / kịch bản demo |
| `run_demo.py` | chạy model thật qua CLI (2 chế độ) | thao tác không cần web |

⚠ `malware/` **chỉ chứa tensor `.pt`** — KHÔNG bao giờ đặt `.exe`/`.dll` mã độc thật vào
(safety.md). `live/` chỉ là **symlink**, đuôi `.sample` (không handler → không double-click
chạy được); đừng đổi thành `.exe`/`.dll`, đừng `cp -L`/`tar` folder đó. Đuôi file không ảnh
hưởng kết quả: LIEF/Ghidra nhận dạng PE theo nội dung (đã kiểm chứng bằng file lành không đuôi).

## Chế độ backend hiện tại: 2 TẦNG (từ 22/7, weights ở `malevo-prototype/models/`)

- **Tầng 1 — cổng benign/malware** (`models/detector/`): quyết lành hay độc bằng **model thật**
  → file lành ra verdict **BENIGN** (pill "Verdict: model"), không bị ép gán họ như bản cũ.
- **Tầng 2 — họ mã độc** (`models/family/`, JE02, 6 họ) + novelty (Mahalanobis) + IG: chỉ chạy
  khi tầng 1 nói "độc" → họ + % + zero-day + bằng chứng.
- `MALEVO_CLS_ONLY=1` (mặc định) chỉ ảnh hưởng đường **không có** detector: khi thiếu
  `models/detector/` thì backend không kết luận benign mà luôn gán họ. Có detector → cổng tầng 1
  luôn chạy trước.

Toàn bộ 32 mẫu trong `malware/` đã được chấm qua **cả 2 tầng** bằng chính engine sản phẩm
(24/7/2026): 32/32 qua tầng 1 là "malware". Chi tiết từng mẫu: `malware/README.md`.

## Chạy web demo (đầy đủ tính năng)

```bash
cd malevo-prototype
MALEVO_GNN_DEVICE=cpu .venv/bin/python -m uvicorn backend.main:app --port 8000
# rồi mở http://localhost:8000  (Ctrl+Shift+R nếu vừa đổi UI)
```

**Luồng demo trên UI** (kéo-thả một file `benign/installer-A.exe` để thấy đủ):
1. **Phân loại** — verdict + 3 ô chỉ số (family confidence · novelty · variant of X) +
   gauge zero-day + giải thích bám bằng chứng IG. Có thể thả nhiều file (hàng đợi).
2. **🎯 Map MITRE ATT&CK** (nút) — capa ra technique theo tactic + rule bằng chứng (~5-10s).
3. **✨ Generate AI analyst report** (nút) — LLM diễn đạt lại toàn bộ bằng chứng **kèm ATT&CK**
   thành báo cáo SOC (chỉ bật khi có `OPENAI_API_KEY` trong `.env`; mặc định vẫn có template
   offline nên rớt mạng vẫn demo được).
4. **Show details** — mở bằng chứng API nhạy cảm + khối lệnh IG.

## Chạy CLI (không cần web) — `run_demo.py`

```bash
cd <thư-mục-gốc-repo>
# (a) mã độc thật đã encode — tức thì, an toàn tuyệt đối (mẫu ★ mỗi họ, xem malware/README.md)
malevo-prototype/.venv/bin/python demo/run_demo.py --encoded demo/malware/known/Gozi__33e02789*.pt
malevo-prototype/.venv/bin/python demo/run_demo.py --encoded demo/malware/zeroday/bifrose__40cf4086*.pt
# (b) PE thật qua đường đầy đủ Ghidra→model (~12s CPU)
malevo-prototype/.venv/bin/python demo/run_demo.py demo/benign/installer-A.exe
```
CLI chỉ chạy phân loại + novelty + giải thích. **ATT&CK và AI report chỉ có trên web** (cần
subprocess capa / gọi OpenAI).

## ⚠ Ghi chú packing
File **đóng gói nặng** làm Ghidra + capa chỉ thấy lớp vỏ (đồ thị nhỏ, chạy nhanh bất thường
~1-2s) → phân loại lẫn ATT&CK đều kém tin cậy. Demo nên dùng mẫu **unpacked** (các installer
trong `benign/`, tensor trong `malware/`) hoặc mã độc chưa đóng gói.
