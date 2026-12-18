# MalEvo — Cảnh báo sớm tiến hóa mã độc

Prototype dự thi **SCIC 2026** (team SoICT_Life4Sec) hiện thực hóa framework nghiên cứu
**LLMal** của nhóm — phân loại họ mã độc bằng đồ thị thực thi (CEG) + GNN, bền vững trước
concept drift (biến thể zero-day) và **giải thích được bằng bằng chứng kiểm chứng**.

> **Một câu**: nộp file PE Windows → trong ~12 giây nhận *họ mã độc nào · độ giống · tín hiệu
> zero-day · kỹ thuật MITRE ATT&CK · giải thích có bằng chứng* — hoàn toàn **phân tích tĩnh**,
> không bao giờ chạy file.

<p align="center"><img src="assets/malevo_architecture.png" width="720" alt="Kiến trúc MalEvo"></p>

---

## 1. Tính năng (chi tiết)

Mọi kết quả đi qua một pipeline duy nhất `PE → Ghidra/CEG → LLMal GNN → OOD → IG`, rồi các
lớp bổ trợ (ATT&CK, LLM) gọi theo yêu cầu. Nhãn **REAL / MÔ PHỎNG** ghi rõ để trung thực.

### 1.1. Phân loại họ mã độc — **REAL** (model của chính bài báo)
- Model **LLMal** thật (checkpoint JE02, MalwareBazaar), 6 họ: `Gozi · GuLoader · Heodo
  (Emotet) · IcedID · njRAT · Trickbot`; 10-fold F1 **97.71%**.
- Pipeline nguyên bản: Ghidra headless → CEG (Canonical Executable Graph) → PalmTree + AED
  encode → GAT + layer-fusion + K component heads → softmax 6 họ + biểu diễn `Z` (768 chiều).
- Đã chứng minh đường single-file **bit-identical** với CLI batch chuẩn của model
  (`scripts/prove_pipeline_equivalence.py`).
- Ra **họ + % giống** (là *relative match* giữa 6 họ, không phải xác suất hiệu chuẩn — UI ghi rõ).

### 1.2. Phát hiện zero-day / novelty — **REAL** (OOD do nhóm tự xây)
- Khoảng cách **Mahalanobis trong không gian component `Z`** so với thống kê 6 họ đã học
  (`engine/ood.py`, artifact fit sẵn). Mẫu lạ → xa mọi cụm → novelty cao.
- Kiểm chứng: leave-one-family-out AUROC **≈0.92**; bazaar-vs-drift (họ model chưa từng
  train) **≈0.93** (đã đính chính từ số 1.0 ảo do lệch encoder).
- Vì sao cần: softmax bị *ép* chọn 1 trong 6 họ và **bão hoà 100% trên mẫu ngoài phân phối**
  → không tự nói được "họ hoàn toàn mới". Mahalanobis làm được. Đây là **tín hiệu zero-day chính**.
- Kèm chỉ số **variant score** = `độ giống họ × novelty` (khả năng là *biến thể mới* của họ gần nhất).

### 1.3. Giải thích bám bằng chứng — **REAL (bằng chứng) + LLM (văn bản)**
- **Integrated Gradients** (code gói LLMal) chọn các khối lệnh CEG ảnh hưởng nhất tới dự đoán
  → bằng chứng có cấu trúc (`evidence_nodes`: CPID, địa chỉ, lệnh chủ đạo, API). IG deletion
  sweep của bài báo xác nhận các khối này thật sự dẫn tới dự đoán — **không phịa**.
- Cộng bằng chứng **API nhạy cảm** từ bảng import (LIEF).

### 1.4. MITRE ATT&CK — **REAL** (capa, tĩnh, on-demand)
- [capa](https://github.com/mandiant/capa) ánh xạ khả năng PE → **ATT&CK techniques + MBC**,
  gom theo tactic, kèm rule capa làm bằng chứng.
- Chạy **cô lập** qua subprocess (môi trường `uv tool` riêng — tránh xung đột vivisect/smda
  với torch/PyG). Tĩnh 100% (không thực thi). Ví dụ: installer unpacked → 9 techniques.

### 1.5. Báo cáo AI cho analyst — **REAL** (frozen-LLM, on-demand, grounded)
- Nút bấm → LLM (`gpt-4o-mini`) **chỉ diễn đạt lại bằng chứng** (IG + API + ATT&CK) thành báo
  cáo SOC; **cấm bịa** hành vi ngoài bằng chứng (cùng triết lý IG-grounded).
- Rẻ hoá token: cache theo hash, trần token; key đọc từ `.env` (không commit).
- Mặc định vẫn có **template offline** → rớt mạng vẫn demo được.

### 1.6. Giao diện & vận hành
- **Kiến trúc 2 tầng** (mặc định khi có `models/detector/`): tầng 1 detector benign-vs-malware
  → benign trả "lành"; mã độc → tầng 2 phân loại họ. Thiếu detector → chế độ **cls-only** (chỉ
  phân loại, không kết luận benign). Xem §3.
- Upload **nhiều file** một lúc, hàng đợi có thanh tiến độ + nhãn pha; kết quả hiện dần.
- Nền tối, 3 ô chỉ số lớn (confidence · novelty · variant), gauge zero-day, khối chi tiết thu gọn.
- **~12s/file trên CPU thuần** (không cần GPU/sandbox) — nghẽn ở Ghidra, model infer ~0.05s.
- Tab **Du hành thời gian** (drift) & **Evolution/Alerts** — *số công bố của bài báo* (MÔ PHỎNG).

---

## 2. Kiến trúc & thành phần real vs mô phỏng

| Thành phần | Trạng thái |
|---|---|
| Phân loại họ (LLMal GNN, JE02) | **REAL** |
| Novelty / zero-day (Mahalanobis-Z) | **REAL** |
| Bằng chứng IG + API | **REAL** |
| MITRE ATT&CK (capa) | **REAL** (on-demand) |
| Báo cáo AI (LLM) | **REAL** (on-demand) · template offline mặc định |
| Cổng benign/độc | **REAL** — detector 2 tầng (khi có `models/detector/`) · heuristic = fallback |
| Số drift tab "Du hành thời gian" | MÔ PHỎNG (số bài báo) |
| Cây tiến hóa & alerts | MINH HỌA |

Chi tiết đầy đủ: [`.claude/Docs/architecture.md`](.claude/Docs/architecture.md) ·
API: [`.claude/Docs/api-reference.md`](.claude/Docs/api-reference.md).

---

## 3. Hai hướng sản phẩm

- **Cls** — trợ lý phân tích cho SOC: *họ nào · làm gì · vì sao · có phải biến thể mới không*
  + ATT&CK + báo cáo (model họ bazaar 6 họ, F1 97.71%).
- **Detect — ĐÃ LÀM (22/7)**: detector benign-vs-malware (LLMal train benign+drift+bazaar) làm
  cổng tầng 1. Đã đo: cổng chỉ-drift KHÔNG tổng quát sang bazaar (33% FN) → detector train cả
  hai phân phối: **FN 1.54% (bazaar 0.86%), FPR 3.07%**. Cắm qua `models/detector/` (backend tự
  bật 2 tầng, không sửa code). Chi tiết:
  [`docs/reports/Report Detect track - retrain benign va gate 22_7_2026.md`](docs/reports/).

---

## 4. Chạy nhanh

```bash
cd malevo-prototype
uv sync                                                   # lần đầu (cần JDK ≥21 — xem README con)
MALEVO_GNN_DEVICE=cpu uv run uvicorn backend.main:app --port 8000
# mở http://localhost:8000 ; kéo-thả file trong demo/benign/ (vd installer-A.exe)
```
Hướng dẫn đầy đủ (cài đặt, biến môi trường, capa, LLM): [`malevo-prototype/README.md`](malevo-prototype/README.md).
Bộ file demo + cách demo: [`demo/README.md`](demo/README.md).

---

## 5. Giới hạn đã đo (không giấu — dùng khi trả lời giám khảo)
- **File đóng gói (packed)** → Ghidra + capa chỉ thấy lớp vỏ giải nén → phân loại & ATT&CK
  kém tin cậy, softmax bão hoà. Chưa có bước unpacking (roadmap).
- **Chưa xử lý**: mã độc trên bộ nhớ (fileless), OS khác (Linux/ELF, Android) — đều ngoài scope v1.
- **Phát hiện benign đã làm** (track Detect, 2 tầng, FN 1.54% / FPR 3.07%) nhưng cổng còn yếu
  với benign LẠ/OOD (vd WinHelloCPP bị gán nhầm mã độc) — cần mở rộng corpus benign; FPR benign
  đóng gói chưa đo. Không có `models/detector/` → lùi cls-only (gán họ cho cả file lành).

## 6. ⚠ An toàn
- Công cụ **chỉ phân tích tĩnh** (parse bytes bằng LIEF/Ghidra/vivisect) — **không bao giờ
  thực thi** file được phân tích. Quy tắc: [`.claude/rules/safety.md`](.claude/rules/safety.md).
- Thư mục `LLMal/` (chỉ trên máy dev, ~29GB) chứa **mẫu mã độc thật** — tuyệt đối không
  commit/push, không giải nén/thực thi ngoài môi trường cô lập.

## 7. Cấu trúc repo

| Đường dẫn | Nội dung |
|---|---|
| `malevo-prototype/` | Bản chạy được: FastAPI backend + web UI |
| `demo/` | File test + `run_demo.py` (model thật) |
| `docs/` | Plan sống, report theo mốc, paper, handoff |
| `assets/` | Sơ đồ kiến trúc, ảnh thương hiệu |
| `.claude/Docs/` | Tài liệu kỹ thuật (kiến trúc/API/bối cảnh nghiên cứu) |
| `LLMal/` *(không có trên GitHub)* | Gói bàn giao model: source, weights, dataset |

## 8. Nhóm
- **Đào Anh Tú** — PM, định hướng sản phẩm, nội dung
- **Nguyễn Gia Bách** — model AI (LLMal), eval/retrain
- **Vũ Văn An** — backend pipeline, hạ tầng
- **Nguyễn Lê Nam** — frontend/dashboard

