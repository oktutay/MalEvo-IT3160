# MalEvo — Prototype demo

Phần mềm phát hiện mã độc, **chuyên biệt cho zero-day** (mã độc/biến thể mới chưa từng thấy).
Prototype cho cuộc thi **SCIC 2026** — Đội SoICT_Life4Sec.

> Dựa trên công trình **LLMal: A Robust and Explainable Framework for Malware Family
> Classification** (tác giả chính: Nguyễn Gia Bách — thành viên nhóm).

## Demo gồm 3 màn hình
1. **Phân tích tập tin** — tải file PE (.exe/.dll), phân tích **tĩnh** (không chạy file),
   trả về: mã độc/lành tính, họ mã độc, **cờ ZERO-DAY**, và **giải thích "vì sao"** kèm
   bằng chứng API. Có sẵn các **hồ sơ mẫu** để demo ngay không cần file thật.
2. **Du hành thời gian** — biểu đồ so sánh độ chính xác trên mã độc cũ vs mã độc mới,
   cho thấy MalEvo giữ vững còn AV truyền thống sụp đổ.
3. **Cây tiến hóa & Cảnh báo** — dòng thời gian biến thể của từng họ + cảnh báo sớm.

## Chạy

### Bản đầy đủ — model LLMal THẬT (GNN engine, từ 17/7/2026)

Yêu cầu 3 thứ: (1) **gói bàn giao LLMal** (Ghidra + PalmTree + code) — trỏ qua
`MALEVO_LLMAL_ROOT` (mặc định `../LLMal/LLMal_package/LLMal`); (2) **weights** — giải nén bundle
vào `malevo-prototype/models/` (xem [`models/README.md`](models/README.md); có `models/detector/`
là tự bật kiến trúc 2 tầng); (3) **JDK 21+ đầy đủ** (có `javac` — JRE không đủ; tải
[Temurin 21](https://adoptium.net) giải nén vào `~/.jdks/`, engine tự tìm). Trên máy lab, các
đường dẫn cụ thể đặt trong `malevo-prototype/.env` (gitignored) — `main.py` tự nạp. Dùng
[uv](https://docs.astral.sh/uv/) để dựng môi trường.

```bash
cd malevo-prototype
uv sync        # tạo .venv: torch 2.11 cu126 + PyG + pyghidra (pin khớp env train của model)
uv run uvicorn backend.main:app --port 8000     # hoặc .venv/bin/python -m uvicorn ...
# Mở http://localhost:8000 — lần khởi động đầu, engine warmup nền (JVM Ghidra + PalmTree
# + checkpoint) vài chục giây; kiểm tra GET /api/health → "gnn_ready": true
```

Biến môi trường (đều có mặc định hợp lý):

| Biến | Ý nghĩa |
|---|---|
| `MALEVO_ENGINE` | `auto` (mặc định) / `gnn` / `heuristic` |
| `MALEVO_LLMAL_ROOT` | gốc gói LLMal (Ghidra+PalmTree+code; mặc định `../LLMal/LLMal_package/LLMal`) |
| `MALEVO_GNN_CHECKPOINT` | checkpoint họ tầng 2 (mặc định: `models/family/best.pt` → JE02 trong gói) |
| `MALEVO_DETECT_CHECKPOINT` | checkpoint detector tầng 1 (mặc định: `models/detector/best.pt` nếu có → bật 2 tầng) |
| `MALEVO_DETECT_AED` | AED của detector tầng 1 (mặc định: `models/detector/aed_mixed.pt`) |
| `MALEVO_GNN_DEVICE` | `cuda:0` / `cpu` (mặc định tự phát hiện) |
| `MALEVO_ZERO_DAY_THRESHOLD` | ngưỡng softmax phụ cho cờ zero-day (mặc định `0.55`) |
| `MALEVO_NOVELTY_THRESHOLD` | ngưỡng novelty (Mahalanobis) cho cờ zero-day (mặc định `0.6`) |
| `MALEVO_IG_EXPLAIN` | `0` = tắt giải thích IG (mặc định bật) |
| `MALEVO_IG_STEPS` | số bước Integrated Gradients (mặc định `32`; bài báo `50`) |
| `MALEVO_EXPLAIN_LLM` | `1` = bật seam frozen-LLM viết báo cáo (cần `OPENAI_API_KEY`) |
| `MALEVO_GNN_ALWAYS` | `1` = chạy GNN cả với file heuristic cho là lành (benchmark/dev) |
| `MALEVO_JAVA_HOME` | ép đường dẫn JDK nếu không muốn auto-detect |

Kiểm chứng nhanh model (không cần server, không đụng binary mã độc):
```bash
.venv/bin/python scripts/verify_gnn_engine.py    # PASS = wiring checkpoint→forward đúng
```

### Bản nhẹ — chỉ heuristic (máy yếu, không có gói LLMal)
```bash
cd malevo-prototype
python3 -m pip install -r requirements.txt
MALEVO_ENGINE=heuristic uvicorn backend.main:app --reload --port 8000
```

## Cấu trúc
```
malevo-prototype/
├── backend/
│   ├── main.py          # FastAPI: /api/analyze, /api/analyze-demo, /api/timetravel, /api/evolution
│   ├── pe_features.py   # Trích đặc trưng PE THẬT bằng LIEF (không chạy file)
│   ├── detector.py      # Bộ luật heuristic: cổng độc/lành + fallback + demo offline
│   ├── engine/          # AnalysisEngine interface + GNNEngine (model LLMal thật) + heuristic
│   └── demo_data.py     # Số liệu du-hành-thời-gian, cây tiến hóa, hồ sơ demo
├── frontend/            # Dashboard web (HTML/CSS/JS + Chart.js, không cần build)
├── models/              # ⬅ THẢ weights vào đây (family/ + detector/, gitignored) — models/README.md
├── scripts/
│   ├── verify_gnn_engine.py  # Smoke test checkpoint + inference trên data encode sẵn
│   ├── detect_track/         # Pipeline retrain track Detect (benign gate): build/train/eval
│   └── train_drift_model.py  # Khung huấn luyện mô hình chống drift (tham khảo)
├── pyproject.toml       # Môi trường uv (bản đầy đủ, pin theo gói LLMal)
└── requirements.txt     # Bản nhẹ (chỉ heuristic)
```

## Phạm vi prototype (minh bạch)
- **Phần THẬT (từ 17/7/2026):** trích đặc trưng tĩnh bằng LIEF; **phân loại họ mã độc bằng
  model LLMal thật** (checkpoint JE02 từ bài báo: Ghidra → CEG → PalmTree+AED → GAT+HSIC
  → softmax 6 họ: Gozi, GuLoader, Heodo, IcedID, njRAT, Trickbot; ~7-10s/file trên máy lab).
- **Kiến trúc 2 tầng (track Detect, 22/7):** tầng 1 = **detector benign-vs-malware THẬT**
  (LLMal train trên benign + drift + bazaar; tự bật khi có `models/detector/`) → benign trả
  "lành" (verdict thật từ model); tầng 2 = model họ LLMal (bazaar 6 họ) + OOD + IG khi nghi độc.
  Heuristic vẫn làm fallback khi pipeline lỗi/demo offline. Số đo detector: FN 1.54% (bazaar
  0.86%), FPR 3.07%. ⚠ Giới hạn: benign LẠ/OOD (vd WinHelloCPP) có thể bị gán nhầm mã độc — mở
  rộng corpus benign để cứng hoá (xem `docs/reports/Report Detect track - retrain benign va gate 22_7_2026.md`).
- **Điểm "lạ" (novelty/zero-day) THẬT:** khoảng cách Mahalanobis trong không gian component
  Z của LLMal so với thống kê 6 họ đã biết (`backend/engine/ood.py`). Kiểm chứng: bazaar-vs-
  drift (họ model chưa từng train) AUROC≈0.93 (số 1.0 công bố ban đầu là artifact lệch encoder —
  đã đính chính), leave-one-family-out AUROC≈0.92. Fit lại bằng
  `scripts/fit_ood_stats.py`.
- **Giải thích BÁM BẰNG CHỨNG (Integrated Gradients):** đúng pipeline bài báo — IG chọn khối
  lệnh CEG ảnh hưởng nhất tới dự đoán (`evidence_nodes`) → báo cáo tiếng Việt. Bước sinh văn
  bản mặc định là template; **seam frozen-LLM** ở `MALEVO_EXPLAIN_LLM=1` (+ API key).
- **Chứng minh chặt chẽ:** `scripts/prove_pipeline_equivalence.py` cho thấy đường single-file
  của backend ≡ CLI batch chuẩn của model (CEG trùng, tensor bit-identical, dự đoán trùng).
- **Số liệu "du hành thời gian"** hiện lấy từ kết quả công bố của bài báo (bộ MalwareDrift);
  gói bàn giao đã có đủ checkpoint + eval để thay bằng số tự chạy (việc của Sprint 2).

> ⚠ An toàn: chỉ phân tích **tĩnh**, không thực thi tập tin. Khi thử với mẫu mã độc thật,
> hãy làm trong **máy ảo cô lập**.
