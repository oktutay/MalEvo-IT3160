# Report — Tích hợp model LLMal thật vào MalEvo prototype (17/7/2026)

*Thực hiện trên máy lab (RTX 3060) sau khi nhận gói bàn giao `LLMal/` từ Bách. Hoàn thành
mục tiêu chính của Sprint 1 "Model vào nhà" sớm 3 ngày so với roadmap (20/7 → 27/7).*

## Kết quả chính

**Prototype đã chạy model thật của bài báo.** Upload file PE qua web → backend chạy đúng
pipeline nghiên cứu: Ghidra disassembly → đồ thị CEG → PalmTree + AED encode → LLMal
(edge-aware GAT + HSIC, checkpoint JE02) → softmax 6 họ (Gozi, GuLoader, Heodo, IcedID,
njRAT, Trickbot) → trả JSON đúng contract cũ (frontend không phải sửa gì).

| Kiểm chứng | Kết quả |
|---|---|
| Nạp checkpoint + inference trên 48 mẫu encode sẵn (8/họ) | **48/48 đúng họ**, ~7ms/mẫu (GPU) |
| E2E file PE lành (WinHelloCPP.exe, 108KB) qua API | **7.4s tổng**: disasm 5.3s + encode 2.1s + inference 0.04s |
| File rác (không phải PE) | Trả `unknown` gọn gàng qua heuristic |
| Demo profiles + 2 tab data cũ | Nguyên vẹn, đi đường heuristic như trước |
| Pipeline GNN lỗi (thử nghiệm thiếu JDK) | Tự fallback heuristic + báo `engine_error` |

## Kiến trúc (theo đúng SDLC plan §2.2)

- `backend/engine/` mới: interface `AnalysisEngine`; `GNNEngine` (model thật) +
  `HeuristicEngine` (bọc `detector.py`, không sửa). Chọn qua env `MALEVO_ENGINE`
  (mặc định `auto`). Server warmup JVM + model ở luồng nền lúc khởi động.
- **2 tầng verdict**: model bazaar là bộ phân loại 6 họ, KHÔNG có lớp "lành tính" →
  heuristic giữ vai trò cổng độc/lành; khi nghi độc, model gán họ + độ tin cậy.
- **Không copy code model**: `GNNEngine` import trực tiếp từ gói `LLMal/` — bản của Bách
  là nguồn sự thật duy nhất; tham số pipeline khớp 100% lúc train (disasm defaults,
  max_insns=128, max_nodes=5000, torch 2.11.0+cu126 pin theo `uv.lock` của gói).
- Field JSON mới (additive): `engine`, `novelty_score` (0-1 liên tục — sẵn cho gauge UI),
  `model_info` (checkpoint, đồ thị n_nodes/n_edges, thời gian từng bước).

## ⚠ An toàn & vệ sinh repo (Sprint 0 — đã xong)

- Gói `LLMal/` chứa **~7.000 mẫu malware sống** (MalwareBazaar + MalwareDrift) trong khi
  repo có remote GitHub **công khai** và trước đó **không có `.gitignore`** → đã thêm
  `.gitignore` chặn cứng toàn bộ `LLMal/` + cập nhật quy tắc an toàn của dự án (chỉ phân tích tĩnh). Tuyệt đối
  không ai chạy `git add -f LLMal`.
- Gỡ 5 file `__pycache__` khỏi git; `README.md` root viết lại (trước đó là UTF-16, chỉ có
  đúng 1 dòng).
- Mọi kiểm chứng hôm nay chỉ dùng **tensor encode sẵn + file PE lành** — không đụng mẫu độc.

## 2 điểm lệch cần hỏi lại Bách (trước họp mentor 20/7)

Đối chiếu file bàn giao ngữ cảnh 17/7 (mục "1a") với thực tế gói:

1. **"LLM giải thích đã tích hợp trong model"** → gói KHÔNG có khâu LLM (CLAUDE.md của gói
   ghi rõ Stage-3 "does NOT yet exist"; chỉ có Integrated Gradients + faithfulness eval).
   V1 hiện dùng template tiếng Việt bám bằng chứng; khâu LLM + RAG thư viện tri thức vẫn
   nằm ở Sprint 3 như plan.
2. **"Model xuất OOD/drift score liên tục"** → model chỉ xuất logits/Z, không có OOD head.
   V1 dùng proxy `novelty_score = 1 − max softmax` (liên tục, đã có trong API) + cờ
   `zero_day` khi max softmax < 0.55. Cần Bách cho công thức OOD chuẩn (vd. khoảng cách
   trong không gian component Z so với thống kê tập train) để thay proxy.

## Chạy thử

```bash
cd malevo-prototype
uv sync                                        # lần đầu (cần JDK ≥21 đầy đủ — xem README)
uv run uvicorn backend.main:app --port 8000    # http://localhost:8000
.venv/bin/python scripts/verify_gnn_engine.py  # smoke test model: kỳ vọng PASS ✅
```

## Cập nhật phần 2 (17/7 chiều) — Nâng 2 proxy lên bản THẬT + chứng minh chặt chẽ

Sau khi rà lại, đã nâng cả 2 điểm lệch ở trên từ proxy lên bản thật (theo đúng bài báo),
và chứng minh pipeline tương đương:

**(c) Giải thích BÁM BẰNG CHỨNG (Integrated Gradients)** — `backend/engine/explain_ig.py`.
Đúng pipeline bài báo: chạy IG (code gói LLMal) chọn các khối lệnh CEG ảnh hưởng nhất tới
dự đoán → bằng chứng có cấu trúc (`evidence_nodes`: CPID, địa chỉ, lệnh chủ đạo, API) → báo
cáo tiếng Việt. Thêm ~0.4s/file. Bước sinh văn bản mặc định là template bám bằng chứng, có
**seam frozen-LLM** (`MALEVO_EXPLAIN_LLM=1` + key) — offline ngay, không cần key.

**(b) Điểm "lạ" (novelty/zero-day) THẬT** — `backend/engine/ood.py`. Khoảng cách **Mahalanobis
trong không gian component Z** (768-chiều LLMal tạo ra) so với thống kê 6 họ đã biết
(artifact `engine/artifacts/ood_stats_bazaar.npz`, fit bằng `scripts/fit_ood_stats.py`).
Kiểm chứng số học:
- **Leave-one-family-out AUROC = 0.919** (giữ lại 1 họ, model vẫn gắn điểm lạ cao cho họ đó).
- ~~**Bazaar-vs-drift AUROC = 1.000**~~ **ĐÍNH CHÍNH (17/7 tối)**: số 1.000 là artifact —
  `encoded/drift/*.pt` của gói được encode bằng `aed_drift.pt` trong khi production dùng
  `aed_bazaar.pt`, lệch encoder thổi phồng khoảng cách (median 3734 ảo). Re-encode drift
  bằng đúng aed_bazaar (n=300): **AUROC = 0.931**, median distance 61 vs bazaar 4.3. Vẫn là
  tín hiệu zero-day thật nhưng không "tách hoàn hảo"; tại ngưỡng novelty 0.6 chỉ bắt ~35%
  họ mới. Chi tiết: probe Option A 17/7 (scripts/probe_benign_ood.py,
  scripts/explore_openset_scores.py).

**(a) Chứng minh tương đương pipeline** — `scripts/prove_pipeline_equivalence.py`. Cho cùng
file lành qua (i) CLI batch chính thức của model và (ii) đường single-file của backend →
CEG trùng, tensor node_features **bit-identical (max diff = 0.0)**, dự đoán trùng. Kết luận:
backend chỉ là cách gọi single-file của ĐÚNG code chuẩn, không phải bản xấp xỉ. (Phát hiện
phụ: bản batch dùng `torch.compile` cần C compiler — máy lab không có; đường của backend gọi
`encode_one` eager nên robust hơn, toán học y hệt.)

Field JSON mới (additive): `evidence_nodes`, `model_info.ig`, `model_info.ood`. Contract cũ
+ đường heuristic/demo nguyên vẹn (verify 48/48 không đổi).

## Chạy thử

```bash
cd malevo-prototype
uv sync                                          # lần đầu (cần JDK ≥21 đầy đủ — xem README)
uv run uvicorn backend.main:app --port 8000      # http://localhost:8000
.venv/bin/python scripts/verify_gnn_engine.py    # model đúng: 48/48 ✅
.venv/bin/python scripts/fit_ood_stats.py        # (đã chạy) fit OOD + in AUROC kiểm chứng
.venv/bin/python scripts/prove_pipeline_equivalence.py  # glue ≡ CLI batch (bit-identical) ✅
```

## Cập nhật phần 3 (17/7) — Frontend MVP + English hoá + hardening

- **Frontend làm mới** (`frontend/*`): banner verdict 2 tầng + khuyến nghị hành động, **gauge
  novelty (zero-day)**, **panel bằng chứng IG** (`evidence_nodes`), khối "Technical details"
  (model_info) thu gọn. Mọi field mới đều guard nên đường heuristic/demo không vỡ.
- **Thiết kế chuyên nghiệp, tiết chế**: nền/chữ ink trung tính, màu CHỈ mang nghĩa (verdict/
  gauge/biểu đồ), viền hairline thay shadow, bỏ gradient + emoji trang trí (bảng token tham
  khảo palette đã validate của skill dataviz).
- **English hoá toàn sản phẩm**: frontend + mọi chuỗi backend sinh (gnn/explain_ig/detector/
  demo_data/pe_features/main). Docstring/comment nội bộ + báo cáo/tài liệu vẫn tiếng Việt.
- **Hardening input**: giới hạn upload 30MB (413), sanitize suffix tạm, cap `MALEVO_MAX_FUNCS`
  (mặc định 0). Timeout Ghidra cứng (subprocess) để Sprint 4.
- Kiểm chứng: upload PE lành → UI hiện đủ verdict/gauge/evidence/tech (English); demo/heuristic
  không vỡ; 413 đúng; verify model 48/48 không đổi.

## Việc tiếp theo (đề xuất)

1. Benchmark CPU (`MALEVO_GNN_DEVICE=cpu`) → quyết định ONNX/quantization.
2. (Tùy chọn) Bật frozen-LLM thật cho khâu giải thích — seam đã sẵn, chỉ cần key/endpoint;
   vẫn nên hỏi Bách xem bài báo có công thức OOD riêng không (bản Mahalanobis-Z là đề xuất).
3. Cập nhật tab Time Travel bằng số JE02 thật (drift pre 79.50 → post 67.35) — Sprint 2.
4. capa/MITRE ATT&CK, YARA, Docker/CI, timeout Ghidra cứng — Sprint 2-4.
5. Commit/PR toàn bộ thay đổi 17/7 (đang chờ duyệt ở working tree, chưa commit).
