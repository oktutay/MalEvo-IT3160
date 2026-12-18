# Architecture

## Request flow (từ 2026-07-17 — có engine model thật)

```
Browser (frontend/app.js)
   │  fetch()
   ▼
FastAPI app (malevo-prototype/backend/main.py)
   │  extract() on uploaded bytes, or build_demo_features() for canned profiles
   ▼
pe_features.py — LIEF static extraction (imports, sections, entropy)
   │  PEFeatures dataclass
   ▼
backend/engine/ — get_engine() theo env MALEVO_ENGINE (auto | gnn | heuristic)
   │
   ├── HeuristicEngine (engine/heuristic.py — bọc detector.py, KHÔNG sửa logic)
   │     • cổng độc/lành cho kiến trúc 2 tầng
   │     • fallback khi GNN lỗi/thiếu deps; đường duy nhất cho demo profiles
   │
   └── GNNEngine (engine/gnn.py — model LLMal THẬT, checkpoint JE02)
         PE ─auto_disasm (Ghidra headless/pyghidra)→ disasm JSON
            ─build_ceg.ceg_from_disasm()→ CEG JSON
            ─encode_one() (PalmTree transformer.ep19 + AED aed_bazaar.pt)→ PyG graph
            ─LLMalModel (edge-aware GAT + layer fusion + K heads)→ softmax 6 họ + Z
              ├─ OOD: Mahalanobis(Z) vs thống kê họ đã biết → novelty_score (engine/ood.py)
              └─ IG: Integrated Gradients → khối lệnh ảnh hưởng nhất → giải thích bám
                     bằng chứng (engine/explain_ig.py; seam frozen-LLM)
         (import trực tiếp từ LLMal/LLMal_package/LLMal — không copy code)
   │  JSON result (contract cũ + engine/novelty_score/evidence_nodes/model_info)
   ▼
frontend/app.js — app shell: sidebar nav + dashboard grid. 5 panels (Overview = upload +
verdict + tiles + family/ATT&CK + AI report + details / Time Travel chart / Evolution tree /
File History (localStorage) / Settings), dark+light theme
```

Đo thực tế trên máy lab (RTX 3060, PE lành 108KB, 2.686 khối lệnh): disasm ~5-7s,
encode ~2s, inference ~0.04s, OOD ~0s, IG (32 bước) ~0.4s → **~7-10s/file**; JVM+model
warmup nền lúc server khởi động. **CPU thuần** (`MALEVO_GNN_DEVICE=cpu`, đo 18/7 trên 3 PE
lành 2.7k-8.7k khối): encode 2-3s, infer 0.03-0.06s, IG 2.6-5s → **~11-13s/file** — demo
không cần GPU (nghẽn là Ghidra, không phải model).

**Chứng minh tương đương pipeline**: `scripts/prove_pipeline_equivalence.py` cho cùng file
lành qua CLI batch chính thức (`auto_disasm.py`→`auto_ceg.py`→`encode_graphs.py`) và đường
in-memory của GNNEngine → CEG trùng, tensor **bit-identical (max diff 0.0)**, dự đoán trùng.
Tức GNNEngine chỉ là cách gọi single-file của đúng code chuẩn, không phải bản xấp xỉ.

## Real vs. simulated components

| Component | Status | Notes |
|---|---|---|
| PE static feature extraction (`pe_features.py`) | **REAL** | LIEF parse bytes; never executes. |
| Phân loại họ mã độc (`engine/gnn.py`) | **REAL** | Model LLMal của bài báo, checkpoint JE02 (`bazaar_20260512_152656/best.pt`, 6 họ: Gozi, GuLoader, Heodo, IcedID, njrat, Trickbot; 10-fold mean F1 97.71%). Pipeline Ghidra→CEG→PalmTree+AED→GAT chạy nguyên bản từ gói bàn giao. Kiểm chứng: `scripts/verify_gnn_engine.py` (48/48 trên data encode sẵn) + e2e PE lành qua API. |
| Cổng độc/lành + fallback (`detector.py` qua `engine/heuristic.py`) | **TẮT Ở CHẾ ĐỘ CLS-ONLY (mặc định 18/7)** — `MALEVO_CLS_ONLY=1`: sản phẩm chỉ phân loại + phát hiện mã độc, KHÔNG bao giờ trả verdict `benign`; model luôn chạy; lỗi pipeline → `unknown` chứ không lùi heuristic. Việc phát hiện benign tách sang **track Detect** (retrain có lớp benign) làm riêng sau. Phần mô tả dưới đây áp dụng khi `MALEVO_CLS_ONLY=0`: **HEURISTIC — GIỮ CHỦ ĐÍCH (JE02)** | Model bazaar JE02 KHÔNG có lớp benign → verdict độc/lành vẫn do heuristic (2 tầng). Cũng là fallback lỗi + đường demo profiles. Field `verdict_basis` (`model`/`heuristic`) báo minh bạch ai quyết. **Auto-swap**: nếu cắm checkpoint có nhãn `benign` (nhánh Detect — xem `docs/handoff/Context - Bach retrain benign...md`), `gnn.py` tự bỏ cổng heuristic, model tự quyết độc/lành (`verdict_basis=model`), không phải sửa code. Đừng xóa heuristic — vẫn là fallback + demo. |
| Cờ `zero_day` + `novelty_score` (`engine/ood.py`) | **REAL** | Khoảng cách **Mahalanobis trong không gian component Z** (768-chiều LLMal tạo ra) so với thống kê 6 họ đã biết (artifact `engine/artifacts/ood_stats_bazaar.npz`, fit bằng `scripts/fit_ood_stats.py`). Kiểm chứng: leave-one-family-out AUROC≈0.92; bazaar-vs-drift (họ model chưa từng train, drift **re-encode đúng aed_bazaar** như production) AUROC≈0.93 — số 1.0 công bố trước 17/7 tối là artifact lệch encoder (encoded/drift dùng aed_drift). ⚠ Giới hạn đã đo (probe 17/7): novelty KHÔNG phân biệt "lạ vì benign" (≈0.88 vs bazaar) với "lạ vì họ mới" (benign-vs-drift ≈0.70); tại ngưỡng 0.6 chỉ bắt ~35% drift. `novelty_score` liên tục cho gauge; `zero_day` khi novelty ≥ `MALEVO_NOVELTY_THRESHOLD` (0.6) hoặc softmax quá thấp. Lùi proxy softmax nếu thiếu artifact. |
| Lời giải thích (`engine/explain_ig.py`) | **REAL (bằng chứng) + TEMPLATE (văn bản)** | Đúng pipeline bài báo: **Integrated Gradients** (code gói LLMal) chọn khối lệnh CEG ảnh hưởng nhất → bằng chứng có cấu trúc (`evidence_nodes`) → báo cáo tiếng Việt. Bước IG là thật; bước sinh văn bản mặc định là template bám bằng chứng, có **seam frozen-LLM** (`MALEVO_EXPLAIN_LLM=1` + key). RAG từ `knowledge/` là sprint sau. |
| MITRE ATT&CK (`engine/attack.py` qua capa) | **REAL (tĩnh, on-demand)** | capa (Mandiant) ánh xạ khả năng PE → ATT&CK + MBC. Chạy **cô lập** qua subprocess (env `uv tool` riêng — tránh xung đột vivisect/smda với torch/PyG). Phân tích **tĩnh** (không thực thi). Endpoint `POST /api/analyze-attack` (nút bấm; frontend gửi lại file). Rules tải riêng (`vendor/capa/`, gitignored). File packed → ít technique (chỉ thấy lớp vỏ). |
| Báo cáo AI (`engine/explain_ig.py: generate_llm_report`) | **REAL (on-demand, frozen-LLM)** | Nút "✨ Generate AI analyst report" → `POST /api/llm-report` → gpt-4o-mini CHỈ diễn đạt lại `evidence` (prompt cấm bịa). Cache theo hash, trần token; key từ `.env` (gitignored). Mặc định vẫn là template offline nên rớt mạng vẫn demo được. |
| "Time travel" drift numbers (`demo_data.py: TIME_TRAVEL`) | **SIMULATED / PUBLISHED** | Vẫn là số công bố của bài báo. Gói bàn giao đã đủ checkpoint để tự chạy eval và thay (Sprint 2); số JE02 thật: drift pre F1 79.50 → post 67.35. |
| Evolution timelines & alerts (`demo_data.py: EVOLUTION`) | **HARDCODED / ILLUSTRATIVE** | Không đổi. |
| Demo profiles (`demo_data.py: DEMO_PROFILES`) | **HARDCODED / ILLUSTRATIVE** | Không đổi — luôn đi đường heuristic (không có file thật cho Ghidra). |

## Cập nhật 2026-07-22 — track Detect (retrain có lớp benign) ĐÃ PASS gate

Đã retrain LLMal có lớp benign trên máy lab (run `drift_20260721_193825`, DikeDataset 826
benign native + drift, fresh AED trên corpus trộn): decision gate **PASS** — FPR **1.60%**,
benign recall 98.40%, family F1 **80.68%** (không tụt so baseline ~79.5), drift drop **12.04pt**
(giữ nguyên). Kiểm chứng thật: cắm checkpoint qua `MALEVO_GNN_CHECKPOINT` → file lành trả
verdict `benign` (`verdict_basis=model`), **zero code change** (cơ chế `_has_benign_class` có
sẵn). Chi tiết + giới hạn: `docs/reports/Report Detect track - retrain benign va gate 22_7_2026.md`.

→ Đang triển khai **2 tầng**: Detect = cổng benign tầng 1 (env `MALEVO_DETECT_CHECKPOINT` +
`MALEVO_DETECT_AED`, **cộng thêm** vào `engine/gnn.py`; không đặt env = giữ nguyên demo hiện
tại) + bazaar-6 = phân loại họ + OOD + IG tầng 2. Rào chắn đang chạy trước khi chốt: kiểm cổng
Detect có thả lọt mã độc bazaar thành "benign" không (FN cao → lùi Detect-only). Checkpoint/AED
là dữ liệu dẫn xuất từ mã độc → nằm ở `/storage/malevo_work/` (gitignored, NGOÀI repo).

**Cập nhật 22/7 rạng sáng — 2 TẦNG ĐÃ HIỆN THỰC.** Cổng Detect 8-lớp (chỉ drift) thả lọt 33%
mã độc bazaar → đã train **detector nhị phân benign-vs-malware trên benign+drift+bazaar** (FN
bazaar 0.86%, FPR 3.07%, F1 97.69%) và cắm làm **tier-1 env-gated** trong `engine/gnn.py`
(`MALEVO_DETECT_CHECKPOINT`+`MALEVO_DETECT_AED`; không đặt = 1 tầng như cũ). benign → verdict
"lành" thật (tier-1); mã độc → tier-2 bazaar-6 (family+OOD+IG). LIVE-test qua API OK. ⚠ benign
LẠ/OOD (vd WinHelloCPP) có thể bị gán nhầm — mở rộng corpus benign để cứng hoá. Chi tiết:
`docs/reports/Report Detect track - retrain benign va gate 22_7_2026.md` §8.

## Shared contract worth preserving

Mọi đường phân tích (upload thật lẫn demo profile) đi qua **một** interface:
`engine.analyze(feat: PEFeatures, file_path: str | None)` trả đúng schema JSON cũ
(xem api-reference.md) + field additive mới. Đừng fork logic theo code path:

- Upload thật: `POST /api/analyze` → `get_engine().analyze(feat, tmp_path)` (threadpool).
- Demo: `GET /api/analyze-demo/{key}` → `get_engine().analyze(feat)` (file_path=None
  → engine tự đi đường heuristic).

Ràng buộc từ gói LLMal (đừng phá):
- Tham số disasm phải khớp data train: `filter_libraries=False`, `max_insns_per_block=512`
  (mặc định của `auto_disasm.py`, xem `scripts/LLMal/preprocess_bazaar.sh`).
- Encode: `max_insns=128`, AED `aed_bazaar.pt`, cắt đồ thị `max_nodes=5000` giống
  `Training/dataset.py`.
- Deps pin theo `LLMal_package/LLMal/uv.lock` (torch 2.11.0+cu126, PyG 2.7.0) — mirror
  trong `malevo-prototype/pyproject.toml`, không nâng lẻ.
- Ghidra 12 bundled cần **JDK đầy đủ ≥21** (có javac); engine tự tìm qua
  `MALEVO_JAVA_HOME` → `JAVA_HOME` → `~/.jdks/*`.

## Hardening input & ngôn ngữ (2026-07-17)

- **Ngôn ngữ**: UI + mọi chuỗi người-dùng-thấy do backend sinh = **English**;
  docstring/comment nội bộ giữ tiếng Việt; báo cáo/tài liệu `.claude/` vẫn tiếng Việt.
- **Giới hạn upload**: `POST /api/analyze` chặn file > `MALEVO_MAX_UPLOAD_MB` (mặc định 30MB)
  → HTTP 413. Suffix tên tạm chỉ nhận PE an toàn (`_safe_suffix`).
- **Cap đồ thị**: `MALEVO_MAX_FUNCS` (mặc định 0 = không giới hạn, GIỮ để không lệch data
  train) truyền vào `_extract_disasm`; đặt >0 chỉ khi cần chống file bệnh lý.
- **Chống CUDA OOM** (file lớn từng làm tràn VRAM → lùi heuristic ra verdict sai): `_classify`
  **cắt CEG về `max_nodes` TRƯỚC encode** (faithful — đặc trưng mỗi node độc lập, bit-identical
  với cách `dataset.py` cắt sau; chặn VRAM theo số node), có **retry giảm cap + tắt IG** khi
  OOM, và `torch.cuda.empty_cache()` sau mỗi lần để không tích lũy phân mảnh. Khi bị cắt,
  `model_info.graph.capped_to` báo số node đã dùng.
- **Giới hạn còn lại**: CHƯA có timeout wall-clock cứng cho bước Ghidra (JVM blocking không
  kill được từ thread) → cần chạy Ghidra ở **subprocess cô lập** (Sprint 4).
