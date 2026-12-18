# backend/ — operational notes

Từ 2026-07-17, backend có **hai engine** sau một interface (`engine/` — xem
`FEATURES.md` cho sơ đồ đầy đủ):

- `engine/gnn.py` — **model LLMal THẬT** (checkpoint JE02), import pipeline trực tiếp từ
  gói bàn giao `LLMal/LLMal_package/LLMal`. Đây là đường ML chính thức — mọi nâng cấp
  "hướng ML" làm ở đây, KHÔNG làm trong `detector.py`.
- `engine/ood.py` — **novelty/zero-day score thật**: Mahalanobis trong không gian Z, đọc
  artifact `engine/artifacts/ood_stats_bazaar.npz` (sinh bằng `scripts/fit_ood_stats.py`).
- `engine/explain_ig.py` — **giải thích bám bằng chứng IG** (đúng pipeline bài báo): chạy
  `compute_ig` của gói → khối lệnh ảnh hưởng nhất → template English mặc định (offline).
  **Báo cáo AI ON-DEMAND** (18/7): `generate_llm_report(payload)` gọi khi người dùng bấm nút
  (endpoint `POST /api/llm-report`), CHỈ diễn đạt lại `evidence` (prompt cấm bịa). Model rẻ
  `gpt-4o-mini` (env `MALEVO_LLM_MODEL`), trần `MALEVO_LLM_MAX_TOKENS`, **cache theo hash
  payload** (không tính tiền lần 2), log token (không log key). Key đọc từ `.env`
  (gitignored) — `main.py` `load_dotenv()` lúc khởi động. Seam auto cũ (`MALEVO_EXPLAIN_LLM=1`)
  vẫn còn nhưng đường chính giờ là on-demand. ⚠ Không hardcode/commit key.
- `engine/attack.py` — **MITRE ATT&CK qua capa** (Mandiant), chạy CÔ LẬP qua subprocess
  (env `uv tool install flare-capa` riêng — KHÔNG import capa vào engine chính, tránh xung
  đột vivisect/smda với torch/PyG). Tĩnh (không thực thi). Endpoint `POST /api/analyze-attack`
  (on-demand). Rules ở `vendor/capa/` (gitignored — xem `vendor/capa/README.md`). Dò binary
  tự động (env `MALEVO_CAPA_BIN` để ép).
- `detector.py` (qua `engine/heuristic.py`) — bộ luật heuristic, giữ **chủ đích** cho 3 vai
  trò: cổng độc/lành của kiến trúc 2 tầng (model bazaar không có lớp benign), fallback khi
  GNN lỗi/thiếu deps, và đường duy nhất cho demo profiles. Đừng xóa, đừng biến nó thành ML.

Quy tắc khi đụng `engine/gnn.py`:

- **Không copy code từ gói LLMal** — import trực tiếp (sys.path); bản của model team là
  nguồn sự thật duy nhất. Không sửa file nào bên trong `LLMal/`.
- **Không đổi tham số pipeline** đã khớp với data train: disasm defaults
  (`filter_libraries=False`, `max_insns_per_block=512`), encode (`max_insns=128`,
  `aed_bazaar.pt`), cắt `max_nodes=5000`. Đổi = kết quả lệch khỏi checkpoint.
- Deps pin theo `LLMal_package/LLMal/uv.lock` (torch 2.11.0+cu126, PyG 2.7.0) — mirror ở
  `pyproject.toml`; không nâng version lẻ tẻ.
- `novelty_score` nay là **Mahalanobis(Z) thật** (`engine/ood.py`). Nếu đổi kiến trúc model
  hoặc checkpoint → **fit lại** artifact: `.venv/bin/python scripts/fit_ood_stats.py` (in ra
  AUROC LOFO + bazaar-vs-drift để tự kiểm chứng). Đừng sửa tay file `.npz`.
- Giải thích IG (`explain_ig.py`) chạy `m=MALEVO_IG_STEPS` bước (mặc định 32; bài báo 50) —
  thêm ~0.4s/file. Muốn tắt: `MALEVO_IG_EXPLAIN=0`.
- Sau khi sửa: chạy `scripts/verify_gnn_engine.py` (48/48 = wiring đúng) +
  `scripts/prove_pipeline_equivalence.py` (glue ≡ CLI batch, bit-identical) + smoke e2e bằng
  một PE **lành** (vd. `WinHelloCPP.exe` trong cây Ghidra bundled) — tuyệt đối không dùng
  mẫu độc thật inline (xem quy tắc an toàn của dự án (chỉ phân tích tĩnh)).

## Adding a new malware family — do all of these together

(Checklist này áp cho các họ **heuristic** — demo/fallback. Muốn model GNN nhận diện họ
mới thì phải retrain checkpoint với dataset mới — việc của model team, không phải backend.)

Touching only `FAMILY_SIGNATURES` leaves the family undemoable and untested. Full checklist:

1. Add an entry to `FAMILY_SIGNATURES` in `detector.py` (`apis` list + `why` string).
2. Check whether any of those APIs are missing from `SUSPICIOUS_APIS` (also in `detector.py`)
   — if so, add them, or the evidence list won't surface them.
3. Add a matching entry to `DEMO_PROFILES` in `demo_data.py` (`title`, `imported_dlls`,
   `imported_apis`, `max_section_entropy`) so the family is demoable offline via
   `GET /api/analyze-demo/{key}`.
4. Optionally add a timeline entry under `EVOLUTION.families` in `demo_data.py` if the family
   should appear in the evolution tab.
5. Sanity-check the new signature against `analyze()`'s score thresholds so it lands where
   expected: `mal_score >= 0.40`, `top_score >= 0.34`, `packed and susp_ratio >= 0.40`.

## Safety

`pe_features.py` must never execute the binary it parses — see quy tắc an toàn của dự án (chỉ phân tích tĩnh) for
the repo-wide rule. This module is the one most likely to be touched when extending
extraction, so: LIEF parses bytes only, no `subprocess`/`os.system` calls on analyzed files.

## Language convention (đổi 2026-07-17)

- **User-facing strings = English** — mọi thứ người dùng THẤY: nhãn verdict, giải thích,
  nghĩa API (`SUSPICIOUS_APIS`), `FAMILY_SIGNATURES` keys/`why`, `DEMO_PROFILES` titles,
  `EVOLUTION` labels/alerts, thông báo lỗi (`main.py`, `pe_features.py`), báo cáo IG
  (`engine/explain_ig.py`), `model_info`/`EngineError` messages. Frontend (`frontend/*`)
  toàn bộ English.
- **Docstring/comment nội bộ = tiếng Việt** (giữ nguyên) — không phải UI.
- Khi thêm string mới cho người dùng: viết English. Khi thêm comment: tiếng Việt cho khớp.
- ⚠ `EVOLUTION.alerts[].level` = `"high"`/`"medium"` (dùng luôn làm CSS class ở
  `frontend/app.js` + `styles.css`) — đổi phải đồng bộ 3 chỗ.
