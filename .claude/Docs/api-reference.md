# API reference

FastAPI app defined in `malevo-prototype/backend/main.py`. Run with
`uvicorn backend.main:app --reload --port 8000` from `malevo-prototype/`.

| Method & path | Request | Response |
|---|---|---|
| `GET /api/health` | — | `{"status": "ok", "lief": bool, "engine": "gnn"\|"heuristic", "gnn_ready": bool, "llm": bool}` — `engine` là engine đang chọn (env `MALEVO_ENGINE`), `gnn_ready` = GNN đã warmup xong (JVM + model), `llm` = có `OPENAI_API_KEY` (bật được báo cáo AI on-demand), `attack` = capa khả dụng (binary + rules) cho MITRE ATT&CK. |
| `POST /api/analyze-attack` | multipart `file` (gửi LẠI file đã upload) | **MITRE ATT&CK qua capa** theo yêu cầu (nút bấm). Chạy capa **cô lập** (subprocess, env riêng — không đụng torch), phân tích TĨNH. Trả `{tactics:[{tactic, techniques:[{id, technique, subtechnique, rules[]}]}], mbc[], capabilities[], n_rules, n_techniques, engine:"capa"}` hoặc `{error}` (503). ~5-10s/file. Cấu hình: `MALEVO_CAPA_BIN/RULES/SIGS/TIMEOUT` (xem `vendor/capa/README.md`). File packed → ít technique (capa chỉ thấy lớp vỏ). |
| `POST /api/llm-report` | JSON `{verdict, family, confidence, novelty, packed, evidence_nodes[], imported_apis[], attack?}` — `attack` (tùy chọn) = kết quả `/api/analyze-attack` đã chạy → LLM dệt technique + T-ID vào báo cáo (giàu thông tin hơn) | Báo cáo AI **theo yêu cầu** (nút bấm ở UI) — frozen-LLM CHỈ diễn đạt lại bằng chứng đã có (system prompt cấm bịa hành vi/API ngoài evidence). Trả `{report, model, usage:{prompt,completion,total}, cached}` hoặc `{error}` (HTTP 503 khi thiếu key/lỗi gọi). Key đọc từ `.env` (`OPENAI_API_KEY`), model `MALEVO_LLM_MODEL` (mặc định `gpt-4o-mini`), trần `MALEVO_LLM_MAX_TOKENS` (400). **Cache theo hash payload** → không tính tiền lần 2 cùng bằng chứng. An toàn: chỉ nhận số/chuỗi, không đụng file. |
| `POST /api/analyze` | multipart file upload (`file`) | Analysis result (schema below) + `"features"` + `"size_bytes"`. HTTP 413 `{"error": ...}` if upload > `MALEVO_MAX_UPLOAD_MB` (default 30MB). |
| `GET /api/demo-profiles` | — | `[{"key": str, "title": str}, ...]` — list of canned profiles from `DEMO_PROFILES`. |
| `GET /api/analyze-demo/{profile_key}` | path param `profile_key` | Same analysis result schema as `/api/analyze`, plus `"demo": true`, `"size_bytes": 0`. Returns `{"error": "..."}` with HTTP 404 if `profile_key` is unknown. |
| `GET /api/timetravel` | — | `TIME_TRAVEL` dict verbatim (drift F1 comparison data). |
| `GET /api/evolution` | — | `EVOLUTION` dict verbatim (family variant timelines + alerts). |
| `GET /` | — | Serves `frontend/index.html`. |
| `GET /static/*` | — | Static files mounted from `frontend/`. |

## Shared analysis result schema

Returned by both `POST /api/analyze` and `GET /api/analyze-demo/{profile_key}` (built in
`detector.analyze()`), consumed by `frontend/app.js` in multiple places:

| Field | Type | Notes |
|---|---|---|
| `verdict` | `"benign" \| "malware" \| "zero_day" \| "unknown"` | `"unknown"` only if the uploaded file isn't a valid PE. |
| `label` | `str` | Human-readable label (English, from 2026-07-17). |
| `confidence` | `float` | 0–1. |
| `family` | `str \| null` | Matched family name, or `null` for benign/unmatched. |
| `family_ranking` | `[{"family", "score", "matched_apis"}]` | Top 4 candidate families by heuristic score. |
| `zero_day` | `bool` | True when malicious behavior doesn't cleanly match a known family signature. |
| `packed` | `bool` | True when `max_section_entropy >= 7.2`. |
| `evidence` | `[{"api", "meaning"}]` | Suspicious APIs found, from `SUSPICIOUS_APIS`. |
| `explanation` | `str` | Natural-language explanation citing the evidence above. |
| `features` | `dict` | `PEFeatures.to_dict()` — see `pe_features.py`. |
| `size_bytes` | `int` | Upload size, or `0` for demo profiles. |
| `demo` | `bool` | Only present (and `true`) on `/api/analyze-demo/{key}` responses. |

### Fields additive từ 2026-07-17 (engine model thật — frontend cũ vẫn chạy nếu bỏ qua)

| Field | Type | Notes |
|---|---|---|
| `engine` | `"gnn" \| "heuristic" \| "heuristic_fallback"` | Engine đã tạo ra kết quả này. `heuristic_fallback` = GNN gặp lỗi và đã tự lùi về heuristic. |
| `engine_error` | `str` | Chỉ có khi `engine == "heuristic_fallback"` — mô tả lỗi pipeline. |
| `variant_score` / `variant_of` | `float` / `str` | Chỉ có khi `engine == "gnn"`. **Chỉ số SUY DIỄN** (không phải xác suất đã hiệu chuẩn): khả năng mẫu là **biến thể mới** của họ gần nhất = `confidence × novelty_score`. Cao khi vừa giống họ X nhất VỪA lệch xa cụm X (vd. Trickbot 100% × novelty 87% → 0.87). Thấp khi novelty thấp (mẫu X thường) hoặc không họ nào trội. `variant_of` = tên họ tham chiếu. UI hiện thành ô "Variant of X". |
| `warnings` | `[str]` | Cảnh báo độ tin cậy cho người dùng (rỗng nếu không có). Hiện có: **đồ thị quá nhỏ** (`n_nodes < MALEVO_SMALL_GRAPH_NODES`, mặc định 200) → file nhiều khả năng bị đóng gói, Ghidra chỉ disassemble được lớp vỏ ⇒ phân loại kém tin cậy và **% bị bão hoà** (đo 18/7: đồ thị ~60-70 node cho logit spread ~139 → softmax = 1.000, các lớp khác underflow về 0; đồ thị 2.5k-10k node cho phân bố lành mạnh 49/18/16/14%); hoặc **file packed** (entropy cao) khi đồ thị không quá nhỏ. |
| `verdict_basis` | `"model" \| "heuristic"` | Cơ sở của verdict độc/lành (minh bạch cho UI). `"model"` = model thật quyết (malware/zero-day, hoặc benign khi checkpoint có lớp benign — nhánh Detect); `"heuristic"` = cổng luật quyết (benign với JE02 vì model không có lớp benign, hoặc demo/fallback). Frontend hiển thị badge "Verdict: model/rules". |
| `novelty_score` | `float` | Chỉ có khi `engine == "gnn"`. 0-1 liên tục cho gauge UI — khoảng cách Mahalanobis trong không gian Z (họ quen ~0.1-0.5, biến thể lạ/drift ~0.9+). Lùi proxy `1 − max softmax` nếu thiếu artifact OOD. |
| `evidence_nodes` | `[{cpid, addr, ig_score, n_insns, mnemonics, apis}]` | Chỉ có khi `engine == "gnn"` và IG bật. Các khối lệnh CEG ảnh hưởng nhất tới dự đoán (Integrated Gradients), giảm dần theo `ig_score`. `cpid`="fid_bid", `addr`=địa chỉ khối, `mnemonics`=lệnh chủ đạo, `apis`=API nhạy cảm bắt được trong khối. |
| `model_info` | `dict` | Chỉ có khi `engine == "gnn"`: `model`, `checkpoint`, `device`, `labels`, `has_benign_class` (bool — True nếu checkpoint nhánh Detect có lớp benign), `graph {n_nodes, n_edges}` (`+ capped_to` nếu đồ thị bị cắt vì quá lớn), `timings_s {disasm, ceg, encode, infer, ig}`, `zero_day_threshold`, `novelty_threshold`, `ood {method, distance, nearest_family}`, `ig {steps, top_k, n_evidence_nodes, faithfulness}` (hoặc `null` nếu IG tắt). |

Ngữ nghĩa 2 tầng (checkpoint KHÔNG có lớp benign, như JE02): khi heuristic gate kết luận
**benign**, GNN không chạy (trừ khi `MALEVO_GNN_ALWAYS=1`) → response là kết quả heuristic
(`engine: "heuristic"`, `verdict_basis: "heuristic"`). Khi nghi độc,
`family`/`confidence`/`family_ranking` đến từ softmax model (6 họ bazaar);
`family_ranking[].matched_apis` khi đó là `[]` (bằng chứng API nằm ở `evidence`, bằng
chứng khối lệnh IG nằm ở `evidence_nodes`).

Ngữ nghĩa khi checkpoint CÓ lớp benign (nhánh Detect — `has_benign_class: true`): cổng
heuristic bị bỏ, model LUÔN chạy và **tự quyết độc/lành** (argmax gồm cả lớp benign) →
`verdict_basis: "model"` cho mọi verdict. Đổi checkpoint qua `MALEVO_GNN_CHECKPOINT`,
không phải sửa code (xem `docs/handoff/Context - Bach retrain benign (Detect track) 18_7_2026.md`).

**Chế độ cls-only (MẶC ĐỊNH từ 18/7 — `MALEVO_CLS_ONLY=1`, `model_info.cls_only: true`)**:
sản phẩm chỉ làm *phân loại + phát hiện mã độc*, **không bao giờ trả `verdict: "benign"`**.
Model luôn chạy (bỏ cổng heuristic); verdict chỉ là `malware` (họ + `confidence`) hoặc
`zero_day` (novelty cao / softmax thấp), `verdict_basis` luôn `"model"`. Pipeline lỗi →
`verdict: "unknown"` + `engine_error` (KHÔNG lùi heuristic, vì heuristic có thể phán
"benign" sai cho mã độc đóng gói). Hệ quả: file lành cũng bị gán một họ mã độc — việc phát
hiện benign để dành track Detect. Tắt bằng `MALEVO_CLS_ONLY=0`; tự tắt khi
`has_benign_class: true`.
