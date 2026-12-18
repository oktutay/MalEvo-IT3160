# MalEvo — Plan tổng hợp (định hướng, SDLC, roadmap) — cập nhật 17/7/2026 tối

*Merge từ "Plan định hướng và SDLC 16_7_2026" + "Plan Option A - Open-set benign detection
17_7_2026" (đã thực thi xong Phase 1 — xem kết quả ở §6). Đây là plan sống duy nhất của
dự án; các report nằm ở `docs/reports/`.*

> **⚠ Cập nhật lịch 18/7**: có **pitching 25/7** — kế hoạch tác chiến 18-25/7 (định vị
> detect-vs-cls, thử nghiệm benign của Bách 19/7, phân công từng ngày) nằm ở
> **`docs/Plan detect vs cls và kế hoạch MVP đến pitching 18_7_2026.md`** (plan tác
> chiến ngắn hạn, sẽ fold vào đây sau decision gate 19/7). Roadmap sprint §5 dưới đây là
> khung dài hạn sau pitching. Thử nghiệm benign 19/7 chính là **Option B** ở §6 — probe
> 17/7 đã chứng minh không có đường tắt thống kê (Option A fail), retrain là bắt buộc.

---

## 0. Đọc 2 phút — dự án này là gì, đang ở đâu

**MalEvo là gì**: prototype dự thi **SCIC 2026** (team SoICT_Life4Sec) hiện thực hóa
framework nghiên cứu **LLMal** của nhóm — *nộp file PE Windows → vài giây nhận: độc/lành,
họ mã độc, cờ nghi biến thể mới (zero-day), lời giải thích tiếng Việt có bằng chứng —
hoàn toàn phân tích tĩnh, không bao giờ chạy file*. Repo gồm: `malevo-prototype/`
(FastAPI + web UI, chạy được), `docs/` (plan/report/paper), `LLMal/` (gói bàn giao model
~29GB, chỉ trên máy lab, **không bao giờ commit** — chứa mẫu độc sống).

**Đã làm được (tính đến 17/7 tối, tất cả verified, CHƯA commit)**:
- Prototype 2 tầng chạy **model LLMal thật** (checkpoint JE02, 6 họ, 10-fold F1 97.71%)
  e2e qua API, ~7-10s/file GPU; pipeline single-file chứng minh **bit-identical** với CLI
  batch chuẩn; verify 48/48.
- **Giải thích bám bằng chứng IG** (Integrated Gradients chọn khối lệnh ảnh hưởng nhất)
  + seam frozen-LLM; **novelty score thật** (Mahalanobis không gian Z).
- Frontend MVP English (banner 2 tầng, gauge novelty, panel evidence) + hardening
  (giới hạn upload 30MB, chống CUDA-OOM, suffix an toàn).
- **Probe benign open-set (17/7 tối)**: đo xong tính khả thi của Option A, kết luận ở §6;
  đính chính claim OOD (AUROC drift 1.0 → 0.93 — số cũ là artifact lệch encoder).

**Đã thêm 18/7**: chế độ cls-only (chỉ phân loại + phát hiện mã độc, không kết luận benign);
**MITRE ATT&CK qua capa** (cô lập); **báo cáo AI on-demand** (gpt-4o-mini, chỉ diễn đạt
evidence + dệt ATT&CK); benchmark CPU (~12s); nhiều nâng cấp UI (nền tối, logo, hàng đợi
nhiều file, 3 ô chỉ số). → **Dashboard SOC đủ 6/6**: verdict · family · OOD gauge · ATT&CK ·
evidence (API+IG) · LLM report.

**Còn lại (theo sprint, chi tiết §5)**: phát hiện benign (track Detect — Option B/B-lite +
corpus benign, §6); YARA triage; xuất báo cáo JSON/PDF; RAG hẹp trên ATT&CK (§3, ưu tiên
thấp); Docker/CI; timeout cứng cho Ghidra; số time-travel thật; slide pitching 25/7.

**Điểm mạnh**:
- Model của chính bài báo nhóm (không phải wrapper API ngoài), pipeline nguyên bản, có
  chứng minh tương đương — trung thực học thuật cao.
- Giải thích **kiểm chứng được** (IG evidence) — khác biệt cốt lõi so với Code Insight/DIANNA.
- An toàn thiết kế: 100% tĩnh, mẫu độc bị cô lập khỏi git, quy tắc trong
  quy tắc an toàn của dự án (chỉ phân tích tĩnh).
- Năng lực chống drift là lợi thế cạnh tranh số 1 (tab Du hành thời gian).

**Điểm yếu / giới hạn ĐÃ ĐO (không giấu — dùng khi trả lời giám khảo)**:
- **Model không có lớp benign** → verdict độc/lành do heuristic → false-positive trên
  phần mềm lành đóng gói (LDPlayer). Đã probe: không sửa được bằng thống kê Z
  (benign không cụm, AUROC 0.214) — cần train lại (§6).
- Novelty ở ngưỡng 0.6 chỉ bắt **~35%** họ malware mới (AUROC 0.93, không phải 1.0 như
  công bố ban đầu — đã đính chính).
- Corpus benign trên máy chỉ 18 file dev-tools — chưa đủ cho bất kỳ kết luận production nào.
- Chưa có timeout cứng bước Ghidra; số tab time-travel vẫn là số bài báo (chưa tự chạy eval).
- ~~Demo cần GPU~~ → ✅ đã benchmark 18/7: **CPU thuần ~11-13s/file** end-to-end (disasm
  5-7s + encode 2-3s + infer 0.03-0.06s + IG 2.6-5s; GPU 7-10s) — demo không cần GPU.

---

## 1. Chốt phạm vi (Scope Freeze)

### LÀM (v1 — mục tiêu SCIC 2026)
| Hạng mục | Ghi chú |
|---|---|
| Phân tích **tĩnh** file **PE (Windows)** | Trọng tâm duy nhất. An toàn (không thực thi), nhẹ phần cứng, quét được hàng loạt. |
| Tích hợp **model + weights thật** | ✅ XONG 17/7 (checkpoint JE02, kiến trúc 2 tầng, giữ API contract). |
| **Giải thích gắn bằng chứng** (evidence-bound) | ✅ XONG 17/7 (IG evidence + template; seam frozen-LLM chờ key/quyết định). |
| **Ánh xạ MITRE ATT&CK** | Mentor gợi ý 14/7; dùng capa để có ngay. |
| **Thư viện tri thức mã độc** (thay cây phả hệ) | Xem §3 — xây từ nhỏ. |
| Tab **Du hành thời gian** | Giữ — bằng chứng trực quan cho năng lực chống drift. |
| API + xuất báo cáo | Đã cam kết trong proposal (4.4.4). |

### KHÔNG LÀM Ở V1 (đưa vào "Phát triển sau")
| Hạng mục | Lý do hoãn |
|---|---|
| Phân tích **động** (sandbox) | Chi phí phần cứng + rủi ro bảo mật. Ghi vào roadmap để trả lời mentor/giám khảo. |
| HĐH khác (Linux/ELF, Android) | Tập trung PE/Windows — nơi >85% mã độc nhắm tới. Kiến trúc chừa chỗ. |
| **Cây phả hệ/tiến hóa** | Ít giá trị thực tiễn; giá trị "cảnh báo sớm" giữ dưới dạng cờ zero-day + novelty score per-file. |
| Tính năng cộng đồng | Sau khi có người dùng. |

### Trả lời 4 câu hỏi chặn Sprint 0 (17/7) — kèm thực tế sau bàn giao
| # | Câu hỏi | Trả lời ban đầu | Thực tế sau khi mở gói |
|---|---|---|---|
| 1 | Pipeline dựng CEG dùng gì? | "Đã nằm trong model" | ✅ Đúng — Ghidra bundled + auto_disasm/auto_ceg, đã wire vào backend. |
| 2 | LLM giải thích? | "Đã tích hợp sẵn" | ❌ KHÔNG có trong gói — đã tự xây IG evidence + template + seam LLM. |
| 3 | Đích triển khai demo? | Local trước, cloud sau | Giữ nguyên (chưa có tên miền). |
| 4 | OOD score liên tục? | "Model xuất sẵn" | ❌ KHÔNG có trong gói — đã tự xây Mahalanobis-Z (LOFO 0.92; drift 0.93 sau đính chính). Cần hỏi Bách công thức bài báo định dùng. |

## 2. Định hướng sản phẩm v1

Người dùng đích: (1) **SOC/analyst** — verdict nhanh + evidence + ATT&CK + export;
(2) **người không chuyên** — kết luận màu sắc rõ + giải thích dễ hiểu + "nên làm gì".
→ UI **2 tầng đọc** (đã hiện thực trong frontend 17/7).

### 2.1. Kiến trúc pipeline phân tầng (mục tiêu v1)
```
File PE upload
  ├─ Tầng 1 — Triage nhanh (<1s, luôn chạy)
  │    LIEF PE features [ĐÃ CÓ] · YARA [MỚI] · capa → ATT&CK [MỚI] · packer detect [entropy đã có]
  ├─ Tầng 2 — Model chính (giây)   [ĐÃ CÓ 17/7]
  │    GNN LLMal (JE02) → họ + confidence + novelty/zero-day
  └─ Tầng 3 — Giải thích            [ĐÃ CÓ 17/7: IG + template; RAG chờ §3]
       IG evidence → LLM bị ràng buộc + RAG thư viện tri thức → báo cáo tiếng Việt
```
Lý do thêm công cụ ngoài: **capa** (ATT&CK tab trong 1 sprint + nguồn bằng chứng độc lập
thứ 2), **YARA** (chuẩn công nghiệp, họ có chữ ký bắt ngay tầng 1), **FLOSS** (tùy chọn),
**ONNX/quantization** (suy luận CPU — cần benchmark).

### 2.2. Nguyên tắc tích hợp model (giữ contract) — ĐÃ HIỆN THỰC
`backend/engine/` = một interface `AnalysisEngine`, hai engine (`HeuristicEngine` fallback
+ demo; `GNNEngine` model thật), chọn qua env. Contract JSON cũ + field additive. Chi tiết:
`FEATURES.md`.

## 3. Thư viện tri thức & RAG — ĐÃ THU HẸP (cập nhật 18/7)

**Quyết định 18/7**: sau khi tích hợp **MITRE ATT&CK qua capa** (đã xong — §5 Sprint 2),
phần lớn vai trò "thư viện technique" đã được capa lo (ánh xạ file → technique có cấu trúc,
có bằng chứng). Nên **BỎ** thư viện tri thức generic + trang tra cứu + tính năng cộng đồng
(trùng lặp, tốn công). Thay bằng **RAG hẹp, chồng lên ATT&CK** (giá trị cao, rủi ro thấp):

- **RAG nguồn #1 — mô tả chính thức MITRE ATT&CK** (STIX/JSON công khai, tải tĩnh như capa
  rules). capa trả T-ID cụt → tra mô tả đầy đủ → (a) hiện trong tab ATT&CK, (b) nhét vào
  prompt LLM để báo cáo giải thích technique bằng lời chính thức, không phải trí nhớ model.
- **RAG nguồn #2 — hồ sơ họ mã độc** (bản ngắn cho 6 họ model + vài họ phổ biến).
- Giá trị pitch: cùng triết lý IG-grounded — "báo cáo bám mô tả MITRE chính thức, không bịa".
- Ước tính ~nửa ngày, rủi ro thấp (chỉ tải JSON + lookup, không đụng env). **Ưu tiên thấp**:
  dashboard đã đủ 6/6, đây là nice-to-have làm mạnh câu chuyện "grounded" — làm nếu còn thời
  gian trước 25/7, không thì sau pitch.

## 4. SDLC

- **Scrum-lite + Kanban**, sprint 1 tuần khớp họp mentor tối thứ 2 (họp mentor = review +
  planning). Backlog: GitHub Issues/Projects. DoD: code chạy + test tối thiểu + demo được.
- **Secure SDLC** (NIST SSDF/OWASP SAMM rút gọn): threat modeling nhẹ; PR review bắt buộc
  vào `main`; secrets scanning; SAST (`bandit` + `pip-audit`) trong CI; input hardening
  (✅ một phần 17/7: size limit, suffix, OOM); an toàn mẫu thử (quy tắc an toàn của dự án (chỉ phân tích tĩnh)).
- **MLOps-lite**: version hóa weights (tag ngày + dataset), lưu eval kèm mỗi bản; số
  time-travel lấy từ vòng eval của chính nhóm (thay số bài báo).

## 5. Roadmap theo sprint

### Sprint 0 — "Dọn nền" (16/7 → 20/7, trước họp mentor)
- [ ] Chốt scope freeze (§1) — đưa vào slide họp mentor 20/7. **(Slide chưa làm — việc gấp nhất)**
- [x] Spec bàn giao model — ✅ 17/7 (gói `LLMal/` + README_HANDOFF; 2 điểm lệch: LLM
      giải thích & OOD score không có trong gói → đã tự xây, cần hỏi lại Bách).
- [x] Vệ sinh repo — ✅ 17/7 (`.gitignore` chặn `LLMal/`, gỡ `__pycache__`, README mới);
      ✅ 17/7 tối: gom docs về `docs/{reports,handoff,papers}`, merge 2 plan thành file này.
- [x] Quyết định stack frontend — ✅ giữ vanilla JS (đã làm MVP 17/7).
- [ ] Lập GitHub Project board + Issues.
- [ ] **Quyết định commit/PR**: toàn bộ thay đổi 15-17/7 vẫn ở working tree.

### Sprint 1 — "Model vào nhà" (20/7 → 27/7)
- [x] `AnalysisEngine` + `GNNEngine` weights thật; heuristic fallback — ✅ 17/7 vượt tiến
      độ (xem `docs/reports/Report tich hop model that 17_7_2026.md`).
- [x] Probe hướng sửa cổng benign (Option A) — ✅ 17/7 tối: KHÔNG khả thi, cần Option
      B/B-lite + corpus benign (§6 + `docs/reports/Report probe benign open-set 17_7_2026.md`).
- [ ] **Thu thập corpus benign** (System32, DikeDataset/BODMAS; ưu tiên mẫu đóng gói) — chặn §6.
- [x] Benchmark suy luận CPU — ✅ 18/7: **~11-13s/file** end-to-end CPU thuần (3 PE lành
      2.7k-8.7k khối; nghẽn là Ghidra disasm, model infer chỉ 0.03-0.06s) → không cần
      ONNX/quantization cho demo; con số pitch: "phân tích tĩnh ~12s không cần GPU/sandbox".
- [x] PoC capa trên demo samples (An) — ✅ 18/7: **vượt PoC**, đã tích hợp thật (xem Sprint 2).
- [x] Frontend banner + gauge + nhiều nâng cấp — ✅ 18/7 (nền tối, logo, hàng đợi nhiều file,
      3 ô chỉ số, khối chi tiết thu gọn — xem báo cáo tương ứng).

### Sprint 2 — "Chuyên nghiệp hóa kết quả" (27/7 → 3/8) — LÀM SỚM 18/7
- [x] Tab MITRE ATT&CK từ capa — ✅ 18/7: `engine/attack.py` (capa cô lập, subprocess) +
      endpoint `/api/analyze-attack` + khối ATT&CK on-demand. installer test → 9 techniques.
- [x] Báo cáo AI (LLM report) on-demand — ✅ 18/7: `/api/llm-report`, gpt-4o-mini, chỉ diễn
      đạt lại evidence + dệt ATT&CK vào, cache token, key ở `.env`. (Ngoài scope Sprint 2 gốc.)
- [ ] YARA tầng triage (YARAhub/Neo23x0).
- [ ] Xuất báo cáo JSON + PDF (2 tầng).
- [ ] Tab Du hành thời gian: số eval thật (JE02 drift pre F1 79.50 → post 67.35).
- [ ] (Nếu có corpus benign) Option B-lite: head benign trên Z đông cứng — §6.

### Sprint 3 — "RAG hẹp trên ATT&CK" (3/8 → 10/8) — ĐÃ THU HẸP (xem §3)
- [ ] Tải mô tả chính thức MITRE ATT&CK (STIX/JSON) → enrich T-ID trong tab + prompt LLM.
- [ ] Hồ sơ ngắn cho 6 họ model + vài họ phổ biến (nhét vào RAG report).
- [ ] ~~Thư viện tri thức generic + trang tra cứu + cộng đồng~~ **BỎ** (trùng ATT&CK — §3).
- Ưu tiên thấp; làm nếu còn thời gian trước 25/7, không thì sau pitch.

### Sprint 4 — "Cứng cáp & demo" (10/8 → 17/8)
- [ ] Hardening tiếp: timeout wall-clock cho Ghidra (chạy subprocess cô lập), fuzzing nhẹ.
- [ ] Docker hóa + GitHub Actions CI (test + bandit + pip-audit).
- [ ] Kịch bản demo + tổng duyệt; hiển thị "thời gian phân tích: X giây".

### Backlog "Phát triển sau"
Dynamic analysis sandbox → Linux/ELF & Android → cây phả hệ tự động → mở thư viện tri
thức cộng đồng → SIEM/email gateway → multi-tenant SaaS.

### Phân công khung
**Bách** — model, eval/retrain (→ Option B/B-lite §6). **An** — backend pipeline,
capa/YARA, Docker/CI. **Nam** — frontend, ATT&CK tab, trang thư viện. **Tú** — PM, nội
dung tri thức, demo/pitch.

## 6. Bài toán cổng benign — kết quả Option A và hướng đi tiếp

*(Thay thế "Plan Option A 17_7_2026" — plan đó đã thực thi xong Phase 1, số liệu đầy đủ
trong `docs/reports/Report probe benign open-set 17_7_2026.md`.)*

**Vấn đề**: model 6 họ không có lớp benign → verdict độc/lành do heuristic → FP trên
phần mềm lành đóng gói (LDPlayer). **Option A** đề xuất thêm cụm benign vào không gian Z
(không train lại), với Phase 1 là probe khả thi bắt buộc.

**Kết quả probe (17/7 tối — quyết định)**:
- Benign KHÔNG cụm trong Z (AUROC cụm 0.214); benign-vs-known-malware chỉ 0.876;
  benign-vs-họ-mới chỉ 0.696. Scorer thay thế (kNN, relative Mahalanobis) không cứu.
- → **DỪNG Option A** (đúng cổng quyết định của plan). Không wire open-set vào engine.
- Phát hiện phụ: claim "drift AUROC=1.0" là artifact lệch encoder (drift `.pt` encode
  bằng `aed_drift`); số production thật **0.93**, ngưỡng novelty 0.6 bắt ~35% họ mới.
  Đã đính chính toàn bộ docs/code + sửa `fit_ood_stats.py`.

**Hướng đi tiếp (cần nhóm/Bách chốt, tốt nhất tại họp mentor 20/7)**:
1. **Option B** — train lại checkpoint có lớp benign (~2h train theo team) — đúng đắn nhất.
2. **Option B-lite** — head benign-vs-malware nhẹ trên Z đông cứng (không đụng checkpoint,
   thử nhanh khi có data). Có thể làm trước B như bằng chứng khả thi.
3. **Điều kiện tiên quyết cho cả hai: corpus benign thật** (System32, DikeDataset/BODMAS,
   ưu tiên benign đóng gói) — đưa vào Sprint 1.
4. Trong lúc chờ: giữ heuristic gate + demo bằng file chuẩn bị sẵn; trade-off ngưỡng
   novelty (nhạy hơn ↔ FP benign) trình bày số liệu cho mentor quyết.

---

## 7. Kết quả Option B — retrain benign (cập nhật 22/7)

**Option B ĐÃ THỰC THI XONG trên máy lab — gate PASS toàn bộ.** Retrain LLMal có lớp benign
(DikeDataset 826 benign native + drift pre-drift, fresh AED trên corpus trộn, hyperparams JE02
y hệt): **FPR 1.60%** (benign→mã độc, out-of-fold) · benign recall 98.40% · family F1 **80.68%**
(không tụt so ~79.5) · drift drop **12.04pt** (giữ nguyên ~12.4). → theo bảng ngưỡng §6 = **nhánh
Detect đầy đủ khả thi**. Kiểm chứng thật: file lành → verdict `benign` (model tự quyết), zero
code change. **Kiến trúc 2 tầng ĐÃ hiện thực + deploy** (env-gated trong `backend/engine/gnn.py`;
tự bật khi có `malevo-prototype/models/detector/`): cổng chỉ-drift THẤT BẠI trên bazaar (33% FN)
→ đã train **detector nhị phân benign+drift+bazaar** (FN 1.54%, bazaar 0.86%, FPR 3.07%) làm
tầng 1; benign → "lành", mã độc → tầng 2 bazaar-6 (family/OOD/IG). LIVE-test qua API OK. ⚠ Giới
hạn: benign LẠ/OOD (vd WinHelloCPP) có thể gán nhầm → mở rộng corpus benign để cứng hoá; FPR
benign đóng gói chưa đo. **Chi tiết đầy đủ (§8):**
`docs/reports/Report Detect track - retrain benign va gate 22_7_2026.md`.

## Nguồn tham khảo
- NIST SSDF SP 800-218: https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-218.pdf
- So sánh NIST SSDF vs OWASP SAMM: https://codific.com/comparing-nist-ssdf-and-owasp-samm/
- Secure SDLC: https://beaglesecurity.com/blog/article/secure-sdlc-for-modern-software-teams.html
- capa (Mandiant/FLARE): https://github.com/mandiant/capa
- OOD: Lee et al. 2018 (Mahalanobis); Ren et al. 2021 (relative Mahalanobis); Sun et al.
  2022 (kNN-OOD); Transcend/Transcendent (conformal, USENIX Sec) — đã áp trong probe.
