# Bàn giao ngữ cảnh — chuyển sang máy khác (lab machine)

*Viết ngày 17/7/2026, tổng kết toàn bộ phiên làm việc từ 15-17/7/2026 để tiếp tục công việc trên máy khác (thư mục hiện có tên `LLMal`).*

## Cách dùng file này

**Quan trọng nhất**: phần lớn ngữ cảnh của phiên này đã được ghi thẳng vào các file trong repo (`CLAUDE.md`, `.claude/Docs/*.md`, 2 file Plan/Report ở root) — đây là cách "bền" nhất để Claude Code tự động hiểu lại toàn bộ bối cảnh, **không phụ thuộc vào máy tính hay tên thư mục**, miễn là các file này có mặt.

**Việc cần làm trên máy lab:**
1. Xác nhận thư mục `LLMal` trên máy lab có phải cùng git repo với `MalEvo` (remote `https://github.com/Hibiscus-Company/MalEvo.git`) không:
   ```bash
   git remote -v
   ```
2. **Nếu đúng cùng repo** → chỉ cần `git pull` để lấy các file mới nhất (`CLAUDE.md`, `.claude/`, các file Plan/Report), Claude Code sẽ tự đọc `CLAUDE.md` khi mở phiên mới và có đủ ngữ cảnh.
3. **Nếu là repo/thư mục khác** (ví dụ `LLMal` chỉ chứa code bài báo gốc, chưa có phần prototype) → copy thủ công các file sau từ máy này sang:
   - `CLAUDE.md` (gốc)
   - toàn bộ thư mục `.claude/` (rules, Docs)
   - `Plan định hướng và SDLC 16_7_2026.md`
   - `Report khảo sát nền tảng và giao diện 16_7_2026.md`
   - file này (`Ban giao ngu canh - chuyen may 17_7_2026.md`)
   - `malevo-prototype/backend/CLAUDE.md`

**Lưu ý về bộ nhớ (memory) của Claude**: hệ thống memory cá nhân của tôi (ghi nhớ giữa các phiên) được lưu **gắn theo đường dẫn thư mục dự án trên máy này** (`c:\DATA\SCIC2026\MalEvo`), nên **sẽ không tự động xuất hiện** khi mở Claude Code ở thư mục `LLMal` trên máy khác — đó chính là lý do file bàn giao này cần tồn tại. Toàn bộ nội dung quan trọng trong memory đã được chép lại đầy đủ bên dưới.

---

## 1. Bối cảnh dự án (tóm tắt cho người đọc mới / máy mới)

- **MalEvo** — sản phẩm dự thi **SCIC 2026**, đội **BDB_Security** (Đào Anh Tú - trưởng nhóm/sản phẩm, Nguyễn Gia Bách - tác giả chính bài báo/kỹ thuật lõi AI, Vũ Văn An - backend, Nguyễn Lê Nam - frontend).
- Dựa trên bài báo **"LLMal: A Robust and Explainable Framework for Malware Family Classification"** (`LLMal-1.pdf`, `LLMal_ICDM2026.pdf` tại repo root) — model dùng CEG + PalmTree + Edge-aware GAT + HSIC decorrelation (chống concept drift) + Integrated Gradients + LLM (giải thích).
- Repo git: `https://github.com/Hibiscus-Company/MalEvo.git`, branch `main`.
- Cấu trúc repo: root chứa paper/proposal/slides/assets; `malevo-prototype/` là code chạy được (FastAPI backend + vanilla JS frontend, hiện dùng detector **heuristic** thay cho model thật).

## 2. Việc đã làm trong phiên này (thứ tự thời gian)

### Bước 1 — Áp dụng cấu trúc "Claude Code project structure" (15-16/7)
Đọc bài viết Analytics Vidhya về cách tổ chức repo cho Claude Code, áp dụng bản rút gọn phù hợp quy mô nhỏ. Đã tạo:
- `CLAUDE.md` (root) — 3 phần The Why/The Map/The Rules.
- `.claude/rules/safety.md` — không thực thi file mã độc, chỉ phân tích tĩnh.
- `.claude/Docs/architecture.md` — luồng xử lý, bảng REAL vs SIMULATED.
- `.claude/Docs/api-reference.md` — 7 route FastAPI + schema JSON.
- `.claude/Docs/research-context.md` — tóm tắt bài báo + proposal + biên bản họp mentor (đọc trực tiếp từ file .docx bằng cách giải nén XML) + **các quyết định scope cập nhật 16-17/7 (xem mục 3-4 bên dưới)**.
- `malevo-prototype/backend/CLAUDE.md` — checklist thêm họ mã độc mới, nhắc an toàn, quy ước ngôn ngữ Việt trong code.
- Chủ động **không** tạo `.claude/skills/` (không đủ workflow lặp lại ở quy mô này).
- Phát hiện phụ chưa sửa: `README.md` gốc bị lưu sai encoding (UTF-16); `backend/__pycache__/*.pyc` đang bị commit vào git, chưa có `.gitignore`.

### Bước 2 — Khảo sát thị trường & đề xuất UI (16/7)
Nghiên cứu các nền tảng phân tích mã độc (VirusTotal Code Insight, ANY.RUN, Filescan.io, Intezer, Deep Instinct/DIANNA, thị trường VN: Viettel CS/BKAV/CMC/CyRadar) + học thuật (CADE, Transcend, NDSS 2025, MalTree). Kết luận: **chưa ai ghép đủ 3 mảnh** (zero-day chống drift bằng graph learning + cảnh báo sớm + giải thích gắn bằng chứng nội tại). Lưu tại `Report khảo sát nền tảng và giao diện 16_7_2026.md` (báo cáo này có đề xuất cây phả hệ — **đã bị bác bỏ ở bước 3**, xem ghi chú trong chính file đó).

### Bước 3 — Chốt phạm vi v1 + SDLC (16/7)
Người dùng quyết định: **không** phân tích động (chi phí phần cứng + bảo mật), **chỉ** PE/Windows (chưa làm OS khác), **bỏ** cây phả hệ (ít giá trị thực tiễn với doanh nghiệp/người không chuyên) — thay bằng **thư viện tri thức mã độc** dạng markdown (kiêm vai trò: nguồn RAG cho LLM giải thích, trang tra cứu công khai, nền cho cộng đồng đóng góp sau này). Không bó buộc vào bài báo — đề xuất thêm công cụ ngoài: **capa** (Mandiant, static capability detection + map MITRE ATT&CK sẵn), **YARA** (tầng triage nhanh), **ONNX/quantization** (suy luận CPU không cần GPU).

Nghiên cứu SDLC: khuyến nghị **Scrum-lite, sprint 1 tuần** khớp nhịp họp mentor tối thứ 2 hàng tuần (họp mentor = sprint review + planning luôn), **Secure SDLC rút gọn** theo NIST SSDF (PR review bắt buộc, bandit/pip-audit trong CI, hardening input upload — vì sản phẩm nhận file độc làm input), và **MLOps-lite** (vòng đời model train→eval→deploy→monitor drift→retrain là tính năng bán được, không phải hậu trường).

Lưu toàn bộ tại `Plan định hướng và SDLC 16_7_2026.md`, gồm roadmap 5 sprint (Sprint 0 "Dọn nền" → Sprint 4 "Cứng cáp & demo") và phân công khung theo 4 thành viên.

### Bước 4 — Bảng năng lực sản phẩm để chốt (17/7)
Trình bày 3 nhóm: (A) đang chạy thật hôm nay trong prototype, (B) sẽ làm được ở v1 sau khi cắm weights + 4 sprint, (C) không làm ở v1. Đặt ra 4 câu hỏi chặn Sprint 0.

### Bước 5 — Trả lời 4 câu hỏi, chốt kỹ thuật (17/7)
Người dùng xác nhận:
1. **Pipeline CEG/disassembly**: đã giải quyết sẵn trong model bàn giao, không cần tự quyết Ghidra/IDA.
2. **LLM giải thích**: đã tích hợp sẵn trong model, không cần tự chọn provider.
3. **Triển khai**: tự triển khai **local trước** (máy dev/máy lab), **deploy cloud sau** (chưa có tên miền).
4. **Drift/OOD score**: model xuất **số liên tục** (khoảng cách phân phối/OOD score), không chỉ nhãn rời rạc → làm gauge trực tiếp trên UI.
5. **Weights đã train sẵn** — không cần train lại; nếu cần thì chỉ ~2 giờ, không phải rào cản.

→ Hệ quả: Sprint 1 ("Model vào nhà") thu hẹp lại chỉ còn viết wrapper `GNNEngine` implement interface `AnalysisEngine` có sẵn trong plan, benchmark tốc độ CPU, và map OOD score → gauge UI. Đã cập nhật vào cả `Plan định hướng và SDLC 16_7_2026.md` (mục 1a) và `.claude/Docs/research-context.md` (mục "Model integration facts").

## 3. Trạng thái hiện tại — việc CHƯA làm (cần tiếp tục trên máy lab)

Theo roadmap Sprint 0 trong `Plan định hướng và SDLC 16_7_2026.md`:
- [ ] Đưa scope freeze vào slide họp mentor (dự kiến tối thứ 2 20/7/2026).
- [ ] **Spec bàn giao model chi tiết từ Bách**: dù đã biết pipeline/LLM nằm sẵn trong model, vẫn cần xác nhận: định dạng file weights, dependencies (torch/PyG version...), cách gọi (input là gì — đường dẫn file PE hay features có sẵn?), output schema thực tế của model (để map đúng vào `AnalysisEngine`/JSON contract hiện có), benchmark CPU sơ bộ.
- [ ] Vệ sinh repo: `.gitignore`, gỡ `__pycache__` khỏi git, sửa encoding `README.md` (UTF-16 → UTF-8).
- [ ] Quyết định stack frontend: giữ vanilla JS hay chuyển React (đã bỏ cây phả hệ nên không cần D3.js nữa, Chart.js đủ cho time-travel).
- [ ] Lập GitHub Project board + Issues.
- [ ] **Chưa viết code nào** cho việc tích hợp model thật (`GNNEngine`, interface `AnalysisEngine`) — đây là bước code đầu tiên cần làm khi có đủ spec từ Bách.

## 4. Việc CHƯA chốt (câu hỏi mở nếu quay lại)

- Chưa có spec kỹ thuật cụ thể của model package (định dạng gọi hàm, input/output thực tế) — cần Bách cung cấp trước khi viết `GNNEngine`.
- Chưa quyết định frontend framework cuối cùng (vanilla JS vs React).
- Chưa có ngày cụ thể cho Sprint 1 bắt đầu (phụ thuộc khi nào có spec model).

## 5. Ghi chú phong cách làm việc (để máy khác/phiên khác biết)

- Người dùng muốn: **suy luận/thao tác bằng tiếng Anh**, chỉ **phản hồi và viết báo cáo bằng tiếng Việt**.
- Các file báo cáo/plan ở root đặt tên tiếng Việt có ngày tháng (`Report ...`, `Plan ...`) — theo đúng pattern này khi tạo file mới.
- Code backend giữ nguyên quy ước tiếng Việt trong docstring/string đã có sẵn.
