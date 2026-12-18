# Khảo sát nền tảng phân tích mã độc & đề xuất giao diện cho MalEvo

*Ngày 16/7/2026 — phục vụ bước tích hợp model/weights thật vào prototype và định hình web/app.*

---

## 1. Tổng quan thị trường: ai đang làm gì

Các nền tảng phân tích mã độc trên web hiện chia thành 5 nhóm chính:

### 1.1. Nhóm tổng hợp đa engine (multi-engine aggregator)
- **VirusTotal** (Google) — chuẩn mực de-facto: quét file/URL qua 70+ engine AV, API tích hợp, cộng đồng khổng lồ. Đáng chú ý nhất với chúng ta: **Code Insight** — dùng LLM (Sec-PaLM) sinh **tóm tắt ngôn ngữ tự nhiên** về hành vi của mã, thay vì chỉ trả về "độc/không độc". Kết quả công bố: phát hiện 41% script khai thác CVE mà AV truyền thống bỏ lọt. → Đây chính là hướng "giải thích bằng LLM" mà LLMal đề xuất, nhưng Code Insight **không gắn với bằng chứng nội tại của model phân loại** (chỉ đọc nội dung file) — điểm MalEvo làm chặt hơn (Integrated Gradients → LLM bị ràng buộc).

### 1.2. Nhóm sandbox động tương tác
- **ANY.RUN** — sandbox tương tác thời gian thực (analyst thao tác trực tiếp với VM), UI được đánh giá tốt nhất nhóm: process tree trực quan, ánh xạ **MITRE ATT&CK**, trích xuất IOC, bản đồ mạng/C2.
- **Joe Sandbox, Hybrid Analysis (CrowdStrike), VMRay, Triage (tria.ge)** — báo cáo hành vi chi tiết, chấm điểm nguy hiểm, hỗ trợ nhiều nền tảng (Windows/Linux/Android).
- Điểm chung UI của nhóm này (bar chuẩn của ngành): **verdict + threat score rõ ràng ngay đầu trang, process tree, tab ATT&CK, danh sách IOC xuất được (STIX/MISP), báo cáo PDF nhiều tầng (executive summary → chi tiết kỹ thuật)**.

### 1.3. Nhóm phân tích tĩnh chuyên sâu — *gần MalEvo nhất về UX*
- **Filescan.io (OPSWAT)** — "next-gen static analysis": phân tích tĩnh + emulation nhẹ, nhanh gấp ~10 lần sandbox truyền thống với 90% ít tài nguyên hơn, verdict + threat score, ATT&CK mapping, **ChatGPT executive summary**, ML similarity để gom cụm chiến dịch. → Đây là đối chuẩn (benchmark) trực tiếp cho trải nghiệm MalEvo vì cùng triết lý "tĩnh, nhanh, an toàn, quy mô lớn".

### 1.4. Nhóm phân loại họ / phả hệ mã — *gần MalEvo nhất về ý tưởng*
- **Intezer** — "Genetic Malware Analysis": băm nhỏ mã thành "gene", so với CSDL khổng lồ để phát hiện **tái sử dụng mã → phân loại họ + quy kết tác giả (attribution)**; đã tiến hóa thành "Autonomous SOC". → Cùng bài toán family classification với chúng ta nhưng bằng code-reuse thay vì graph learning; **không có cơ chế chống drift tường minh và không có cây tiến hóa theo thời gian**.
- **Deep Instinct** — deep learning phân tích tĩnh PE, chặn zero-day <20ms, tuyên bố >99% zero-day accuracy; 2024 ra **DIANNA** — trợ lý GenAI giải thích các mối đe dọa *chưa từng thấy*. → Đối thủ mạnh nhất về "static DL + zero-day + explain", nhưng là EPP thương mại đóng, không minh bạch cơ chế giải thích.

### 1.5. Thị trường Việt Nam
- **Viettel Cyber Security** — Viettel Threat Intelligence, trung tâm TI lớn nhất VN, top APAC; **BKAV** — AV nội địa phổ biến khối nhà nước/SME; **CMC Cyber Security** — SOC + phân tích mã độc; **CyRadar** — phát hiện mối đe dọa bằng AI/big data hướng mạng.
- **Khoảng trống rõ rệt**: chưa có sản phẩm VN nào công bố năng lực *phát hiện biến thể mới chống concept-drift* hoặc *giải thích minh bạch gắn bằng chứng model* — đúng vị trí MalEvo nhắm tới (khớp mục 2.6 "chủ quyền công nghệ" trong proposal).

---

## 2. Ai đang đi đúng hướng của chúng ta (drift-robust + graph + explainable)

### Sản phẩm thương mại (từng mảnh, chưa ai ghép đủ)
| Năng lực | Ai có | Ghi chú |
|---|---|---|
| Giải thích bằng LLM | VirusTotal Code Insight, Deep Instinct DIANNA, Filescan (ChatGPT summary) | Đều là "LLM đọc file/alert rồi tóm tắt" — **không** truy vết từ bằng chứng nội tại của classifier như LLMal |
| Phân loại họ + phả hệ | Intezer | Code-reuse, không phải GNN; không theo trục thời gian |
| Zero-day bằng static DL | Deep Instinct | Đóng, không giải thích được cơ chế |
| Cây tiến hóa + cảnh báo sớm | **Chưa ai có ở dạng sản phẩm** | Chỉ tồn tại trong nghiên cứu (MalTree, malware phylogeny) |

### Nghiên cứu học thuật sát nhất
- **CADE** (USENIX Security 2021) — phát hiện *và giải thích* mẫu drift bằng contrastive autoencoder; chuẩn tham chiếu cho bài toán "gắn cờ nghi biến thể mới" (OOD detection) — nên trích dẫn khi bảo vệ cơ chế cờ zero-day của MalEvo.
- **Transcend/Transcendent** (Cavallaro et al.) — phát hiện model "già đi" bằng conformal evaluation, model-agnostic; gợi ý tốt cho module cảnh báo "dòng mã độc đang biến đổi mạnh".
- **NDSS 2025** — công trình học **drift-invariant features trên CFG bằng GNN** (rất gần LLMal — cần đọc kỹ để đối chiếu và trích dẫn/so sánh trong bài báo).
- **MalTree** (arXiv 2026) — dựng cây phả hệ mã độc quy mô lớn bằng kỹ thuật phylogenetics (UPGMA/Neighbor-Joining); tham khảo trực tiếp cho tab "Cây tiến hóa" khi chuyển từ dữ liệu hardcode sang dữ liệu thật.
- Benchmark mới: **LAMDA, McNdroid** (drift theo trục thời gian) — nguồn dataset/so sánh bổ sung ngoài MalwareDrift, khớp góp ý mentor 14/7 về "thử nghiệm trên các dạng mã độc khác".

**Kết luận định vị**: chưa có sản phẩm nào trên thị trường ghép đủ 3 mảnh **(1) phát hiện zero-day chống drift bằng graph learning + (2) cây tiến hóa/cảnh báo sớm + (3) giải thích gắn bằng chứng nội tại của model**. Từng mảnh đều đã được thị trường xác nhận là có giá trị (VT, Intezer, Deep Instinct đều bán được) — MalEvo là điểm giao chưa ai chiếm.

---

## 3. Giao diện & tính năng web MalEvo: cần gì, nên có gì

### 3.1. Bắt buộc có (table stakes — người dùng SOC mặc định mong đợi)
1. **Verdict + điểm nguy hiểm nổi bật đầu trang** (màu xanh/vàng/đỏ, gauge/badge) — mọi nền tảng lớn đều làm vậy; prototype đã có, cần làm đậm hơn.
2. **Kéo-thả file + tra cứu theo hash** (SHA256) — hiện mới có upload; thêm hash lookup khi có CSDL mẫu.
3. **Danh sách bằng chứng (evidence) có cấu trúc** — đã có (API + ý nghĩa); giữ và nâng cấp.
4. **Xuất báo cáo**: PDF/JSON, 2 tầng — *executive summary* cho quản lý + *chi tiết kỹ thuật* cho analyst (mẫu: Filescan, Joe Sandbox).
5. **API công khai có tài liệu** — proposal đã cam kết (tính năng 4.4.4); trả JSON `{họ, độ tin cậy, giải thích}` như đã hứa.
6. **Lịch sử phân tích** (per user/tổ chức) khi có đăng nhập.

### 3.2. Nên có — tạo khác biệt (điểm mạnh riêng của MalEvo)
1. **Đồ thị CEG tương tác thay cho "process tree"** — sandbox động có process tree; chúng ta phân tích tĩnh nên **CEG graph view chính là "process tree" của MalEvo**: hiển thị đồ thị, **tô sáng các node/API mà Integrated Gradients chỉ ra là bằng chứng** → không đối thủ nào có màn hình này. Đây nên là "màn hình wow" khi demo/thuyết trình.
2. **Ánh xạ MITRE ATT&CK** — mentor đã đề xuất 14/7; mọi nền tảng lớn đều có tab ATT&CK; với ta chi phí thấp (map API nhạy cảm → technique ID, vd `SetWindowsHookExA` → T1056.001 Keylogging) mà tăng mạnh tính chuyên nghiệp + explainability.
3. **Tab "Du hành thời gian"** — giữ nguyên concept, nâng cấp bằng số thật khi tích hợp weights; không nền tảng thương mại nào dám trưng màn hình "model tôi xuống cấp thế nào theo thời gian" — sự minh bạch này là vũ khí thuyết trình.
4. **Cây tiến hóa + cảnh báo sớm** — độc quyền trên thị trường (mục 2); khi có data thật, tham khảo MalTree để dựng tự động.
5. **Đồng hồ "độ lệch phân phối" (drift/OOD score)** cho từng mẫu — trực quan hóa cờ zero-day thành con số/gauge (nền tảng học thuật: CADE/Transcend), thay vì chỉ boolean.
6. **Giải thích LLM có kiểm soát** — khung giải thích hiện tại (heuristic template) sẽ được thay bằng LLM bị ràng buộc theo đúng thiết kế LLMal; hiển thị kèm **nút "xem bằng chứng gốc"** để chứng minh giải thích không bịa — khác biệt trực diện với Code Insight/DIANNA.

### 3.3. UX cụ thể nên học từ đối thủ
- **ANY.RUN**: bố cục 1 trang kết quả = verdict trên cùng → tabs (tổng quan / hành vi / ATT&CK / IOC); tốc độ hiển thị kết quả từng phần (progressive) thay vì chờ full report.
- **Filescan.io**: hiển thị thời gian phân tích ("x giây") — với static analysis, **tốc độ là feature**, hãy đo và show nó.
- **Intezer**: thanh "gene composition" (file này giống X% họ A, Y% họ B) — ta đã có `family_ranking`, chỉ cần render thành stacked bar là được hiệu ứng tương tự.
- **VirusTotal**: khu vực cộng đồng/bình luận — chưa cần ở giai đoạn này, nhưng hash-lookup công khai là nền để sau này xây cộng đồng.
- Giao diện **dark theme mặc định** (chuẩn thẩm mỹ SOC), song ngữ Việt/Anh (proposal hứa "đa ngôn ngữ" ở mục mở rộng).

### 3.4. Cần tối ưu (kỹ thuật, theo thứ tự ưu tiên)
1. **Tích hợp weights thật** vào sau API hiện có: thay ruột `detector.analyze()` bằng pipeline model thật nhưng **giữ nguyên contract JSON** (`verdict/family/confidence/evidence/explanation`) để frontend không phải sửa; giữ heuristic làm fallback khi thiếu GPU. *(Lưu ý: theo `backend/CLAUDE.md`, đây là bước "nâng cấp có chủ đích", làm thành task riêng.)*
2. **Hiệu năng suy luận**: thời gian phân tích 1 file phải ở mức giây; xử lý song song nhiều file (mentor đã yêu cầu 14/7) — hàng đợi + worker.
3. **Pipeline dữ liệu** khi data được đưa vào: lưu đặc trưng/CEG đã trích để tái sử dụng (proposal 4.2.3), tránh phân tích lại.
4. **An toàn**: giữ nguyên tắc chỉ phân tích tĩnh (rules đã có); nếu sau này thêm dynamic analysis theo góp ý mentor thì tách hẳn sang sandbox cô lập.

---

## 4. Điểm mạnh cần nhấn khi thuyết trình/marketing

1. **Con số drift**: chỉ giảm 11,62 điểm F1 trên mã độc mới vs trung bình ngành 32,23 — *không đối thủ thương mại nào công bố số tương đương*; biến thành biểu đồ so sánh ngay trang chủ.
2. **Giải thích gắn bằng chứng** (evidence-bound) — hơn hẳn "LLM đọc file rồi đoán" của Code Insight/DIANNA về độ tin cậy kiểm chứng được.
3. **Cây tiến hóa + cảnh báo sớm** — chưa ai có; đúng tên đề tài SCIC ("Cảnh báo sớm tiến hóa mã độc").
4. **Tĩnh = an toàn + nhanh + rẻ** — không cần detonate, quét hàng loạt; đối chuẩn Filescan chứng minh thị trường chấp nhận hướng này.
5. **Made in Vietnam** — khoảng trống nội địa rõ ràng (mục 1.5), khớp thông điệp chủ quyền công nghệ trong proposal.

---

## 5. Kế hoạch tìm hiểu tiếp (research plan)

**Giai đoạn 1 — Teardown đối thủ (1-2 ngày):**
- Tự tay dùng bản free: VirusTotal, ANY.RUN community, Filescan.io, Intezer community, tria.ge; chụp màn hình từng bước UX (upload → chờ → kết quả → export), lập bảng so sánh tính năng chi tiết.
- Đọc kỹ paper NDSS 2025 (drift-invariant GNN trên CFG) + CADE + MalTree — đối chiếu với LLMal để chuẩn bị phần related-work/so sánh.

**Giai đoạn 2 — Thiết kế màn hình (song song):**
- Wireframe 4 màn: kết quả phân tích (verdict + evidence + ATT&CK + CEG graph), du hành thời gian, cây tiến hóa, trang report export.
- Quyết định giữ vanilla JS hay chuyển React (proposal ghi React + D3.js/vis.js — cần D3/vis.js cho CEG graph tương tác; Chart.js không đủ).

**Giai đoạn 3 — Tích hợp model thật:**
- Định nghĩa interface `analyze(features) -> result` chung cho heuristic và model thật; cắm weights vào sau API hiện có, đo thời gian suy luận; cập nhật số TIME_TRAVEL bằng kết quả tự đo.

**Giai đoạn 4 — Data vào hệ thống:**
- Thiết kế schema lưu mẫu + đặc trưng + kết quả; nền cho hash-lookup, lịch sử, và cây tiến hóa tự động.

---

## Nguồn tham khảo chính

- VirusTotal Code Insight: https://blog.virustotal.com/2023/04/introducing-virustotal-code-insight.html
- ANY.RUN features: https://any.run/features/
- Filescan.io: https://www.filescan.io/ (datasheet OPSWAT Filescan Sandbox)
- Intezer Genetic Malware Analysis: https://intezer.com/blog/malware-analysis/defining-genetic-malware-analysis/
- Deep Instinct DIANNA: https://www.businesswire.com/news/home/20240501506950/en/
- CADE (USENIX Security 2021): https://www.usenix.org/conference/usenixsecurity21/presentation/yang-limin
- NDSS 2025 — Revisiting Concept Drift in Windows Malware Detection: https://securityboulevard.com/2026/02/ndss-2025-revisiting-concept-drift-in-windows-malware-detection/
- MalTree — Tracing Malware Evolution from Embeddings at Scale: https://arxiv.org/abs/2606.06570
- Survey GNN malware detection: https://arxiv.org/pdf/2303.16004
- Top malware analysis platforms: https://socradar.io/blog/top-10-malware-analysis-platforms-and-tools/
- Cybersecurity companies in Vietnam: https://techtidesolutions.com/blog/cybersecurity-companies-in-vietnam/
- Viettel Threat Intelligence: https://www.cyberintel.io/
