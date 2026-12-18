# Detect (anti-virus) hay Classification (SOC)? — Phân tích & kế hoạch đến pitching 25/7

*Ngày 18/7/2026. Bối cảnh: SCIC 2026, pitching ngày 25/7, cần MVP demo trong 1-2 ngày. Quyết định treo: nếu thử nghiệm có benign cho kết quả tốt → hướng detect; nếu không → tập trung cls cho SOC (nhấn XAI + thời gian suy luận).*

---

## 0. Kết luận nhanh (TL;DR)

1. **Không nên định vị là anti-virus endpoint** — bất khả thi về kỹ thuật (thời gian suy luận), về dữ liệu (FPR), và về thời gian (7 ngày). Đây là cửa thua nếu ban giám khảo có người làm bảo mật.
2. **Định vị khuyến nghị: "tầng phân tích tự động thứ 2 cho SOC"** — dịch vụ quét file (giống VirusTotal/Filescan, không phải AV cài máy): *phát hiện → phân loại họ → cờ zero-day/drift → giải thích có bằng chứng*. Định vị này **vẫn có chữ "detect"** trong pitch nhưng không hứa điều mình không làm được.
3. **Kiến trúc 2 tầng giải quyết cả hai nhánh**: tầng 1 detect nhẹ (benign/malware) + tầng 2 LLMal phân loại họ + XAI. Thử nghiệm benign của Bách ngày mai quyết định tầng 1 là **chính LLMal thêm lớp benign** hay **một bộ lọc rẻ tiền đứng trước** (EMBER LightGBM pretrained / heuristic hiện có). Dù kết quả thử nghiệm ra sao, **sản phẩm cuối vẫn demo được cả detect lẫn cls** — chỉ khác "ruột" tầng 1.
4. **Dữ liệu bài báo hiện KHÔNG có benign** (MalwareBazaar 6 họ, MalwareDrift 7 họ — toàn malware). Model hiện tại đưa file lành vào sẽ *bắt buộc* gán một họ mã độc nào đó. Đây là lý do thử nghiệm ngày mai là bắt buộc trước khi dám nói chữ "detect" trên sân khấu.

---

## 1. Phân tích hai hướng

### 1.1. Hướng Detect (anti-virus)

**Vì sao hấp dẫn:** thị trường lớn, ai cũng hiểu ngay "phần mềm diệt virus"; câu chuyện dễ kể với giám khảo không chuyên.

**Vì sao rủi ro cao (theo thứ tự chí mạng):**

| Rào cản | Chi tiết | Có gỡ được trong 7 ngày? |
|---|---|---|
| **Thời gian suy luận** | Pipeline LLMal cần **Ghidra disassembly** trước khi dựng CEG — mỗi file mất từ vài giây đến hàng phút. AV endpoint thật (Deep Instinct quảng cáo <20ms) chặn file *trước khi mở*. Kiến trúc này về bản chất không phải real-time. | Không |
| **Yêu cầu FPR khắc nghiệt** | AV mà báo nhầm 1 file hệ thống Windows là mã độc = mất sạch niềm tin (chuẩn ngành đo ở FPR ~0.1% trên hàng trăm nghìn benign đa dạng). Ta chưa từng đánh giá trên benign. | Không |
| **Dữ liệu benign đa dạng** | Benign "trong lab" (vài nghìn file) khác xa benign thực tế (driver, installer, game chống-cheat, phần mềm ký số...). FPR đo trong lab luôn lạc quan hơn thực tế nhiều lần. | Một phần |
| **Đối thủ** | Defender miễn phí, Deep Instinct/CrowdStrike thương mại. Câu hỏi "hơn gì Windows Defender?" gần như chắc chắn xuất hiện. | Không |

**Kết luận nhánh detect:** chữ "detect" chỉ nên tồn tại ở dạng **dịch vụ quét/triage** (upload file hoặc quét hàng loạt trong SOC), không phải AV cài endpoint. Ở dạng này thì khả thi.

### 1.2. Hướng Classification cho SOC (như bài báo)

**Vì sao khớp:**
- Toàn bộ vũ khí của bài báo phát huy đúng chỗ: SOC không thiếu công cụ *phát hiện* (họ đã có EDR/AV), họ thiếu công cụ **phân tích nhanh alert**: "mẫu này thuộc họ nào, làm gì, vì sao model nghĩ vậy, có phải biến thể mới không". Đó chính xác là cls + XAI + drift/OOD.
- Khớp báo cáo khảo sát 16/7: khoảng trống thị trường là **(drift-robust graph learning) + (cảnh báo biến thể mới) + (giải thích gắn bằng chứng nội tại)** — không đối thủ nào ghép đủ, và cả 3 đều là tính năng cls, không phải detect.
- Con số kể chuyện được ngay: giảm 11.62 điểm F1 sau drift vs 32.23 trung bình ngành; deletion sweep chứng minh giải thích không bịa (khác hẳn Code Insight/DIANNA).
- Với giám khảo kỹ thuật, "trợ lý phân tích cho SOC" nghe *chín chắn* hơn "chúng em làm anti-virus".

**Điểm yếu cần vá:** SOC nhận file thì câu đầu tiên vẫn là "file này có độc không?" — nghĩa là **vẫn cần một tầng detect tối thiểu**, không trốn được. → dẫn tới kiến trúc 2 tầng bên dưới.

### 1.3. Kiến trúc khuyến nghị: 2 tầng (dung hòa cả hai)

```
File PE → [Tầng 1: DETECT nhẹ] → benign? → trả "lành tính" + lý do
                 │ malware/nghi ngờ
                 ▼
          [Tầng 2: LLMal] → họ mã độc + confidence + OOD/drift score
                 ▼
          [XAI] IG top-nodes + API evidence → LLM report (evidence-bound)
```

- **Tầng 1** có 3 ứng viên, chọn theo kết quả thử nghiệm ngày mai:
  - (a) **LLMal + lớp benign** (nếu thử nghiệm tốt) — đẹp nhất về câu chuyện "một model làm tất cả";
  - (b) **EMBER LightGBM pretrained** — repo EMBER phát hành sẵn model + bộ trích đặc trưng, <a href="https://arxiv.org/pdf/2506.05074">baseline EMBER2024 đạt ROC AUC ≈0.996</a>, suy luận mili-giây trên CPU, cắm được trong ~1 ngày, **không cần train**;
  - (c) **Heuristic hiện có trong prototype** — fallback zero-effort, đã chạy.
- Điểm cộng thuyết trình: tầng 1 nhanh (ms) lọc đại trà, tầng 2 sâu (giây) phân tích — đúng mô hình funnel mà mọi SOC vận hành, và cũng đúng cách Filescan/VT hoạt động.

---

## 2. Dữ liệu benign: có gì, dùng được gì

**Ràng buộc quyết định:** LLMal cần **file nhị phân gốc** (raw PE) để Ghidra dựng CEG. Dataset chỉ phát hành *feature vector* thì KHÔNG dùng được cho thử nghiệm benign của LLMal (nhưng vẫn dùng được cho tầng 1 dạng LightGBM).

| Dataset | Benign | Dạng phát hành | Dùng cho LLMal (cần raw)? | Ghi chú |
|---|---|---|---|---|
| **MalwareBazaar / MalwareDrift** (đang dùng) | ❌ Không có | raw malware | — | Lý do phải làm thử nghiệm |
| **DikeDataset** | ~982 benign PE | **raw files** (GitHub, tải ngay) | ✅ **Nhanh nhất cho ngày mai** | Nhỏ, đủ cho thử nghiệm quyết định |
| **PMML (Practical Security Analytics)** | 86,812 benign | **raw PE** (114,737 malware raw kèm theo, ~117GB) | ✅ Tốt nhất nếu kịp tải | Benign raw quy mô lớn hiếm hoi |
| **Assemblage** (NeurIPS 2024) | 890k Windows PE | **raw**, build từ source GitHub | ✅ (lưu ý domain gap) | Sạch bản quyền; nhưng binary build-from-source khác phân phối phần mềm thương mại thật |
| **Tự thu thập**: `C:\Windows\System32`, Chocolatey/Ninite/PortableApps | vài nghìn dễ dàng | raw | ✅ Bổ sung đa dạng | Chuẩn thực hành của ngành (BODMAS/SOREL không phát hành benign raw cũng vì bản quyền — tự thu thập nội bộ thì không sao) |
| **EMBER 2018** | 400k benign | **features only** + bộ trích đặc trưng + model pretrained | ❌ cho LLMal / ✅ cho tầng 1 | Đường tắt cho tầng detect |
| **EMBER2024** | trong 3.2M files | features v3 (2,568 chiều) + 14 baseline LightGBM | ❌ / ✅ | Mới nhất, có cả family labels + challenge set né AV |
| **BODMAS** | 77,142 benign | features only (malware raw phải xin) | ❌ / ✅ | Cùng format feature với EMBER/SOREL |
| **SOREL-20M** | benign | features only | ❌ / ✅ | Quy mô lớn nhưng nặng |

**Chốt cho ngày mai:** DikeDataset (~1k benign raw) + tự thu thập từ Windows sạch/PortableApps thêm ~500-1.000 file → đủ ~1.5-2k benign cho thử nghiệm quyết định. PMML/Assemblage để dành cho retrain nghiêm túc sau cuộc thi.

---

## 3. Thiết kế thử nghiệm benign cho Bách (19/7) — decision gate

**Mục tiêu:** trả lời một câu duy nhất — *thêm lớp benign vào LLMal có phá vỡ chất lượng không?*

**Protocol:**
1. Gom ~1.5-2k benign raw PE (nguồn mục 2). Lọc trước khi disassemble:
   - bỏ file quá lớn (>~5MB — benign thương mại thường đồ sộ, CEG sẽ khổng lồ, Ghidra chạy rất lâu);
   - bỏ .NET/managed PE nếu pipeline hiện chỉ xử lý native tốt;
   - dedupe theo SHA256.
2. Thêm lớp thứ C+1 = "benign" vào tập MalwareDrift pre-drift (giữ nguyên cấu hình bài báo), retrain (~2h theo ước lượng đã có).
3. Đánh giá 4 chỉ số, đúng thứ tự ưu tiên:
   - **FPR** = tỉ lệ benign bị gán thành họ mã độc (giữ lại hold-out benign chưa train) — *chỉ số sống còn*;
   - **Benign recall** — benign được nhận đúng là benign;
   - **F1 các họ mã độc** — so với 81.05% pre-drift hiện tại, xem thêm benign có kéo tụt không;
   - **Post-drift F1** — con số 69.43%/drop 11.62 là vũ khí pitch, không được hy sinh.

**Ngưỡng quyết định (đề xuất, chốt lại với Bách trước khi chạy):**

| Kết quả | Quyết định |
|---|---|
| FPR ≤ ~3% **và** family F1 tụt ≤ ~2 điểm **và** drift drop không xấu đi đáng kể | ✅ **Nhánh detect**: tầng 1 = chính LLMal (một model, câu chuyện đẹp nhất) |
| FPR 3-10% hoặc family F1 tụt 2-5 điểm | ⚠️ **Lai**: tầng 1 = EMBER LightGBM pretrained, LLMal giữ nguyên cls thuần |
| FPR >10% hoặc family F1 sụp | ❌ **Nhánh cls thuần**: tầng 1 = heuristic hiện có (chỉ để lọc thô trong demo), pitch tập trung XAI + drift + infer time; detect ghi vào roadmap |

**Lưu ý trung thực khi pitch:** FPR đo trên ~2k benign lab ≠ FPR thực tế. Nếu đi nhánh detect, nói rõ "kết quả sơ bộ trên N mẫu benign, đang mở rộng với PMML 86k mẫu" — trung thực kiểu này ăn điểm với giám khảo kỹ thuật, và tránh bị vặn.

**Việc chạy song song không phụ thuộc kết quả (đỡ lãng phí ngày 19):**
- Benchmark **thời gian suy luận end-to-end trên CPU** cho 1 file (Ghidra → CEG → model → IG → report): con số này cần cho pitch ở *cả hai* nhánh ("phân tích tĩnh trong X giây, không cần sandbox 5 phút").
- Cắm thử EMBER pretrained LightGBM chạy trên vài file — dù không dùng làm tầng 1 thì cũng là số liệu so sánh.

---

## 4. Kế hoạch chi tiết 18/7 → 25/7

### Hôm nay 18/7 (T7) — chuẩn bị, không chờ
- **Bách**: tải DikeDataset + gom benign từ Windows sạch/PortableApps; viết script lọc (size, .NET, dedupe); chạy Ghidra disassemble benign **ngay từ tối nay** (bước chậm nhất, để sáng mai chỉ còn train). Chốt ngưỡng decision gate ở mục 3.
- **Tú**: chốt định vị "tầng phân tích thứ 2 cho SOC" làm khung pitch (không phụ thuộc kết quả thử nghiệm — chỉ khác phần tầng 1); bắt đầu skeleton slide.
- **An**: hoàn thiện spec bàn giao model từ Bách (blocker Sprint 0 còn treo: format weights, deps torch/PyG, input/output thực tế) → bắt đầu viết `GNNEngine` implement interface `AnalysisEngine`, **giữ nguyên JSON contract** để Nam không phải sửa frontend.
- **Nam**: UI theo checklist mục 3.1-3.2 của report khảo sát 16/7, ưu tiên: verdict + gauge OOD score (model đã xuất số liên tục), khối evidence, nút "xem bằng chứng gốc".

### 19/7 (CN) — chạy thử nghiệm + decision gate
- Sáng: Bách train (~2h) + eval theo protocol mục 3. An hoàn thiện `GNNEngine`, benchmark CPU infer time.
- **Tối 19/7: họp chốt nhánh** theo bảng ngưỡng. Ghi quyết định vào `.claude/Docs/research-context.md`.

### 20/7 (T2) — họp mentor + tích hợp
- Trình mentor: kết quả thử nghiệm + quyết định nhánh + kế hoạch 5 ngày còn lại (họp mentor = sprint review/planning như plan SDLC).
- Tích hợp weights thật vào API (nhánh nào cũng cần); demo profiles giữ làm fallback khi demo offline/mất GPU.

### 21-22/7 (T3-T4) — MVP đóng băng tính năng
- Nhánh detect: nối tầng 1 vào luồng (benign → trả kết quả sớm kèm lý do).
- Nhánh cls: làm đậm XAI — hiển thị IG top-regions, map API → MITRE ATT&CK (rẻ, tăng độ "pro", mentor đã gợi ý 14/7), hiển thị **thời gian phân tích** ngay trên UI (học Filescan: tốc độ là feature).
- Cả hai nhánh: export report PDF/JSON 2 tầng (executive + kỹ thuật); **feature freeze tối 22/7**.

### 23-24/7 (T5-T6) — pitch
- Slide: mở bằng biểu đồ 11.62 vs 32.23; demo script 3 phút: upload file → verdict + gauge OOD → evidence tô sáng → LLM report → (nhánh detect: thêm 1 file benign để show FPR) ; slide "vì sao khác VT Code Insight/Deep Instinct" lấy từ report khảo sát.
- **Quay video demo dự phòng** (mạng/máy hỏng ngày thi); chạy dry-run 2 lần, chuẩn bị trả lời 3 câu hỏi khó: "hơn gì Defender?", "packing/obfuscation thì sao?" (limitation trong paper — trả lời thẳng + roadmap unpacking), "FPR thực tế?".

### 25/7 — pitching.

### Rủi ro chính & phương án
| Rủi ro | Phương án |
|---|---|
| Ghidra quá chậm trên máy demo | Precompute sẵn kết quả cho file demo; UI hiển thị progressive |
| Thử nghiệm benign kẹt (data/disassembly lỗi) | Mặc định rơi về nhánh lai (EMBER LightGBM tầng 1) — đã chuẩn bị từ 18/7 |
| Weights/spec từ Bách trễ | Demo profiles heuristic hiện có vẫn demo được end-to-end (đã chạy hôm nay) |

---

## 5. Khung thông điệp pitch theo từng nhánh

**Nhánh detect (thử nghiệm tốt):** "MalEvo phát hiện *và* phân loại *và* giải thích — một model duy nhất, kể cả biến thể chưa từng thấy" + số FPR sơ bộ, nói rõ quy mô benign đang mở rộng.

**Nhánh cls (mặc định an toàn):** "SOC không thiếu công cụ phát hiện — họ thiếu 15 phút của analyst cho mỗi alert. MalEvo trả lời trong X giây: *họ nào, làm gì, vì sao, có phải biến thể mới không* — và mọi câu trong giải thích đều truy vết được về bằng chứng của chính model (deletion sweep chứng minh), điều mà Code Insight hay DIANNA không làm được." Detect đặt ở slide roadmap với tầng EMBER triage.

Cả hai nhánh đều giữ 3 con số đinh: **11.62 vs 32.23 (drift)** · **X giây/file trên CPU (đo ngày 19)** · **faithfulness qua deletion sweep**.
