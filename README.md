# MalEvo — Trợ lý phân tích mã độc cho SOC

> **Bản công khai cho học phần IT3160 (Nhập môn Trí tuệ nhân tạo), Nhóm 22.** Repo chỉ chứa mã nguồn, tài liệu và script. **Không** chứa mẫu mã độc, tệp thực thi, trọng số mô hình, dữ liệu huấn luyện hay khoá API. Cách đặt trọng số và chạy thử xem [`malevo-prototype/README.md`](malevo-prototype/README.md) và [`malevo-prototype/models/README.md`](malevo-prototype/models/README.md). Hệ thống chỉ phân tích tĩnh, không bao giờ thực thi tệp.

**SCIC 2026 · team SoICT_Life4Sec** — hiện thực hóa framework nghiên cứu **LLMal** của nhóm.

> **Định vị một câu**: MalEvo là **tầng phân tích tự động thứ 2 cho SOC** — nộp một file
> đáng ngờ, trong ~12 giây nhận lại *đây là họ mã độc nào, nó làm gì (MITRE ATT&CK), vì sao
> model kết luận vậy, và có phải biến thể mới chưa từng thấy không* — kèm báo cáo sẵn để
> analyst hành động ngay. Hoàn toàn phân tích tĩnh, không cần chạy file, không cần sandbox.

📄 **Tính năng & chi tiết kỹ thuật**: [`FEATURES.md`](FEATURES.md) ·
▶ **Cài & chạy**: [`malevo-prototype/README.md`](malevo-prototype/README.md) ·
🎬 **Demo**: [`demo/README.md`](demo/README.md)

---

## 1. Vấn đề của SOC hôm nay

Một trung tâm điều hành an ninh (SOC) mỗi ngày nhận **hàng nghìn cảnh báo**. Với mỗi file bị
EDR/AV gắn cờ, câu hỏi luôn lặp lại:

> *"Cái này có thật sự độc không? Thuộc họ nào? Nó làm gì? Có phải biến thể mới không? Tôi
> tin được kết luận này để cô lập máy / báo cáo sếp không?"*

- **Analyst kiệt sức**: mỗi alert cần ~10–15 phút phân tích thủ công (dịch ngược, tra threat
  intel, dựng sandbox) → tồn đọng, bỏ sót, "alert fatigue".
- **Công cụ hiện tại chỉ PHÁT HIỆN, không GIẢI THÍCH**: EDR/AV nói "độc/lành" nhưng không nói
  *tại sao* và *làm gì*. Analyst vẫn phải tự phân tích.
- **Sandbox thì chậm và né được**: 3–5 phút/mẫu, tốn hạ tầng VM, và mã độc hiện đại biết phát
  hiện sandbox để "ngủ đông".
- **Mã độc tiến hóa nhanh hơn chữ ký**: biến thể mới (zero-day) lọt qua công cụ dựa chữ ký.

**Khoảng trống**: SOC không thiếu công cụ *phát hiện* — họ thiếu **15 phút của analyst cho
mỗi alert**. Đó chính xác là chỗ MalEvo lấp.

---

## 2. MalEvo giúp SOC như thế nào

Nộp file (thủ công hoặc qua API/SIEM) → MalEvo trả về **một hồ sơ phân tích hoàn chỉnh** trong
vài giây:

| Analyst cần | MalEvo trả lời | Giá trị |
|---|---|---|
| "Thuộc họ nào?" | Phân loại **họ mã độc** + độ giống (model GNN thật) | Khoanh vùng hành vi, ưu tiên xử lý |
| "Nó làm gì?" | **MITRE ATT&CK** techniques theo tactic (via capa) | Ngôn ngữ chung với cả đội, ánh xạ playbook |
| "Vì sao tin được?" | **Bằng chứng** khối lệnh ảnh hưởng nhất (Integrated Gradients) + API nhạy cảm | Không phải hộp đen — analyst kiểm chứng được |
| "Có phải biến thể mới?" | **Tín hiệu zero-day** (khoảng cách trong không gian biểu diễn) | Bắt biến thể mà chữ ký bỏ sót |
| "Viết báo cáo giúp tôi" | **Báo cáo AI** bám bằng chứng, sẵn để dán vào ticket | Tiết kiệm thời gian soạn thảo |

**Kết quả kinh doanh**: biến ~15 phút phân tích thủ công thành **vài giây tự động**, giảm tồn
đọng, tăng năng suất analyst, rút ngắn thời gian phản ứng (MTTR).

### Luồng dùng thực tế trong SOC
```
Alert từ EDR/SIEM  →  file đáng ngờ  →  MalEvo (tier-2 tự động)
                                          ├─ họ + độ tin cậy
                                          ├─ ATT&CK: nó làm gì
                                          ├─ bằng chứng: vì sao
                                          ├─ cờ zero-day: có mới không
                                          └─ báo cáo analyst → ticket / SOAR
```

---

## 3. Vì sao MalEvo khác biệt (không phải "thêm một AV nữa")

MalEvo **không cạnh tranh với EDR/AV ở khâu phát hiện endpoint** — nó là **tầng phân tích**
đứng sau, làm cho mỗi alert trở nên *hành động được*.

| | Sandbox động | VirusTotal / Code Insight | **MalEvo** |
|---|---|---|---|
| Tốc độ | 3–5 phút | vài giây | **~12 giây, không cần GPU** |
| Bị né tránh | Có (anti-sandbox) | — | **Không (phân tích tĩnh)** |
| Giải thích | Log thô | LLM tự do (dễ phịa) | **Bám bằng chứng của chính model** |
| Biến thể mới | Tùy | Kém | **Tín hiệu zero-day chuyên biệt** |
| Hạ tầng | Nặng (VM) | Cloud bên thứ 3 | **Nhẹ, chạy được on-prem** |

**Ba khác biệt cốt lõi để "chốt deal":**

1. **Giải thích KIỂM CHỨNG ĐƯỢC, không phải model phịa.** Lời giải thích bám vào đúng những
   khối lệnh mà model dựa vào để quyết định (đã kiểm định bằng "deletion sweep" trong nghiên
   cứu). Đây là điều Code Insight/DIANNA — vốn để LLM tự bịa văn bản — **không** làm được.
   → Analyst *tin* và *dám hành động*.

2. **Bền vững trước tiến hóa mã độc (concept drift).** Khi mã độc biến đổi theo thời gian,
   độ chính xác của MalEvo **chỉ giảm 11.62 điểm F1**, so với **32.23 điểm** trung bình các
   phương pháp cùng loại. → Ít phải retrain, bắt được biến thể mới lâu hơn.

3. **An toàn & rẻ để vận hành.** 100% phân tích tĩnh (không chạy file) → không rủi ro lây
   nhiễm, không cần hạ tầng sandbox, quét được hàng loạt, triển khai on-prem cho tổ chức nhạy
   cảm (tài chính, chính phủ, quốc phòng).

---

## 4. Thị trường & khách hàng

**Ai cần**: đội **SOC/MSSP**, **Incident Response**, **Threat Intelligence**, và bất kỳ tổ
chức nào vận hành dịch vụ quét file nội bộ (kiểu VirusTotal riêng).

**Vì sao là bây giờ (why now)**:
- Khối lượng & tốc độ biến thể mã độc bùng nổ → công cụ dựa chữ ký hụt hơi.
- Thiếu hụt nhân sự an ninh trầm trọng → nhu cầu **tự động hóa phân tích** cấp thiết.
- Làn sóng đòi hỏi **AI giải thích được (XAI)**: tổ chức không chấp nhận quyết định an ninh
  từ hộp đen.

**Mô hình kinh doanh khả dĩ** (định hướng, chưa cam kết):
- **SaaS**: API + dashboard, tính theo số lượt quét hoặc theo ghế analyst.
- **On-prem / air-gapped**: bản triển khai tại chỗ cho tổ chức nhạy cảm (giữ mẫu trong nhà).
- **Tích hợp SIEM/SOAR**: enrichment tự động cho alert (Splunk, Sentinel, TheHive…).
- **Thư viện tri thức + threat intel** làm giá trị gia tăng.

---

## 5. Nền tảng công nghệ (đủ tin cậy để thương mại hóa)

- **Model AI của chính nhóm** (framework nghiên cứu LLMal), không phải wrapper API bên ngoài
  — phân loại 6 họ mã độc với F1 **97.71%** (10-fold), và đã chứng minh pipeline chạy **đúng
  bản gốc** (bit-identical với công cụ chuẩn).
- **Phân tích đồ thị thực thi (CEG) + GNN** → hiểu *hành vi* chứ không chỉ bề mặt byte, nên
  bền trước obfuscation nhẹ và biến thể.
- **Kiến trúc phân tầng** (triage nhanh → model sâu → giải thích) đúng cách một SOC vận hành.
- **Phát hiện lành/độc (track Detect) ĐÃ hiện thực** — kiến trúc 2 tầng (detector benign-vs-
  malware chạy trước bộ phân loại họ), FN 1.54% / FPR 3.07% trên benign giữ lại. Lộ trình còn
  lại: mở rộng corpus benign, YARA triage, xuất báo cáo PDF, RAG bám mô tả MITRE, tích hợp SIEM.

> Chi tiết kỹ thuật & tính năng: xem [`FEATURES.md`](FEATURES.md) và
> [`.claude/Docs/architecture.md`](.claude/Docs/architecture.md).

---

## 6. Thông điệp đóng (elevator pitch)

> "SOC không thiếu công cụ phát hiện — họ thiếu 15 phút của analyst cho mỗi cảnh báo.
> **MalEvo trả lời trong ~12 giây: đây là họ gì, nó làm gì (MITRE ATT&CK), vì sao, và có
> phải biến thể mới không** — mọi câu trong giải thích đều truy vết được về bằng chứng của
> chính model. An toàn tuyệt đối vì không bao giờ chạy file. Đó là một analyst tier-2 không
> bao giờ ngủ."

**Ba con số đinh khi thuyết trình**: `~12 giây/file (không cần GPU/sandbox)` · `giảm F1 do
drift chỉ 11.62 vs 32.23 trung bình ngành` · `giải thích bám bằng chứng, kiểm định bằng
deletion sweep`.

---

## 7. Lưu ý trung thực (để trả lời giám khảo, không bị vặn)
Prototype làm rất tốt **phân loại + phân tích + giải thích** mã độc, và nay **đã có phát hiện
lành/độc** (track Detect — kiến trúc 2 tầng: detector benign-vs-malware chạy trước bộ phân loại
họ; **FN 1.54% / FPR 3.07%** trên benign giữ lại). ⚠ Trung thực: cổng benign mạnh với benign
giống tập train nhưng benign LẠ/khác phân phối (vd mẫu Ghidra WinHelloCPP) có thể bị gán nhầm —
đang mở rộng corpus benign (System32/PortableApps/đóng gói) để cứng hoá; FPR benign đóng gói
chưa đo. MalEvo vẫn định vị là **tầng phân tích cho SOC**, *không* hứa thay thế antivirus endpoint.
File đóng gói nặng (packed) là giới hạn chung của phân tích tĩnh → unpacking ở roadmap. Định vị
trung thực kèm số đo cụ thể chính là điểm mạnh khi đối thoại với giám khảo kỹ thuật.
