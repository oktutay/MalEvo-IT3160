# Report — Phân tích dataset hiện có & cân bằng khi thêm ~1.000 benign — 18/7/2026

**Kết luận một dòng: dataset hiện có 3.968 mẫu bazaar (6 họ) + 3.117 mẫu drift (7 họ),
KHÔNG có mẫu benign nào. Thêm ~1.000 benign KHÔNG gây imbalance đáng lo ở góc nhìn nhị
phân (benign vs malware ≈ 1:1,2–1:4, xử lý được bằng class weights); rủi ro thật là
"benign đông → model thiên đoán benign → sót malware", cần theo dõi per-family recall, và
đa dạng nguồn benign quan trọng hơn số lượng.**

## 1. Dataset đang có (đếm thực tế 18/7)

| Tập | Encoded `.pt` dùng ngay | Số họ | Phân bố | Benign |
|---|---|---|---|---|
| **MalwareBazaar** (model JE02 đang chạy) | **3.968** | 6 | Heodo 214 · IcedID 578 · GuLoader 589 · Gozi 767 · Trickbot 881 · njRAT 942 | ❌ 0 |
| **MalwareDrift** | **3.117** | 7 | obfuscator 204 · bifrose 278 · vobfus 282 · zegost 294 · winwebsec 487 · ceeinject 548 · vbinject 1.032 | ❌ 0 |
| — trong đó theo State | | | **pre-drift 1.240** / post-drift 1.877 | |

Ghi chú: cả hai tập vốn **đã lệch nội bộ** (bazaar Heodo 214 vs njRAT 942 ≈ 4,4×; drift
obfuscator 204 vs vbinject 1.032 ≈ 5×). Model bài báo vẫn đạt F1 tốt trên phân bố lệch
này nhờ weighted loss — nghĩa là **thêm một lớp benign lệch nhẹ không phải vấn đề mới**.

## 2. Thêm ~1.000 benign — có imbalance không?

### 2.1. Góc nhìn nhị phân (mục tiêu Detect: benign vs malware) — GẦN CÂN BẰNG
- Nếu train trên **drift pre-drift**: 1.000 benign vs 1.240 malware = **1 : 1,24** — gần
  lý tưởng, gần như không cần chỉnh.
- Nếu train trên **bazaar**: 1.000 benign vs 3.968 malware = **1 : 4** — vẫn trong vùng an
  toàn với weighted cross-entropy (ngành thường chấp nhận tới 1:10 trước khi phải resample).

### 2.2. Góc nhìn đa lớp (benign là lớp thứ C+1) — benign thành lớp lớn nhất nhưng OK
- Với drift 7 họ: benign 1.000 sẽ **lớn nhất** — gấp 2,7× vbinject-pre (376), gấp ~16×
  vobfus-pre (64). Nghe "lệch" nhưng dataset drift đã lệch 64–376 giữa các họ sẵn rồi.
- Xử lý bằng **weighted cross-entropy** (trọng số ∝ 1/n_lớp, hoặc effective-number Cui
  2019) — KHÔNG cần thu thập đúng một con số "cân" nào.

### 2.3. Cần bao nhiêu để "cân"?
| Mục tiêu cân bằng | Số benign trong TRAIN | Ghi chú |
|---|---|---|
| Nhị phân 1:1 (pre-drift) | ~1.200 | Khớp tổng malware pre-drift |
| Cân theo median mỗi họ (đa lớp) | ~180–380 | Khớp cỡ họ trung bình — nhưng không cần thiết |
| **Khuyến nghị thực dụng** | **~600 train + ~400 hold-out** | Đủ tách benign, đủ hold-out đo FPR |

**Con số ~1.000 của bạn là hợp lý.** Không cần thêm để "chống imbalance" — weighted loss
lo phần đó. Nếu muốn cân tuyệt đối nhị phân thì nhắm ~1.200 train.

## 3. Rủi ro THẬT (không phải imbalance thô)

1. **Benign đông → model thiên đoán benign → tăng False Negative (sót malware).** FPR đẹp
   nhưng malware recall tụt. → Protocol eval PHẢI theo dõi **per-family recall của malware**,
   không chỉ FPR. (Đã ghi trong plan pitching §3.)
2. **Đa dạng > số lượng.** 1.000 file một nguồn (DikeDataset thiên file nhỏ/đơn giản) kém
   giá trị hơn 600 file trộn nguồn (Dike + System32 + PortableApps + **vài benign đóng gói**
   — chính là ca LDPlayer gây bug). FPR đo trên benign đơn điệu luôn lạc quan giả tạo.
3. **Hold-out riêng cho FPR.** Muốn tuyên bố "FPR ≤ 3%" cần hold-out benign ≥300 mới đủ độ
   phân giải (400 mẫu → 1 FP = 0,25%). Không đo FPR trên chính tập đã train.
4. **⚠ Bẫy encoder (phát hiện 17/7).** Benign phải encode bằng **đúng AED** của tập nó nhập
   vào (drift→`aed_drift`, bazaar→`aed_bazaar`); tốt nhất **train AED mới trên corpus trộn**.
   Trộn 2 encoder từng thổi phồng khoảng cách ~60× và tạo AUROC=1.0 ảo. Đừng để thử nghiệm
   mới dẫm lại vết này. (Xem `Report probe benign open-set 17_7_2026.md`.)

## 4. Lọc benign trước khi disassemble (bắt buộc)

- Dedupe theo SHA-256.
- Bỏ file > ~5MB (benign thương mại đồ sộ → CEG khổng lồ, Ghidra rất lâu; đã đo:
  ~12s/file CPU cho ~5k khối, file lớn sẽ hàng phút).
- Bỏ .NET/managed PE nếu pipeline hiện chỉ xử lý native tốt.
- **Bỏ CEG < ~50 khối** — probe 17/7 gặp file 8 khối (llio_ia64.dll) là outlier suy biến
  làm bẩn thống kê Mahalanobis; benign quá nhỏ cũng vô nghĩa với GNN.

## 5. Nguồn benign (từ plan pitching §2, ưu tiên cho thử nghiệm 19/7)

| Nguồn | Benign | Dạng | Dùng cho LLMal (cần raw)? |
|---|---|---|---|
| **DikeDataset** (đang chọn) | ~982 raw PE | raw, GitHub tải ngay | ✅ Nhanh nhất cho decision gate |
| System32 + PortableApps/Ninite | vài nghìn dễ | raw | ✅ Bổ sung đa dạng (đóng gói) |
| PMML | 86.812 raw | raw (~117GB) | ✅ Cho retrain nghiêm túc sau thi |
| EMBER/BODMAS/SOREL | 400k+ | **features only** | ❌ cho LLMal / ✅ cho tầng-1 LightGBM |

**Chốt 19/7**: DikeDataset (~982) + tự thu thập ~300–500 (System32/PortableApps, ưu tiên
file đóng gói) → ~1.300–1.500 benign raw → lọc còn ~1.000 → **~600 train + ~400 hold-out**.

## 6. Việc tiếp theo
- Chi tiết cách chạy thử nghiệm cho Bách: `docs/handoff/Context - Bach retrain benign
  (Detect track) 18_7_2026.md`.
- Decision gate (FPR ≤3% / family F1 tụt ≤2đ / drift không xấu đi) ở plan pitching §3.
