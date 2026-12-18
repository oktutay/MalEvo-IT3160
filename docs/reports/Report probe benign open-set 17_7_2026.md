# Report — Probe khả thi Option A (open-set benign trong không gian Z) — 17/7/2026 tối

**Kết luận một dòng: Option A (thêm cụm benign vào không gian Z, không train lại) KHÔNG
khả thi — benign không tách trong Z; đồng thời phát hiện claim "bazaar-vs-drift AUROC=1.0"
trước đó là artifact lệch encoder, số thật là 0.93. Khuyến nghị: Option B (train lại có
lớp benign) hoặc B-lite (head benign trên Z đông cứng) — cả hai đều cần corpus benign.**

## 1. Bối cảnh

- Bug thực tế: file `.exe` lành nhưng đóng gói/phức tạp (LDPlayer) bị gắn cờ "MALWARE —
  zero-day". Nguyên nhân gốc: model JE02 là bộ phân loại 6 họ malware, **không có lớp
  benign**; cổng độc/lành là heuristic thô.
- Plan Option A (17/7): thêm prototype benign vào OOD Mahalanobis Z-space, với **Phase 1
  là cổng quyết định** — probe xem benign có tách trong Z không, nếu không thì dừng và
  lấy đó làm bằng chứng cần Option B. Phiên này đã chạy Phase 1.

## 2. Cách đo

- `malevo-prototype/scripts/probe_benign_ood.py`: 18 PE Windows lành (Ghidra bundle,
  dedup SHA-256) chạy qua ĐÚNG pipeline production (Ghidra→CEG→aed_bazaar→model→Z 768);
  1000 mẫu bazaar + 1000 drift từ `.pt`; dùng nguyên artifact production
  (`ood_stats_bazaar.npz`: 6 centroid + pooled covariance).
- `malevo-prototype/scripts/explore_openset_scores.py`: kiểm chứng nghi vấn encoder +
  thử scorer thay thế (relative Mahalanobis, kNN); re-encode 300 CEG drift bằng
  `aed_bazaar` (CEG là JSON phi thực thi — an toàn, không đụng binary).
- Kết quả Z lưu ở `scripts/probe_benign_ood_result.npz` + `explore_openset_result.npz`
  (không commit) — tái dùng được, không phải chạy lại Ghidra.

## 3. Kết quả chính

### 3.1. Benign KHÔNG tách trong Z → Option A chết ở đúng cổng Phase 1

| Phép đo (AUROC) | Số | Ý nghĩa |
|---|---|---|
| Benign vs 6 họ biết (d_mal) | **0.876** | Có tín hiệu nhưng lẫn đuôi known-malware — không đủ cho verdict "Clean" |
| Cụm benign tách 6 họ biết (d_ben, LOO) | **0.214** | **Benign không cụm** — malware còn gần "centroid benign" hơn chính benign |
| Benign vs drift (họ mới, encode đúng) | **0.696** | Không phân biệt được "lạ vì benign" với "lạ vì zero-day" |
| Scorer thay thế: kNN k=1/5/10 | 0.79–0.89 | Không khá hơn Mahalanobis |
| Scorer thay thế: relative Mahalanobis | 0.04 | Sụp đổ hoàn toàn |

Đúng như cảnh báo trong plan (§3.6): Mahalanobis OOD giả định không gian đặc trưng được
train để tách các lớp liên quan — model ta train **malware-only** nên benign không có chỗ
đứng riêng. Đây là bằng chứng định lượng, không phải phỏng đoán.

### 3.2. Phát hiện phụ NGHIÊM TRỌNG: claim AUROC=1.0 là artifact lệch encoder

- `encoded/drift/*.pt` của gói bàn giao được encode bằng **`aed_drift.pt`**
  (`configs/LLMal/encode_drift.yaml`), còn production/bazaar dùng **`aed_bazaar.pt`**.
- Lệch encoder thổi phồng khoảng cách drift ~60× (median 3733 ảo → 61 thật).
- Re-encode 300 CEG drift bằng đúng `aed_bazaar`: **bazaar-vs-drift AUROC = 0.931**
  (không phải 1.000). LOFO AUROC ≈ 0.92 vẫn đúng (cùng encoder).
- **Operating point trung thực** tại ngưỡng novelty hiện hành 0.6: bắt **~35%** họ mới
  (FPR bazaar ≈ 0). Ngưỡng theo bazaar-q95: bắt 66%, nhưng 4/18 benign cũng dính.
- Đã đính chính tại: `ood.py`, `gnn.py` (docstring), `architecture.md`,
  `research-context.md`, `Report tich hop model that 17_7_2026.md`, và sửa
  `fit_ood_stats.py` để validation drift từ nay re-encode bằng `aed_bazaar`.

### 3.3. Số phụ đáng lưu ý

- Với calibration hiện tại, 17/18 benign đọc novelty 0.17–0.59 (< ngưỡng 0.6) — cờ
  zero-day oan cho benign chủ yếu đến từ nhánh `softmax < 0.55`, không phải nhánh novelty.
- Corpus benign chỉ 18 file dev-tools không đóng gói (một số gần trùng nhau) — mọi số
  benign ở đây là **tín hiệu định hướng**, không phải kết luận production.

## 4. Khuyến nghị (cần nhóm/Bách quyết)

1. **Option B** — train lại checkpoint có lớp benign (đúng đắn nhất, ~2h train theo team).
2. **Option B-lite** (bước giữa, không cần retrain GNN): train head nhẹ
   benign-vs-malware (logistic/MLP) trên **Z đông cứng** — discriminative thường tách tốt
   hơn generative score 0.876; thử được ngay khi có corpus benign, giữ nguyên checkpoint.
3. **Cả hai đều cần corpus benign thật** (System32, DikeDataset/BODMAS benign subset…,
   đặc biệt cần mẫu benign ĐÓNG GÓI) — việc thu thập nên bắt đầu ngay.
4. Trước mắt giữ nguyên kiến trúc 2 tầng (heuristic gate); khi demo tránh file thật ngoài
   danh sách chuẩn bị (giới hạn đã ghi ở memory/known-limitation).
5. Cân nhắc riêng (không thuộc Option A): ngưỡng novelty 0.6 chỉ bắt ~35% họ mới — nếu
   muốn nhạy hơn phải chấp nhận FP benign; đây là trade-off sản phẩm, nên chốt ở họp
   mentor 20/7 với số liệu ở §3.2.

## 5. Sản phẩm của phiên

- Mới: `scripts/probe_benign_ood.py`, `scripts/explore_openset_scores.py` (tái chạy được).
- Sửa: `scripts/fit_ood_stats.py` (validation drift đúng encoder), đính chính docs/code
  ở §3.2, merge 2 plan thành `docs/Plan MalEvo - tong hop 17_7_2026.md`.
- Không đổi hành vi engine/verdict nào — quyết định thay đổi ngưỡng/gate thuộc về nhóm.
