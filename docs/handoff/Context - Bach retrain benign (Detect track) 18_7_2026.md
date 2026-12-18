# Context cho Bách — Thử nghiệm retrain có lớp BENIGN (nhánh Detect) — 18/7/2026

> **Đọc cái này là đủ để bắt tay.** Mục tiêu: trả lời decision gate 19/7 — *thêm lớp benign
> vào LLMal có làm được bộ Detect (độc/lành) mà KHÔNG phá chất lượng phân loại họ không?*
> Nền tảng đã đo (đọc kèm nếu cần): `docs/reports/Report probe benign open-set 17_7_2026.md`
> (vì sao không có đường tắt — phải retrain), `docs/reports/Report phan tich dataset va
> can bang benign 18_7_2026.md` (số dataset, cân bằng), plan pitching root §3 (decision gate).

---

## 0. TL;DR các bước
1. Gom + lọc ~1.000–1.500 benign raw PE (DikeDataset + tự thu thập).
2. Ghidra disasm → CEG cho benign (**bước chậm nhất — chạy tối nay**).
3. Thêm benign làm **lớp mới** vào CSV nhãn + encode (⚠ đúng AED) + train (~2h).
4. Eval theo 4 chỉ số (FPR trước hết), so ngưỡng decision gate.
5. Nếu pass → checkpoint mới cắm vào MalEvo qua 1 biến môi trường (mục 7).

## 1. ⚠ Nguyên tắc an toàn & vị trí file (đọc trước khi tạo gì)
- **KHÔNG động vào `LLMal/`** (gói gốc, chứa mẫu độc sống, gitignored) và **KHÔNG động
  `malevo-prototype/`** cho thử nghiệm. Làm mọi thứ trong thư mục MỚI, tách biệt:
  **`<thư-mục-gốc-repo>/LLMal_experiments/`** (mình đã thêm vào `.gitignore`
  — chứa data/checkpoint dẫn xuất từ mẫu độc, KHÔNG commit).
- Benign xử lý **tĩnh** như mọi file: Ghidra/LIEF parse bytes, KHÔNG chạy, KHÔNG copy mẫu
  malware ra ngoài cây corpus. (Quy tắc: quy tắc an toàn của dự án (chỉ phân tích tĩnh).)
- Đọc code gói LLMal read-only; import/gọi script của gói, đừng sửa file trong `LLMal/`.

## 2. Gom + lọc benign
DikeDataset (~982 benign raw PE, có sẵn trên GitHub — tải về `LLMal_experiments/raw_benign/`).
Bổ sung đa dạng: copy từ `C:\Windows\System32` (máy Windows sạch), PortableApps/Ninite —
**ưu tiên vài file ĐÓNG GÓI** (installer, game có DRM) vì đó chính là ca false-positive
(LDPlayer). Script lọc trước khi disasm (bắt buộc — xem report dataset §4):
- dedupe SHA-256; bỏ file > ~5MB; bỏ .NET/managed PE; **bỏ CEG < ~50 khối** (sau khi dựng).

## 3. Disasm → CEG (chạy TỐI NAY — chậm nhất)
Dùng đúng script/tham số của gói (khớp data train — đừng đổi mặc định):
```bash
# trong LLMal/ (đọc script), trỏ output sang LLMal_experiments/
python src/LLMal/Static_Analysis/auto_disasm.py \
    --ghidra ghidra_12.0.4_PUBLIC \
    --input-dir  /.../LLMal_experiments/raw_benign \
    --output-dir /.../LLMal_experiments/disasm/benign
python src/LLMal/Static_Analysis/auto_ceg.py \
    --disasm-dir /.../LLMal_experiments/disasm/benign \
    --output-dir /.../LLMal_experiments/ceg/benign
```
Tham số mặc định của `auto_disasm.py` (`filter_libraries=False`, `max_insns_per_block=512`)
PHẢI giữ nguyên — đây là tham số data train. Đo trên máy: ~12s/file CPU (nghẽn ở Ghidra),
nên ~1.000 file ≈ vài giờ → chạy nền qua đêm.

## 4. Thêm lớp benign + encode + train
LLMal đọc nhãn từ **CSV** (`Malware SHA-256`, `Label`, drift thêm `State`) và match theo
SHA-256 với file `.pt` trong `encoded_dir` (xem `src/LLMal/Training/dataset.py`).

**Cách thêm lớp benign vào tập drift pre-drift (khuyến nghị — giữ được câu chuyện chống drift):**
1. Tạo CSV thử nghiệm = MalwareDrift CSV + các dòng benign, gán `Label` = **8** (lớp mới,
   drift đang 1..7), `State` = `pre-drift` cho phần train / để riêng phần hold-out.
   ⚠ `dataset.py` tự zero-index theo `min(Label)` → giữ nhãn liên tục.
2. **Encode** benign CEG cùng `encoded_dir` với drift. ⚠ **BẪY ENCODER (17/7)**: file
   `encoded/drift/*.pt` của gói encode bằng `aed_drift.pt`. Để nhất quán, benign phải encode
   bằng **cùng** `aed_drift.pt`. **An toàn nhất**: train một `aed` MỚI trên corpus trộn
   (drift + benign) rồi encode lại TẤT CẢ bằng AED mới — tránh mọi lệch encoder (probe 17/7
   cho thấy trộn AED thổi phồng khoảng cách ~60×). Chọn 1 trong 2, ghi rõ đã chọn cái nào.
   - AED train chỉ khi thiếu checkpoint (xem `configs/LLMal/encode_drift.yaml` mục `aed`).
3. Sửa config train: `classes_num: 8`, thêm `benign` vào `labels`, trỏ `csv`/`encoded_dir`
   sang bản thử nghiệm. Copy `configs/LLMal/llmal_drift.yaml` → `llmal_drift_benign.yaml`.
4. Train (giữ hyperparams bài báo để so sánh công bằng):
```bash
python src/LLMal/Training/train_llmal.py --config configs/LLMal/llmal_drift_benign.yaml
```
   (hoặc dùng `scripts/LLMal/llmal_drift.sh` sau khi trỏ CEG_DIR/ENCODE_CONFIG sang bản benign).

## 5. Eval — 4 chỉ số, ĐÚNG THỨ TỰ ưu tiên (decision gate)
Đo trên **hold-out benign chưa train** + tập test malware:
1. **FPR** = % benign bị gán thành một họ malware — *chỉ số sống còn* (cần hold-out ≥300).
2. **Benign recall** = % benign nhận đúng là benign.
3. **F1 các họ malware** — so 81.05% (hoặc 79.50% JE02) pre-drift: thêm benign có kéo tụt?
4. **Post-drift F1** — con số drift-drop (11.62 điểm) là vũ khí pitch, KHÔNG được hy sinh.
5. Kèm: **per-family malware recall** (benign đông dễ làm sót malware — xem report dataset §3).

Công cụ có sẵn: `src/LLMal/Training/eval_per_family_drift.py`, `full_metrics_eval.py`.

**Ngưỡng (chốt lại trước khi chạy — từ plan pitching §3):**
| Kết quả | Quyết định |
|---|---|
| FPR ≤ ~3% **và** family F1 tụt ≤ ~2đ **và** drift không xấu đi | ✅ Detect = chính LLMal (1 model) |
| FPR 3–10% hoặc family F1 tụt 2–5đ | ⚠️ Lai: tầng-1 = EMBER LightGBM, LLMal giữ cls thuần |
| FPR >10% hoặc family F1 sụp | ❌ Cls thuần: pitch XAI + drift + infer-time; Detect vào roadmap |

## 6. Cân bằng dữ liệu (tránh làm sai)
- ~1.000 benign **KHÔNG gây imbalance đáng lo** ở góc nhị phân (1:1,2 với pre-drift). Dùng
  **weighted cross-entropy** (∝ 1/n_lớp) cho phần đa lớp — không cần ép đúng số nào.
- Chia **~600 train / ~400 hold-out** benign. Đừng đo FPR trên tập đã train.
- Đa dạng nguồn > số lượng. Chi tiết + số liệu: `docs/reports/Report phan tich dataset...md`.

## 7. Checkpoint pass thì cắm vào MalEvo thế nào (không phải sửa code nhiều)
- Đặt biến môi trường trỏ checkpoint mới: `MALEVO_GNN_CHECKPOINT=/.../best.pt`.
- Fit lại artifact OOD cho label set mới: `.venv/bin/python scripts/fit_ood_stats.py`
  (đọc `labels` từ checkpoint tự động; in AUROC kiểm chứng).
- **Backend tự nhận biết lớp benign**: nếu checkpoint có nhãn `benign` trong `labels`,
  `GNNEngine` sẽ để **model tự quyết độc/lành** (bỏ cổng heuristic — verdict "real" hoàn
  toàn). Nếu không có nhãn benign (như JE02 hiện tại) thì vẫn dùng heuristic gate. (Mình
  đã wire sẵn cơ chế auto-detect này 18/7 — xem `backend/engine/gnn.py`, field
  `verdict_basis` = `model`/`heuristic`.)
- Chạy `scripts/verify_gnn_engine.py` để chắc wiring không vỡ.

## 8. Việc chạy SONG SONG (không phụ thuộc kết quả — đỡ phí ngày 19)
- Benchmark infer end-to-end đã có: **~12s/file CPU** (mình đo 18/7) — dùng cho pitch cả
  hai nhánh. Nếu cần số trên máy demo cụ thể thì đo lại `MALEVO_GNN_DEVICE=cpu`.
- Cắm thử EMBER LightGBM pretrained (nhánh lai dự phòng) trên vài file để có số so sánh.

## 9. Câu hỏi mở cần chốt với nhóm
- AED: train mới trên corpus trộn hay tái dùng `aed_drift`? (khuyến nghị: train mới).
- Bài báo có định nghĩa công thức OOD riêng không? (novelty hiện tại là đề xuất của bọn mình).
- Số drift dùng cho slide: 81.05/69.43 (paper) hay 79.50/67.35 (JE02)? Chọn một, nhất quán.
