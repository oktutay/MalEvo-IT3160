# Report — Track Detect: retrain có lớp benign + decision gate — 21-22/7/2026

**Kết luận một dòng: đã retrain thành công LLMal có lớp benign (nhánh Detect) trên máy lab;
decision gate PASS toàn bộ — FPR 1.60%, benign recall 98.40%, family F1 80.68% (không tụt so
với baseline ~79.5), drift drop 12.04pt (giữ nguyên ~12.4). → Nhánh Detect KHẢ THI. Đang
triển khai dạng "2 tầng" (Detect = cổng benign tầng 1 + bazaar-6 = phân loại họ tầng 2), có
kiểm chứng cổng trên mã độc bazaar trước khi chốt.**

> Bối cảnh & lý do phải retrain (không có đường tắt thống kê): xem
> `Report probe benign open-set 17_7_2026.md`. Số liệu dataset/cân bằng: `Report phan tich
> dataset va can bang benign 18_7_2026.md`. Các bước gốc: `docs/handoff/Context - Bach retrain
> benign (Detect track) 18_7_2026.md`. Quyết định nhánh: `Plan detect vs cls ... 18_7_2026.md` §3.

## 1. Chạy cái gì (tái lập được)

Toàn bộ trong `/storage/malevo_work/LLMal_experiments/` (khu làm việc gitignored, KHÔNG đụng
cây legacy `/storage/data_MalEvo`, `/storage/data_malware`). Chạy trên máy lab (RTX 3060 12GB,
20 core, 62GB RAM). Pipeline `run_phase2_tail.sh` tự nối các bước:

| Bước | Chi tiết | Số liệu |
|---|---|---|
| Benign | DikeDataset benign, lọc (dedupe SHA-256, ≤5MB, bỏ .NET) | 982 → **826 native PE** (bỏ 136 .NET + 20 non-PE) |
| Disasm | Ghidra headless 10 worker, tham số train mặc định (filter_libraries=False, max_insns 512) | 826/826, 0 lỗi, ~14 phút |
| Mixed corpus | drift CEG (symlink) + benign CEG ≥50 khối | **3931** (3117 drift + 814 benign) |
| **Fresh AED** | Train AED MỚI trên corpus trộn rồi encode LẠI toàn bộ (tránh bẫy lệch encoder aed_drift/aed_bazaar) | `aed_mixed.pt`, encode 3931 pt (~1h) |
| Train | 8 lớp (7 họ drift + benign), **hyperparams JE02 y hệt** (K=4, d'=192, lr 3e-3), protocol `kfold_5_transfer` | run `drift_20260721_193825`, ~39 phút |
| Eval gate | `eval_gate.py` — pre-drift **out-of-fold** (không rò rỉ) + post-drift transfer | xem §2 |

Benign vào làm **lớp 8, State=pre-drift** (giữ nguyên câu chuyện chống drift; post-drift toàn
mã độc). Không dùng class-weight (khớp đúng cách JE02 train → so sánh công bằng).

## 2. Kết quả decision gate — PASS toàn bộ

| Chỉ số | Kết quả | Ngưỡng | |
|---|---|---|---|
| **FPR** (benign→mã độc, out-of-fold) | **1.60%** | ≤3% | ✅ PASS |
| **Benign recall** | **98.40%** | — | ✅ |
| **Family macro-F1** (pre-drift) | **80.68%** | ≥ baseline ~79.5 | ✅ (thêm benign KHÔNG kéo tụt, còn nhỉnh +1.2pt) |
| **Drift drop** | **+12.04pt** (post-F1 68.65%) | ≈ baseline 12.4 | ✅ giữ nguyên năng lực chống drift |

Per-family recall (pre-drift out-of-fold): benign 0.984 · winwebsec 0.954 · zegost 0.899 ·
vbinject 0.856 · bifrose 0.794 · ceeinject 0.756 · obfuscator 0.678 · vobfus 0.594.

→ Theo bảng ngưỡng (plan pitching §3): **FPR ≤3% VÀ family F1 tụt ≤2pt VÀ drift không xấu đi**
= **nhánh Detect đầy đủ** (một model detect + classify + drift).

## 3. Kiểm chứng thật trong sản phẩm (zero code change)

Cắm checkpoint qua env (`MALEVO_GNN_CHECKPOINT=.../drift_20260721_193825/post.pt`,
`MALEVO_CLS_ONLY=0`): file **lành** `WinHelloCPP.exe` — vốn bị gán sai "zero_day / IcedID
(conf 0.42)" ở model bazaar — nay trả **`verdict=benign, verdict_basis=model, confidence=1.0`**.
Backend tự nhận lớp benign (cơ chế `_has_benign_class` có sẵn trong `engine/gnn.py`), bỏ cổng
heuristic, model tự quyết — **không sửa một dòng code nào**.

## 4. Giới hạn đã đo (nói thẳng với giám khảo)

1. **FPR 1.60% đo trên 814 benign một nguồn (DikeDataset), KHÔNG đóng gói.** Benign thực tế
   (packed/installer/driver, kiểu LDPlayer) sẽ cao hơn — **chưa test ca packed** (cần mẫu).
2. **Gauge OOD/novelty chưa refit** cho model 8 lớp (đang đọc thống kê bazaar-6 cũ → số novelty
   của model Detect chưa đáng tin cho tới khi chạy lại `fit_ood_stats.py` ra `.npz` riêng).
3. Đây là bộ **7 họ drift + benign**, KHÔNG phải bộ **bazaar-6** (Gozi/GuLoader/Heodo/IcedID/
   njRAT/Trickbot, F1 97.71) đang chạy demo. Triển khai sẽ đổi họ mà demo hiển thị (xem §5).

## 5. Quyết định triển khai: sản phẩm 2 TẦNG (tiered)

Chọn (22/7): làm **đầy đủ** = giữ bộ **bazaar-6 (F1 97.71, họ nổi tiếng)** cho phân loại họ +
đặt model **Detect làm cổng benign tầng 1** phía trước. Đúng phễu SOC 2 tầng trong plan §2.1.

```
File PE → CEG (1 lần) → [Tầng 1: Detect model (aed_mixed)] → benign? → trả "lành" + lý do
                                    │ mã độc
                                    ▼
                        [Tầng 2: bazaar-6 (aed_bazaar)] → họ + confidence + OOD/zero-day + IG
```

- Cài đặt: **cộng thêm** vào `engine/gnn.py`, bật bằng env `MALEVO_DETECT_CHECKPOINT` +
  `MALEVO_DETECT_AED=aed_mixed.pt`. **Không đặt env = giữ nguyên hành vi demo hiện tại** (an
  toàn, fallback sẵn). CEG dùng chung; chỉ encode 2 lần (2 AED). Chi phí ~+2-3s/file mã độc.
- **Rào chắn bắt buộc trước khi chốt tiered**: model Detect (train trên họ drift) có thể gán
  NHẦM mã độc bazaar thành "benign" (bazaar là out-of-distribution với nó) → cổng tầng 1 sẽ
  thả lọt mã độc. Đang chạy `run_bazaar_gate.sh` (encode bazaar bằng aed_mixed → đo tỉ lệ mã
  độc bazaar bị gọi "benign"). **FN thấp → tiered; FN cao → lùi Detect-only** (chỉ dùng model
  Detect, demo bằng họ drift). Kết quả sẽ bổ sung vào report này.
- Frontend: `frontend/app.js` đã render sẵn verdict `benign` + basis `model` → gần như không
  phải sửa.

## 6. Cách teammates/máy khác dùng lại

- Checkpoint Detect: `/storage/malevo_work/LLMal_experiments/LLMal/src/LLMal/Training/checkpoints/llmal/drift_20260721_193825/post.pt`
  (+ AED `aed_mixed.pt`). Là dữ liệu dẫn xuất từ mã độc → **KHÔNG commit** (nằm ngoài repo).
- Trên máy này, backend chạy model thật cần: `MALEVO_LLMAL_ROOT=/storage/data_MalEvo/LLMal_package/LLMal`,
  `LLMAL_DATA_ROOT=/storage/data_MalEvo/LLMal_package/data_malware`, JDK 21 (đặt trong
  `malevo-prototype/.env`, gitignored). Máy khác chỉnh path cho khớp.
- Log các lần chạy: `/storage/malevo_work/logs/{disasm_benign,phase2_tail,bazaar_gate}.log`.
- **Code (đã đưa vào repo, push GitHub được)**: `malevo-prototype/scripts/detect_track/`
  (`filter_benign.py`, `run_phase2_tail.sh`, `run_bazaar_gate.sh`, `eval_gate.py`,
  `validate_bazaar_gate.py`, `configs/*.yaml`, `README.md`) — đường dẫn qua ENV, mặc định khớp
  máy lab. Chỉ **data** dẫn xuất từ mã độc mới ở `/storage/malevo_work/` (gitignored).

## 7. Việc còn lại
- [ ] Chốt tiered vs Detect-only theo kết quả bazaar-gate.
- [ ] Cài tầng 1 vào `engine/gnn.py` (env-gated) + test (verify/prove/e2e).
- [ ] Refit OOD cho model Detect (nếu đi Detect-only) — ra `.npz` riêng, đừng đè bazaar.
- [ ] Test FPR trên benign **đóng gói** (cần mẫu LDPlayer-type) — con số giám khảo hay vặn.

## 8. Cập nhật rạng sáng 22/7 — detector nhị phân + kiến trúc 2 tầng ĐÃ HIỆN THỰC

**Rào chắn bazaar**: cổng Detect 8-lớp (chỉ train drift) THẤT BẠI trên mã độc bazaar —
**33% bị gọi "benign"** (IcedID 91.7%, Trickbot 55.5%, Heodo 55.1%) → không thể làm cổng tầng 1
trước bộ phân loại bazaar. **Cách sửa đúng đã làm**: train **detector nhị phân benign-vs-malware
trên benign + drift + bazaar** (đều đã encode aed_mixed → KHÔNG encode lại). Cân bằng 814 benign
: 1622 mã độc (812 drift + 810 bazaar), kfold_10. Out-of-fold:
**FN bazaar 0.86%** (trước 33%) · FN drift 2.22% · FN tổng 1.54% · **FPR 3.07%** · macro-F1 **97.69%**.
→ cổng tổng quát hoá tốt cho CẢ hai phân phối mã độc.

**Kiến trúc 2 tầng đã hiện thực** trong `backend/engine/gnn.py` (env-gated, cộng thêm — không
đặt env = giữ nguyên 1 tầng, KHÔNG hồi quy): tier-1 detector (encode aed_mixed) → benign trả luôn
"lành"; mã độc → tier-2 bazaar-6 (family + OOD + IG). Bật qua `.env` (`MALEVO_DETECT_CHECKPOINT`
+ `MALEVO_DETECT_AED=aed_mixed.pt`). Kiểm chứng LIVE qua API: benign đại diện (DikeDataset) →
`verdict=benign, basis=model, tier=1, conf=1.0`; detect OFF → giống hệt trước. Checkpoint
detector: `.../checkpoints/llmal/bazaar_20260722_020130/best.pt`. Code:
`scripts/detect_track/{build_detector_dataset,run_detector,eval_detector}.py` + `configs/llmal_detector_binary.yaml`.

**⚠ Giới hạn OOD benign (nói thẳng)**: cổng MẠNH với benign giống tập train nhưng benign LẠ có
thể bị gán nhầm mã độc. Ví dụ: `WinHelloCPP.exe` (mẫu Ghidra) → benign_p=0.335 → gọi nhầm
"malware" → xuống tầng 2. Đúng khoảng trống "đa dạng benign" các report luôn cảnh báo. **Cứng
hoá (roadmap)**: mở rộng corpus benign (System32/PortableApps/đóng gói) → train lại detector;
đo FPR benign đóng gói (cần mẫu). Demo benign nên dùng mẫu đại diện cho tới khi mở rộng corpus.
