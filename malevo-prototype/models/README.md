# malevo-prototype/models/ — kho weights (unzip-and-run)

Thả các checkpoint đã train vào đây là hệ thống chạy được, **không cần sửa env**. File `.pt` bị
`.gitignore` (nặng + dẫn xuất từ mã độc → không đẩy GitHub công khai); chỉ **cấu trúc thư mục +
README này** được commit. Nhóm phân phối bundle weights riêng (zip) rồi giải nén vào đây.

## Cần những file gì (bundle ~4.4MB)
```
models/
├── family/                 # Tầng 2 — phân loại họ mã độc (LLMal JE02, bazaar 6 họ)
│   ├── best.pt             # JE02 (bazaar_20260512_152656/best.pt)          ~2MB
│   └── aed_bazaar.pt       # AED tầng 2                                      ~116KB
└── detector/               # Tầng 1 — cổng benign-vs-malware (train benign+drift+bazaar)
    ├── best.pt             # detector (bazaar_20260722_020130/best.pt)       ~2MB
    └── aed_mixed.pt        # AED tầng 1                                      ~116KB
```

## Backend tìm weights theo thứ tự (xem `backend/engine/gnn.py`)
**env → `models/` này → checkpoint trong gói LLMal.**
- Có `models/detector/{best.pt,aed_mixed.pt}` → **tự bật kiến trúc 2 tầng** (cổng benign).
  Thiếu → chạy 1 tầng (chỉ phân loại họ) — không lỗi, không hồi quy.
- Có `models/family/best.pt` → dùng làm model họ; thiếu → lùi checkpoint JE02 trong gói LLMal.
- Ép đường dẫn khác qua env: `MALEVO_GNN_CHECKPOINT`, `MALEVO_DETECT_CHECKPOINT`,
  `MALEVO_DETECT_AED` (bảng env: `../README.md`).

## VẪN cần (không nằm ở đây, nặng — trỏ bằng env)
Ghidra + PalmTree + code LLMal ⇒ `MALEVO_LLMAL_ROOT` trỏ tới **gói bàn giao LLMal** (~29GB, nhóm
giữ riêng, gitignored). `models/` chỉ chứa WEIGHTS đã train, không chứa Ghidra/PalmTree/dataset.

## Lấy bundle ở đâu
Trên máy lab hiện tại, 4 file trên copy từ: gói LLMal (`family/`) + thí nghiệm Detect ở
`/storage/malevo_work/LLMal_experiments/` (`detector/`). Xem
`docs/reports/Report Detect track - retrain benign va gate 22_7_2026.md`.
