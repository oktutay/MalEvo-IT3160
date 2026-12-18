# scripts/detect_track — retrain LLMal có lớp benign (nhánh Detect)

Bộ script tái lập thí nghiệm **Detect track**: thêm lớp `benign` vào LLMal để model tự quyết
độc/lành (thay cổng heuristic). Kết quả 21-22/7: gate PASS (FPR 1.60%, benign recall 98.4%,
family F1 80.68%, drift giữ nguyên). Xem
`docs/reports/Report Detect track - retrain benign va gate 22_7_2026.md`.

## Đây là CODE (commit vào repo). DATA thì KHÔNG.
- **Code (ở đây, push GitHub được)**: các script + config bên dưới.
- **Data dẫn xuất từ mã độc (KHÔNG commit, gitignored, để ở `/storage/malevo_work/`)**:
  checkpoint (`post.pt`), `aed_mixed.pt`, CEG/disasm/encoded, benign đã lọc. Chỉ ghi lại vị
  trí trong report — không đưa lên repo công khai.

## Đường dẫn = ENV (mặc định khớp máy lab hiện tại; máy khác override)
| ENV | Mặc định | |
|---|---|---|
| `LLMAL_EXP`   | `/storage/malevo_work/LLMal_experiments` | khu làm việc (data dẫn xuất) |
| `LLMAL_SRC`   | `$LLMAL_EXP/LLMal` | **bản copy ghi được** của gói LLMal (train ghi checkpoint vào đây; đừng ghi vào cây legacy `/storage/data_*`) |
| `MALEVO_PY`   | `../../.venv/bin/python` | python của prototype (có torch/PyG/pyghidra + sklearn) |
| `GHIDRA`      | `/storage/data_MalEvo/LLMal_package/LLMal/ghidra_12.0.4_PUBLIC` | Ghidra bundled (read-only) |
| `JAVA_HOME`   | `/usr/lib/jvm/java-21-openjdk-amd64` | JDK 21 (có javac) |
| `DRIFT_CEG`   | `/storage/data_malware/LLMal/ceg/drift` | CEG drift gốc (read-only, symlink vào mixed) |
| `DETECT_CONFIGS` | `<thư mục này>/configs` | 3 config bên dưới |

## Pipeline (chạy nền, detached — sống qua mất kết nối SSH)
```bash
# 0) lọc benign (DikeDataset -> raw_benign, dedupe/≤5MB/bỏ .NET)
$MALEVO_PY scripts/detect_track/filter_benign.py

# 1) disasm benign song song (Ghidra) -> $LLMAL_EXP/disasm/benign   (bước chậm nhất)
#    (dùng auto_disasm.py của gói LLMal, --workers 10, giữ tham số train mặc định)

# 2) chuỗi CEG -> mixed -> fresh AED encode -> train 8 lớp -> gate:
nohup setsid bash scripts/detect_track/run_phase2_tail.sh \
    > /storage/malevo_work/logs/phase2_tail.log 2>&1 </dev/null &

# 3) rào chắn: cổng Detect có thả lọt mã độc bazaar không?
nohup setsid bash scripts/detect_track/run_bazaar_gate.sh \
    > /storage/malevo_work/logs/bazaar_gate.log 2>&1 </dev/null &

# eval gate thủ công trên một run bất kỳ:
$MALEVO_PY scripts/detect_track/eval_gate.py --run-dir <.../checkpoints/llmal/drift_YYYYMMDD_HHMMSS>
```

## Cắm checkpoint pass vào backend
`MALEVO_GNN_CHECKPOINT=<.../post.pt>` (backend tự nhận lớp `benign` qua `_has_benign_class`,
bỏ cổng heuristic — xem `backend/engine/gnn.py`). Triển khai 2 tầng: xem report §5.

## An toàn
Mọi mẫu xử lý **tĩnh** (Ghidra/LIEF parse bytes, không thực thi). Không copy mẫu độc ra ngoài
cây corpus. Xem quy tắc an toàn của dự án (chỉ phân tích tĩnh).
