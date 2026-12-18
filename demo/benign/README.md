# demo/benign/ — PE LÀNH để demo

Tất cả file `.exe` ở đây là **phần mềm LÀNH** (lấy từ Ghidra bundle) — an toàn, phân tích
**tĩnh 100%** (Ghidra/LIEF đọc bytes, không bao giờ thực thi). Các file này được commit
trong repo công khai (kích thước tổng ~1,4 MB) để người xem tải về thử. Xem quy tắc an toàn của dự án (chỉ phân tích tĩnh).

## Dùng để demo cái gì

- **Cổng benign 2 tầng (track Detect)**: kéo-thả vào web → tier-1 detector chấm **benign**
  (verdict_basis=`model`). ⚠ Cần có weight trong `malevo-prototype/models/detector/`. Nếu
  KHÔNG có detector (hoặc chạy cls-only thuần) thì file lành sẽ bị gán một họ mã độc —
  đó là hành vi cls-only, không phải lỗi.
- **Tab MITRE ATT&CK (capa)**: mấy file **installer/tool** bên dưới unpacked hoàn toàn nên
  capa ra nhiều technique (khác file đóng gói chỉ thấy lớp vỏ).

## Danh sách file

| File | Nguồn | Ghi chú demo |
|---|---|---|
| `installer-A.exe` | wininst-9.0 (distutils) | ⭐ **ATT&CK giàu nhất**: 49 rules / **9 techniques** (Defense Evasion, Discovery, Execution) |
| `installer-B.exe` | wininst-9.0-amd64 | 43 rules / 9 techniques |
| `tool-demangler.exe` | demangler_gnu | 22 rules / 5 techniques |
| `tool-lzfse.exe` | lzfse | 22 rules / 4 techniques |
| `demangler_gnu_v2_41.exe` | Ghidra bundle | PE lành cỡ vừa — đã kiểm chứng e2e → **verdict benign, tier-1** |
| `lzfse.exe` | Ghidra bundle | PE lành đơn giản |
| `pdb.exe` | Ghidra bundle | PE lành đơn giản (capa ra T1129 Shared Modules) |
| `WinHelloCPP.exe` | Ghidra bundle | ⚠ đồ thị nhỏ/OOD → detector có thể chấm nhầm "malware" (giới hạn benign lạ đã biết) |

## ⚠ Vì sao không có mã độc ở đây
quy tắc an toàn của dự án (chỉ phân tích tĩnh): không copy mẫu mã độc thực thi ra khỏi corpus / vào cây làm việc.
Muốn demo ATT&CK trên mã độc unpacked thật → làm trong **VM cô lập**, dùng mẫu của nhóm,
không đặt ở repo. Malware để demo ở đây là **tensor đã encode** trong `demo/malware/`.
