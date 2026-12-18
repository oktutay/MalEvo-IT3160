# demo/live/ — SYMLINK tới mẫu PE thật trong corpus (để kéo-thả vào web UI)

## Là gì

32 **symlink** (không phải file copy — **không có byte mã độc nào nằm ở đây**) trỏ tới đúng
các mẫu trong `demo/malware/MANIFEST.csv`:

```
demo/live/known/k01.sample … k18.sample     → 6 họ bazaar × 3 (demo phân loại họ)
demo/live/zeroday/z01.sample … z14.sample   → 7 họ MalwareDrift × 2 (demo zero-day)
```

Ánh xạ `kNN/zNN` → họ + số liệu đã xác minh: bảng trong `demo/malware/README.md`,
hoặc cột `live_link` trong `demo/malware/MANIFEST.csv`.

## Vì sao tên trung tính + đuôi `.sample`

- **Trung tính (`k01`, `z03`…)**: khán giả không đọc được họ mã độc từ tên file → khi UI ra
  "Gozi 100%" thì đó rõ ràng là model đoán, không phải đọc tên file. Người trình bày tra bảng.
- **`.sample`**: không hệ điều hành nào có handler cho đuôi này → **không thể double-click
  chạy**. Đuôi `.exe` không mang lại lợi ích gì (đã kiểm chứng: backend nhận dạng PE theo
  magic `MZ`/`PE` trong nội dung, không theo tên; file không đuôi vẫn phân tích đủ 2 tầng),
  trong khi lại tạo rủi ro thật: repo có remote GitHub public, và file hay bị mang sang máy
  Windows lúc pitching.

## Dùng thế nào

Mở web UI → kéo-thả file từ folder này (hoặc `Ctrl+L` dán đường dẫn). Trình duyệt đọc **xuyên
symlink** nên upload chạy bình thường — đã kiểm chứng bằng file lành (symlink + `.sample` →
`is_pe=True`, phân tích đủ).

## Quy tắc

- **Không copy/`cp -L`/`tar` folder này** — dereference symlink = nhân bản mã độc sống ra
  ngoài corpus (vi phạm quy tắc an toàn của dự án (chỉ phân tích tĩnh)).
- **Không đổi đuôi thành `.exe`/`.dll`/`.scr`**.
- Đã `.gitignore` (`live/*`) — kể cả symlink cũng không được commit.
- Tạo lại sau khi đổi bộ mẫu: chạy lại script sinh link (xem "Sinh lại" trong
  `demo/malware/README.md`) — link cũ bị xoá và đánh số lại theo MANIFEST.
- Symlink chỉ sống trên máy có corpus (`LLMal/` ~29GB, gitignored). Máy khác → link gãy;
  demo ở đó phải dùng `demo/malware/*.pt` qua CLI, hoặc VM cô lập có mẫu riêng.
