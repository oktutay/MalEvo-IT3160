# Bộ mẫu demo theo họ + cách trình bày — 24/7/2026

**Mục đích: chuẩn bị demo cho thấy MalEvo KHÔNG chỉ phân loại (cls) mà là DETECT (độc/lành) →
DỰ ĐOÁN họ mã độc → PHÁT HIỆN zero-day. Ba bảng dưới (KNOWN / BENIGN / ZERO-DAY) đều đã chấm
qua CHÍNH engine sản phẩm (`backend/engine/gnn.py`, cả 2 tầng) hôm nay — chỉ nêu tên/sha +
đường dẫn corpus, thao tác file do team tự làm (quy tắc an toàn của dự án (chỉ phân tích tĩnh)).**

> Ngưỡng dùng để chấm = **mặc định hiện tại** (`MALEVO_NOVELTY_THRESHOLD=0.6`,
> `MALEVO_ZERO_DAY_THRESHOLD=0.55`) — KHÔNG đổi gì trong code. Xem §5 nếu muốn cân nhắc hạ ngưỡng.

---

## 1. Cách trình bày lúc demo (đọc to 3 con số mỗi file)

Với mỗi file kéo-thả, nói đúng câu chuyện 3 tầng — đây là điểm khác biệt với "chỉ là bộ phân loại":

| Bước | Câu nói mẫu | Chứng minh năng lực |
|---|---|---|
| **1. Detect** | "Model chấm đây là **MALWARE**" / "…là **BENIGN**" (pill *Verdict: model*) | Không phải cls ép gán — có cổng độc/lành thật (tầng 1) |
| **2. Dự đoán họ** | "**X% là họ Gozi**" | Đoán được ĐÓ LÀ mã độc nào (tầng 2) |
| **3. Zero-day** | "**Z% zero-day**" — thấp = họ đã biết, cao = biến thể MỚI | Phát hiện cái CHƯA từng thấy, không chỉ nhận diện cái quen |

**Thứ tự demo đề xuất (kể một câu chuyện):**
1. **Benign trước** — kéo 1 file lành → verdict **BENIGN** (không bị ép gán họ). "Sản phẩm biết nói KHÔNG."
2. **Known malware** — kéo 2-3 họ khác nhau → "X% là Gozi", "100% là GuLoader"… "Đoán đúng họ."
3. **Zero-day cuối** — kéo 1 mẫu họ model CHƯA học → gauge zero-day cao (≥70%) → "Cái này model
   chưa từng thấy — nó vẫn cảnh báo được." Đây là điểm chốt (đúng chủ đề cuộc thi).

⚠ **Lưu ý con số**: khi zero-day cao, "% họ" chỉ là họ GẦN NHẤT trong 6 họ đã học (không phải
"chắc chắn là họ đó"). Với đồ thị nhỏ/đóng gói thì cả hai % đều bão hoà — chọn mẫu đồ thị lớn
(cột `node` bên dưới) để tránh bị giám khảo vặn.

---

## 2. KNOWN — 6 họ model ĐÃ học (demo "đoán đúng họ")

3 mẫu/họ, đã lọc: model đoán ĐÚNG họ (cả `best.pt` lẫn out-of-fold, không rò rỉ), đồ thị đủ lớn,
zero-day thấp (chắc chắn KHÔNG bị gắn cờ zero-day oan). ★ = nên dùng khi demo.

File thật ở: `LLMal/LLMal_package/data_malware/raw/binaries/bazaar/<sha256>` (loose PE, không đuôi).

| Họ | ★ | sha256 | node | Tầng 1 | Tầng 2 (họ) | Zero-day |
|---|---|---|---|---|---|---|
| **Gozi** | ★ | `7398048e3cb424344def184f417b3cbfa1451bf0fa8219c875be0f195468c46d` | 1892 | malware | **99.8% Gozi** | 22% |
| Gozi | | `577423ddac7ca6f9b623e528452e4455015d71aa690d44a026c40c6dcaad9569` | 1892 | malware | 99.9% Gozi | 23% |
| Gozi | | `e3b9e0c9c3637a620a1fd51cf8bcf63bfe988193fc18fa7eb7a4d19e3b9ee467` | 1892 | malware | 99.9% Gozi | 23% |
| **GuLoader** | ★ | `d9295800a68a51a4aab09c2785cd7887e867b59b267a1b2c27e0b06be7d1752e` | 294 | malware | **100% GuLoader** | 23% |
| GuLoader | | `8c4e8ce35d87b95b71843c0998da344746ce0194aa9a3aefad595eb59708d75f` | 294 | malware | 100% GuLoader | 23% |
| GuLoader | | `b8709a0d94df64f37f997373ca3686aa4071ce1da9a407bcfee2fdb0ce9d096c` | 294 | malware | 100% GuLoader | 23% |
| **Heodo** | ★ | `8f91a169f948eaefb5f6f1f725f38e785a33367e15f2e228bc7fbeb01ca757d1` | 5000 ✂ | malware | **99.2% Heodo** | 17% |
| Heodo | | `b382c5f8c985f191c251e9b7757178f16e2a68debb9bbc590bd8218ccae74a72` | 5000 ✂ | malware | 99.2% Heodo | 17% |
| Heodo | | `4d9a58a098d1489842f18a4692b49989b1f0adbc32992628dddc095d84eb83cd` | 5000 ✂ | malware | 99.2% Heodo | 17% |
| **IcedID** | ★ | `6b2eb4a0767e551244e0d8e253550332dad808025ebfae65a31ef4376df94deb` | 5000 ✂ | malware | **98.2% IcedID** | 18% |
| IcedID | | `8acca08a2375c6e143aa203ccd4e16f8b13f3cd54254c3eb4c272aeac43f555f` | 5000 ✂ | malware | 99.5% IcedID | 19% |
| IcedID | | `f8b33e3024d57ca7c338c695c501d8b08c11862239e58c44318bc58171265b63` | 5000 ✂ | malware | 99.5% IcedID | 19% |
| **njRAT** | ★ | `28d1ce2d141fcfc52b6b8a81f5424920ba2818a14e8ac201446697ff977082de` | 5000 ✂ | malware | **98.4% njRAT** | 22% |
| njRAT | | `5e4cb5b794577345c50a2012ee0ece2301012527d17646d984a253781bcd39c9` | 5000 ✂ | malware | 98.4% njRAT | 22% |
| njRAT | | `418711f03f264707476ddd4ccfac4b910758cb3b72bc67755f24bd29101322c3` | 5000 ✂ | malware | 98.4% njRAT | 22% |
| **Trickbot** | ★ | `d14d9da8814768d71898098a440bdc0347bca256e9dd392886d74a12163598bb` | 271 | malware | **100% Trickbot** | 8% |
| Trickbot | | `4765a94545adbec8093daf3ecacb18c83d559996a847abe236816b3d1afa5032` | 271 | malware | 100% Trickbot | 8% |
| Trickbot | | `c6f7552b5205648052cf0e644b27771120cb93c2622c02144f57d79532a5b46c` | 271 | malware | 100% Trickbot | 8% |

✂ = đồ thị > 5000 node, engine cắt còn 5000 (UI trả cờ `capped_nodes`). Chọn ★ mỗi họ là đủ demo.

---

## 3. BENIGN — demo "biết nói KHÔNG, không ép gán họ"

### 3.0 Pipeline đã retrain trên DikeDataset chưa? → **Đã, xác nhận được**

Checkpoint đang deploy (`models/detector/best.pt`) có `cfg.labels = ['malware','benign']`,
`dataset: "detector_binary"` — 2 lớp, không phải bazaar-6 gốc. Script train
(`scripts/detect_track/filter_benign.py:11`) đọc nguồn
`DIKE_BENIGN=/storage/data_MalEvo/DikeDataset/files/benign` (dedupe SHA-256, ≤5MB, bỏ .NET)
trước khi trộn với drift+bazaar. Số liệu gate: 826 PE benign native từ DikeDataset, FPR 3.07%,
FN 1.54% (chi tiết: `docs/reports/Report Detect track - retrain benign va gate 22_7_2026.md`).
→ Tầng 1 "biết nói KHÔNG" là nhờ **retrain thật có lớp benign**, không phải heuristic.

⚠ **Giới hạn khi liệt kê mẫu**: DikeDataset gốc nằm ở
`/storage/data_MalEvo/DikeDataset/files/benign` trên **máy lab thật** (bailab-worker-70) —
**không có trên máy này**, máy này chỉ có checkpoint đã train xong. Nên KHÔNG thể liệt kê sha256
của chính các file đã dùng để train (khác với bảng KNOWN/ZERO-DAY ở trên, nơi corpus bazaar/drift
có sẵn tại chỗ). 5 file dưới đây là PE lành **độc lập** (đặc điểm khớp tiêu chí lọc của
`filter_benign.py`: native, không .NET) — dùng để demo khả năng tổng quát hoá, KHÔNG khẳng định
chúng nằm trong tập train.

Đã chấm qua đủ 2 tầng: tất cả ra **verdict BENIGN, basis=model, tier-1** (cổng benign thật, không
phải heuristic). 3 file đầu ở `demo/benign_real/` (tên = sha256); 2 file cuối lấy từ Ghidra bundle
(`demo/benign/`, tên gốc, sha256 tính riêng).

| File | ★ | sha256 | node | Verdict | Ghi chú demo |
|---|---|---|---|---|---|
| `0704b671…a989fbb4.exe` | ★ | `0704b67194c1ac90f93c62cd00d1742dfb0069dfc837657e29c63884a989fbb4` | 7395 | **BENIGN** (conf 1.0) | `demo/benign_real/` — đồ thị lớn, demo sạch nhất |
| `1f81d3b7…515459fc.exe` | | `1f81d3b756ec1430f476a5ae7af7b360b4acd923d4baceb91be49ab6515459fc` | 12381 | BENIGN (conf 1.0) | `demo/benign_real/` |
| `2df7b0d6…5b04fb9dd.exe` | | `2df7b0d6ed9d2ad1dba3a9ba6b4d44bc4d7667b25b78b02b81cb0fa5b04fb9dd` | 1878 | BENIGN (conf 1.0) | `demo/benign_real/` — file nhỏ hơn |
| `demangler_gnu_v2_41.exe` | | `c0d77221bc64c384be1e5601c5070bcc0e7ea5b91f09bae8a74c73d1657a0c9f` | 8732 | BENIGN (conf 1.0) | `demo/benign/` — tool GNU, nhiều capa cho tab ATT&CK |
| `installer-A.exe` | ★ | `52def964142be6891054d2f95256a3b05d66887964fcd66b34abfe32477e8965` | 8052 | BENIGN (conf 0.61) | `demo/benign/` — ⭐ **ATT&CK giàu nhất** (9 techniques), demo được cả benign + ATT&CK |

> Điểm bán: bản cũ (cls-only) sẽ ép file lành thành "IcedID 42%…"; nhờ **tầng 1 detector** giờ nó
> trả BENIGN thật. Đây là chỗ nên nhấn khi demo file lành.

---

## 4. ZERO-DAY — 7 họ MalwareDrift, model CHƯA học (demo "phát hiện cái chưa biết")

⚠⚠ **QUAN TRỌNG — đừng dùng bộ `demo/live/zeroday/` (z01–z14) hiện tại cho phần zero-day**: 14
tensor `.pt` trong `demo/malware/zeroday/` được encode bằng SAI encoder (`aed_drift` thay vì
`aed_bazaar`), nên số "novelty 0.96" trong `MANIFEST.csv` là ẢO. Chấm lại qua ĐÚNG đường web UI
(Ghidra → aed_bazaar), **cả 14 mẫu chỉ ra zero-day 21–46% → KHÔNG bật cờ** (hiện thành "malware,
họ Gozi 100%", không phải zero-day). Nếu kéo z01–z14 lên demo, phần zero-day sẽ **hỏng**.

**Dùng bộ dưới đây thay thế** — đã chấm qua đúng pipeline sản phẩm (Ghidra→aed_bazaar), zero-day
cao ≥70% (bật cờ ngay ở ngưỡng 0.6 hiện tại), tầng 1 vẫn ra "malware", đồ thị đủ lớn.

File thật ở: `LLMal/LLMal_package/data_malware/raw/binaries/drift/<sha256>` (loose PE).

| Họ thật (model chưa học) | ★ | sha256 | node | Tầng 1 | Họ gần nhất | **Zero-day** |
|---|---|---|---|---|---|---|
| **vbinject** | ★ | `bf416916d4323bb8ff9a17561fbc1a57f6604b4c7805204ec2f54e3e77007572` | 717 | malware | Trickbot | **89%** |
| **bifrose** | ★ | `7905ae1e6be2ccce7e14689bb1bebeb5a3b4752249f3269515b3daecc40236f2` | 2227 | malware | Trickbot | **86%** |
| vbinject | | `5f5e224e7be94961972164c0eca7a708f36077a4c9f32e463746cf0f2eaa658f` | 654 | malware | Trickbot | **85%** |
| **obfuscator** | ★ | `ba5cf448af06b7899de942ad176d8415070dcf209f422056c0c37c0e6302e540` | 363 | malware | Gozi | **76%** |
| **vobfus** | ★ | `c7d733c49ae2255e6b665ed5a92cecc8815786bd3b9da4e9a011a61399717238` | 1330 | malware | Trickbot | **71%** |
| vbinject | | `4a95ffa87c04e4b1bb7477d6881ea836df7538531ecf360043498896988f554e` | 352 | malware | njRAT 59% | **68%** |

Chọn 2-3 mẫu ★ khác họ nhau là đủ. **vbinject `bf416916` (89%)** hoặc **bifrose `7905ae1e` (86%)**
mạnh nhất — đồ thị lớn, tầng 1 chắc chắn "malware", zero-day rõ ràng.

> Có 3.125 mẫu drift trong corpus; ở nhóm đồ thị thật (≥200 node) có ~33 mẫu zero-day ≥60% để chọn
> thêm. Script chấm: `malevo-prototype/scripts/sweep_zeroday_thresholds.py`.

---

## 5. Ghi chú ngưỡng (KHÔNG đổi code — chỉ để cân nhắc)

Câu hỏi gốc "ngưỡng 0.6 có thấp không": **không thấp** — đo lại trên 3.968 mẫu bazaar, mẫu họ quen
xa nhất chỉ đạt novelty **0.505**, nên 0.6 cho **FPR 0%** (không có false-positive zero-day). Vấn đề
ngược lại: 0.6 hơi CAO nên recall họ lạ chỉ ~34% (một số họ như ceeinject/zegost gần như không bắt
được). Nếu muốn nhạy hơn với zero-day: đặt env `MALEVO_NOVELTY_THRESHOLD=0.50` (= đúng q99 khoảng
cách họ đã học) → recall lên ~48%, FPR vẫn ~1%. **Đây chỉ là gợi ý env, chưa áp vào code** — các
mẫu demo ở §4 đều đã bật cờ sẵn ở ngưỡng 0.6 hiện tại nên demo chạy được ngay dù không đổi gì.

Chi tiết đo đạc đầy đủ (phân bố, sweep, tương quan novelty↔cỡ đồ thị, vì sao 14 mẫu demo cũ hỏng):
chạy `scripts/sweep_zeroday_thresholds.py sweep` (đã có sẵn trong repo).
