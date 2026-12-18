# -*- coding: utf-8 -*-
"""Khung huấn luyện mô hình chống concept drift (bản đầy đủ) — STUB/hướng dẫn.

Đây là khung để nhóm hiện thực hóa thí nghiệm "du hành thời gian" THẬT, theo bài báo
LLMal. Prototype web hiện dùng số liệu công bố sẵn; script này để thay bằng số liệu
tự huấn luyện.

Quy trình đề xuất:
 1. Lấy dữ liệu MalwareBazaar (https://bazaar.abuse.ch) + nhãn họ; hoặc bộ MalwareDrift.
 2. Chia theo MỐC THỜI GIAN: train = mẫu cũ (pre-drift), test = mẫu mới (post-drift).
 3. Trích đặc trưng tĩnh (LIEF — xem backend/pe_features.py; bản đầy đủ dùng Ghidra → CEG).
 4. Huấn luyện 2 mô hình để so sánh:
      - baseline: phân loại thường (vd. RandomForest trên đặc trưng phẳng).
      - MalEvo: mô hình đồ thị + phạt tách rời (HSIC) chống drift.
 5. Đo F1 macro trên pre-drift và post-drift → ghi vào backend/demo_data.py (TIME_TRAVEL).

Phần dưới minh họa baseline đơn giản để chạy thử pipeline khi đã có dữ liệu.
"""
from __future__ import annotations
import argparse, os, glob, json
import numpy as np

SUSPICIOUS = ["VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
              "RegSetValueExA", "SetWindowsHookExA", "GetKeyState", "URLDownloadToFileA",
              "WinExec", "CryptEncrypt", "InternetOpenA", "IsDebuggerPresent", "GetTickCount"]


def featurize(path: str) -> np.ndarray | None:
    """Vector đặc trưng phẳng đơn giản từ một PE (đủ để chạy baseline)."""
    import sys, pathlib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
    from backend.pe_features import extract
    f = extract(path)
    if not f.is_pe:
        return None
    apis = set(f.imported_apis)
    vec = [f.n_sections, f.n_imports, f.max_section_entropy, f.avg_section_entropy,
           int(f.has_high_entropy_section)]
    vec += [int(a in apis) for a in SUSPICIOUS]
    return np.array(vec, dtype=float)


def load_split(folder: str):
    """Mong đợi cấu trúc: folder/<family>/<file.exe>. Trả X, y, tên họ."""
    X, y = [], []
    families = sorted(d for d in os.listdir(folder) if os.path.isdir(os.path.join(folder, d)))
    for label, fam in enumerate(families):
        for fp in glob.glob(os.path.join(folder, fam, "*")):
            v = featurize(fp)
            if v is not None:
                X.append(v); y.append(label)
    return np.array(X), np.array(y), families


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pre", required=True, help="Thư mục mẫu CŨ (train, pre-drift)")
    ap.add_argument("--post", required=True, help="Thư mục mẫu MỚI (test, post-drift)")
    args = ap.parse_args()

    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import f1_score

    Xtr, ytr, fams = load_split(args.pre)
    Xte, yte, _ = load_split(args.post)
    print(f"Train (pre-drift): {len(Xtr)} mẫu, {len(fams)} họ")
    print(f"Test  (post-drift): {len(Xte)} mẫu")

    clf = RandomForestClassifier(n_estimators=300, random_state=42)
    clf.fit(Xtr, ytr)
    # đánh giá trên chính pre-drift (giữ lại) và post-drift
    f1_pre = f1_score(ytr, clf.predict(Xtr), average="macro")
    f1_post = f1_score(yte, clf.predict(Xte), average="macro")
    print(json.dumps({
        "baseline_pre_drift_f1": round(100*f1_pre, 2),
        "baseline_post_drift_f1": round(100*f1_post, 2),
        "drop": round(100*(f1_pre - f1_post), 2),
    }, ensure_ascii=False, indent=2))
    print("\n→ Cập nhật các số này (và số của mô hình MalEvo đầy đủ) vào "
          "backend/demo_data.py: TIME_TRAVEL.")


if __name__ == "__main__":
    main()
