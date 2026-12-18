#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Kiểm chứng nạp checkpoint LLMal + inference trên data đã encode sẵn.

AN TOÀN: script này KHÔNG đụng đến binary mã độc — chỉ đọc các tensor .pt
(node_features/edge_index/edge_attr) đã encode sẵn trong gói bàn giao và nhãn
trong CSV. Mục đích: chứng minh wiring (load checkpoint → build model → forward
→ softmax → nhãn họ) là ĐÚNG trước khi nối vào backend.

Lưu ý diễn giải: best.pt là fold tốt nhất của 10-fold CV — phần lớn mẫu ở đây
model đã "nhìn thấy" lúc train, nên accuracy sát 100% là kỳ vọng của smoke test
này (không phải số liệu eval khoa học — số eval chuẩn xem README_HANDOFF.md).

Chạy:  cd malevo-prototype && .venv/bin/python scripts/verify_gnn_engine.py [--n 8]
"""
from __future__ import annotations

import argparse
import csv
import os
import pathlib
import sys
import time

_MALEVO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_LLMAL_ROOT = pathlib.Path(os.environ.get(
    "MALEVO_LLMAL_ROOT", str(_MALEVO_ROOT / "LLMal" / "LLMal_package" / "LLMal")))
_DATA_ROOT = pathlib.Path(os.environ.get(
    "LLMAL_DATA_ROOT", str(_MALEVO_ROOT / "LLMal" / "LLMal_package" / "data_malware")))

sys.path.insert(0, str(_LLMAL_ROOT / "src" / "LLMal"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=8, help="số mẫu mỗi họ (mặc định 8)")
    ap.add_argument("--device", default=None)
    ap.add_argument("--checkpoint", default=str(
        _LLMAL_ROOT / "src/LLMal/Training/checkpoints/llmal/bazaar_20260512_152656/best.pt"))
    args = ap.parse_args()

    import torch
    import torch.nn.functional as F
    from torch_geometric.data import Batch, Data
    from Model.llmal import build_llmal_model

    device = args.device or ("cuda:0" if torch.cuda.is_available() else "cpu")

    # 1) Nạp checkpoint tự chứa (đúng cách GNNEngine làm)
    t0 = time.perf_counter()
    ckpt = torch.load(args.checkpoint, map_location=device, weights_only=False)
    model = build_llmal_model(ckpt["cfg"], n_classes=ckpt["n_classes"],
                              in_channels=ckpt["in_channels"])
    model.load_state_dict(ckpt["model_state"])
    model.to(device).eval()
    labels = ckpt["cfg"]["labels"]
    max_nodes = ckpt["cfg"]["gnn"]["gat"].get("max_nodes")
    print(f"[1] Checkpoint OK ({time.perf_counter()-t0:.1f}s) — {len(labels)} họ: "
          f"{labels} | device={device}")

    # 2) Nhãn từ CSV (mapping giống Training/dataset.py: offset về 0-based)
    csv_path = _DATA_ROOT / "raw" / "csv" / "MalwareBazaar_Labels.csv"
    sha_to_label: dict[str, int] = {}
    with open(csv_path) as f:
        for row in csv.DictReader(f):
            sha_to_label[row["Malware SHA-256"].strip().lower()] = int(row["Label"])
    offset = min(sha_to_label.values())
    sha_to_label = {s: l - offset for s, l in sha_to_label.items()}

    # 3) Chọn n mẫu mỗi họ từ thư mục encoded (tensor thuần — không phải binary)
    enc_dir = _DATA_ROOT / "LLMal" / "encoded" / "bazaar"
    per_family: dict[int, list[pathlib.Path]] = {i: [] for i in range(len(labels))}
    for p in sorted(enc_dir.glob("*.pt")):
        lab = sha_to_label.get(p.stem)
        if lab is not None and len(per_family[lab]) < args.n:
            per_family[lab].append(p)
        if all(len(v) >= args.n for v in per_family.values()):
            break

    # 4) Inference từng mẫu, so nhãn
    n_total = n_correct = 0
    t0 = time.perf_counter()
    for lab, paths in per_family.items():
        for p in paths:
            d = torch.load(p, weights_only=False)
            x, ei, ea = d["node_features"], d["edge_index"], d["edge_attr"]
            if max_nodes is not None and x.shape[0] > max_nodes:
                x = x[:max_nodes]
                if ei.shape[1] > 0:
                    m = (ei[0] < max_nodes) & (ei[1] < max_nodes)
                    ei, ea = ei[:, m], ea[m]
            batch = Batch.from_data_list([Data(x=x, edge_index=ei, edge_attr=ea)]).to(device)
            with torch.no_grad():
                probs = F.softmax(model(batch)["logits"], dim=1)[0]
            pred = int(probs.argmax())
            n_total += 1
            n_correct += int(pred == lab)
            if pred != lab:
                print(f"    MISS {p.stem[:16]}…  đúng={labels[lab]}  "
                      f"đoán={labels[pred]} ({probs[pred]:.0%})")
    dt = time.perf_counter() - t0
    print(f"[2] Inference {n_total} mẫu ({dt:.1f}s, {dt/max(n_total,1)*1000:.0f} ms/mẫu) "
          f"— đúng {n_correct}/{n_total} ({n_correct/max(n_total,1):.0%})")

    ok = n_correct / max(n_total, 1) >= 0.9
    print("[3] KẾT QUẢ:", "PASS ✅" if ok else "FAIL ❌ (wiring sai hoặc checkpoint lệch)")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
