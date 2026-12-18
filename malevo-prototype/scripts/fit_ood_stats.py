#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fit thống kê OOD (Mahalanobis trong không gian component Z của LLMal).

Ý tưởng (đúng tinh thần bài báo — dùng chính biểu diễn decorrelated Z mà LLMal tạo ra):
mỗi họ đã biết là một cụm trong không gian Z (768 = K·d' = 4·192). Một mẫu "lạ" (họ mới /
biến thể zero-day) sẽ nằm XA mọi cụm → khoảng cách Mahalanobis tới centroid gần nhất lớn.

Sản phẩm: `backend/engine/artifacts/ood_stats_bazaar.npz` gồm:
    means        (C, 768)  centroid mỗi họ
    cov_inv      (768,768)  nghịch đảo hiệp phương sai gộp (pooled, shrinkage)
    dist_pct     (101,)     percentile 0..100 của khoảng cách trên tập train (để calibrate 0-1)
    labels       (C,)       tên họ
Artifact CHỈ chứa số liệu thống kê (không có byte malware nào) → commit được.

AN TOÀN: chỉ đọc tensor .pt đã encode sẵn (không phải file thực thi) + CSV nhãn.

Chạy:  cd malevo-prototype && .venv/bin/python scripts/fit_ood_stats.py
"""
from __future__ import annotations

import argparse
import csv
import os
import pathlib
import sys

import numpy as np

_MALEVO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_LLMAL_ROOT = pathlib.Path(os.environ.get(
    "MALEVO_LLMAL_ROOT", str(_MALEVO_ROOT / "LLMal" / "LLMal_package" / "LLMal")))
_DATA_ROOT = pathlib.Path(os.environ.get(
    "LLMAL_DATA_ROOT", str(_MALEVO_ROOT / "LLMal" / "LLMal_package" / "data_malware")))
_ARTIFACT_DIR = _MALEVO_ROOT / "malevo-prototype" / "backend" / "engine" / "artifacts"
_CKPT = (_LLMAL_ROOT / "src/LLMal/Training/checkpoints/llmal"
         / "bazaar_20260512_152656" / "best.pt")

for _p in (_LLMAL_ROOT / "src" / "LLMal" / "Encoder",
           _LLMAL_ROOT / "src" / "LLMal" / "Static_Analysis",
           _LLMAL_ROOT / "src" / "LLMal"):
    sys.path.insert(0, str(_p))

_EPS = 1e-4  # shrinkage đường chéo cho ổn định số học


# ── Trích Z cho một tập tensor đã encode ────────────────────────────────────
def _extract_Z(model, device, items):
    """items: list[(pt_path, label)] → (Z_flat np.float32 [n,768], labels np.int [n])."""
    import torch
    from torch_geometric.data import Batch, Data

    max_nodes = model_cfg["gnn"]["gat"].get("max_nodes")
    Zs, ys = [], []
    for path, lab in items:
        d = torch.load(path, weights_only=False)
        x, ei, ea = d["node_features"], d["edge_index"], d["edge_attr"]
        if max_nodes is not None and x.shape[0] > max_nodes:
            x = x[:max_nodes]
            if ei.shape[1] > 0:
                m = (ei[0] < max_nodes) & (ei[1] < max_nodes)
                ei, ea = ei[:, m], ea[m]
        batch = Batch.from_data_list([Data(x=x, edge_index=ei, edge_attr=ea)]).to(device)
        with torch.no_grad():
            Z = model(batch)["Z"].flatten(1)[0].cpu().numpy()  # (768,)
        Zs.append(Z.astype(np.float32))
        ys.append(lab)
    return np.stack(Zs), np.array(ys, dtype=np.int64)


# ── Fit centroid + hiệp phương sai gộp (LDA-style) ──────────────────────────
def _fit(Z, y, n_classes):
    means = np.stack([Z[y == c].mean(0) for c in range(n_classes)])  # (C,768)
    resid = Z - means[y]                                             # trừ centroid họ
    d = Z.shape[1]
    cov = resid.T @ resid / max(1, (len(Z) - n_classes))            # pooled within-class
    cov += _EPS * np.trace(cov) / d * np.eye(d)                     # shrinkage đường chéo
    cov_inv = np.linalg.inv(cov).astype(np.float32)
    return means.astype(np.float32), cov_inv


def _min_mahalanobis(Z, means, cov_inv):
    """Khoảng cách Mahalanobis tới centroid gần nhất, cho mỗi hàng của Z → (n,)."""
    best = None
    for c in range(means.shape[0]):
        diff = Z - means[c]                         # (n,768)
        d2 = np.einsum("ij,jk,ik->i", diff, cov_inv, diff)  # (n,)
        best = d2 if best is None else np.minimum(best, d2)
    return np.sqrt(np.maximum(best, 0.0))


def _auroc(pos, neg):
    """AUROC = P(score(pos) > score(neg)) qua thống kê hạng Mann-Whitney (không cần sklearn)."""
    scores = np.concatenate([pos, neg])
    order = scores.argsort()
    ranks = np.empty(len(scores), dtype=np.float64)
    ranks[order] = np.arange(1, len(scores) + 1)
    # xử lý ties bằng hạng trung bình
    _, inv, counts = np.unique(scores, return_inverse=True, return_counts=True)
    avg_rank = np.zeros(len(counts))
    np.add.at(avg_rank, inv, ranks)
    avg_rank /= counts
    ranks = avg_rank[inv]
    n_pos = len(pos)
    u = ranks[:n_pos].sum() - n_pos * (n_pos + 1) / 2
    return u / (n_pos * len(neg))


def _extract_Z_ceg(model, device, ceg_dir, n_max):
    """Trích Z cho CEG JSON (chưa encode) qua ĐÚNG đường production: PalmTree + aed_bazaar
    → encode_one → model. Dùng cho validation drift (encoded/drift/*.pt dùng aed_drift,
    không so sánh được). CEG là dữ liệu text phi thực thi — an toàn."""
    import contextlib
    import json
    import tempfile

    import torch
    from torch_geometric.data import Batch, Data
    from encode_graphs import encode_one
    from palmtree_adapter import PalmTreeAdapter
    from aed import load_encoder

    sa = _LLMAL_ROOT / "src" / "LLMal" / "Static_Analysis"
    enc_dir = _LLMAL_ROOT / "src" / "LLMal" / "Encoder"
    palmtree = PalmTreeAdapter(palmtree_root=str(sa / "PalmTree"),
                               device=device, batch_size=512)
    aed = load_encoder(str(enc_dir / "checkpoints" / "aed_bazaar.pt"),
                       embed_dim=64, device=device)
    amp = ((lambda: torch.autocast(device_type="cuda"))
           if device.startswith("cuda") else contextlib.nullcontext)
    max_nodes = model_cfg["gnn"]["gat"].get("max_nodes")

    files = sorted(f for f in os.listdir(ceg_dir) if f.endswith(".json"))
    step = max(1, len(files) // n_max)
    files = files[::step][:n_max]
    Zs = []
    for fn in files:
        with open(os.path.join(str(ceg_dir), fn)) as f:
            ceg = json.load(f)
        nodes = ceg.get("Nodes", [])
        if not nodes:
            continue
        if max_nodes is not None and len(nodes) > max_nodes:
            ceg = {"Nodes": nodes[:max_nodes], "Edges": ceg.get("Edges", [])}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
            json.dump(ceg, tmp, separators=(",", ":"))
            p = tmp.name
        try:
            enc = encode_one(p, aed, palmtree, max_insns=128, device=device, amp_ctx=amp)
        finally:
            os.unlink(p)
        if enc is None:
            continue
        batch = Batch.from_data_list([Data(x=enc["node_features"],
                                           edge_index=enc["edge_index"],
                                           edge_attr=enc["edge_attr"])]).to(device)
        with torch.no_grad():
            Zs.append(model(batch)["Z"].flatten(1)[0].cpu().numpy().astype(np.float32))
        if device.startswith("cuda"):
            torch.cuda.empty_cache()
    return np.stack(Zs)


def _load_items(encoded_dir, csv_path):
    sha_to_label, sha_len = {}, None
    with open(csv_path) as f:
        for row in csv.DictReader(f):
            sha = row["Malware SHA-256"].strip().lower()
            sha_len = sha_len or len(sha)
            sha_to_label[sha] = int(row["Label"])
    offset = min(sha_to_label.values())
    items = []
    for fn in sorted(os.listdir(encoded_dir)):
        if not fn.endswith(".pt"):
            continue
        lab = sha_to_label.get(fn[:-3][:sha_len])
        if lab is not None:
            items.append((os.path.join(encoded_dir, fn), lab - offset))
    return items


model_cfg = None  # gán trong main (dùng bởi _extract_Z)


def main() -> int:
    global model_cfg
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default=None)
    ap.add_argument("--skip-drift", action="store_true",
                    help="bỏ kiểm tra OOD chéo bazaar-vs-drift (nếu chưa có ceg/drift)")
    ap.add_argument("--n-drift", type=int, default=300,
                    help="số CEG drift re-encode bằng aed_bazaar cho validation 2")
    args = ap.parse_args()

    import torch
    from Model.llmal import build_llmal_model

    device = args.device or ("cuda:0" if torch.cuda.is_available() else "cpu")
    ckpt = torch.load(str(_CKPT), map_location=device, weights_only=False)
    model_cfg = ckpt["cfg"]
    labels = list(model_cfg["labels"])
    n_classes = ckpt["n_classes"]
    model = build_llmal_model(model_cfg, n_classes=n_classes, in_channels=ckpt["in_channels"])
    model.load_state_dict(ckpt["model_state"])
    model.to(device).eval()
    print(f"[1] Model OK — {n_classes} họ: {labels} | device={device}")

    items = _load_items(str(_DATA_ROOT / "LLMal" / "encoded" / "bazaar"),
                        str(_DATA_ROOT / "raw" / "csv" / "MalwareBazaar_Labels.csv"))
    Z, y = _extract_Z(model, device, items)
    print(f"[2] Trích Z: {Z.shape} từ {len(items)} mẫu bazaar")

    # ── Fit chính thức trên toàn bộ bazaar ──────────────────────────────────
    means, cov_inv = _fit(Z, y, n_classes)
    dist = _min_mahalanobis(Z, means, cov_inv)
    dist_pct = np.percentile(dist, np.arange(101)).astype(np.float32)
    print(f"[3] Khoảng cách train: q50={dist_pct[50]:.2f} q95={dist_pct[95]:.2f} "
          f"q99={dist_pct[99]:.2f} max={dist.max():.2f}")

    # ── Validation 1: leave-one-family-out (trong bazaar) ───────────────────
    print("\n[4] Validation leave-one-family-out (novelty phải cao cho họ bị giữ lại):")
    aurocs = []
    for h in range(n_classes):
        tr = y != h
        m_h, ci_h = _fit(Z[tr], _reindex(y[tr], h, n_classes), n_classes - 1)
        d_held = _min_mahalanobis(Z[y == h], m_h, ci_h)   # họ "lạ"
        d_known = _min_mahalanobis(Z[tr], m_h, ci_h)       # 5 họ đã biết
        a = _auroc(d_held, d_known)
        aurocs.append(a)
        print(f"    giữ lại {labels[h]:10s}: AUROC={a:.3f}  "
              f"(median lạ={np.median(d_held):.1f} vs biết={np.median(d_known):.1f})")
    print(f"    → AUROC trung bình: {np.mean(aurocs):.3f}")

    # ── Validation 2: bazaar (in-dist) vs drift (OOD thật — model chưa từng train) ──
    # ⚠ KHÔNG dùng encoded/drift/*.pt: chúng được encode bằng `aed_drift.pt`
    # (configs/LLMal/encode_drift.yaml) còn suy luận production dùng `aed_bazaar.pt` →
    # khoảng cách bị thổi phồng do lệch encoder (phát hiện 17/7: AUROC "1.000" cũ là
    # artifact; đo đúng đường production ≈ 0.93). Ở đây re-encode CEG drift (JSON
    # phi thực thi, có sẵn) bằng đúng aed_bazaar như engine làm với file thật.
    ceg_drift = _DATA_ROOT / "LLMal" / "ceg" / "drift"
    if not args.skip_drift and ceg_drift.is_dir():
        Zd = _extract_Z_ceg(model, device, ceg_drift, args.n_drift)
        d_drift = _min_mahalanobis(Zd, means, cov_inv)
        a_cross = _auroc(d_drift, dist)
        print(f"\n[5] OOD thật bazaar-vs-drift (drift = họ model CHƯA từng thấy, "
              f"re-encode aed_bazaar):")
        print(f"    AUROC={a_cross:.3f}  (median drift={np.median(d_drift):.1f} "
              f"vs bazaar={np.median(dist):.1f}, n_drift={len(Zd)})")
    else:
        print("\n[5] Bỏ qua kiểm tra drift.")

    # ── Lưu artifact ────────────────────────────────────────────────────────
    _ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    out = _ARTIFACT_DIR / "ood_stats_bazaar.npz"
    np.savez(out, means=means, cov_inv=cov_inv, dist_pct=dist_pct,
             labels=np.array(labels), method="mahalanobis-Z", eps=np.float32(_EPS))
    print(f"\n[6] Lưu artifact → {out}  ({out.stat().st_size/1e6:.1f} MB)")
    ok = np.mean(aurocs) >= 0.7
    print("[7] KẾT QUẢ:", "PASS ✅ (novelty score bắt được họ lạ)" if ok
          else "FAIL ❌ (Z-space không tách được họ lạ — cần xem lại)")
    return 0 if ok else 1


def _reindex(y_sub, removed, n_classes):
    """Dồn nhãn về liên tục [0..n_classes-2] sau khi bỏ 1 họ (cho _fit)."""
    remap = {c: (c if c < removed else c - 1) for c in range(n_classes) if c != removed}
    return np.array([remap[v] for v in y_sub], dtype=np.int64)


if __name__ == "__main__":
    raise SystemExit(main())
