#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase 1b — khảo sát sâu sau probe: (1) kiểm chứng "dải drift" dưới ENCODER PRODUCTION,
(2) thử scorer thay thế cho benign-vs-known-malware.

Bối cảnh (kết quả probe_benign_ood.py):
  - Benign KHÔNG cụm trong Z (AUROC cụm benign = 0.214) → Option A prototype-benign chết.
  - Nhưng d_mal xếp 3 dải: bazaar ~4 < benign ~25 (max 531) << drift ~3733 (q5 2796).
  - ⚠ NGHI VẤN: drift .pt được encode bằng `aed_drift.pt` (configs/LLMal/encode_drift.yaml)
    còn production dùng `aed_bazaar.pt` → dải 3733 có thể là ARTIFACT lệch encoder.
    Cả claim "bazaar-vs-drift AUROC=1.0" của fit_ood_stats cũng nghi vấn theo.

Script này:
  1. Re-encode một subset CEG drift (JSON text phi thực thi, có sẵn trong
     data_malware/LLMal/ceg/drift) bằng ĐÚNG aed_bazaar + PalmTree như engine → Z drift
     "production" → đo lại d_mal. KHÔNG cần Ghidra (CEG có sẵn), không đụng binary nào.
  2. Trên Z đã lưu (probe_benign_ood_result.npz): thử relative Mahalanobis (Ren et al. 2021)
     và kNN distance (Sun et al. 2022) cho benign-vs-bazaar.
  3. In bảng AUROC tổng hợp → cơ sở chọn phương án.

Chạy:  cd malevo-prototype && .venv/bin/python scripts/explore_openset_scores.py
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import pathlib
import sys
import tempfile

import numpy as np

_MALEVO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_LLMAL_ROOT = pathlib.Path(os.environ.get(
    "MALEVO_LLMAL_ROOT", str(_MALEVO_ROOT / "LLMal" / "LLMal_package" / "LLMal")))
_DATA_ROOT = pathlib.Path(os.environ.get(
    "LLMAL_DATA_ROOT", str(_MALEVO_ROOT / "LLMal" / "LLMal_package" / "data_malware")))
_ARTIFACT = (_MALEVO_ROOT / "malevo-prototype" / "backend" / "engine"
             / "artifacts" / "ood_stats_bazaar.npz")
_CKPT = (_LLMAL_ROOT / "src/LLMal/Training/checkpoints/llmal"
         / "bazaar_20260512_152656" / "best.pt")
_SA = _LLMAL_ROOT / "src" / "LLMal" / "Static_Analysis"
_ENC = _LLMAL_ROOT / "src" / "LLMal" / "Encoder"
_PROBE_NPZ = _MALEVO_ROOT / "malevo-prototype" / "scripts" / "probe_benign_ood_result.npz"

for _p in (_ENC, _SA, _LLMAL_ROOT / "src" / "LLMal"):
    sys.path.insert(0, str(_p))

_EPS = 1e-4


def _maha(Z, mean, cov_inv):
    diff = Z - mean
    return np.sqrt(np.maximum(np.einsum("ij,jk,ik->i", diff, cov_inv, diff), 0.0))


def _min_maha(Z, means, cov_inv):
    return np.min(np.stack([_maha(Z, means[c], cov_inv)
                            for c in range(means.shape[0])]), axis=0)


def _auroc(pos, neg):
    scores = np.concatenate([pos, neg])
    order = scores.argsort()
    ranks = np.empty(len(scores), dtype=np.float64)
    ranks[order] = np.arange(1, len(scores) + 1)
    _, inv, counts = np.unique(scores, return_inverse=True, return_counts=True)
    avg_rank = np.zeros(len(counts))
    np.add.at(avg_rank, inv, ranks)
    avg_rank /= counts
    ranks = avg_rank[inv]
    n_pos = len(pos)
    u = ranks[:n_pos].sum() - n_pos * (n_pos + 1) / 2
    return u / (n_pos * len(neg))


def _knn_dist(Q, ref, k):
    """Khoảng cách L2 tới láng giềng thứ k trong ref, cho mỗi hàng của Q."""
    d2 = ((Q[:, None, :] - ref[None, :, :]) ** 2).sum(-1)  # (nq, nref)
    return np.sqrt(np.partition(d2, k - 1, axis=1)[:, k - 1])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default=None)
    ap.add_argument("--n-drift-reenc", type=int, default=300,
                    help="số CEG drift re-encode bằng aed_bazaar (đường production)")
    args = ap.parse_args()

    import torch
    from torch_geometric.data import Batch, Data
    from Model.llmal import build_llmal_model

    device = args.device or ("cuda:0" if torch.cuda.is_available() else "cpu")

    # ── Nạp Z probe + artifact ──────────────────────────────────────────────
    probe = np.load(_PROBE_NPZ, allow_pickle=True)
    Zb = probe["Z_benign"].astype(np.float64)     # (18,768) benign, encoder production
    Zm = probe["Z_bazaar"].astype(np.float64)     # (1000,768) bazaar .pt (aed_bazaar) ✓
    Zd_old = probe["Z_drift"].astype(np.float64)  # (1000,768) drift .pt (aed_drift) ⚠
    art = np.load(_ARTIFACT, allow_pickle=True)
    means = art["means"].astype(np.float64)
    cov_inv = art["cov_inv"].astype(np.float64)
    print(f"[1] Nạp Z probe: benign={Zb.shape} bazaar={Zm.shape} drift(aed_drift)={Zd_old.shape}")

    # ── Re-encode drift CEG bằng aed_bazaar (đường production) ─────────────
    ckpt = torch.load(str(_CKPT), map_location=device, weights_only=False)
    cfg = ckpt["cfg"]
    max_nodes = cfg["gnn"]["gat"].get("max_nodes")
    model = build_llmal_model(cfg, n_classes=ckpt["n_classes"],
                              in_channels=ckpt["in_channels"])
    model.load_state_dict(ckpt["model_state"])
    model.to(device).eval()
    for prm in model.parameters():
        prm.requires_grad_(False)

    from encode_graphs import encode_one
    from palmtree_adapter import PalmTreeAdapter
    from aed import load_encoder
    palmtree = PalmTreeAdapter(palmtree_root=str(_SA / "PalmTree"),
                               device=device, batch_size=512)
    aed = load_encoder(str(_ENC / "checkpoints" / "aed_bazaar.pt"),
                       embed_dim=64, device=device)
    amp = ((lambda: torch.autocast(device_type="cuda"))
           if device.startswith("cuda") else contextlib.nullcontext)

    ceg_dir = _DATA_ROOT / "LLMal" / "ceg" / "drift"
    ceg_files = sorted(f for f in os.listdir(ceg_dir) if f.endswith(".json"))
    step = max(1, len(ceg_files) // args.n_drift_reenc)
    ceg_files = ceg_files[::step][:args.n_drift_reenc]
    print(f"[2] Re-encode {len(ceg_files)} CEG drift bằng aed_bazaar (production path) …")
    Zd_new_list, skipped = [], 0
    for i, fn in enumerate(ceg_files):
        try:
            with open(ceg_dir / fn) as f:
                ceg = json.load(f)
            nodes = ceg.get("Nodes", [])
            if not nodes:
                skipped += 1
                continue
            if max_nodes is not None and len(nodes) > max_nodes:
                ceg = {"Nodes": nodes[:max_nodes], "Edges": ceg.get("Edges", [])}
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
                json.dump(ceg, tmp, separators=(",", ":"))
                p = tmp.name
            try:
                enc = encode_one(p, aed, palmtree, max_insns=128,
                                 device=device, amp_ctx=amp)
            finally:
                os.unlink(p)
            if enc is None:
                skipped += 1
                continue
            batch = Batch.from_data_list([Data(
                x=enc["node_features"], edge_index=enc["edge_index"],
                edge_attr=enc["edge_attr"])]).to(device)
            with torch.no_grad():
                Zd_new_list.append(
                    model(batch)["Z"].flatten(1)[0].cpu().numpy().astype(np.float32))
        except Exception as e:
            skipped += 1
            print(f"    - {fn}: LỖI {type(e).__name__}: {e}")
        finally:
            if device.startswith("cuda"):
                torch.cuda.empty_cache()
        if (i + 1) % 50 == 0:
            print(f"    … {i+1}/{len(ceg_files)} (ok={len(Zd_new_list)}, skip={skipped})")
    Zd_new = np.stack(Zd_new_list).astype(np.float64)
    print(f"    → Z drift (aed_bazaar): {Zd_new.shape} (skip={skipped})")

    # ── So sánh dải d_mal: drift cũ (aed_drift) vs mới (aed_bazaar) ────────
    d_m = _min_maha(Zm, means, cov_inv)
    d_b = _min_maha(Zb, means, cov_inv)
    d_old = _min_maha(Zd_old, means, cov_inv)
    d_new = _min_maha(Zd_new, means, cov_inv)
    print("\n[3] d_mal (min-Mahalanobis tới 6 họ) — kiểm chứng dải drift:")
    for name, d in [("bazaar (biết)", d_m), ("benign", d_b),
                    ("drift aed_drift (CŨ ⚠)", d_old), ("drift aed_bazaar (THẬT)", d_new)]:
        print(f"    {name:24s}: q5={np.percentile(d,5):8.1f}  median={np.median(d):8.1f}  "
              f"q95={np.percentile(d,95):8.1f}  max={d.max():8.1f}")
    print(f"    AUROC drift>bazaar : cũ={_auroc(d_old, d_m):.3f}  MỚI={_auroc(d_new, d_m):.3f}")
    print(f"    AUROC drift>benign : cũ={_auroc(d_old, d_b):.3f}  MỚI={_auroc(d_new, d_b):.3f}"
          "   ⭐ (dải zero-day có thật không?)")
    print(f"    AUROC benign>bazaar: {_auroc(d_b, d_m):.3f}")

    # ── Scorer thay thế cho benign-vs-bazaar (trên Z production) ───────────
    print("\n[4] Scorer thay thế (benign-vs-known-malware là bài toán khó còn lại):")
    # (a) Relative Mahalanobis (Ren et al. 2021): d_mal² − d_background²
    mu0 = Zm.mean(0)
    resid = Zm - mu0
    cov0 = resid.T @ resid / max(1, len(Zm) - 1)
    cov0 += _EPS * np.trace(cov0) / cov0.shape[0] * np.eye(cov0.shape[0])
    cov0_inv = np.linalg.inv(cov0)
    def rmd(Z):
        return (_min_maha(Z, means, cov_inv) ** 2) - (_maha(Z, mu0, cov0_inv) ** 2)
    r_b, r_m, r_dn = rmd(Zb), rmd(Zm), rmd(Zd_new)
    print(f"    RMD  : benign>bazaar AUROC={_auroc(r_b, r_m):.3f}  "
          f"drift>bazaar={_auroc(r_dn, r_m):.3f}  drift>benign={_auroc(r_dn, r_b):.3f}")
    # (b) kNN distance (Sun et al. 2022), ref = 1000 bazaar Z
    for k in (1, 5, 10):
        k_b = _knn_dist(Zb, Zm, k)
        k_dn = _knn_dist(Zd_new, Zm, k)
        # kNN của bazaar: leave-one-out (điểm nằm trong ref) → lấy láng giềng k+1
        k_m = _knn_dist(Zm, Zm, k + 1)
        print(f"    kNN k={k:2d}: benign>bazaar AUROC={_auroc(k_b, k_m):.3f}  "
              f"drift>bazaar={_auroc(k_dn, k_m):.3f}  drift>benign={_auroc(k_dn, k_b):.3f}")

    # ── Lưu để dùng tiếp ────────────────────────────────────────────────────
    out = _MALEVO_ROOT / "malevo-prototype" / "scripts" / "explore_openset_result.npz"
    np.savez(out, Z_drift_aedbazaar=Zd_new.astype(np.float32),
             d_bazaar=d_m, d_benign=d_b, d_drift_old=d_old, d_drift_new=d_new)
    print(f"\n[5] Lưu → {out.name}")
    return 0


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(rc)
