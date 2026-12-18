#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sweep lại ngưỡng zero-day: novelty (Mahalanobis) + softmax phụ.

Trả lời câu hỏi "ngưỡng bao nhiêu là hợp lý" bằng số đo trên hai phân phối:
  - IN-DIST : bazaar (6 họ model ĐÃ học) → FPR (mã độc họ quen bị gắn cờ zero-day oan).
              Softmax lấy OUT-OF-FOLD (fold{k}.pt + fold_assignments.json) nên không rò rỉ.
  - OOD     : drift (7 họ model CHƯA học) → recall họ lạ. Bắt buộc đi ĐÚNG đường sản phẩm:
              CEG JSON → PalmTree + aed_bazaar → best.pt. KHÔNG dùng encoded/drift/*.pt vì
              chúng encode bằng aed_drift → lệch encoder, thổi phồng khoảng cách ~60×
              (xem engine/ood.py và Report nghien cuu lai nguong zero-day 24_7_2026.md).

AN TOÀN: chỉ đọc tensor .pt đã encode + CEG JSON (phi thực thi). Không chạy binary nào.

Chạy (máy lab, ~15 phút tổng, cần GPU cho phase b):
    cd malevo-prototype
    .venv/bin/python scripts/sweep_zeroday_thresholds.py a --out /tmp/zd_indist.npz
    .venv/bin/python scripts/sweep_zeroday_thresholds.py b --out /tmp/zd_ood.npz --n-drift 700
    .venv/bin/python scripts/sweep_zeroday_thresholds.py sweep --in-dist /tmp/zd_indist.npz \
        --ood /tmp/zd_ood.npz
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import json
import math
import os
import pathlib
import sys
import tempfile
import time

import numpy as np

_MALEVO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_LLMAL_ROOT = pathlib.Path(os.environ.get(
    "MALEVO_LLMAL_ROOT", str(_MALEVO_ROOT / "LLMal" / "LLMal_package" / "LLMal")))
_DATA_ROOT = pathlib.Path(os.environ.get(
    "LLMAL_DATA_ROOT", str(_MALEVO_ROOT / "LLMal" / "LLMal_package" / "data_malware")))
_ARTIFACT = (_MALEVO_ROOT / "malevo-prototype" / "backend" / "engine" / "artifacts"
             / "ood_stats_bazaar.npz")
_RUN = _LLMAL_ROOT / "src/LLMal/Training/checkpoints/llmal/bazaar_20260512_152656"
_SMALL_GRAPH = 200   # khớp MALEVO_SMALL_GRAPH_NODES — dải "đồ thị thật"

for _p in (_LLMAL_ROOT / "src" / "LLMal" / "Encoder",
           _LLMAL_ROOT / "src" / "LLMal" / "Static_Analysis",
           _LLMAL_ROOT / "src" / "LLMal"):
    sys.path.insert(0, str(_p))


# ── tiện ích chung ──────────────────────────────────────────────────────────
def _load_model(path, device):
    import torch
    from Model.llmal import build_llmal_model
    ck = torch.load(str(path), map_location=device, weights_only=False)
    m = build_llmal_model(ck["cfg"], n_classes=ck["n_classes"], in_channels=ck["in_channels"])
    m.load_state_dict(ck["model_state"])
    m.to(device).eval()
    return m, ck["cfg"]


def _calibrator():
    """(hàm novelty, means, cov_inv) đọc từ artifact ĐANG deploy — y hệt engine/ood.py."""
    a = np.load(_ARTIFACT, allow_pickle=True)
    dp = a["dist_pct"].astype(np.float64)
    q50 = max(dp[50], 1e-6)
    q99 = max(dp[99], q50 * 1.01)
    log_c, log_s = math.log(q99), max(math.log(q99) - math.log(q50), 0.5)
    f = lambda d: 1.0 / (1.0 + np.exp(-(np.log(np.maximum(d, 1e-6)) - log_c) / log_s * 2.0))
    return f, a["means"].astype(np.float64), a["cov_inv"].astype(np.float64), (q50, q99)


def _min_maha(Z, means, cov_inv):
    best = None
    for c in range(means.shape[0]):
        df = Z.astype(np.float64) - means[c]
        d2 = np.einsum("ij,jk,ik->i", df, cov_inv, df)
        best = d2 if best is None else np.minimum(best, d2)
    return np.sqrt(np.maximum(best, 0.0))


def _auroc(pos, neg):
    s = np.concatenate([pos, neg])
    order = s.argsort()
    r = np.empty(len(s), np.float64)
    r[order] = np.arange(1, len(s) + 1)
    _, inv, cnt = np.unique(s, return_inverse=True, return_counts=True)
    ar = np.zeros(len(cnt))
    np.add.at(ar, inv, r)
    ar /= cnt
    r = ar[inv]
    n = len(pos)
    return (r[:n].sum() - n * (n + 1) / 2) / (n * len(neg))


# ── phase A: in-distribution (bazaar) ───────────────────────────────────────
def phase_a(args) -> int:
    import torch
    import torch.nn.functional as F
    from torch_geometric.data import Batch, Data

    dev = args.device or ("cuda:0" if torch.cuda.is_available() else "cpu")
    best, cfg = _load_model(_RUN / "best.pt", dev)
    labels = list(cfg["labels"])
    max_nodes = cfg["gnn"]["gat"].get("max_nodes")
    folds = {k.lower(): v for k, v in json.load(open(_RUN / "fold_assignments.json")).items()}

    sha2lab, shalen = {}, None
    with open(_DATA_ROOT / "raw" / "csv" / "MalwareBazaar_Labels.csv") as f:
        for row in csv.DictReader(f):
            s = row["Malware SHA-256"].strip().lower()
            shalen = shalen or len(s)
            sha2lab[s] = int(row["Label"])
    off = min(sha2lab.values())

    enc_dir = _DATA_ROOT / "LLMal" / "encoded" / "bazaar"
    items = []
    for fn in sorted(os.listdir(enc_dir)):
        if fn.endswith(".pt") and (lab := sha2lab.get(fn[:-3][:shalen].lower())) is not None:
            items.append((enc_dir / fn, fn[:-3][:shalen].lower(), lab - off))
    print(f"[A] {len(items)} mẫu bazaar | labels={labels} | dev={dev}", flush=True)

    n = len(items)
    out = {k: np.zeros(n, t) for k, t in (("p_best", np.float32), ("p_oof", np.float32),
                                          ("pred_best", np.int64), ("pred_oof", np.int64),
                                          ("n_nodes", np.int64))}
    out["p_oof"][:] = np.nan
    Z = np.zeros((n, 768), np.float32)
    by_fold = {}
    for i, it in enumerate(items):
        by_fold.setdefault(folds.get(it[1]), []).append(i)

    t0 = time.time()
    for fk, idxs in sorted(by_fold.items(), key=lambda kv: (kv[0] is None, kv[0])):
        fm = _load_model(_RUN / f"fold{fk}.pt", dev)[0] if fk is not None else None
        for j, i in enumerate(idxs):
            d = torch.load(str(items[i][0]), weights_only=False)
            x, ei, ea = d["node_features"], d["edge_index"], d["edge_attr"]
            if max_nodes and x.shape[0] > max_nodes:      # cắt y hệt engine
                x = x[:max_nodes]
                if ei.shape[1] > 0:
                    m = (ei[0] < max_nodes) & (ei[1] < max_nodes)
                    ei, ea = ei[:, m], ea[m]
            out["n_nodes"][i] = int(x.shape[0])
            b = Batch.from_data_list([Data(x=x, edge_index=ei, edge_attr=ea)]).to(dev)
            with torch.no_grad():
                o = best(b)
                pr = F.softmax(o["logits"], 1)[0].cpu().numpy()
                Z[i] = o["Z"].flatten(1)[0].cpu().numpy()
                out["p_best"][i], out["pred_best"][i] = pr.max(), pr.argmax()
                if fm is not None:
                    pf = F.softmax(fm(b)["logits"], 1)[0].cpu().numpy()
                    out["p_oof"][i], out["pred_oof"][i] = pf.max(), pf.argmax()
            if (j + 1) % 200 == 0:
                print(f"    fold={fk} {j+1}/{len(idxs)} ({time.time()-t0:.0f}s)", flush=True)
        del fm
        if dev.startswith("cuda"):
            torch.cuda.empty_cache()

    novf, means, cov_inv, _ = _calibrator()
    dist = _min_maha(Z, means, cov_inv)
    y = np.array([it[2] for it in items], np.int64)
    np.savez(args.out, Z=Z, dist=dist, novelty=novf(dist), ytrue=y,
             shas=np.array([it[1] for it in items]), labels=np.array(labels), **out)
    ok = ~np.isnan(out["p_oof"])
    print(f"[A✓] {args.out} ({time.time()-t0:.0f}s) | acc best={np.mean(out['pred_best']==y):.4f} "
          f"OOF={np.mean(out['pred_oof'][ok]==y[ok]):.4f} | novelty max={novf(dist).max():.3f}")
    return 0


# ── phase B: OOD thật (drift, đường sản phẩm) ───────────────────────────────
def phase_b(args) -> int:
    import torch
    import torch.nn.functional as F
    from torch_geometric.data import Batch, Data
    from aed import load_encoder
    from encode_graphs import encode_one
    from palmtree_adapter import PalmTreeAdapter

    dev = args.device or ("cuda:0" if torch.cuda.is_available() else "cpu")
    model, cfg = _load_model(_RUN / "best.pt", dev)
    labels = list(cfg["labels"])
    max_nodes = cfg["gnn"]["gat"].get("max_nodes")
    sa = _LLMAL_ROOT / "src" / "LLMal" / "Static_Analysis"
    palm = PalmTreeAdapter(palmtree_root=str(sa / "PalmTree"), device=dev, batch_size=512)
    aed = load_encoder(str(_LLMAL_ROOT / "src/LLMal/Encoder/checkpoints/aed_bazaar.pt"),
                       embed_dim=64, device=dev)
    amp = ((lambda: torch.autocast(device_type="cuda")) if dev.startswith("cuda")
           else contextlib.nullcontext)

    meta = {r["Malware SHA-256"].strip().lower(): (r["Family"], r["State"])
            for r in csv.DictReader(open(_DATA_ROOT / "raw" / "csv" / "MalwareDrift_Lables.csv"))}
    ceg_dir = _DATA_ROOT / "LLMal" / "ceg" / "drift"
    files = sorted(f for f in os.listdir(ceg_dir) if f.endswith(".json"))
    files = files[::max(1, len(files) // args.n_drift)][:args.n_drift]
    print(f"[B] {len(files)} CEG drift | dev={dev}", flush=True)

    rows, Zs, t0 = [], [], time.time()
    for i, fn in enumerate(files):
        sha = pathlib.Path(fn).stem.lower()
        ceg = json.load(open(ceg_dir / fn))
        nodes = ceg.get("Nodes", [])
        if not nodes:
            continue
        n_total = len(nodes)
        if max_nodes and n_total > max_nodes:
            ceg = {"Nodes": nodes[:max_nodes], "Edges": ceg.get("Edges", [])}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
            json.dump(ceg, tmp, separators=(",", ":"))
            p = tmp.name
        try:
            enc = encode_one(p, aed, palm, max_insns=128, device=dev, amp_ctx=amp)
        finally:
            os.unlink(p)
        if enc is None:
            continue
        b = Batch.from_data_list([Data(x=enc["node_features"], edge_index=enc["edge_index"],
                                       edge_attr=enc["edge_attr"])]).to(dev)
        with torch.no_grad():
            o = model(b)
            pr = F.softmax(o["logits"], 1)[0].cpu().numpy()
            Zs.append(o["Z"].flatten(1)[0].cpu().numpy().astype(np.float32))
        fam, state = meta.get(sha, ("?", "?"))
        rows.append((sha, fam, state, float(pr.max()), int(pr.argmax()),
                     min(n_total, max_nodes or n_total)))
        if dev.startswith("cuda"):
            torch.cuda.empty_cache()
        if (i + 1) % 50 == 0:
            print(f"    {i+1}/{len(files)} ok={len(rows)} ({time.time()-t0:.0f}s)", flush=True)

    Z = np.stack(Zs)
    novf, means, cov_inv, _ = _calibrator()
    dist = _min_maha(Z, means, cov_inv)
    np.savez(args.out, Z=Z, dist=dist, novelty=novf(dist),
             shas=np.array([r[0] for r in rows]), fam=np.array([r[1] for r in rows]),
             state=np.array([r[2] for r in rows]),
             p_top=np.array([r[3] for r in rows], np.float32),
             pred=np.array([r[4] for r in rows], np.int64),
             n_nodes=np.array([r[5] for r in rows], np.int64), labels=np.array(labels))
    nov = novf(dist)
    print(f"[B✓] {args.out} n={len(rows)} ({time.time()-t0:.0f}s) | novelty median="
          f"{np.median(nov):.3f} q95={np.percentile(nov,95):.3f}")
    return 0


# ── phase sweep: bảng quyết định ────────────────────────────────────────────
def phase_sweep(args) -> int:
    A, B = np.load(args.in_dist, allow_pickle=True), np.load(args.ood, allow_pickle=True)
    ni, no = A["novelty"], B["novelty"]
    po, pb, pd = A["p_oof"], A["p_best"], B["p_top"]
    nni, nno = A["n_nodes"], B["n_nodes"]
    ok = ~np.isnan(po)
    labels = [str(x) for x in A["labels"]]
    _, _, _, (q50, q99) = _calibrator()

    print(f"n in-dist={len(ni)} (bazaar, {len(labels)} họ đã học) | n OOD={len(no)} (drift, họ lạ)")
    print(f"\n[1] Thang novelty: q50 khoảng cách={q50:.2f} → nov 0.5 neo ở q99={q99:.2f}")
    print("    novelty → khoảng cách (bội số q99):")
    for t in (0.4, 0.5, 0.55, 0.6, 0.7, 0.8, 0.9, 0.96):
        d = math.exp(math.log(t / (1 - t)) * max(math.log(q99) - math.log(q50), 0.5) / 2
                     + math.log(q99))
        print(f"      {t:.2f} → d={d:9.1f}  ({d/q99:6.2f}× q99)")
    print(f"\n    in-dist novelty: q50={np.median(ni):.3f} q95={np.percentile(ni,95):.3f} "
          f"q99={np.percentile(ni,99):.3f} MAX={ni.max():.3f}")
    print(f"    OOD     novelty: q50={np.median(no):.3f} q95={np.percentile(no,95):.3f} "
          f"min={no.min():.3f}")
    print(f"    AUROC novelty={_auroc(no, ni):.4f} | AUROC 1-softmax={_auroc(1-pd, 1-po[ok]):.4f}")

    mi, mo = nni >= _SMALL_GRAPH, nno >= _SMALL_GRAPH
    print(f"\n[2] SWEEP T_nov — FPR(in-dist) / recall(OOD) / recall(OOD chỉ ≥{_SMALL_GRAPH} node)")
    print(f"{'T_nov':>6} {'FPR':>8} {'recall':>8} {'recall≥200':>11}")
    for t in (0.40, 0.45, 0.50, 0.52, 0.55, 0.60, 0.70, 0.80, 0.90):
        print(f"{t:6.2f} {(ni>=t).mean()*100:7.2f}% {(no>=t).mean()*100:7.2f}% "
              f"{(no[mo]>=t).mean()*100:10.2f}%")

    print(f"\n[3] Novelty vs cỡ đồ thị (đỉnh thang = artifact đồ thị suy biến?)")
    print(f"    corr(novelty, log n_nodes): in-dist={np.corrcoef(ni,np.log(np.maximum(nni,1)))[0,1]:+.3f}"
          f"  OOD={np.corrcoef(no,np.log(np.maximum(nno,1)))[0,1]:+.3f}")
    for lo, hi in ((0, 10), (10, 50), (50, 200), (200, 1000), (1000, 5001)):
        m = (nno >= lo) & (nno < hi)
        if m.sum():
            print(f"      OOD {lo:5d}-{hi:<5d} n={m.sum():4d} med={np.median(no[m]):.3f} "
                  f"%≥0.6={(no[m]>=0.6).mean()*100:5.1f}%")

    print(f"\n[4] Luật OR đang chạy (zero_day = nov≥T_nov OR softmax<T_sm), chỉ đồ thị ≥{_SMALL_GRAPH} node")
    print("     FPR(production best.pt) / recall(OOD)")
    tss = (0.0, 0.55, 0.60, 0.70)
    print("        " + "".join(f"{'T_sm='+format(s,'.2f'):>16}" for s in tss))
    for tn in (0.45, 0.50, 0.52, 0.55, 0.60):
        cells = []
        for ts in tss:
            f = ((ni[mi] >= tn) | (pb[mi] < ts)).mean() * 100
            r = ((no[mo] >= tn) | (pd[mo] < ts)).mean() * 100
            cells.append(f"{f:5.1f}% /{r:6.1f}%")
        print(f"T_nov={tn:.2f}" + "".join(f"{c:>16}" for c in cells))

    print("\n[5] Recall OOD theo họ (đường sản phẩm)")
    fams = np.array([str(x) for x in B["fam"]])
    print(f"{'họ':11s} {'n':>4} " + "".join(f"{'T='+format(t,'.2f'):>9}" for t in (0.4, 0.5, 0.6)))
    for f in sorted(set(fams)):
        m = fams == f
        print(f"{f:11s} {m.sum():4d} " + "".join(f"{(no[m]>=t).mean()*100:8.1f}%"
                                                 for t in (0.4, 0.5, 0.6)))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="phase", required=True)
    a = sub.add_parser("a", help="in-distribution (bazaar, softmax out-of-fold)")
    a.add_argument("--out", default="/tmp/zd_indist.npz")
    a.add_argument("--device", default=None)
    b = sub.add_parser("b", help="OOD thật (drift qua đường sản phẩm aed_bazaar)")
    b.add_argument("--out", default="/tmp/zd_ood.npz")
    b.add_argument("--n-drift", type=int, default=700)
    b.add_argument("--device", default=None)
    s = sub.add_parser("sweep", help="in bảng quyết định ngưỡng")
    s.add_argument("--in-dist", default="/tmp/zd_indist.npz")
    s.add_argument("--ood", default="/tmp/zd_ood.npz")
    args = ap.parse_args()
    return {"a": phase_a, "b": phase_b, "sweep": phase_sweep}[args.phase](args)


if __name__ == "__main__":
    raise SystemExit(main())
