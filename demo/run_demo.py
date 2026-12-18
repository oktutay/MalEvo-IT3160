#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MalEvo — chạy MODEL THẬT cho demo/thao tác nhanh qua CLI (không qua web UI).

CLI chỉ chạy PHÂN LOẠI + novelty + giải thích. ATT&CK (capa) và báo cáo AI (LLM) chỉ có
trên WEB (cần subprocess capa / gọi OpenAI) — xem demo/README.md. Backend mặc định cls-only:
ra họ mã độc + %, KHÔNG kết luận benign (kể cả với file lành).

  1. PE thật (đường đầy đủ Ghidra→CEG→model, ~12s/file CPU):
       python demo/run_demo.py demo/benign/installer-A.exe

  2. MALWARE đã ENCODE (tensor .pt phi thực thi — tức thì, KHÔNG có file chạy được):
       python demo/run_demo.py --encoded demo/malware/njrat__000e...pt
     → chạy model trên tensor, in họ + novelty + verdict THẬT. Cách demo malware thật
       AN TOÀN (không đặt file .exe malware vào cây làm việc — quy tắc an toàn của dự án (chỉ phân tích tĩnh)).

AN TOÀN: chế độ (1) chỉ parse tĩnh PE; chế độ (2) chỉ đọc tensor số (không thực thi).
"""
from __future__ import annotations

import argparse
import os
import pathlib
import sys

_MALEVO_ROOT = pathlib.Path(__file__).resolve().parents[1]
_BACKEND = _MALEVO_ROOT / "malevo-prototype"
sys.path.insert(0, str(_BACKEND))


def _print_result(d: dict) -> None:
    print("\n" + "=" * 60)
    print(f"  VERDICT : {d.get('verdict', '?').upper()}   ({d.get('label', '')})")
    print(f"  Basis   : {d.get('verdict_basis', '?')}   "
          f"(model = model thật quyết; heuristic = cổng luật)")
    if d.get("family"):
        print(f"  Family  : {d['family']}  (confidence {d.get('confidence')})")
    if d.get("novelty_score") is not None:
        print(f"  Novelty : {d['novelty_score']}  (zero-day nếu ≥ 0.6)")
    fr = d.get("family_ranking") or []
    if fr:
        print("  Ranking : " + ", ".join(
            f"{r['family']} {round(r['score']*100)}%" for r in fr[:4]))
    mi = d.get("model_info") or {}
    if mi.get("timings_s"):
        tot = sum(mi["timings_s"].values())
        print(f"  Time    : {tot:.1f}s  {mi['timings_s']}")
    print("=" * 60)


def run_pe(path: str) -> None:
    """Đường đầy đủ: Ghidra → CEG → model (đúng như web UI upload)."""
    from backend.engine.gnn import GNNEngine
    from backend.pe_features import extract

    eng = GNNEngine()
    print(f"[+] Nạp model + JVM Ghidra (một lần) …")
    eng.warmup()
    print(f"[+] Phân tích tĩnh: {path}")
    feat = extract(path, os.path.basename(path))
    _print_result(eng.analyze(feat, path))


def run_encoded(path: str) -> None:
    """Chạy model trên tensor .pt đã encode (malware thật, phi thực thi, tức thì)."""
    import numpy as np
    import torch
    import torch.nn.functional as F
    from torch_geometric.data import Batch, Data

    from backend.engine import gnn as G
    from backend.engine.ood import OODScorer

    device = os.environ.get("MALEVO_GNN_DEVICE") or (
        "cuda:0" if torch.cuda.is_available() else "cpu")
    src = G.LLMAL_ROOT / "src" / "LLMal"
    for p in (src / "Encoder", src / "Static_Analysis", src):
        sys.path.insert(0, str(p))
    from Model.llmal import build_llmal_model

    ckpt = torch.load(str(G.CHECKPOINT), map_location=device, weights_only=False)
    cfg = ckpt["cfg"]
    labels = list(cfg["labels"])
    model = build_llmal_model(cfg, n_classes=ckpt["n_classes"],
                              in_channels=ckpt["in_channels"])
    model.load_state_dict(ckpt["model_state"])
    model.to(device).eval()

    d = torch.load(path, weights_only=False)
    # Cắt đồ thị y như engine (`_run_model` cắt CEG về cfg.gnn.gat.max_nodes trước khi encode)
    # để số in ra ở CLI KHỚP số hiện trên web UI cho cùng một mẫu.
    x, ei, ea = d["node_features"], d["edge_index"], d["edge_attr"]
    cap = cfg.get("gnn", {}).get("gat", {}).get("max_nodes") or 5000
    if int(x.shape[0]) > cap:
        keep = (ei[0] < cap) & (ei[1] < cap)
        print(f"[i] Đồ thị {int(x.shape[0])} node > max_nodes={cap} → cắt còn {cap} (giống engine)")
        x, ei, ea = x[:cap], ei[:, keep], ea[keep]
    batch = Batch.from_data_list([Data(x=x, edge_index=ei, edge_attr=ea)]).to(device)
    with torch.no_grad():
        out = model(batch)
        probs = F.softmax(out["logits"], dim=1)[0].cpu().numpy()
        z = out["Z"].flatten(1)[0].cpu().numpy()

    order = np.argsort(-probs)
    ood = OODScorer()
    novelty, nearest, dist = (ood.score(z) if ood.available else (None, None, None))
    top_p = float(probs[order[0]])
    zero_day = (novelty is not None and novelty >= 0.6) or top_p < 0.55
    result = {
        "verdict": "zero_day" if zero_day else "malware",
        "label": ("MALWARE — suspected NEW variant" if zero_day
                  else f"MALWARE — {labels[order[0]]} family"),
        "verdict_basis": "model",
        "family": labels[order[0]],
        "confidence": round(top_p, 2),
        "novelty_score": novelty,
        "family_ranking": [{"family": labels[i], "score": float(probs[i])}
                           for i in order[:4]],
    }
    print(f"[+] Tensor đã encode (phi thực thi): {os.path.basename(path)}")
    _print_result(result)


def main() -> int:
    ap = argparse.ArgumentParser(description="MalEvo demo runner (model thật)")
    ap.add_argument("target", help="đường dẫn PE lành, hoặc .pt nếu dùng --encoded")
    ap.add_argument("--encoded", action="store_true",
                    help="target là tensor .pt đã encode (malware thật, phi thực thi)")
    args = ap.parse_args()
    if args.encoded or args.target.endswith(".pt"):
        run_encoded(args.target)
    else:
        run_pe(args.target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
