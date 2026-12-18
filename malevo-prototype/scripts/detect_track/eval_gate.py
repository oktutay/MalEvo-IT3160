#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Detect-track DECISION GATE for the 8-class (7 families + benign) model.

Pre-drift metrics use OUT-OF-FOLD predictions (each sample scored by the fold model that held
it out — no train leakage). Post-drift uses post.pt. Reports FPR, benign recall, family
macro-F1, drift drop, per-family recall. Paths via ENV / args (see README)."""
import argparse, json, os, sys, pathlib
import numpy as np
import torch

_EXP = os.environ.get("LLMAL_EXP", "/storage/malevo_work/LLMal_experiments")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llmal-root", default=os.environ.get("LLMAL_SRC", _EXP + "/LLMal"))
    ap.add_argument("--run-dir", required=True, help="checkpoints/.../drift_<ts> dir")
    ap.add_argument("--encoded-dir", default=_EXP + "/encoded/mixed")
    ap.add_argument("--csv", default=_EXP + "/drift_benign_labels.csv")
    ap.add_argument("--baseline-pre-f1", type=float, default=0.795)
    ap.add_argument("--baseline-drop", type=float, default=0.124)
    args = ap.parse_args()

    root = pathlib.Path(args.llmal_root)
    sys.path.insert(0, str(root / "src" / "LLMal"))
    sys.path.insert(0, str(root / "src" / "LLMal" / "Training"))
    from dataset import MalwareGraphDataset
    from Model.llmal import build_llmal_model
    from torch_geometric.data import Batch
    from sklearn.metrics import f1_score, classification_report

    device = "cuda:0" if torch.cuda.is_available() else "cpu"
    run = pathlib.Path(args.run_dir)

    def load_model(p):
        ck = torch.load(p, map_location=device, weights_only=False)
        m = build_llmal_model(ck["cfg"], n_classes=ck["n_classes"], in_channels=ck["in_channels"])
        m.load_state_dict(ck["model_state"]); m.to(device).eval()
        return m, ck["cfg"]

    post_model, cfg = load_model(run / "post.pt")
    labels = cfg["labels"]; max_nodes = cfg["gnn"]["gat"].get("max_nodes")
    benign_idx = labels.index("benign"); n_classes = len(labels)

    def predict(model, ds, idxs, B=64):
        ys, ps = [], []
        for s in range(0, len(idxs), B):
            datas = [ds[i] for i in idxs[s:s + B]]
            batch = Batch.from_data_list(datas).to(device)
            with torch.no_grad():
                logit = model(batch)["logits"]
            ps.append(logit.argmax(1).cpu().numpy())
            ys.append(np.array([int(d.y) for d in datas]))
        return np.concatenate(ys), np.concatenate(ps)

    pre_ds = MalwareGraphDataset(args.encoded_dir, args.csv, split="pre-drift", max_nodes=max_nodes)
    fold_assign = json.load(open(run / "fold_assignments.json"))
    by_fold, unmatched = {}, 0
    for i in range(len(pre_ds)):
        sha = pathlib.Path(pre_ds._items[i][0]).stem.lower()
        k = fold_assign.get(sha)
        if k is None:
            unmatched += 1; continue
        by_fold.setdefault(k, []).append(i)
    yA, pA = [], []
    for k, idxs in sorted(by_fold.items()):
        mk, _ = load_model(run / f"pre_fold{k}.pt")
        y, p = predict(mk, pre_ds, idxs)
        yA.append(y); pA.append(p)
        del mk
        if device.startswith("cuda"): torch.cuda.empty_cache()
    y_pre, p_pre = np.concatenate(yA), np.concatenate(pA)

    ben = y_pre == benign_idx
    n_ben = int(ben.sum())
    fpr = float((p_pre[ben] != benign_idx).mean()) if n_ben else float("nan")
    ben_recall = float((p_pre[ben] == benign_idx).mean()) if n_ben else float("nan")
    mal = y_pre != benign_idx
    fam_f1 = f1_score(y_pre[mal], p_pre[mal], labels=list(range(benign_idx)), average="macro", zero_division=0)
    overall_f1 = f1_score(y_pre, p_pre, average="macro", zero_division=0)

    post_ds = MalwareGraphDataset(args.encoded_dir, args.csv, split="post-drift", max_nodes=max_nodes)
    y_post, p_post = predict(post_model, post_ds, list(range(len(post_ds))))
    post_f1 = f1_score(y_post, p_post, labels=list(range(benign_idx)), average="macro", zero_division=0)
    drop = fam_f1 - post_f1
    fam_drop_vs_base = args.baseline_pre_f1 - fam_f1

    print("=" * 64)
    print("DECISION GATE — Detect track (benign = class 8)")
    print("=" * 64)
    print(f"pre-drift {len(pre_ds)} graphs ({n_ben} benign, {unmatched} unmatched) | post-drift {len(post_ds)}\n")
    print(f"[1] FPR (benign->malware, out-of-fold) : {fpr*100:6.2f}%   gate <=3%   -> {'PASS' if fpr<=0.03 else 'FAIL'}")
    print(f"[2] Benign recall                      : {ben_recall*100:6.2f}%")
    print(f"[3] Family macro-F1 pre-drift          : {fam_f1*100:6.2f}%   baseline ~{args.baseline_pre_f1*100:.1f}%  "
          f"(drop {fam_drop_vs_base*100:+.2f}pt) -> {'PASS' if fam_drop_vs_base<=0.02 else 'FAIL'}")
    print(f"    overall macro-F1 (incl benign)     : {overall_f1*100:6.2f}%")
    print(f"[4] Post-drift family macro-F1         : {post_f1*100:6.2f}%   drift drop {drop*100:+.2f}pt "
          f"(baseline ~{args.baseline_drop*100:.1f}pt)")
    print("\nPer-family recall (pre-drift out-of-fold):")
    print(classification_report(y_pre, p_pre, labels=list(range(n_classes)),
                                target_names=labels, digits=3, zero_division=0))


if __name__ == "__main__":
    main()
