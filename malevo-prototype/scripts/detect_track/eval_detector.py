#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Out-of-fold eval for the BINARY benign-vs-malware detector (kfold_10).

Key question: does a gate trained on benign + drift + bazaar generalize to BOTH malware
distributions? Reports FPR (benign->malware) and FN (malware->benign) broken by origin
(drift vs bazaar) — the bazaar FN is the number the drift-only model failed (33%)."""
import argparse, csv, json, os, sys, pathlib, collections
import numpy as np
import torch

_EXP = os.environ.get("LLMAL_EXP", "/storage/malevo_work/LLMal_experiments")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llmal-root", default=os.environ.get("LLMAL_SRC", _EXP + "/LLMal"))
    ap.add_argument("--run-dir", required=True, help="kfold_10 run dir (bazaar_<ts>)")
    ap.add_argument("--encoded-dir", default=_EXP + "/encoded/detector")
    ap.add_argument("--csv", default=_EXP + "/detector_labels.csv")
    args = ap.parse_args()

    root = pathlib.Path(args.llmal_root)
    sys.path.insert(0, str(root / "src" / "LLMal"))
    sys.path.insert(0, str(root / "src" / "LLMal" / "Training"))
    from dataset import MalwareGraphDataset
    from Model.llmal import build_llmal_model
    from torch_geometric.data import Batch
    from sklearn.metrics import f1_score

    dev = "cuda:0" if torch.cuda.is_available() else "cpu"
    run = pathlib.Path(args.run_dir)

    def load(p):
        ck = torch.load(p, map_location=dev, weights_only=False)
        m = build_llmal_model(ck["cfg"], n_classes=ck["n_classes"], in_channels=ck["in_channels"])
        m.load_state_dict(ck["model_state"]); m.to(dev).eval()
        return m, ck["cfg"]

    _, cfg = load(run / "best.pt")
    labels = cfg["labels"]; benign_idx = labels.index("benign")
    max_nodes = cfg["gnn"]["gat"].get("max_nodes")
    origin = {r["Malware SHA-256"].strip().lower(): r["Origin"] for r in csv.DictReader(open(args.csv))}

    ds = MalwareGraphDataset(args.encoded_dir, args.csv, max_nodes=max_nodes)
    fa = json.load(open(run / "fold_assignments.json"))
    by_fold, unm = collections.defaultdict(list), 0
    for i in range(len(ds)):
        sha = pathlib.Path(ds._items[i][0]).stem.lower()
        k = fa.get(sha)
        if k is None:
            unm += 1; continue
        by_fold[k].append(i)

    def predict(model, idxs, B=64):
        ys, ps = [], []
        for s in range(0, len(idxs), B):
            datas = [ds[i] for i in idxs[s:s + B]]
            b = Batch.from_data_list(datas).to(dev)
            with torch.no_grad():
                lo = model(b)["logits"]
            ps.append(lo.argmax(1).cpu().numpy()); ys.append(np.array([int(d.y) for d in datas]))
        return np.concatenate(ys), np.concatenate(ps)

    yA, pA, oA = [], [], []
    for k, idxs in sorted(by_fold.items()):
        mk, _ = load(run / f"fold{k}.pt")
        y, p = predict(mk, idxs)
        yA.append(y); pA.append(p)
        oA += [origin.get(pathlib.Path(ds._items[i][0]).stem.lower(), "?") for i in idxs]
        del mk
        if dev.startswith("cuda"): torch.cuda.empty_cache()
    y, p, o = np.concatenate(yA), np.concatenate(pA), np.array(oA)

    ben = y == benign_idx; mal = ~ben
    fpr = float((p[ben] != benign_idx).mean())
    fn = float((p[mal] == benign_idx).mean())
    print("=" * 60)
    print("BINARY DETECTOR (benign vs malware) — out-of-fold kfold_10")
    print("=" * 60)
    print(f"samples {len(y)} ({unm} unmatched) | benign {int(ben.sum())} malware {int(mal.sum())}\n")
    print(f"FPR (benign->malware) : {fpr*100:6.2f}%   gate <=3% -> {'PASS' if fpr<=0.03 else 'FAIL'}")
    print(f"FN  (malware->benign) : {fn*100:6.2f}%   (overall)  gate <=~5% -> {'PASS' if fn<=0.05 else 'FAIL'}")
    for org in ["drift", "bazaar"]:
        mm = (o == org) & mal
        if mm.sum():
            print(f"    FN {org:7s}       : {(p[mm]==benign_idx).mean()*100:6.2f}%  (n={int(mm.sum())})"
                  f"{'   <- was 33% with drift-only model' if org=='bazaar' else ''}")
    print(f"\nmacro-F1 (2-class)    : {f1_score(y, p, average='macro', zero_division=0)*100:.2f}%")


if __name__ == "__main__":
    main()
