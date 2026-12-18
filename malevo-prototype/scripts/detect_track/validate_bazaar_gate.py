#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Does the Detect model's benign gate reject BAZAAR-family malware?

Bazaar samples are all malware; any predicted 'benign' is a false-negative (the gate would wave
real malware through). Reports FN rate + Detect-class distribution + per-bazaar-family FN.
Decides tiered (Detect gate + bazaar classifier) vs Detect-only. Paths via ENV / args."""
import argparse, csv, glob, os, sys, pathlib, collections
import numpy as np
import torch

_EXP = os.environ.get("LLMAL_EXP", "/storage/malevo_work/LLMal_experiments")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llmal-root", default=os.environ.get("LLMAL_SRC", _EXP + "/LLMal"))
    ap.add_argument("--detect-ckpt", required=True)
    ap.add_argument("--encoded-dir", default=_EXP + "/encoded/bazaar_mixed")
    ap.add_argument("--bazaar-csv", default=os.environ.get(
        "BAZAAR_CSV", "/storage/data_MalEvo/LLMal_package/data_malware/raw/csv/MalwareBazaar_Labels.csv"))
    args = ap.parse_args()

    root = pathlib.Path(args.llmal_root)
    sys.path.insert(0, str(root / "src" / "LLMal"))
    sys.path.insert(0, str(root / "src" / "LLMal" / "Training"))
    from Model.llmal import build_llmal_model
    from torch_geometric.data import Batch, Data

    dev = "cuda:0" if torch.cuda.is_available() else "cpu"
    ck = torch.load(args.detect_ckpt, map_location=dev, weights_only=False)
    m = build_llmal_model(ck["cfg"], n_classes=ck["n_classes"], in_channels=ck["in_channels"])
    m.load_state_dict(ck["model_state"]); m.to(dev).eval()
    labels = ck["cfg"]["labels"]; benign_idx = labels.index("benign")
    max_nodes = ck["cfg"]["gnn"]["gat"].get("max_nodes")

    sha_fam = {}
    if os.path.exists(args.bazaar_csv):
        for r in csv.DictReader(open(args.bazaar_csv)):
            sha_fam[r["Malware SHA-256"].strip().lower()] = r.get("Family", "?")

    files = sorted(glob.glob(args.encoded_dir + "/*.pt"))
    preds, fams, buf, bufsha, B = [], [], [], [], 64

    def flush():
        if not buf:
            return
        batch = Batch.from_data_list(buf).to(dev)
        with torch.no_grad():
            lo = m(batch)["logits"]
        for i, p in enumerate(lo.argmax(1).cpu().numpy()):
            preds.append(int(p)); fams.append(sha_fam.get(bufsha[i], "?"))
        buf.clear(); bufsha.clear()

    for f in files:
        d = torch.load(f, weights_only=False)
        x, ei, ea = d["node_features"], d["edge_index"], d["edge_attr"]
        if max_nodes and x.shape[0] > max_nodes:
            x = x[:max_nodes]
            if ei.shape[1] > 0:
                mm = (ei[0] < max_nodes) & (ei[1] < max_nodes); ei = ei[:, mm]; ea = ea[mm]
        buf.append(Data(x=x, edge_index=ei, edge_attr=ea)); bufsha.append(pathlib.Path(f).stem.lower())
        if len(buf) >= B:
            flush()
    flush()

    preds = np.array(preds); n = len(preds); n_ben = int((preds == benign_idx).sum())
    print("=" * 60)
    print("DETECT GATE on BAZAAR malware (should call ~all MALICIOUS)")
    print("=" * 60)
    print(f"bazaar samples scored : {n}")
    print(f"predicted BENIGN (FN) : {n_ben} ({n_ben/n*100:.2f}%)   <- lower is better")
    print(f"predicted MALICIOUS   : {n-n_ben} ({(n-n_ben)/n*100:.2f}%)")
    print("\npredicted-class distribution (Detect model's classes):")
    for k, v in collections.Counter(labels[p] for p in preds).most_common():
        print(f"  {k:12s}: {v}")
    if sha_fam:
        print("\nper bazaar-family false-negative (called benign):")
        byfam = collections.defaultdict(lambda: [0, 0])
        for p, fam in zip(preds, fams):
            byfam[fam][0] += 1
            if p == benign_idx:
                byfam[fam][1] += 1
        for fam, (tot, fn) in sorted(byfam.items()):
            print(f"  {fam:12s}: {fn}/{tot} = {fn/tot*100:.1f}% called benign")


if __name__ == "__main__":
    main()
