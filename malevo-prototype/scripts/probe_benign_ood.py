#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Probe khả thi Option A (open-set benign) — benign có tách khỏi malware trong Z không?

KẾT QUẢ (đã chạy 17/7 tối): KHÔNG khả thi — xem
`docs/reports/Report probe benign open-set 17_7_2026.md` và plan tổng hợp §6.

Câu hỏi cần trả lời (cổng quyết định trước khi wire open-set vào engine):
  1. Benign có CỤM với nhau trong không gian Z (768) không?
  2. AUROC benign-vs-bazaar (6 họ đã biết) theo khoảng cách tới cụm malware?
  3. AUROC benign-vs-drift (họ malware MỚI = "zero-day") — CỐT LÕI: nếu benign không tách
     được khỏi drift thì "xa 6 họ" vẫn lẫn benign với malware mới → Option A không đủ,
     cần Option B (train lại có lớp benign).

Cách đo:
  - Dùng NGUYÊN artifact production `backend/engine/artifacts/ood_stats_bazaar.npz`
    (means 6×768 + pooled cov_inv fit trên toàn bộ bazaar) — đo đúng cái OODScorer thấy.
  - Z benign: chạy pipeline in-memory y hệt GNNEngine (_extract_disasm → ceg_from_disasm
    → cắt max_nodes → encode_one → model → Z) trên các PE LÀNH trong Ghidra bundle.
  - Z bazaar/drift: đọc tensor `.pt` đã encode sẵn (subsample cho AUROC).
  - Điểm d_mal  = min-Mahalanobis tới 6 centroid malware (score hiện tại của OODScorer).
  - Điểm d_ben  = Mahalanobis tới centroid benign (leave-one-out cho điểm benign vì n nhỏ;
    dùng chung pooled cov_inv kiểu Lee et al. 2018) — kiểm tra "cụm benign" có loại được
    malware không. Đây là phép thử trực tiếp cho open-set 3 lớp của Option A.

AN TOÀN: chỉ phân tích tĩnh (Ghidra/LIEF parse bytes); file benign là PE đi kèm Ghidra
bundle; malware chỉ đọc dạng tensor .pt đã encode (không phải file thực thi).

Chạy:  cd malevo-prototype && .venv/bin/python scripts/probe_benign_ood.py
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import hashlib
import json
import os
import pathlib
import shutil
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
_GHIDRA_BUNDLE = _LLMAL_ROOT / "ghidra_12.0.4_PUBLIC"

for _p in (_ENC, _SA, _LLMAL_ROOT / "src" / "LLMal"):
    sys.path.insert(0, str(_p))


def _resolve_jdk() -> str:
    forced = os.environ.get("MALEVO_JAVA_HOME")
    if forced:
        os.environ["JAVA_HOME"] = forced
        return forced
    cur = os.environ.get("JAVA_HOME")
    if cur and (pathlib.Path(cur) / "bin" / "javac").is_file():
        return cur
    for p in sorted(pathlib.Path.home().glob(".jdks/*"), reverse=True):
        if (p / "bin" / "javac").is_file():
            os.environ["JAVA_HOME"] = str(p)
            return str(p)
    return ""


# ── Benign: gom PE trong Ghidra bundle, dedup theo SHA-256 ──────────────────
def _collect_benign(extra_dir: str | None):
    files = sorted(_GHIDRA_BUNDLE.rglob("*.exe")) + sorted(_GHIDRA_BUNDLE.rglob("*.dll"))
    if extra_dir:
        d = pathlib.Path(extra_dir)
        files += sorted(d.rglob("*.exe")) + sorted(d.rglob("*.dll"))
    seen, out = set(), []
    for f in files:
        h = hashlib.sha256(f.read_bytes()).hexdigest()
        if h not in seen:
            seen.add(h)
            out.append(f)
    return out


# ── Mahalanobis helpers (dùng chung pooled cov_inv của artifact) ────────────
def _maha(Z, mean, cov_inv):
    diff = Z - mean
    return np.sqrt(np.maximum(np.einsum("ij,jk,ik->i", diff, cov_inv, diff), 0.0))


def _min_maha(Z, means, cov_inv):
    return np.min(np.stack([_maha(Z, means[c], cov_inv)
                            for c in range(means.shape[0])]), axis=0)


def _auroc(pos, neg):
    """AUROC = P(score(pos) > score(neg)) — Mann-Whitney, xử lý ties (như fit_ood_stats)."""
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


# ── Trích Z từ tensor .pt đã encode (như fit_ood_stats._extract_Z) ──────────
def _extract_Z_pt(model, device, max_nodes, paths):
    import torch
    from torch_geometric.data import Batch, Data

    Zs = []
    for path in paths:
        d = torch.load(path, weights_only=False)
        x, ei, ea = d["node_features"], d["edge_index"], d["edge_attr"]
        if max_nodes is not None and x.shape[0] > max_nodes:
            x = x[:max_nodes]
            if ei.shape[1] > 0:
                m = (ei[0] < max_nodes) & (ei[1] < max_nodes)
                ei, ea = ei[:, m], ea[m]
        batch = Batch.from_data_list([Data(x=x, edge_index=ei, edge_attr=ea)]).to(device)
        with torch.no_grad():
            Zs.append(model(batch)["Z"].flatten(1)[0].cpu().numpy().astype(np.float32))
    return np.stack(Zs)


def _bazaar_items():
    """Danh sách .pt bazaar có nhãn (như fit_ood_stats._load_items, chỉ cần đường dẫn)."""
    csv_path = _DATA_ROOT / "raw" / "csv" / "MalwareBazaar_Labels.csv"
    enc_dir = _DATA_ROOT / "LLMal" / "encoded" / "bazaar"
    shas = set()
    with open(csv_path) as f:
        for row in csv.DictReader(f):
            shas.add(row["Malware SHA-256"].strip().lower())
    sha_len = len(next(iter(shas)))
    return [enc_dir / fn for fn in sorted(os.listdir(enc_dir))
            if fn.endswith(".pt") and fn[:-3][:sha_len] in shas]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default=None)
    ap.add_argument("--n-bazaar", type=int, default=1000,
                    help="số mẫu bazaar subsample cho AUROC (đều khắp danh sách sorted)")
    ap.add_argument("--n-drift", type=int, default=1000)
    ap.add_argument("--benign-dir", default=None,
                    help="thư mục PE lành bổ sung (ngoài Ghidra bundle)")
    args = ap.parse_args()

    import torch
    from torch_geometric.data import Batch, Data
    from Model.llmal import build_llmal_model

    device = args.device or ("cuda:0" if torch.cuda.is_available() else "cpu")

    # [1] Model + artifact production
    ckpt = torch.load(str(_CKPT), map_location=device, weights_only=False)
    cfg = ckpt["cfg"]
    labels = list(cfg["labels"])
    max_nodes = cfg["gnn"]["gat"].get("max_nodes")
    model = build_llmal_model(cfg, n_classes=ckpt["n_classes"],
                              in_channels=ckpt["in_channels"])
    model.load_state_dict(ckpt["model_state"])
    model.to(device).eval()
    for prm in model.parameters():
        prm.requires_grad_(False)

    art = np.load(_ARTIFACT, allow_pickle=True)
    means = art["means"].astype(np.float64)          # (6,768)
    cov_inv = art["cov_inv"].astype(np.float64)      # (768,768)
    art_labels = [str(x) for x in art["labels"]]
    print(f"[1] Model OK ({len(labels)} họ, device={device}) | "
          f"artifact: {_ARTIFACT.name} means={means.shape}")

    # [2] Z benign — pipeline in-memory y hệt GNNEngine
    jdk = _resolve_jdk()
    print(f"[2] Boot JVM Ghidra (JDK={jdk}) …")
    import auto_disasm, build_ceg
    from encode_graphs import encode_one
    from palmtree_adapter import PalmTreeAdapter
    from aed import load_encoder

    auto_disasm._init_worker(str(_GHIDRA_BUNDLE), "2G")
    palmtree = PalmTreeAdapter(palmtree_root=str(_SA / "PalmTree"),
                               device=device, batch_size=512)
    aed = load_encoder(str(_ENC / "checkpoints" / "aed_bazaar.pt"),
                       embed_dim=64, device=device)
    amp = ((lambda: torch.autocast(device_type="cuda"))
           if device.startswith("cuda") else contextlib.nullcontext)

    benign_files = _collect_benign(args.benign_dir)
    print(f"    {len(benign_files)} PE lành (dedup SHA-256) — phân tích TĨNH từng file:")
    Zb_list, benign_names = [], []
    for f in benign_files:
        try:
            proj = tempfile.mkdtemp(prefix="malevo_probe_gh_")
            try:
                disasm = auto_disasm._extract_disasm(
                    str(f), proj, filter_libraries=False, max_insns_per_block=512)
            finally:
                shutil.rmtree(proj, ignore_errors=True)
            if not disasm.get("functions"):
                print(f"    - {f.name}: BỎ (Ghidra không thấy hàm)")
                continue
            ceg = build_ceg.ceg_from_disasm(disasm)
            nodes = ceg.get("Nodes", [])
            if max_nodes is not None and len(nodes) > max_nodes:
                ceg = {"Nodes": nodes[:max_nodes], "Edges": ceg.get("Edges", [])}
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
                json.dump(ceg, tmp, separators=(",", ":"))
                ceg_path = tmp.name
            try:
                enc = encode_one(ceg_path, aed, palmtree,
                                 max_insns=128, device=device, amp_ctx=amp)
            finally:
                os.unlink(ceg_path)
            if enc is None:
                print(f"    - {f.name}: BỎ (CEG rỗng)")
                continue
            batch = Batch.from_data_list([Data(
                x=enc["node_features"], edge_index=enc["edge_index"],
                edge_attr=enc["edge_attr"])]).to(device)
            with torch.no_grad():
                z = model(batch)["Z"].flatten(1)[0].cpu().numpy().astype(np.float32)
            Zb_list.append(z)
            benign_names.append(f.name)
            print(f"    - {f.name}: OK ({len(nodes)} node)")
        except Exception as e:
            print(f"    - {f.name}: LỖI ({type(e).__name__}: {e})")
        finally:
            if device.startswith("cuda"):
                torch.cuda.empty_cache()
    if len(Zb_list) < 5:
        print(f"\nKHÔNG ĐỦ benign ({len(Zb_list)} < 5) — không kết luận được.")
        return 1
    Zb = np.stack(Zb_list).astype(np.float64)
    print(f"    → Z benign: {Zb.shape}")

    # [3] Z bazaar + drift từ .pt (subsample đều)
    baz_paths = _bazaar_items()
    step = max(1, len(baz_paths) // args.n_bazaar)
    baz_paths = baz_paths[::step][:args.n_bazaar]
    drift_dir = _DATA_ROOT / "LLMal" / "encoded" / "drift"
    drift_paths = [drift_dir / fn for fn in sorted(os.listdir(drift_dir))
                   if fn.endswith(".pt")]
    step = max(1, len(drift_paths) // args.n_drift)
    drift_paths = drift_paths[::step][:args.n_drift]
    print(f"[3] Trích Z bazaar ({len(baz_paths)}) + drift ({len(drift_paths)}) từ .pt …")
    Zm = _extract_Z_pt(model, device, max_nodes, baz_paths).astype(np.float64)
    Zd = _extract_Z_pt(model, device, max_nodes, drift_paths).astype(np.float64)

    # [4] Điểm d_mal = min-Mahalanobis tới 6 centroid malware (score OODScorer hiện tại)
    d_mal_b = _min_maha(Zb, means, cov_inv)
    d_mal_m = _min_maha(Zm, means, cov_inv)
    d_mal_d = _min_maha(Zd, means, cov_inv)

    print("\n[4] Khoảng cách min-Mahalanobis tới 6 cụm malware (d_mal):")
    print(f"    bazaar (6 họ biết): median={np.median(d_mal_m):8.1f}  "
          f"q5={np.percentile(d_mal_m,5):8.1f}  q95={np.percentile(d_mal_m,95):8.1f}")
    print(f"    drift  (họ mới)  : median={np.median(d_mal_d):8.1f}  "
          f"q5={np.percentile(d_mal_d,5):8.1f}  q95={np.percentile(d_mal_d,95):8.1f}")
    print(f"    benign           : median={np.median(d_mal_b):8.1f}  "
          f"min={d_mal_b.min():8.1f}  max={d_mal_b.max():8.1f}")
    print("\n    Từng file benign (nearest family + d_mal):")
    for i, name in enumerate(benign_names):
        dists = [_maha(Zb[i:i+1], means[c], cov_inv)[0] for c in range(means.shape[0])]
        c = int(np.argmin(dists))
        print(f"      {name:32s} nearest={art_labels[c]:10s} d={dists[c]:10.1f}")

    # [5] Cụm benign: khoảng cách nội bộ (LOO centroid) vs khoảng cách malware→centroid benign
    mu_b = Zb.mean(axis=0)
    n = len(Zb)
    # leave-one-out: centroid không chứa chính điểm đang đo (tránh tự khớp với n nhỏ)
    d_ben_b = np.array([
        _maha(Zb[i:i+1], (mu_b * n - Zb[i]) / (n - 1), cov_inv)[0] for i in range(n)])
    d_ben_m = _maha(Zm, mu_b, cov_inv)
    d_ben_d = _maha(Zd, mu_b, cov_inv)

    print("\n[5] Cụm benign (1 centroid, pooled cov, LOO cho điểm benign) — d_ben:")
    print(f"    benign→centroid benign (LOO): median={np.median(d_ben_b):8.1f}  "
          f"max={d_ben_b.max():8.1f}")
    print(f"    bazaar→centroid benign      : median={np.median(d_ben_m):8.1f}  "
          f"q5={np.percentile(d_ben_m,5):8.1f}")
    print(f"    drift →centroid benign      : median={np.median(d_ben_d):8.1f}  "
          f"q5={np.percentile(d_ben_d,5):8.1f}")

    # [6] AUROC — các con số quyết định
    a_mal_bm = _auroc(d_mal_b, d_mal_m)   # benign xa 6 họ hơn bazaar?
    a_mal_dm = _auroc(d_mal_d, d_mal_m)   # sanity: drift xa hơn bazaar (kỳ vọng ~1.0)
    a_mal_bd = _auroc(d_mal_b, d_mal_d)   # benign vs drift trên score hiện tại
    a_ben_mb = _auroc(d_ben_m, d_ben_b)   # cụm benign loại được bazaar?
    a_ben_db = _auroc(d_ben_d, d_ben_b)   # ⭐ cụm benign loại được malware HỌ MỚI?

    print("\n[6] AUROC (P[điểm nhóm 1 > nhóm 2]):")
    print(f"    d_mal: benign > bazaar : {a_mal_bm:.3f}")
    print(f"    d_mal: drift  > bazaar : {a_mal_dm:.3f}   (sanity, kỳ vọng ~1.0)")
    print(f"    d_mal: benign > drift  : {a_mal_bd:.3f}   (benign có XA hơn cả drift?)")
    print(f"    d_ben: bazaar > benign : {a_ben_mb:.3f}   (cụm benign tách 6 họ biết)")
    print(f"    d_ben: drift  > benign : {a_ben_db:.3f}   ⭐ CỐT LÕI (tách họ mới/zero-day)")

    # [7] Kết luận cổng quyết định (plan §4 Phase 1: cần ≥~0.75 cho benign-vs-drift)
    gate = 0.75
    clusters = a_ben_mb >= gate
    separates_new = a_ben_db >= gate
    print("\n[7] CỔNG QUYẾT ĐỊNH (ngưỡng AUROC ≥ %.2f):" % gate)
    print(f"    (a) benign cụm & tách khỏi 6 họ biết : "
          f"{'ĐẠT ✅' if clusters else 'KHÔNG ĐẠT ❌'} ({a_ben_mb:.3f})")
    print(f"    (b) benign tách khỏi malware họ MỚI  : "
          f"{'ĐẠT ✅' if separates_new else 'KHÔNG ĐẠT ❌'} ({a_ben_db:.3f})")
    if clusters and separates_new:
        print("    → OPTION A KHẢ THI — sang Phase 2 (fit prototype benign + mở rộng artifact).")
        print("      ⚠ Corpus benign nhỏ (n=%d, Ghidra bundle) — tín hiệu ĐỊNH HƯỚNG; cần"
              % len(Zb))
        print("        corpus benign lớn hơn (nhóm cung cấp) trước khi coi là production.")
        rc = 0
    else:
        print("    → OPTION A KHÔNG ĐỦ trên bằng chứng này — benign không tách sạch trong Z")
        print("      (model train malware-only). Đây là bằng chứng định lượng cho Option B")
        print("      (train lại có lớp benign). KHÔNG wire open-set vào engine.")
        rc = 2

    # Lưu Z + số liệu để phân tích thêm / fit Phase 2 mà không phải chạy lại Ghidra
    out_npz = _MALEVO_ROOT / "malevo-prototype" / "scripts" / "probe_benign_ood_result.npz"
    np.savez(out_npz, Z_benign=Zb.astype(np.float32), benign_names=np.array(benign_names),
             Z_bazaar=Zm.astype(np.float32), Z_drift=Zd.astype(np.float32),
             auroc=np.array([a_mal_bm, a_mal_dm, a_mal_bd, a_ben_mb, a_ben_db]))
    print(f"\n[8] Lưu Z + AUROC → {out_npz.name} (để Phase 2 dùng lại, không commit)")
    return rc


if __name__ == "__main__":
    rc = main()
    # Thoát cứng: tránh atexit hook torch-dynamo đụng pyghidra sau khi JVM tắt
    # (như prove_pipeline_equivalence.py — chỉ nhiễu lúc thoát, không ảnh hưởng kết quả).
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(rc)
