#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Chứng minh: đường single-file in-memory của GNNEngine ≡ đường batch CLI CHÍNH THỨC.

Trả lời câu hỏi "có phải chỉ lắp ghép chứ chưa chạy code chuẩn?": cho CÙNG một file PE
**lành** qua hai đường, so sánh kết quả:
  (i)  batch CLI chính thức: auto_disasm.py → auto_ceg.py → encode_graphs.py (subprocess)
  (ii) in-memory: _extract_disasm() → ceg_from_disasm() → encode_one() (đúng hàm GNNEngine gọi)
Nếu CEG trùng + tensor encode allclose + dự đoán trùng → glue chỉ là cách gọi khác của
cùng code chuẩn, không phải bản xấp xỉ.

AN TOÀN: chạy trên PE LÀNH (WinHelloCPP.exe trong Ghidra bundled) — chỉ parse tĩnh.

Chạy:  cd malevo-prototype && .venv/bin/python scripts/prove_pipeline_equivalence.py
"""
from __future__ import annotations

import glob
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

_MALEVO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_LLMAL_ROOT = pathlib.Path(os.environ.get(
    "MALEVO_LLMAL_ROOT", str(_MALEVO_ROOT / "LLMal" / "LLMal_package" / "LLMal")))
_SA = _LLMAL_ROOT / "src" / "LLMal" / "Static_Analysis"
_ENC = _LLMAL_ROOT / "src" / "LLMal" / "Encoder"
_PY = _MALEVO_ROOT / "malevo-prototype" / ".venv" / "bin" / "python"
_BENIGN = (_LLMAL_ROOT / "ghidra_12.0.4_PUBLIC" / "docs" / "GhidraClass"
           / "ExerciseFiles" / "WinhelloCPP" / "WinHelloCPP.exe")


def _resolve_jdk():
    for p in sorted(pathlib.Path.home().glob(".jdks/*")):
        if (p / "bin" / "javac").is_file():
            os.environ["JAVA_HOME"] = str(p)
            return str(p)
    return os.environ.get("JAVA_HOME", "")


def _run(cmd, **kw):
    print("    $", " ".join(str(c) for c in cmd[-3:]))
    subprocess.run([str(c) for c in cmd], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)


def main() -> int:
    import numpy as np
    import torch
    from torch_geometric.data import Batch, Data

    sys.path.insert(0, str(_ENC))
    sys.path.insert(0, str(_SA))
    sys.path.insert(0, str(_LLMAL_ROOT / "src" / "LLMal"))

    jdk = _resolve_jdk()
    # Batch encode_graphs.py bọc encoder bằng torch.compile (cần C compiler). Máy này không
    # có → tắt dynamo để chạy eager (toán học y hệt), khớp đúng cách glue gọi encode_one.
    env = {**os.environ, "JAVA_HOME": jdk, "TORCHDYNAMO_DISABLE": "1"}
    work = pathlib.Path(tempfile.mkdtemp(prefix="malevo_equiv_"))
    device = "cuda:0" if torch.cuda.is_available() else "cpu"
    print(f"[setup] JDK={jdk}\n        file lành: {_BENIGN.name}\n        temp: {work}")

    try:
        # ── (i) ĐƯỜNG BATCH CHÍNH THỨC (subprocess CLI) ─────────────────────
        in_dir = work / "bin"; in_dir.mkdir()
        shutil.copy(_BENIGN, in_dir / _BENIGN.name)
        dis_dir, ceg_dir, enc_dir = work / "disasm", work / "ceg", work / "encoded"
        print("[1] batch auto_disasm.py …")
        _run([_PY, _SA / "auto_disasm.py", "--input-dir", in_dir,
              "--output-dir", dis_dir, "--workers", "1"], env=env)
        print("[2] batch auto_ceg.py …")
        _run([_PY, _SA / "auto_ceg.py", "--disasm-dir", dis_dir,
              "--output-dir", ceg_dir, "--workers", "1"], env=env)
        cfg = work / "encode.yaml"
        cfg.write_text(
            f"ceg_dir: {ceg_dir}\nencoded_dir: {enc_dir}\n"
            f"encoder:\n  backend: palmtree_aed\n"
            f"  palmtree:\n    repo_dir: {_SA / 'PalmTree'}\n    batch_size: 512\n"
            f"  aed:\n    checkpoint: {_ENC / 'checkpoints' / 'aed_bazaar.pt'}\n"
            f"    embed_dim: 64\n    max_insns: 128\n    device: null\n")
        print("[3] batch encode_graphs.py …")
        _run([_PY, _ENC / "encode_graphs.py", "--config", cfg], env=env)

        ceg_batch = json.load(open(glob.glob(str(ceg_dir / "*.json"))[0]))
        t_batch = torch.load(glob.glob(str(enc_dir / "*.pt"))[0], weights_only=False)

        # ── (ii) ĐƯỜNG IN-MEMORY (đúng hàm GNNEngine gọi) ───────────────────
        print("[4] in-memory _extract_disasm → ceg_from_disasm → encode_one …")
        import auto_disasm, build_ceg, contextlib
        from encode_graphs import encode_one
        from palmtree_adapter import PalmTreeAdapter
        from aed import load_encoder

        auto_disasm._init_worker(str(_LLMAL_ROOT / "ghidra_12.0.4_PUBLIC"), "2G")
        proj = tempfile.mkdtemp(prefix="malevo_equiv_gh_")
        try:
            disasm_mem = auto_disasm._extract_disasm(
                str(_BENIGN), proj, filter_libraries=False, max_insns_per_block=512)
        finally:
            shutil.rmtree(proj, ignore_errors=True)
        ceg_mem = build_ceg.ceg_from_disasm(disasm_mem)

        pt = PalmTreeAdapter(palmtree_root=str(_SA / "PalmTree"), device=device, batch_size=512)
        aed = load_encoder(str(_ENC / "checkpoints" / "aed_bazaar.pt"), embed_dim=64, device=device)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(ceg_mem, f, separators=(",", ":")); ceg_mem_path = f.name
        amp = ((lambda: torch.autocast(device_type="cuda"))
               if device.startswith("cuda") else contextlib.nullcontext)
        enc_mem = encode_one(ceg_mem_path, aed, pt, max_insns=128, device=device, amp_ctx=amp)
        os.unlink(ceg_mem_path)

        # ── SO SÁNH ─────────────────────────────────────────────────────────
        print("\n=== SO SÁNH ===")
        ceg_same = (ceg_batch["meta"] == ceg_mem["meta"] and
                    len(ceg_batch["Nodes"]) == len(ceg_mem["Nodes"]) and
                    len(ceg_batch["Edges"]) == len(ceg_mem["Edges"]))
        print(f"  CEG: batch {ceg_batch['meta']} vs mem {ceg_mem['meta']} → "
              f"{'TRÙNG' if ceg_same else 'KHÁC'}")

        xb, xm = t_batch["node_features"], enc_mem["node_features"]
        shape_same = tuple(xb.shape) == tuple(xm.shape)
        close = shape_same and torch.allclose(xb.float(), xm.float(), atol=1e-4)
        maxdiff = float((xb.float() - xm.float()).abs().max()) if shape_same else float("nan")
        print(f"  Tensor node_features: batch {tuple(xb.shape)} vs mem {tuple(xm.shape)} → "
              f"allclose={close} (max diff={maxdiff:.2e})")

        # dự đoán từ 2 tensor
        ckpt = torch.load(str(_LLMAL_ROOT / "src/LLMal/Training/checkpoints/llmal"
                              "/bazaar_20260512_152656/best.pt"),
                          map_location=device, weights_only=False)
        from Model.llmal import build_llmal_model
        model = build_llmal_model(ckpt["cfg"], ckpt["n_classes"], ckpt["in_channels"])
        model.load_state_dict(ckpt["model_state"]); model.to(device).eval()
        labels = ckpt["cfg"]["labels"]

        def predict(t):
            b = Batch.from_data_list([Data(x=t["node_features"], edge_index=t["edge_index"],
                                           edge_attr=t["edge_attr"])]).to(device)
            with torch.no_grad():
                return int(model(b)["logits"].argmax())
        pb, pm = predict(t_batch), predict(enc_mem)
        pred_same = pb == pm
        print(f"  Dự đoán: batch={labels[pb]} vs mem={labels[pm]} → "
              f"{'TRÙNG' if pred_same else 'KHÁC'}")

        ok = ceg_same and close and pred_same
        print("\n=== KẾT LUẬN ===")
        print("  PASS ✅ — đường single-file ≡ đường batch chuẩn (cùng code, chỉ khác cách gọi)"
              if ok else
              "  Một phần KHÁC — xem trên; nếu chỉ tensor lệch nhỏ do Ghidra/AMP mà dự đoán "
              "vẫn TRÙNG thì vẫn tương đương về ngữ nghĩa.")
        return 0 if ok else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    rc = main()
    # Thoát cứng: tránh atexit hook của torch-dynamo đụng meta-path finder của pyghidra
    # sau khi JVM đã tắt (chỉ là nhiễu lúc thoát, không ảnh hưởng kết quả trên).
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(rc)
