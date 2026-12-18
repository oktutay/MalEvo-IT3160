#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Filter DikeDataset benign into a clean raw set for the LLMal Detect experiment.

Keeps native PE32/PE32+ under a size cap, drops .NET/managed and oversized, dedupes by
content SHA-256, symlinks survivors into raw_benign/ and writes a manifest.
Static only — never executes a sample (LIEF parses bytes). Paths via ENV (see README)."""
import csv, hashlib, os, pathlib
import lief

SRC = pathlib.Path(os.environ.get("DIKE_BENIGN", "/storage/data_MalEvo/DikeDataset/files/benign"))
EXP = pathlib.Path(os.environ.get("LLMAL_EXP", "/storage/malevo_work/LLMal_experiments"))
OUT = EXP / "raw_benign"
MANIFEST = EXP / "benign_manifest.csv"
MAX_BYTES = int(os.environ.get("BENIGN_MAX_BYTES", str(5 * 1024 * 1024)))

lief.logging.disable()
OUT.mkdir(parents=True, exist_ok=True)
for p in OUT.glob("*"):
    p.unlink()

CLR = lief.PE.DataDirectory.TYPES.CLR_RUNTIME_HEADER
seen_sha, rows, kept = set(), [], 0
files = sorted(SRC.glob("*.exe")) + sorted(SRC.glob("*.dll"))
for f in files:
    reason = ""
    size = f.stat().st_size
    data = f.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if size > MAX_BYTES:
        reason = "oversize"
    elif sha in seen_sha:
        reason = "dup"
    else:
        try:
            b = lief.PE.parse(str(f))
            if b is None:
                reason = "not_pe"
            else:
                dd = b.data_directory(CLR)
                if dd is not None and dd.rva != 0:
                    reason = "dotnet"
        except Exception as e:
            reason = f"parse_err:{type(e).__name__}"
    seen_sha.add(sha)
    keep = reason == ""
    if keep:
        (OUT / f"{sha}.exe").symlink_to(f.resolve())
        kept += 1
    rows.append({"orig": f.name, "sha256": sha, "size": size, "keep": int(keep), "reason": reason})

with open(MANIFEST, "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["orig", "sha256", "size", "keep", "reason"])
    w.writeheader(); w.writerows(rows)

from collections import Counter
rc = Counter(r["reason"] for r in rows if not r["keep"])
print(f"scanned={len(rows)}  kept={kept}  dropped={len(rows)-kept}  drop_reasons={dict(rc)}")
print(f"survivors -> {OUT}\nmanifest -> {MANIFEST}")
