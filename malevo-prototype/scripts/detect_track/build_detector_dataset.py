#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a BALANCED binary benign-vs-malware detector dataset from existing aed_mixed encodings.

Reuses encoded/mixed (drift + benign) and encoded/bazaar_mixed (bazaar) — all aed_mixed, so no
re-encode. Symlinks a combined encoded/detector dir + writes detector_labels.csv
(Label 1=malware, 2=benign; Origin col = benign/drift/bazaar for eval breakdown). Balanced:
N_PER benign-matched malware from EACH of drift and bazaar (stratified by family)."""
import csv, os, glob, random, pathlib, collections, shutil

EXP = pathlib.Path(os.environ.get("LLMAL_EXP", "/storage/malevo_work/LLMal_experiments"))
DRIFT_CSV = os.environ.get("DRIFT_CSV", "/storage/data_MalEvo/LLMal_package/data_malware/raw/csv/MalwareDrift_Lables.csv")
BAZAAR_CSV = os.environ.get("BAZAAR_CSV", "/storage/data_MalEvo/LLMal_package/data_malware/raw/csv/MalwareBazaar_Labels.csv")
BENIGN_CSV = EXP / "drift_benign_labels.csv"
random.seed(42)

# benign .pt are named <sha>.exe.pt (stem <sha>.exe); drift/bazaar are <sha>.pt. Key by the
# 64-hex sha prefix so all three match the CSV (same trick dataset.py uses internally).
def _sha(p):
    return p.stem[:64].lower()

mixed = {_sha(p): p for p in (EXP / "encoded/mixed").glob("*.pt")}
bazaar = {_sha(p): p for p in (EXP / "encoded/bazaar_mixed").glob("*.pt")}

benign = [r["Malware SHA-256"].strip().lower() for r in csv.DictReader(open(BENIGN_CSV)) if r["Family"] == "benign"]
benign = [s for s in benign if s in mixed]
N_PER = int(os.environ.get("DET_N_PER", str(len(benign))))  # match benign count per malware source

def by_family(csv_path, universe):
    d = collections.defaultdict(list)
    for r in csv.DictReader(open(csv_path)):
        s = r["Malware SHA-256"].strip().lower()
        if s in universe:
            d[r.get("Family", "?")].append(s)
    return d

def sample_strat(byf, n):
    fams = list(byf); per = max(1, n // len(fams)); out = []
    for f in fams:
        random.shuffle(byf[f]); out += byf[f][:per]
    random.shuffle(out); return out[:n]

drift_sel = sample_strat(by_family(DRIFT_CSV, mixed), N_PER)
baz_sel = sample_strat(by_family(BAZAAR_CSV, bazaar), N_PER)

det = EXP / "encoded/detector"
shutil.rmtree(det, ignore_errors=True); det.mkdir(parents=True)
rows, seen = [], set()

def add(sha, src, origin, label):
    if sha in seen:
        return
    seen.add(sha)
    d = det / (sha + ".pt")
    if not d.exists():
        os.symlink(src, d)
    rows.append({"Malware SHA-256": sha, "Family": origin, "Label": str(label), "Origin": origin})

for s in benign:
    add(s, mixed[s], "benign", 2)
for s in drift_sel:
    add(s, mixed[s], "drift", 1)
for s in baz_sel:
    add(s, bazaar[s], "bazaar", 1)

out = EXP / "detector_labels.csv"
with open(out, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["Malware SHA-256", "Family", "Label", "Origin"])
    w.writeheader(); w.writerows(rows)

print(f"benign={len(benign)} drift={len(drift_sel)} bazaar={len(baz_sel)} total={len(rows)}")
print(f"combined encoded dir: {det} ({len(list(det.glob('*.pt')))} pt)")
print(f"csv: {out}")
