#!/bin/bash
# Detect-track tail: (waits for benign disasm) CEG -> mixed corpus -> fresh-AED encode
# -> 8-class train -> decision gate. Self-sequencing + guarded; run detached (nohup setsid).
# Paths are ENV-overridable (see scripts/detect_track/README.md); defaults = this lab machine.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
: "${LLMAL_EXP:=/storage/malevo_work/LLMal_experiments}"
: "${LLMAL_SRC:=$LLMAL_EXP/LLMal}"
: "${MALEVO_PY:=$SCRIPT_DIR/../../.venv/bin/python}"
: "${GHIDRA:=/storage/data_MalEvo/LLMal_package/LLMal/ghidra_12.0.4_PUBLIC}"
: "${JAVA_HOME:=/usr/lib/jvm/java-21-openjdk-amd64}"
: "${DRIFT_CEG:=/storage/data_malware/LLMal/ceg/drift}"
: "${DETECT_CONFIGS:=$SCRIPT_DIR/configs}"
: "${DISASM_LOG:=/storage/malevo_work/logs/disasm_benign.log}"
export JAVA_HOME GHIDRA_INSTALL_DIR="$GHIDRA"
cd "$LLMAL_SRC"
log(){ echo "[$(date +%H:%M:%S)] $*"; }
die(){ log "FATAL: $*"; echo "EXIT=1 $(date -Is)"; exit 1; }

log "waiting for benign disasm ($DISASM_LOG)..."
while ! grep -q 'EXIT=' "$DISASM_LOG" 2>/dev/null; do sleep 20; done
NDIS=$(ls "$LLMAL_EXP/disasm/benign"/*.json 2>/dev/null | wc -l)
log "disasm done: $NDIS json"; [ "$NDIS" -ge 500 ] || die "too few disasm ($NDIS)"

log "building benign CEGs..."
$MALEVO_PY src/LLMal/Static_Analysis/auto_ceg.py \
    --disasm-dir "$LLMAL_EXP/disasm/benign" --output-dir "$LLMAL_EXP/ceg/benign" --workers 16 \
    || die "auto_ceg failed"
log "benign CEG: $(ls "$LLMAL_EXP/ceg/benign"/*.json 2>/dev/null | wc -l)"

log "assembling mixed ceg dir (drift symlinks + benign CEG >=50 nodes)..."
MIX=$LLMAL_EXP/ceg/mixed; rm -rf "$MIX"; mkdir -p "$MIX"
ln -sf "$DRIFT_CEG"/*.json "$MIX"/ || die "drift symlink failed"
NDRIFT=$(ls "$MIX"/*.json | wc -l)
$MALEVO_PY - "$LLMAL_EXP/ceg/benign" "$MIX" <<'PYEOF'
import json, os, glob, sys
srcdir, mix = sys.argv[1], sys.argv[2]; kept = dropped = 0
for f in glob.glob(os.path.join(srcdir, "*.json")):
    try: n = len(json.load(open(f)).get("Nodes", []))
    except Exception: n = 0
    if n >= 50:
        d = os.path.join(mix, os.path.basename(f))
        if not os.path.exists(d): os.symlink(f, d)
        kept += 1
    else: dropped += 1
print(f"benign CEG kept(>=50)={kept} dropped(<50)={dropped}")
PYEOF
NMIX=$(ls "$MIX"/*.json | wc -l)
log "mixed ceg: $NMIX (drift $NDRIFT + benign $((NMIX-NDRIFT)))"; [ "$NMIX" -ge 3500 ] || die "mixed too small ($NMIX)"

log "encoding mixed corpus (fresh AED)..."
rm -f "$LLMAL_EXP/aed_mixed.pt"
$MALEVO_PY src/LLMal/Encoder/encode_graphs.py --config "$DETECT_CONFIGS/encode_mixed.yaml" || die "encode failed"
NENC=$(ls "$LLMAL_EXP/encoded/mixed"/*.pt 2>/dev/null | wc -l)
log "encoded: $NENC pt"; [ "$NENC" -ge 3500 ] || die "encoded too few ($NENC)"

log "training 8-class detect model..."
$MALEVO_PY src/LLMal/Training/train_llmal.py --config "$DETECT_CONFIGS/llmal_drift_benign.yaml" || die "train failed"
RUN=$(ls -dt "$LLMAL_SRC/src/LLMal/Training/checkpoints/llmal/drift_"* 2>/dev/null | head -1)
[ -n "$RUN" ] && [ -f "$RUN/post.pt" ] || die "no run_dir/post.pt"
log "train done. run_dir=$RUN"

log "evaluating decision gate..."
$MALEVO_PY "$SCRIPT_DIR/eval_gate.py" --run-dir "$RUN" --llmal-root "$LLMAL_SRC" \
    --encoded-dir "$LLMAL_EXP/encoded/mixed" --csv "$LLMAL_EXP/drift_benign_labels.csv" || die "gate eval failed"
echo "RUN_DIR=$RUN"; log "PHASE2 TAIL COMPLETE"; echo "EXIT=0 $(date -Is)"
