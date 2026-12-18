#!/bin/bash
# Binary benign-vs-malware DETECTOR: build balanced dataset (benign+drift+bazaar, aed_mixed) ->
# train kfold_10 -> out-of-fold eval (FPR + FN by origin). Tests if the gate generalizes to
# BOTH malware distributions (fixing the drift-only model's 33% bazaar FN). Run detached.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
: "${LLMAL_EXP:=/storage/malevo_work/LLMal_experiments}"
: "${LLMAL_SRC:=$LLMAL_EXP/LLMal}"
: "${MALEVO_PY:=$SCRIPT_DIR/../../.venv/bin/python}"
: "${DETECT_CONFIGS:=$SCRIPT_DIR/configs}"
cd "$LLMAL_SRC"
log(){ echo "[$(date +%H:%M:%S)] $*"; }
die(){ log "FATAL: $*"; echo "EXIT=1 $(date -Is)"; exit 1; }

log "building balanced detector dataset..."
$MALEVO_PY "$SCRIPT_DIR/build_detector_dataset.py" || die "build failed"
N=$(ls "$LLMAL_EXP/encoded/detector"/*.pt 2>/dev/null | wc -l)
log "detector dataset: $N pt"; [ "$N" -ge 2000 ] || die "too few ($N)"

log "training binary detector (kfold_10, this is the long step)..."
$MALEVO_PY src/LLMal/Training/train_llmal.py --config "$DETECT_CONFIGS/llmal_detector_binary.yaml" || die "train failed"
RUN=$(ls -dt "$LLMAL_SRC/src/LLMal/Training/checkpoints/llmal/bazaar_"* 2>/dev/null | head -1)
[ -n "$RUN" ] && [ -f "$RUN/best.pt" ] || die "no run/best.pt"
log "run=$RUN"

log "evaluating detector (out-of-fold FPR/FN by origin)..."
$MALEVO_PY "$SCRIPT_DIR/eval_detector.py" --run-dir "$RUN" --llmal-root "$LLMAL_SRC" || die "eval failed"
echo "RUN_DIR=$RUN"; log "DETECTOR COMPLETE"; echo "EXIT=0 $(date -Is)"
