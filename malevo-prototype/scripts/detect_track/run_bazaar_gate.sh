#!/bin/bash
# Encode bazaar with aed_mixed, then test whether the Detect gate rejects bazaar-family malware
# (any bazaar sample called "benign" is a false-negative). Decides tiered vs Detect-only.
# ENV-overridable paths; defaults = this lab machine. Run detached (nohup setsid).
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
: "${LLMAL_EXP:=/storage/malevo_work/LLMal_experiments}"
: "${LLMAL_SRC:=$LLMAL_EXP/LLMal}"
: "${MALEVO_PY:=$SCRIPT_DIR/../../.venv/bin/python}"
: "${DETECT_CONFIGS:=$SCRIPT_DIR/configs}"
: "${DETECT_RUN:=$LLMAL_SRC/src/LLMal/Training/checkpoints/llmal/drift_20260721_193825}"
cd "$LLMAL_SRC"
log(){ echo "[$(date +%H:%M:%S)] $*"; }
die(){ log "FATAL: $*"; echo "EXIT=1 $(date -Is)"; exit 1; }

log "encoding bazaar CEGs with aed_mixed..."
$MALEVO_PY src/LLMal/Encoder/encode_graphs.py --config "$DETECT_CONFIGS/encode_bazaar_mixed.yaml" || die "encode failed"
N=$(ls "$LLMAL_EXP/encoded/bazaar_mixed"/*.pt 2>/dev/null | wc -l)
log "encoded bazaar_mixed: $N pt"; [ "$N" -ge 3500 ] || die "too few ($N)"

log "running Detect gate on bazaar malware..."
$MALEVO_PY "$SCRIPT_DIR/validate_bazaar_gate.py" --detect-ckpt "$DETECT_RUN/post.pt" \
    --llmal-root "$LLMAL_SRC" --encoded-dir "$LLMAL_EXP/encoded/bazaar_mixed" || die "validate failed"
log "BAZAAR GATE CHECK COMPLETE"; echo "EXIT=0 $(date -Is)"
