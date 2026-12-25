#!/usr/bin/env bash
# W8 load drill: one run of bench/w8_load_mixed.js on a fresh customer pool, with resource sampling,
# then the exact money oracle, the ledger invariants (LedgerVerifier test+live) and the analysis.
#   bin/dlock redteam/load/drill.sh <name> [k6 -e args...]
#   e.g. bin/dlock redteam/load/drill.sh soak  -e PROFILE=const -e RATE=40 -e DUR=30m
#        bin/dlock redteam/load/drill.sh spike -e PROFILE=spike -e BASE_RATE=30 -e PEAK_RATE=240
#        bin/dlock redteam/load/drill.sh burst -e PROFILE=burst -e VUS=500 -e ITERS=4
# -> docs/evidence/W8-load-<name>{,-oracle,-invariants}.json + W8-load-<name>.txt
source "$(dirname "$0")/lib.sh"
name=$1; shift
OUT=$EV/W8-load-$name.txt; : > "$OUT"
cleanup() { sampler_stop; }
trap cleanup EXIT
pool="w8l${name//[^a-z0-9]/}$(date +%H%M)"
log "== W8 load drill $name  k6 args: $*  pool: $pool  host load $(load3)"
log "fixtures: $(fixtures "$pool")"
lb=$(load3); since=$(date -u +%FT%TZ)
sampler_start "$TMP/load-$name-samples.jsonl"
log "k6 start (load $lb)"
k6_run "$name" "$@"
la=$(load3)
sampler_stop
log "k6 done (load $la)"
echo "{\"args\":\"$*\",\"pool\":\"$pool\",\"since\":\"$since\",\"load_before\":\"$lb\",\"load_after_k6\":\"$la\"}" > "$TMP/load-$name-meta.json"
analyze "$name" "${WIN:-60}"
oracle "$name"
invariants "$name"
python3 - "$TMP/load-$name-meta.json" "$(load3)" <<'PY'
import json,sys; p,l=sys.argv[1:]; d=json.load(open(p)); d["load_after_checks"]=l; json.dump(d,open(p,"w"))
PY
analyze "$name" "${WIN:-60}" >/dev/null
log "done (load $(load3))"
