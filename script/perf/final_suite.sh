#!/usr/bin/env bash
# W6: final benchmark run. Waits for a quiet host (macOS 1-min load < LOAD_MAX, default 6)
# before EACH scenario, records the load before/after, then runs script/perf/bench_suite.sh
# for that one scenario. Output: docs/evidence/W3-<label>-<scenario>.* + docs/evidence/W6-final-load.txt
#   bin/dlock script/perf/final_suite.sh W6final [scenario ...]
set -uo pipefail
cd "$(dirname "$0")/../.."
label=${1:?label}; shift
scen=("$@"); [ ${#scen[@]} -gt 0 ] || scen=(throttle double_spend idempotency_storm p2p_throughput hot_merchant_after instant_settlement)
log=docs/evidence/W6-final-load.txt
load1() { uptime | sed -E 's/.*load averages?: ([0-9.]+).*/\1/'; }
for s in "${scen[@]}"; do
  waited=0
  while awk -v l="$(load1)" -v m="${LOAD_MAX:-6}" 'BEGIN{exit !(l>=m)}'; do
    [ $waited = 0 ] && echo "$(date -u +%FT%TZ) $s waiting for load < ${LOAD_MAX:-6} (now $(load1))" | tee -a "$log"
    sleep 20; waited=$((waited+20))
    [ $waited -ge ${MAX_WAIT:-1800} ] && { echo "$(date -u +%FT%TZ) $s: host never quiet, running anyway at load $(load1)" | tee -a "$log"; break; }
  done
  echo "$(date -u +%FT%TZ) $s start load1=$(load1) [$(uptime | sed -E 's/.*load averages?: //')]" | tee -a "$log"
  WARMUP=${WARMUP:-1} script/perf/bench_suite.sh "$label" "$s"
  echo "$(date -u +%FT%TZ) $s end   load1=$(load1)" | tee -a "$log"
done
