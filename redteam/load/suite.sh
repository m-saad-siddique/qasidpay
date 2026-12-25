#!/usr/bin/env bash
# W8 load: the full W3 k6 suite on the W8 build, one scenario at a time, with the host's 1-min
# load recorded before/after every scenario (the host is shared; numbers only compare at like load).
#   bin/dlock redteam/load/suite.sh [label] [scenario ...]
#     -> docs/evidence/W3-<label>-<scenario>.* (bench_suite.sh) + docs/evidence/W8-load-suite.json
# Never call bin/dlock inside: this script already holds the lock (lockf is not re-entrant).
set -uo pipefail
cd "$(dirname "$0")/../.."
label=${1:-w8}; shift || true
scenarios=("$@"); [ ${#scenarios[@]} -gt 0 ] || scenarios=(throttle double_spend idempotency_storm p2p_throughput hot_merchant_after instant_settlement)
load3() { sysctl -n vm.loadavg | tr -d '{}' | awk '{print $1" "$2" "$3}'; }
rows=redteam/tmp/load-suite-rows.jsonl; : > "$rows"
for s in "${scenarios[@]}"; do
  b=$(load3); t0=$(date -u +%FT%TZ)
  WARMUP=${WARMUP:-1} script/perf/bench_suite.sh "$label" "$s" 2>&1 | tail -25
  a=$(load3)
  echo "{\"scenario\":\"$s\",\"started\":\"$t0\",\"load_before\":\"$b\",\"load_after\":\"$a\"}" >> "$rows"
  echo "   load $b -> $a"
done
python3 - "$label" "$rows" <<'PY'
import json, sys, os
label, rows = sys.argv[1:]
ref = json.load(open("docs/evidence/FINAL-benchmarks.json"))["k6_scenarios"]
out = {"label": label, "note": "W8 build, busy shared host: compare only at like load (load1 recorded per scenario)", "scenarios": {}}
for line in open(rows):
    r = json.loads(line); s = r["scenario"]
    p = f"docs/evidence/W3-{label}-{s}.json"
    if not os.path.exists(p): out["scenarios"][s] = {"error": "no k6 summary", **r}; continue
    m = json.load(open(p))["metrics"]; d = m.get("http_req_duration", {})
    cur = {"http_reqs": m.get("http_reqs", {}).get("count"), "rps": round(m.get("http_reqs", {}).get("rate", 0), 1),
           "p50_ms": round(d.get("med", 0), 1), "p95_ms": round(d.get("p(95)", 0), 1), "p99_ms": round(d.get("p(99)", 0) or 0, 1),
           "failed_rate": round(m.get("http_req_failed", {}).get("value", 0), 4), "dropped": m.get("dropped_iterations", {}).get("count", 0)}
    for k in ("transfers_ok", "transfers_nsf", "transfers_other", "status_201", "status_409", "replayed", "allowed", "throttled_429", "payments_paid", "status_429"):
        if k in m: cur[k] = m[k].get("count")
    if "settlement_final_ms" in m: cur["settlement_final_ms"] = {k: round(v, 1) for k, v in m["settlement_final_ms"].items() if isinstance(v, (int, float))}
    cur.update(load_before=r["load_before"], load_after=r["load_after"], started=r["started"])
    f = ref.get(s, {})
    cur["final_ref"] = {k: f.get(k) for k in ("rps", "p50_ms", "p95_ms", "p99_ms", "dropped", "load1_start", "load1_end") if k in f}
    out["scenarios"][s] = cur
json.dump(out, open("docs/evidence/W8-load-suite.json", "w"), indent=1)
print(json.dumps(out, indent=1))
PY
