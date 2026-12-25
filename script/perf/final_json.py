#!/usr/bin/env python3
"""W6: gather the final numbers into docs/evidence/FINAL-benchmarks.json.
   python3 script/perf/final_json.py [label=W6final]
Reads the k6 summaries of script/perf/final_suite.sh, the load log, and the W6 evidence files."""
import glob, json, os, re, sys
os.chdir(os.path.join(os.path.dirname(__file__), "../.."))
label = sys.argv[1] if len(sys.argv) > 1 else "W6final"
ev = "docs/evidence"

def k6(path):
    m = json.load(open(path))["metrics"]
    d = m.get("http_req_duration", {})
    out = {"http_reqs": m.get("http_reqs", {}).get("count"), "rps": round(m.get("http_reqs", {}).get("rate", 0), 1),
           "p50_ms": round(d.get("med", 0), 1), "p95_ms": round(d.get("p(95)", 0), 1), "p99_ms": round(d.get("p(99)", 0) or 0, 1),
           "failed_rate": round(m.get("http_req_failed", {}).get("value", 0), 4), "dropped": m.get("dropped_iterations", {}).get("count", 0)}
    for k, v in m.items():   # custom counters / trends of the scenario (settlement_final_ms, status_429 ...)
        if k.startswith(("http_", "iteration", "vus", "data_", "checks", "dropped")): continue
        out[k] = {kk: round(vv, 1) for kk, vv in v.items() if isinstance(vv, (int, float))} if isinstance(v, dict) else v
    return out

load = {}
if os.path.exists(f"{ev}/W6-final-load.txt"):
    for line in open(f"{ev}/W6-final-load.txt"):
        m = re.match(r"(\S+) (\S+) (start|end)\s+load1=([\d.]+)", line)
        if m: load.setdefault(m.group(2), {})[f"load1_{m.group(3)}"] = float(m.group(4))

scen = {}
for f in sorted(glob.glob(f"{ev}/W3-{label}-*.json")):
    name = f.split(f"W3-{label}-")[1][:-5]
    if name.endswith(("docker-stats", "top-queries", "pglog")): continue
    try: scen[name] = {**k6(f), **load.get(name, {})}
    except Exception as e: scen[name] = {"error": str(e)}
    pg = f"{ev}/W3-{label}-{name}-pglog.txt"
    if os.path.exists(pg):
        txt = open(pg).read()
        scen[name]["pg_lock_wait_lines"] = txt.count("still waiting")
        scen[name]["pg_deadlocks"] = txt.count("deadlock detected")

def read_json_block(path):
    if not os.path.exists(path): return None
    s = open(path).read()
    blocks = re.findall(r"\{\n(?:.*\n)*?\}", s)
    return [json.loads(b) for b in blocks]

def text(path): return open(path).read() if os.path.exists(path) else ""

stmt = read_json_block(f"{ev}/W6-statement-stream.txt")
extra = json.load(open(f"{ev}/W6-final-extra.json")) if os.path.exists(f"{ev}/W6-final-extra.json") else {}
out = {
    "generated_at": __import__("datetime").datetime.utcnow().isoformat(timespec="seconds") + "Z",
    "machine": "MacBook Pro M1 Max; Docker Desktop VM 10 vCPU / 14 GB; whole stack in Docker incl. 4 Besu validators, relayer, Jaeger",
    "note": "macOS 1-min load average recorded before/after every scenario (load1_start/load1_end); target < 6",
    "k6_scenarios": scen,
    "statement_export_155646_postings": {"before": stmt[0] if stmt else None, "after": stmt[1] if stmt and len(stmt) > 1 else None},
    "chain_stats": text(f"{ev}/W6-chain-stats-explain.txt").strip().splitlines()[-2:],
    **extra,
}
json.dump(out, open(f"{ev}/FINAL-benchmarks.json", "w"), indent=1)
print(json.dumps({k: (v if k != "k6_scenarios" else {s: {kk: vv for kk, vv in d.items() if kk in ("rps", "p50_ms", "p95_ms", "dropped", "failed_rate", "load1_start", "pg_lock_wait_lines")} for s, d in v.items()}) for k, v in out.items() if k not in ("statement_export_155646_postings",)}, indent=1))
