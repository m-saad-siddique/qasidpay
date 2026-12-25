#!/usr/bin/env python3
"""W8 load: turn one drill's raw k6 log + resource samples into evidence.
   python3 redteam/load/analyze.py <run> [window_s] [marks_file]  -> docs/evidence/W8-load-<run>.json
Inputs: redteam/tmp/load-<run>.log ("W8L R|A|F" lines from bench/w8_load_mixed.js),
        redteam/tmp/load-<run>-samples.jsonl (redteam/load/lib.sh sampler),
        bench/results/w8_load_<run>.json (k6 summary), marks file: "<epoch_ms> <label>" per chaos action."""
import json, sys, os, re, collections

run = sys.argv[1]; win = int(sys.argv[2]) if len(sys.argv) > 2 else 60
marks_f = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else f"redteam/tmp/load-{run}-marks.txt"
ERR = lambda s: s == 0 or s >= 500

def pct(xs, p):
    if not xs: return None
    xs = sorted(xs); return xs[max(int(-(-p / 100 * len(xs) // 1)) - 1, 0)]
def stats(xs): return {"n": len(xs), "p50": pct(xs, 50), "p95": pct(xs, 95), "p99": pct(xs, 99), "max": max(xs) if xs else None}

R, A, F = [], [], []
for line in open(f"redteam/tmp/load-{run}.log", errors="replace"):
    p = line.split()
    if len(p) < 3 or p[0] != "W8L": continue
    if p[1] == "R" and len(p) >= 7: R.append((int(p[2]), p[3], int(p[4]), int(p[5]), int(p[6])))
    elif p[1] == "A": A.append(p[2:])
    elif p[1] == "F": F.append(p[2:])
R.sort()
out = {"run": run, "requests": len(R)}
if not R:
    json.dump(out, open(f"docs/evidence/W8-load-{run}.json", "w"), indent=1); print("no requests"); sys.exit(0)
t0, t1 = R[0][0], R[-1][0]
out["duration_s"] = round((t1 - t0) / 1000, 1); out["rps"] = round(len(R) / max(out["duration_s"], 1), 1)
by = collections.defaultdict(list); st = collections.defaultdict(collections.Counter)
for t, k, s, ms, tr in R: by[k].append(ms); st[k][s] += 1
out["by_kind"] = {k: {**stats(v), "status": dict(sorted((str(a), b) for a, b in st[k].items()))} for k, v in sorted(by.items())}
allst = collections.Counter(s for _, _, s, _, _ in R)
out["status"] = dict(sorted((str(a), b) for a, b in allst.items()))
out["latency_ms_all"] = stats([ms for *_, ms, _ in R])
out["error_rate_5xx_or_network"] = round(sum(1 for r in R if ERR(r[2])) / len(R), 5)
out["rate_429"] = round(allst[429] / len(R), 5)
out["retried_attempts"] = sum(1 for r in R if r[4] > 1); out["max_tries"] = max(r[4] for r in R)
out["money"] = {"acked": dict(collections.Counter(a[0] for a in A)), "acked_after_retry": sum(1 for a in A if int(a[4]) > 1),
                "acked_replayed": sum(1 for a in A if len(a) > 5 and a[5] == "1"),
                "not_acked": dict(collections.Counter(f"{f[0]}:{f[2]}:{f[4] if len(f) > 4 else '-'}" for f in F))}

# time series (drift)
series = []
for w0 in range(t0, t1 + 1, win * 1000):
    rr = [r for r in R if w0 <= r[0] < w0 + win * 1000]
    if not rr: continue
    ms = [r[3] for r in rr]; money = [r[3] for r in rr if r[1] in ("transfer", "pay_confirm", "pay_create", "refund")]
    series.append({"t_s": round((w0 - t0) / 1000), "reqs": len(rr), "rps": round(len(rr) / win, 1), "p50": pct(ms, 50), "p95": pct(ms, 95),
                   "p99": pct(ms, 99), "money_p95": pct(money, 95), "err": sum(1 for r in rr if ERR(r[2])), "s429": sum(1 for r in rr if r[2] == 429),
                   "s4xx_other": sum(1 for r in rr if 400 <= r[2] < 500 and r[2] != 429)})
out["series_window_s"] = win; out["series"] = series
if len(series) >= 6:
    a = sorted(x["p95"] for x in series[1:4]); b = sorted(x["p95"] for x in series[-4:-1])
    out["drift"] = {"p95_first_windows_median": a[1], "p95_last_windows_median": b[1], "ratio": round(b[1] / max(a[1], 1), 2)}

# chaos marks: recovery = mark -> start of the first 10 s with successes and no network/5xx errors
marks = []
if os.path.exists(marks_f):
    for line in open(marks_f):
        p = line.strip().split(maxsplit=1)
        if len(p) == 2 and p[0].isdigit(): marks.append((int(p[0]), p[1]))
rec = []
for i, (tm, label) in enumerate(marks):
    nxt = marks[i + 1][0] if i + 1 < len(marks) else t1 + 1
    seg = [r for r in R if tm <= r[0] < nxt]
    errs = [r for r in seg if ERR(r[2])]
    first_err = errs[0][0] if errs else None; last_err = errs[-1][0] if errs else None
    rec_ms = None
    if not errs: rec_ms = 0
    else:
        ok_after = [r for r in seg if r[0] > last_err and 200 <= r[2] < 300]
        if ok_after: rec_ms = ok_after[0][0] - tm
    ok_in = [r for r in seg if 200 <= r[2] < 300 and r[1] in ("transfer", "pay_confirm")]
    rec.append({"action": label, "at_s": round((tm - t0) / 1000, 1), "client_errors_5xx_or_network": len(errs),
                "errors_by_status": dict(collections.Counter(str(r[2]) for r in errs)), "first_error_after_ms": (first_err - tm) if first_err else None,
                "recovered_after_ms": rec_ms, "money_2xx_in_segment": len(ok_in),
                "p95_in_segment_ms": pct([r[3] for r in seg], 95), "requests_in_segment": len(seg)})
if rec: out["chaos"] = rec

# resource samples
sp = f"redteam/tmp/load-{run}-samples.jsonl"
if os.path.exists(sp):
    S = [json.loads(l) for l in open(sp) if l.strip().startswith("{")]
    def mem_mb(v):
        m = re.match(r"([\d.]+)\s*([KMG]i?B)", v.strip());
        if not m: return None
        x = float(m.group(1)); u = m.group(2)[0]; return round(x / 1024 if u == "K" else x * 1024 if u == "G" else x, 1)
    cont = collections.defaultdict(lambda: {"mem": [], "cpu": []})
    for s in S:
        for part in s.get("stats", "").split(";"):
            q = part.split("|")
            if len(q) < 3: continue
            name = q[0].replace("qasidpay-", "").replace("-1", "")
            try: cont[name]["cpu"].append(float(q[1].rstrip("%")))
            except ValueError: pass
            mm = mem_mb(q[2].split("/")[0])
            if mm is not None: cont[name]["mem"].append(mm)
    out["resources"] = {n: {"mem_mb_first": v["mem"][0] if v["mem"] else None, "mem_mb_max": max(v["mem"]) if v["mem"] else None,
                            "mem_mb_last": v["mem"][-1] if v["mem"] else None, "cpu_pct_avg": round(sum(v["cpu"]) / len(v["cpu"]), 1) if v["cpu"] else None,
                            "cpu_pct_max": max(v["cpu"]) if v["cpu"] else None} for n, v in sorted(cont.items())}
    keys = set(k for s in S for k in s.get("db", {}))
    out["db_and_backlog"] = {k: {"max": max(s["db"].get(k, 0) for s in S if s.get("db")), "last": next((s["db"].get(k) for s in reversed(S) if s.get("db")), None)} for k in sorted(keys) if k != "deadlocks"}
    dl = [s["db"]["deadlocks"] for s in S if s.get("db", {}).get("deadlocks") is not None]
    out["db_deadlocks_during_run"] = (dl[-1] - dl[0]) if dl else None
    jr = [s["jobs_ready"] for s in S if isinstance(s.get("jobs_ready"), int)]
    out["jobs_ready_max"] = max(jr) if jr else None
    ld = [s["load1"] for s in S]
    out["host_load1"] = {"min": min(ld), "max": max(ld), "avg": round(sum(ld) / len(ld), 1)} if ld else None
    out["samples"] = len(S)
k6p = f"bench/results/w8_load_{run}.json"
if os.path.exists(k6p):
    m = json.load(open(k6p))["metrics"]
    out["k6"] = {k: (m[k].get("count") if "count" in m[k] else m[k].get("value")) for k in m if k in ("iterations", "dropped_iterations", "http_reqs", "money_acked", "money_gave_up", "money_refused_4xx", "retries", "status_5xx", "status_429", "status_0_network", "vus_max")}
meta = f"redteam/tmp/load-{run}-meta.json"
if os.path.exists(meta): out["meta"] = json.load(open(meta))
json.dump(out, open(f"docs/evidence/W8-load-{run}.json", "w"), indent=1)
brief = {k: out.get(k) for k in ("requests", "duration_s", "rps", "status", "latency_ms_all", "error_rate_5xx_or_network", "rate_429", "retried_attempts", "drift", "host_load1", "db_deadlocks_during_run", "jobs_ready_max")}
print("analysis:", json.dumps(brief))
if rec: print("chaos:", json.dumps(rec))
