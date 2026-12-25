#!/usr/bin/env python3
"""W6: make ONE traced payment (sampled W3C traceparent) through Caddy -> web, then fetch
the whole trace from Jaeger: web (create + confirm) -> chain-relayer (instant settlement)
-> jobs (webhook delivery). Uses the bench fixtures (sandbox keys; never printed).
   python3 script/perf/trace_payment.py > docs/evidence/W6-trace-payment.txt"""
import json, os, secrets, ssl, time, urllib.request, urllib.parse
F = json.load(open(os.path.join(os.path.dirname(__file__), "../../bench/fixtures.json")))
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
trace_id = secrets.token_hex(16)
tp = f"00-{trace_id}-{secrets.token_hex(8)}-01"
def call(method, path, data, token):
    req = urllib.request.Request("https://localhost:8443" + path, data=urllib.parse.urlencode(data).encode(), method=method,
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": secrets.token_hex(12), "traceparent": tp})
    with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
        return r.status, json.load(r)
s, pi = call("POST", "/api/v1/payment_intents", {"amount": "12345", "description": "W6 traced payment"}, F["api_key"])
s2, paid = call("POST", f"/api/v1/payment_intents/{pi['id']}/confirm", {"client_secret": pi["client_secret"]}, F["tokens"][0])
print(f"payment {pi['id']}: create {s}, confirm {s2} -> {paid.get('status')}; trace_id {trace_id}")
time.sleep(12)   # settlement (ms), outbox sweep (<=5 s), span batch export (5 s)
with urllib.request.urlopen(f"http://localhost:16686/api/traces/{trace_id}", timeout=10) as r:
    t = json.load(r)["data"][0]
procs = {k: v["serviceName"] for k, v in t["processes"].items()}
spans = sorted(t["spans"], key=lambda s: s["startTime"])
t0 = spans[0]["startTime"]
from collections import Counter
print(f"{len(spans)} spans, services: {dict(Counter(procs[s['processID']] for s in spans))}  (Jaeger UI: http://localhost:16686/trace/{trace_id})")
by_id = {s["spanID"]: s for s in spans}
def depth(s):
    d = 0
    while s.get("references") and s["references"][0]["spanID"] in by_id:
        s = by_id[s["references"][0]["spanID"]]; d += 1
    return d
for s in spans:
    if "qasidpay_production" in s["operationName"] or s["operationName"] in ("connect",) or s["operationName"].endswith((" query", "#reload")):
        continue   # SQL-level spans omitted here for readability; the full trace is in Jaeger
    print(f"{(s['startTime'] - t0) / 1000:9.1f} ms {s['duration'] / 1000:8.1f} ms  {'  ' * depth(s)}[{procs[s['processID']]}] {s['operationName']}")
