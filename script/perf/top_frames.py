#!/usr/bin/env python3
"""Top frames (self + total samples) from a Vernier / Firefox-profiler JSON.

  python3 script/perf/top_frames.py docs/evidence/W3-flame-transfer-before.json [N]

Open the same JSON at https://profiler.firefox.com ("Load a profile from file")
to see the interactive flame graph.
"""
import json, sys, collections

path = sys.argv[1]
top = int(sys.argv[2]) if len(sys.argv) > 2 else 30
prof = json.load(open(path))
shared_strings = (prof.get("shared") or {}).get("stringArray")

self_c, total_c = collections.Counter(), collections.Counter()
samples_all = 0
for th in prof["threads"]:
    sh = prof.get("shared") or {}
    strings = th.get("stringArray") or shared_strings
    st, ft, fn = (th.get(k) or sh[k] for k in ("stackTable", "frameTable", "funcTable"))
    smp = th["samples"]
    n = smp.get("length", len(smp["stack"]))
    weights = smp.get("weight") or [1] * n

    def label(frame):
        f = ft["func"][frame]
        name = strings[fn["name"][f]]
        if "fileName" in fn:
            fi = fn["fileName"][f]
        else:   # newer format: funcTable.source -> sources.filename
            src = fn.get("source", [None] * (f + 1))[f]
            fi = sh["sources"]["filename"][src] if isinstance(src, int) else None
        file = strings[fi] if isinstance(fi, int) else ""
        file = file.split("/gems/")[-1].replace("/rails/", "")
        return f"{name}  ({file})" if file else name

    for i in range(n):
        s = smp["stack"][i]
        if s is None:
            continue
        w = weights[i] or 1
        samples_all += w
        seen = set()
        first = True
        while s is not None:
            lab = label(st["frame"][s])
            if first:
                self_c[lab] += w
                first = False
            if lab not in seen:
                total_c[lab] += w
                seen.add(lab)
            if "prefix" in st:
                s = st["prefix"][s]
            else:   # newer format: prefix = index - prefixOffset (0 = root)
                off = st["prefixOffset"][s]
                s = None if off == 0 else s - off

print(f"profile: {path}\nsamples: {samples_all}\n")
print(f"== top {top} by SELF time (where the CPU actually is)")
for lab, c in self_c.most_common(top):
    print(f"{100.0 * c / samples_all:6.2f}%  {lab}")
print(f"\n== top {top} by TOTAL time (inclusive)")
for lab, c in total_c.most_common(top):
    print(f"{100.0 * c / samples_all:6.2f}%  {lab}")
