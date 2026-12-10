#!/usr/bin/env python3
"""Evidence only (Issue 76): exact critical/high identity diff between two Trivy JSON reports.

Prints every identity to stdout so the job log is a complete record. Not a release gate.
"""
import argparse, json, re, sys
from collections import defaultdict

SEV = ("CRITICAL", "HIGH")


def rows(path):
    out = {}
    with open(path) as fh:
        data = json.load(fh)
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            if v.get("Severity") not in SEV:
                continue
            target = re.sub(r"^r-(baseline|candidate)-\S+", "IMAGE", res.get("Target", ""))  # image tag differs per side
            key = (v["VulnerabilityID"], v["PkgName"], target)
            out[key] = (v["Severity"], v.get("InstalledVersion", ""), v.get("FixedVersion", "") or "")
    return out


def classify(base, cand):
    removed = {k: base[k] for k in base if k not in cand}
    added = {k: cand[k] for k in cand if k not in base}
    both = {k: (base[k], cand[k]) for k in base if k in cand}
    changed = {k: bc for k, bc in both.items() if bc[0] != bc[1]}
    return removed, added, both, changed


def self_test():
    b = {("CVE-1", "a", "t"): ("HIGH", "1", "2"), ("CVE-2", "b", "t"): ("HIGH", "1", "")}
    c = {("CVE-2", "b", "t"): ("HIGH", "1", ""), ("CVE-3", "c", "t"): ("HIGH", "1", "2")}
    r, a, both, ch = classify(b, c)
    assert list(r) == [("CVE-1", "a", "t")] and list(a) == [("CVE-3", "c", "t")] and not ch and len(both) == 1
    print("self-test ok")


def show(title, items, fmt):
    print(f"\n### {title} ({len(items)})")
    for k in sorted(items):
        print(fmt(k, items[k]))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--baseline"); p.add_argument("--candidate"); p.add_argument("--component", default="")
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    if a.self_test:
        return self_test()
    base, cand = rows(a.baseline), rows(a.candidate)
    removed, added, both, changed = classify(base, cand)
    cnt = lambda d, s, f=None: sum(1 for v in d.values() if v[0] == s and (f is None or bool(v[2]) == f))
    print(f"## {a.component}: baseline C={cnt(base,'CRITICAL')} H={cnt(base,'HIGH')} fixable-H={cnt(base,'HIGH',True)}; "
          f"candidate C={cnt(cand,'CRITICAL')} H={cnt(cand,'HIGH')} fixable-H={cnt(cand,'HIGH',True)}")
    fmt = lambda k, v: f"{v[0]} {k[0]} {k[1]} inst={v[1]} fixed={v[2] or '-'} target={k[2]}"
    show("ADDED in candidate only (potential regressions)", added, fmt)
    show("REMOVED (fixed by candidate)", removed, fmt)
    show("CHANGED identity (same CVE+pkg, different installed/fixed)", changed,
         lambda k, bc: f"{k[0]} {k[1]} base={bc[0][1]}->{bc[0][2] or '-'} cand={bc[1][1]}->{bc[1][2] or '-'}")
    fixable_c = {k: v for k, v in cand.items() if v[2]}
    show("CANDIDATE rows with a FixedVersion (all severities in scope)", fixable_c,
         lambda k, v: fmt(k, v) + ("  [also in baseline]" if k in base else "  [NEW vs baseline]"))
    fixable_b = {k: v for k, v in base.items() if v[2]}
    show("BASELINE rows with a FixedVersion", fixable_b, fmt)
    print(f"\nSUMMARY {a.component}: added={len(added)} removed={len(removed)} changed={len(changed)} "
          f"common={len(both)} added_fixable={sum(1 for v in added.values() if v[2])}")


if __name__ == "__main__":
    main()
