#!/usr/bin/env python3
"""Experimental (Issue #76): print a compact, log-friendly Trivy comparison (evidence only).

Reads two Trivy JSON reports and prints severity counts, every CRITICAL row, every
CRITICAL/HIGH row that carries a FixedVersion, and HIGH rows grouped by source package.
It never disposes of, suppresses or accepts a finding.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from trixie_identity_analysis import classify, rows  # noqa: E402


def section(title: str) -> None:
    print(f"\n=== {title} ===")


def describe(label: str, rs: list[dict]) -> None:
    section(f"{label}: severity counts (rows)")
    print(dict(sorted(Counter(r["sev"] for r in rs).items())))
    crit = sorted({(r["id"], r["pkg"], r["ver"], r["fix"]) for r in rs if r["sev"] == "CRITICAL"})
    section(f"{label}: CRITICAL rows ({len(crit)}) id | package | installed | fixed")
    for c in crit:
        print(" | ".join(c))
    fixable = sorted({(r["sev"], r["id"], r["pkg"], r["ver"], r["fix"]) for r in rs
                      if r["sev"] in ("CRITICAL", "HIGH") and r["fix"] != "-"})
    section(f"{label}: CRITICAL/HIGH rows with a FixedVersion ({len(fixable)})")
    for c in fixable:
        print(" | ".join(c))
    groups: dict[str, set] = defaultdict(set)
    for r in rs:
        if r["sev"] == "HIGH":
            groups[r["src"]].add(r["id"])
    section(f"{label}: HIGH distinct CVE IDs per source package")
    for src, ids in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        print(f"{src}\t{len(ids)}")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--component", required=True)
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--candidate", type=Path, required=True)
    a = p.parse_args()
    base, cand = rows(a.baseline), rows(a.candidate)
    print(f"##### component {a.component}")
    describe("BOOKWORM dev baseline", base)
    describe("TRIXIE candidate", cand)
    out = classify(base, cand)
    section("identity classification (CRITICAL/HIGH, key = CVE id + package)")
    print(f"removed={len(out['removed'])} retained={len(out['retained'])}")
    for name, items in out["categories"].items():
        ids = sorted({r["id"] for r in items})
        print(f"newly reported {name}: rows={len(items)} distinct_cve_ids={len(ids)}")
        if name != "new_cve_id" or len(ids) <= 40:
            for r in sorted(items, key=lambda r: (r["sev"], r["id"], r["pkg"]))[:60]:
                print(f"  {r['sev']} {r['id']} {r['pkg']} installed={r['ver']} fixed={r['fix']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
