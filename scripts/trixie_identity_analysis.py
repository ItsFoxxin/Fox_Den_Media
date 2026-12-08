#!/usr/bin/env python3
"""Experimental (Issue #76): classify Trivy critical/high identities between two scans.

Evidence only. Reads two Trivy JSON reports (baseline, candidate) and classifies every
candidate CRITICAL/HIGH row that is not an identical (VulnerabilityID, PkgName) row in the
baseline critical/high set. It never disposes of, accepts or waives a finding.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path

SEVERE = {"CRITICAL", "HIGH"}


def family(pkg: str) -> str:
    """Heuristic library family: drops the Debian t64 suffix and trailing soname digits.

    libssl3 and libssl3t64 -> libssl; libmbedcrypto7 and libmbedcrypto16 -> libmbedcrypto.
    Trivy vulnerability rows carry binary package names only, so this is a name heuristic,
    not proof of a rename; rows it matches stay labelled "heuristic" in the report.
    """
    name = re.sub(r"t64$", "", pkg)
    return re.sub(r"[-.0-9]+$", "", name) or pkg


def rows(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for result in data.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            out.append({
                "id": v["VulnerabilityID"], "pkg": v["PkgName"], "src": v.get("PkgSrcName") or v["PkgName"],
                "ver": v.get("InstalledVersion", ""), "fix": v.get("FixedVersion") or "-",
                "sev": v.get("Severity", "UNKNOWN"), "class": result.get("Class", ""),
                "type": result.get("Type", ""), "target": result.get("Target", ""),
            })
    return out


def classify(base: list[dict], cand: list[dict]) -> dict:
    base_severe = {(r["id"], r["pkg"]) for r in base if r["sev"] in SEVERE}
    base_any = {}
    for r in base:
        base_any.setdefault(r["id"], []).append(r)
    cand_severe = [r for r in cand if r["sev"] in SEVERE]
    cand_severe_keys = {(r["id"], r["pkg"]) for r in cand_severe}
    removed = sorted(base_severe - cand_severe_keys)
    retained = sorted(base_severe & cand_severe_keys)
    categories: dict[str, list[dict]] = {
        "severity_changed_same_package": [], "package_rename_same_family_heuristic": [],
        "same_id_different_package_unrelated_name": [], "ecosystem_or_class_changed": [], "new_cve_id": [],
    }
    seen = set()
    for r in cand_severe:
        key = (r["id"], r["pkg"])
        if key in base_severe or key in seen:
            continue
        seen.add(key)
        prior = base_any.get(r["id"])
        if not prior:
            categories["new_cve_id"].append(r)
        elif any(p["pkg"] == r["pkg"] for p in prior):
            categories["severity_changed_same_package"].append(r)
        elif any(p["class"] != r["class"] or p["type"] != r["type"] for p in prior) and \
                not any(family(p["pkg"]) == family(r["pkg"]) for p in prior):
            categories["ecosystem_or_class_changed"].append(r)
        elif any(family(p["pkg"]) == family(r["pkg"]) for p in prior):
            categories["package_rename_same_family_heuristic"].append(r)
        else:
            categories["same_id_different_package_unrelated_name"].append(r)
    return {"removed": removed, "retained": retained, "categories": categories}


def self_test() -> None:
    mk = lambda i, p, s, sev="HIGH", src=None, cls="os-pkgs", typ="debian": {
        "VulnerabilityID": i, "PkgName": p, "PkgSrcName": src or p, "InstalledVersion": "1", "Severity": sev}
    def report(items, cls="os-pkgs", typ="debian"):
        return {"Results": [{"Class": cls, "Type": typ, "Target": "t", "Vulnerabilities": items}]}
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        b, c = Path(d) / "b.json", Path(d) / "c.json"
        b.write_text(json.dumps(report([mk("CVE-1", "libssl3", 0, src="openssl"), mk("CVE-2", "a", 0, "MEDIUM"),
                                         mk("CVE-3", "x", 0)])))
        c.write_text(json.dumps(report([mk("CVE-1", "libssl3t64", 0, src="openssl"), mk("CVE-2", "a", 0),
                                         mk("CVE-9", "n", 0), mk("CVE-3", "x", 0)])))
        out = classify(rows(b), rows(c))
        assert out["retained"] == [("CVE-3", "x")] and out["removed"] == [("CVE-1", "libssl3")], out
        cat = out["categories"]
        assert [r["id"] for r in cat["package_rename_same_family_heuristic"]] == ["CVE-1"]
        assert family("libmbedcrypto16") == family("libmbedcrypto7") == "libmbedcrypto"
        assert [r["id"] for r in cat["severity_changed_same_package"]] == ["CVE-2"]
        assert [r["id"] for r in cat["new_cve_id"]] == ["CVE-9"]
    print("self-test ok")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--baseline"); p.add_argument("--candidate"); p.add_argument("--component", default="")
    p.add_argument("--output-dir", default="."); p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    if a.self_test:
        return self_test()
    base, cand = rows(Path(a.baseline)), rows(Path(a.candidate))
    out = classify(base, cand)
    sev = lambda rs: dict(Counter(r["sev"] for r in rs))
    lines = [f"# Identity analysis: {a.component}", "",
             f"baseline rows by severity: {sev(base)}", f"candidate rows by severity: {sev(cand)}", "",
             f"critical/high removed: {len(out['removed'])}", f"critical/high retained: {len(out['retained'])}"]
    for name, items in out["categories"].items():
        lines.append(f"critical/high newly reported — {name}: {len(items)}")
    lines.append("")
    for name, items in out["categories"].items():
        lines.append(f"## {name} ({len(items)})")
        for r in sorted(items, key=lambda r: (r["sev"], r["id"], r["pkg"])):
            lines.append(f"{r['sev']}\t{r['id']}\t{r['pkg']} (src {r['src']})\tinstalled {r['ver']}\tfixed {r['fix']}")
        lines.append("")
    lines.append("## rename-hypothesis evidence: baseline rows carrying the same CVE ID as each heuristic rename row")
    for r in sorted(out["categories"]["package_rename_same_family_heuristic"], key=lambda r: (r["id"], r["pkg"])):
        lines.append(f"candidate\t{r['id']}\t{r['pkg']}\tinstalled {r['ver']}\t{r['sev']}\tfixed {r['fix']}")
        for b in sorted((b for b in base if b["id"] == r["id"]), key=lambda b: b["pkg"]):
            lines.append(f"baseline\t{b['id']}\t{b['pkg']}\tinstalled {b['ver']}\t{b['sev']}\tfixed {b['fix']}")
    lines.append("")
    lines.append("## candidate critical/high rows with a populated FixedVersion")
    for r in sorted((r for r in cand if r["sev"] in SEVERE and r["fix"] != "-"), key=lambda r: (r["pkg"], r["id"])):
        lines.append(f"{r['sev']}\t{r['id']}\t{r['pkg']}\tinstalled {r['ver']}\tfixed {r['fix']}")
    lines.append("")
    lines.append("## candidate OpenSSL rows (any severity)")
    for r in sorted((r for r in cand if "ssl" in r["pkg"].lower()), key=lambda r: (r["sev"], r["id"])):
        lines.append(f"{r['sev']}\t{r['id']}\t{r['pkg']}\tinstalled {r['ver']}\tfixed {r['fix']}")
    text = "\n".join(lines) + "\n"
    d = Path(a.output_dir); d.mkdir(parents=True, exist_ok=True)
    (d / "identity-analysis.md").write_text(text, encoding="utf-8")
    (d / "identity-analysis.json").write_text(json.dumps({
        "removed": out["removed"], "retained": out["retained"],
        "categories": {k: [(r["id"], r["pkg"], r["sev"], r["fix"]) for r in v] for k, v in out["categories"].items()}},
        indent=1), encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
