#!/usr/bin/env python3
"""Advisory guard: removed dependencies must not reappear in a scanned image (Issue #76).

Fails when a scanned image reports one of the removed-dependency CVEs, or (Music/Media)
when the Trivy findings or CycloneDX SBOM list a package from a removed family. It also
prints the CRITICAL/HIGH/UNKNOWN inventory to the job log so evidence stays readable
when artifacts cannot be downloaded. It never suppresses findings or changes thresholds.
"""

import argparse
import fnmatch
import json
from pathlib import Path

REMOVED_CVES = ("CVE-2026-115490", "CVE-2026-116375", "CVE-2026-6653")
# Families removed from the FFmpeg rebuild (Issues #150, #76); Music and Media only.
REMOVED_PACKAGES = ("librist*", "libmbed*", "libcjson*", "libxml2*", "libbluray*",
                    "librsvg*", "libsdl2*", "libllvm*", "libssh-*", "libssh2*", "libpulse*", "librabbitmq*",
                    "libopenjp2*", "libass[0-9]*", "libzmq*", "libvdpau*", "libsphinxbase*",
                    "libpocketsphinx*", "libkrb5*", "libgssapi-krb5*", "libk5crypto*")
FFMPEG_COMPONENTS = ("music", "media")
INVENTORY_SEVERITIES = ("CRITICAL", "HIGH", "UNKNOWN")


def matches(name):
    return any(fnmatch.fnmatchcase(name.lower(), pattern) for pattern in REMOVED_PACKAGES)


def findings(report):
    if not isinstance(report, dict) or not isinstance(report.get("Results"), list):
        raise ValueError("Expected Trivy JSON with a Results array")
    for result in report["Results"]:
        for vuln in result.get("Vulnerabilities") or []:
            yield {"id": vuln.get("VulnerabilityID", ""), "package": vuln.get("PkgName", ""),
                   "installed": vuln.get("InstalledVersion", ""),
                   "fixed": str(vuln.get("FixedVersion") or ""),
                   "severity": str(vuln.get("Severity", "UNKNOWN")).upper(),
                   "status": str(vuln.get("Status", "")), "type": result.get("Type", "")}


def sbom_names(sbom):
    if not isinstance(sbom, dict) or not isinstance(sbom.get("components"), list):
        raise ValueError("Expected CycloneDX SBOM with a components array")
    return sorted({c.get("name", "") for c in sbom["components"]})


def violations(component, rows, sbom=None):
    found = []
    for row in rows:
        if row["id"] in REMOVED_CVES:
            found.append("removed CVE reported: %s in %s %s" % (row["id"], row["package"], row["installed"]))
        if component in FFMPEG_COMPONENTS and matches(row["package"]):
            found.append("removed package family has findings: %s %s" % (row["package"], row["installed"]))
    if component in FFMPEG_COMPONENTS and sbom is not None:
        found += ["removed package family present in SBOM: " + n for n in sbom_names(sbom) if matches(n)]
    return found


def inventory(rows):
    selected = [r for r in rows if r["severity"] in INVENTORY_SEVERITIES]
    selected.sort(key=lambda r: (INVENTORY_SEVERITIES.index(r["severity"]), r["package"], r["id"]))
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", required=True, choices=("portal", "music", "media"))
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--sbom", type=Path)
    args = parser.parse_args()
    rows = list(findings(json.loads(args.report.read_text(encoding="utf-8"))))
    sbom = json.loads(args.sbom.read_text(encoding="utf-8")) if args.sbom else None
    problems = violations(args.component, rows, sbom)
    listed = inventory(rows)
    print("== %s: %d CRITICAL/HIGH/UNKNOWN rows ==" % (args.component, len(listed)))
    print("severity\tid\tpackage\tinstalled\tfixed\tstatus")
    for r in listed:
        print("\t".join((r["severity"], r["id"], r["package"], r["installed"], r["fixed"] or "-", r["status"] or "-")))
    for problem in problems:
        print("::error::" + problem)
    print("Removed-dependency guard (%s): %s" % (args.component, "FAIL" if problems else "PASS"))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
