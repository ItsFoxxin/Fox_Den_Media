"""Strict pip-audit with an explicit, time-limited, exact-match exception ledger.

Runs ``pip-audit --strict`` for each component, then fails on any vulnerability
that is not covered by an unexpired ledger entry that matches the component,
package, exact version and vulnerability ID or alias. Expired, malformed and
unused (stale) ledger entries also fail. There is no blanket ignore.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

REQUIRED = ("id", "component", "package", "version", "issue", "owner",
            "approved_by", "decision", "justification", "expires")
TARGETS = {
    "music": ["-r", "apps/music/backend/requirements.txt"],
    "media": ["-r", "apps/media/requirements.txt"],
    "portal": ["apps/portal"],
}


class AuditError(ValueError):
    pass


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def load_ledger(path: Path, today: dt.date) -> list[dict]:
    try:
        ledger = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise AuditError(f"exception ledger unreadable: {error}") from error
    if not isinstance(ledger, dict) or ledger.get("schema_version") != 1 \
            or not isinstance(ledger.get("exceptions"), list):
        raise AuditError("exception ledger must be schema_version 1 with an exceptions list")
    entries = []
    for item in ledger["exceptions"]:
        if not isinstance(item, dict) or set(item) - set(REQUIRED) - {"aliases"}:
            raise AuditError("exception entry has missing or unknown fields")
        for key in REQUIRED:
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise AuditError(f"exception entry missing {key}")
        if item["component"] not in TARGETS:
            raise AuditError(f"unknown component {item['component']!r}")
        if not re.fullmatch(r"#\d+", item["issue"]):
            raise AuditError("exception issue must look like #123")
        if len(item["justification"]) < 40:
            raise AuditError("exception justification is too short")
        aliases = item.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(a, str) and a for a in aliases):
            raise AuditError("exception aliases must be a list of strings")
        try:
            expires = dt.date.fromisoformat(item["expires"])
        except ValueError as error:
            raise AuditError("exception expires must be an ISO date") from error
        if expires <= today:  # the day of expiry is expired
            raise AuditError(f"exception {item['id']} expired on {item['expires']}")
        entries.append(item)
    return entries


def matches(entry: dict, component: str, name: str, version: str, vuln: dict) -> bool:
    ids = {vuln.get("id", "")} | set(vuln.get("aliases") or [])
    covered = {entry["id"], *entry.get("aliases", [])}
    return (entry["component"] == component and norm(entry["package"]) == norm(name)
            and entry["version"] == version and bool(ids & covered))


def evaluate(reports: dict[str, dict], entries: list[dict]) -> tuple[list[str], list[str], set[int]]:
    """Return (blocked, accepted, used entry indexes)."""
    blocked, accepted, used = [], [], set()
    for component, report in reports.items():
        for dep in report.get("dependencies", []):
            name, version = dep.get("name", "?"), str(dep.get("version", "?"))
            if "skip_reason" in dep:  # --strict semantics: unauditable means failure
                blocked.append(f"{component}: {name} skipped: {dep['skip_reason']}")
            for vuln in dep.get("vulns", []):
                for index, entry in enumerate(entries):
                    if matches(entry, component, name, version, vuln):
                        used.add(index)
                        accepted.append(f"{component}: {name}=={version} {vuln.get('id')} "
                                        f"accepted until {entry['expires']} ({entry['issue']})")
                        break
                else:
                    blocked.append(f"{component}: {name}=={version} {vuln.get('id')} "
                                   f"fix={vuln.get('fix_versions') or 'none'}")
    return blocked, accepted, used


def run_audit(component: str, outdir: Path) -> dict:
    out = outdir / f"{component}-audit.json"
    out.unlink(missing_ok=True)
    proc = subprocess.run([sys.executable, "-m", "pip_audit", "--strict", *TARGETS[component],
                           "--format", "json", "--output", str(out)])
    if proc.returncode not in (0, 1) or not out.is_file():
        raise AuditError(f"{component}: pip-audit failed to produce a report (exit {proc.returncode})")
    try:
        report = json.loads(out.read_text(encoding="utf-8"))
    except ValueError as error:
        raise AuditError(f"{component}: unreadable pip-audit report") from error
    if not isinstance(report.get("dependencies"), list):
        raise AuditError(f"{component}: pip-audit report has no dependency list")
    has_findings = any(d.get("vulns") or "skip_reason" in d for d in report["dependencies"])
    if proc.returncode == 1 and not has_findings:
        raise AuditError(f"{component}: pip-audit exited 1 without a finding")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path, default=Path("security/dependency-audit-exceptions.json"))
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    try:
        entries = load_ledger(args.ledger, dt.datetime.now(dt.timezone.utc).date())
        reports = {c: run_audit(c, args.output_dir) for c in TARGETS}
        blocked, accepted, used = evaluate(reports, entries)
    except AuditError as error:
        print(f"Dependency audit gate FAILED: {error}")
        return 1
    stale = [e["id"] for i, e in enumerate(entries) if i not in used]
    for line in accepted:
        print(f"ACCEPTED EXCEPTION: {line}")
    for line in blocked:
        print(f"BLOCKED: {line}")
    for ident in stale:
        print(f"STALE EXCEPTION (no matching finding; remove it): {ident}")
    if blocked or stale:
        print("Dependency audit gate FAILED")
        return 1
    print("Dependency audit gate passed (strict pip-audit plus exact, unexpired exceptions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
