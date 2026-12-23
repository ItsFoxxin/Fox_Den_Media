"""Offline checks for the pip-audit exception gate (no network, no pip-audit run)."""
import datetime as dt
import json

import pytest

from scripts.pip_audit_gate import AuditError, evaluate, load_ledger

TODAY = dt.date(2026, 12, 22)


def entry(**over):
    base = {"id": "CVE-2026-1", "aliases": ["GHSA-aaaa-bbbb-cccc"], "component": "music",
            "package": "Pillow", "version": "13.0.0", "issue": "#76", "owner": "o",
            "approved_by": "o", "decision": "d", "expires": "2027-01-21",
            "justification": "x" * 50}
    base.update(over)
    return base


def ledger(tmp_path, *entries):
    path = tmp_path / "l.json"
    path.write_text(json.dumps({"schema_version": 1, "exceptions": list(entries)}))
    return path


def report(name="pillow", version="13.0.0", vid="CVE-2026-1", aliases=("GHSA-aaaa-bbbb-cccc",), **dep):
    d = {"name": name, "version": version, "vulns": [{"id": vid, "aliases": list(aliases), "fix_versions": []}]}
    d.update(dep)
    return {"dependencies": [d]}


def test_exact_match_is_accepted(tmp_path):
    entries = load_ledger(ledger(tmp_path, entry()), TODAY)
    blocked, accepted, used = evaluate({"music": report()}, entries)
    assert not blocked and len(accepted) == 1 and used == {0}


def test_alias_match_is_accepted(tmp_path):
    entries = load_ledger(ledger(tmp_path, entry()), TODAY)
    blocked, _, _ = evaluate({"music": report(vid="GHSA-aaaa-bbbb-cccc", aliases=())}, entries)
    assert not blocked


@pytest.mark.parametrize("rep,component", [
    (report(version="13.0.1"), "music"),          # other version
    (report(name="other"), "music"),              # other package
    (report(vid="CVE-2026-2", aliases=()), "music"),  # other vulnerability
    (report(), "media"),                          # other component
])
def test_no_broader_match_than_the_entry(tmp_path, rep, component):
    entries = load_ledger(ledger(tmp_path, entry()), TODAY)
    blocked, accepted, used = evaluate({component: rep}, entries)
    assert blocked and not accepted and not used


def test_skipped_dependency_blocks(tmp_path):
    entries = load_ledger(ledger(tmp_path), TODAY)
    blocked, _, _ = evaluate({"music": {"dependencies": [{"name": "x", "skip_reason": "no"}]}}, entries)
    assert blocked


def test_unfixed_finding_without_entry_blocks():
    blocked, _, _ = evaluate({"music": report()}, [])
    assert blocked


def test_unused_entry_is_detected(tmp_path):
    entries = load_ledger(ledger(tmp_path, entry()), TODAY)
    _, _, used = evaluate({"music": {"dependencies": []}}, entries)
    assert used == set()


@pytest.mark.parametrize("expires", ["2026-12-22", "2026-12-21", "not-a-date"])
def test_expired_or_invalid_date_fails_closed(tmp_path, expires):
    with pytest.raises(AuditError):
        load_ledger(ledger(tmp_path, entry(expires=expires)), TODAY)


@pytest.mark.parametrize("over", [
    {"issue": "76"}, {"component": "unknown"}, {"justification": "short"},
    {"owner": ""}, {"extra": "field"}, {"aliases": "GHSA"},
])
def test_malformed_entry_fails(tmp_path, over):
    with pytest.raises(AuditError):
        load_ledger(ledger(tmp_path, entry(**over)), TODAY)


def test_bad_ledger_shapes_fail(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{}")
    with pytest.raises(AuditError):
        load_ledger(p, TODAY)
    with pytest.raises(AuditError):
        load_ledger(tmp_path / "missing.json", TODAY)


def test_committed_ledger_is_valid_and_scoped(tmp_path):
    from pathlib import Path
    entries = load_ledger(Path(__file__).resolve().parents[2] / "security/dependency-audit-exceptions.json",
                          dt.date(2026, 12, 22))
    assert [(e["component"], e["package"], e["version"]) for e in entries] == [("music", "pillow", "13.0.0")]
