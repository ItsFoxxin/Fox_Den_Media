"""FR-02: pins the identifiers of the REAL recovery reports that feed the operational baseline.

If any of these producers change a schema id, disposition word or field this test fails, forcing
docs/release-baseline-fr02-reconciliation.md and the baseline commitments to be revisited."""
import re
import sys
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))  # recovery scripts import their siblings by bare name


def test_report_schema_identifiers():
    from scripts import recovery_access_probe, recovery_metadata, rehearsal_compose, rehearsal_isolation
    from scripts import restic_recovery, restic_safety
    assert recovery_metadata.RECORD_SCHEMA == "foxden-recovery-metadata/1"
    assert recovery_metadata.PROBE_SCHEMA == "foxden-recovery-capabilities/1"
    assert recovery_access_probe.SCHEMA == "foxden-recovery-access-probe/1"
    assert rehearsal_isolation.SCHEMA == "foxden-rehearsal-isolation/1"
    assert rehearsal_compose.SCHEMA == "foxden-rehearsal-compose/1"
    assert restic_recovery.EVIDENCE_SCHEMA == "foxden-restic-evidence/1"
    assert restic_safety.MANIFEST_SCHEMA_V2 == "foxden-restic-manifest/2"
    assert restic_recovery.PHASES == ("preflight", "snapshot_created", "snapshot_identity_verified",
                                      "snapshot_content_verified", "integrity_verified",
                                      "restoration_verified", "operational_acceptance")


def test_isolation_evidence_combiner_fields_the_baseline_relies_on():
    from scripts import rehearsal_compose as rc, rehearsal_isolation as ri
    combined = rc.combine_evidence({"schema": "wrong"}, {"schema": "wrong"})
    for key in ("isolation_verified", "isolation_scope", "isolation_unverified_reasons",
                "outbound_isolation_established", "operational_acceptance"):
        assert key in combined
    assert combined["isolation_verified"] is False
    assert combined["outbound_isolation_established"] is False   # never claimed: baseline must not claim it
    assert combined["operational_acceptance"] == "not-granted"
    assert ri.DECLARED == "declared"


def test_access_probe_dispositions_only_privileged_run_can_be_verified():
    text = (ROOT / "scripts/recovery_access_probe.py").read_text()
    words = set(re.findall(r'disposition = "([a-z-]+)"', text))
    assert words == {"over-permissive", "mismatch", "not-exercised", "unverified", "verified"}
    # "not-exercised" is the unprivileged outcome: it can never satisfy the baseline's effective_access layer.


def test_dataset_role_names_fit_baseline_dataset_name_pattern():
    from scripts import migration, release_contracts_v2 as c
    roles = set().union(*migration.MODE_INVENTORY_ROLES.values())
    assert roles and all(c.TOKEN.fullmatch(role) for role in roles)


def test_restic_manifest_fields_used_for_dataset_and_source_commitments():
    from scripts import restic_safety
    text = (ROOT / "scripts/restic_safety.py").read_text()
    assert '"roles", "deployment_files", "exclusions", "large_data_references", "images"' in text
    assert restic_safety.SOURCE_ORIGINS == {"git"}
    assert restic_safety.IMAGE_RE.fullmatch("ghcr.io/x/y@sha256:" + "a" * 64)
    # Restic records registry digests (manifest refs), never Docker configuration IDs:
    assert not restic_safety.IMAGE_RE.fullmatch("sha256:" + "a" * 64)
