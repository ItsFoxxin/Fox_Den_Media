"""Synthetic FR-01 fixtures (no real digests, hosts, keys or evidence)."""
import hashlib
import json
from scripts.release_contracts_v2 import canonical_bytes

SRC = "a" * 40


def h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def make_baseline():
    return {
        "schema_version": "foxden.operational-baseline.v1",
        "repository": "ItsFoxxin/Fox_Den_Media",
        "release_version": "1.0.0",
        "canonicalization": "foxden-canonical-json-v1",
        "deployment": {"identity_commitment_sha256": h("identity"),
                       "profiles": ["jellyfin", "music"], "platform": "linux/amd64"},
        "source": {"state": "unknown"},
        "images": {
            "portal": {"config_id": "sha256:" + h("portal-config"),
                       "recovery": {"method": "registry-digest",
                                    "manifest_ref": "ghcr.io/itsfoxxin/fox-den-media-portal@sha256:" + h("portal-manifest")}},
            "jellyfin": {"config_id": "sha256:" + h("jf-config"),
                         "recovery": {"method": "local-archive", "archive_sha256": h("jf-archive"),
                                      "load_verified": True}},
        },
        "effective_configuration": {"compose_effective_sha256": h("compose"),
                                    "environment_shape_sha256": h("env")},
        "datasets": [{"name": "jellyfin-config", "protection": "in-backup", "backup_commitment_sha256": h("ds1")},
                     {"name": "music-library", "protection": "independent-reference", "backup_commitment_sha256": h("ds2")}],
        "evidence": {k: {"status": "verified", "commitment_sha256": h(k)} for k in
                     ("b04_metadata", "b05_isolation", "effective_access", "isolated_restore_runtime")},
        "independent_review": {"reviewer": "reviewer-one", "reviewed_at": "2026-12-20T10:00:00Z",
                               "commitment_sha256": h("review")},
        "owner_acceptance": {"owner": "owner-one", "accepted_at": "2026-12-20T11:00:00Z",
                             "commitment_sha256": h("owner")},
    }


def baseline_digest(b=None):
    return hashlib.sha256(canonical_bytes(b or make_baseline())).hexdigest()


def make_lock_v2(version="1.0.0", rollback=None):
    from tests.platform.test_release_lock import make_lock
    lock = make_lock()
    lock["schema_version"] = 2
    lock["version"] = version
    lock["rollback"] = rollback or (
        {"target_type": "initial-operational-baseline", "baseline_manifest_sha256": baseline_digest()}
        if version == "1.0.0" else
        {"target_type": "authenticated-release", "version": "1.0.0", "lock_sha256": h("prev")})
    return lock


def lock_bytes(lock):
    return (json.dumps(lock, indent=2, sort_keys=True) + "\n").encode()


def make_receipt(lock_raw, lock):
    import hashlib as hl
    return {
        "schema_version": "foxden.rollback-receipt.v2",
        "repository": "ItsFoxxin/Fox_Den_Media",
        "version": lock["version"], "source_sha": lock["source_sha"],
        "lock_sha256": hl.sha256(lock_raw).hexdigest(),
        "rollback_target": dict(lock["rollback"]),
        "baseline_manifest_sha256": lock["rollback"].get("baseline_manifest_sha256"),
        "disposition": "accepted",
        "authenticated_by": {"workflow": ".github/workflows/release-acceptance.yml", "run_id": 99,
                             "run_attempt": 1, "attestation_subject_sha256": h("subject")},
        "issued_at": "2026-12-21T09:00:00Z",
    }


def make_init(lock_raw=None, receipt_raw=None):
    if lock_raw is None:
        lock = make_lock_v2(); lock_raw = lock_bytes(lock)
        receipt_raw = receipt_bytes(make_receipt(lock_raw, lock))
    return {
        "schema_version": "foxden.first-release-initialization.v1",
        "repository": "ItsFoxxin/Fox_Den_Media", "version": "1.0.0",
        "purpose": "first-release-initialization",
        "approved_source_sha": SRC, "baseline_manifest_sha256": baseline_digest(),
        "lock_sha256": hashlib.sha256(lock_raw).hexdigest(),
        "receipt_sha256": hashlib.sha256(receipt_raw).hexdigest(),
        "eligibility": {"no_authenticated_release_exists": True,
                        "release_inventory_commitment_sha256": h("inventory")},
        "owner": {"login": "owner-one", "authentication_subject_sha256": h("owner-auth")},
        "approval_identity": "init-approval-0001",
        "issued_at": "2026-12-21T12:00:00Z",
        "expires_at": "2026-12-22T12:00:00Z", "single_use_nonce": h("nonce"),
    }


def receipt_bytes(receipt):
    return (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
