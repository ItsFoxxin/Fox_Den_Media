"""R5 release publication: offline malicious/missing-evidence regressions.

No network, Docker, GHCR, tags, GitHub Releases or NAS access is exercised.
"""
from __future__ import annotations

import datetime as dt
import base64
import os
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts import init_authorization
from tests.platform.fr01_fixtures import baseline_digest, make_init, make_receipt, receipt_bytes

INIT_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "r5", ROOT / "scripts" / "release_publication.py")
R5 = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(R5)

SHA = "a" * 40
R4 = 12345
R3 = 98765
DIGESTS = {x: "sha256:" + letter * 64
           for x, letter in (("portal", "b"), ("music", "c"), ("media", "d"))}
COMPONENTS = ["portal", "music", "media"]


def make_bundle(folder: Path) -> tuple[dict, dict]:
    """Representative strict R2 images map plus separate R4 evidence."""
    images = {}
    evidence = {}
    for component in COMPONENTS:
        images[component] = {
            "ref": R5.FIRST_PARTY[component] + "@" + DIGESTS[component],
            "platform": "linux/amd64",
            "platform_digest": DIGESTS[component].split(":", 1)[1],
            "source_sha": SHA,
        }
        evidence[component] = {
            "candidate_tag": "sha-" + SHA,
            "security_decision": "pass",
            "ref": images[component]["ref"],
            "platform_digest": images[component]["platform_digest"],
            "sbom": "reports/" + component + ".sbom.spdx.json",
            "provenance": "provenance/" + component + ".json",
            "vulnerability_report": "reports/" + component + ".vuln.json",
        }
    images["nginx"] = {
        "ref": "docker.io/library/nginx@sha256:" + "e" * 64,
        "platform": "linux/amd64",
        "platform_digest": "e" * 64,
        "source_sha": None,
    }
    evidence["nginx"] = {
        "approved_upstream": True, "security_decision": "pass",
        "ref": images["nginx"]["ref"],
        "platform_digest": images["nginx"]["platform_digest"],
        "provenance": "provenance/nginx.json",
        "sbom": "reports/nginx.sbom.spdx.json",
        "vulnerability_report": "reports/nginx.vuln.json",
    }
    lock = {
        "schema_version": 2, "version": "1.0.0",
        "source_sha": SHA, "compose_sha256": "f" * 64,
        "platform": "linux/amd64", "profiles": ["music", "media"],
        "images": images,
        "services": {
            "ingress": "nginx", "portal": "portal", "music": "music",
            "music-worker": "music", "media": "media",
        },
        "publisher": {
            "workflow": "ghcr-candidates.yml",
            "run_id": R3, "source_sha": SHA,
        },
        "rollback": {"target_type": "initial-operational-baseline",
                     "baseline_manifest_sha256": baseline_digest()},
    }
    (folder / "release-lock.json").write_text(
        json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    lock_sha = R5.hash_file(folder / "release-lock.json")
    notes = "# Fox Den Media v1.0.0\n\n"
    for heading in R5.NOTE_HEADINGS:
        notes += "## " + heading + "\n\nVerified release information.\n\n"
    notes += "Main source: " + SHA + "\nRelease lock SHA-256: " + lock_sha + "\n"
    for component in COMPONENTS:
        notes += R5.FIRST_PARTY[component] + "@" + DIGESTS[component] + "\n"
    (folder / "release-notes.md").write_text(notes, encoding="utf-8")
    for item in evidence.values():
        for key in ("sbom", "provenance", "vulnerability_report"):
            if key not in item:
                continue
            dest = folder / item[key]
            dest.parent.mkdir(exist_ok=True)
            dest.write_text(json.dumps({"fixture": key}), encoding="utf-8")
    # Synthetic R4-v2 review: structurally authentic, NOT a real signature.
    # PR #93's separate Ed25519 verifier is required at actual R5 publication.
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = lambda value: value.strftime("%Y-%m-%dT%H:%M:%SZ")
    review_doc = {
        "schema_version": 1, "repository": R5.REPOSITORY,
        "source_sha": SHA, "producer_actor": "github:scan-producer",
        "release_lock_sha256": "sha256:" + lock_sha,
        "r3_run_id": R3, "scan_run_id": 34567,
        "created_at": stamp(now - dt.timedelta(hours=3)),
        "reviewed_at": stamp(now - dt.timedelta(hours=2)),
        "expires_at": stamp(now + dt.timedelta(days=7)),
        "records": [],
    }
    integration = folder / "integration"
    integration.mkdir()
    lock_raw = (folder / "release-lock.json").read_bytes()
    receipt_raw = receipt_bytes(make_receipt(lock_raw, lock))
    (integration / "rollback-report.json").write_bytes(receipt_raw)
    init_raw = json.dumps(make_init(lock_raw, receipt_raw), sort_keys=True).encode()
    sig_raw = init_authorization.sign(INIT_KEY, init_raw, "owner-key-1")
    (integration / "first-release-initialization.json").write_bytes(init_raw)
    (integration / "first-release-initialization-signature.json").write_bytes(sig_raw)
    (integration / "security-dispositions.json").write_text(
        json.dumps(review_doc), encoding="utf-8")
    (integration / "security-disposition-signatures.json").write_text(
        json.dumps({"schema_version": 1, "document_sha256":
                    R5.canonical_hash(review_doc), "signatures": []}),
        encoding="utf-8")
    review_output = {
        "schema_version": 1, "decision": "pass",
        "disposition_document_sha256": R5.canonical_hash(review_doc),
        "lifecycle_sha256": "sha256:" + "1" * 64,
        "source_sha": SHA, "release_lock_sha256": "sha256:" + lock_sha,
        "r3_run_id": R3, "scan_run_id": review_doc["scan_run_id"],
        "reviewed_at": review_doc["reviewed_at"],
        "expires_at": review_doc["expires_at"],
        "cleared_finding_count": 0, "image_count": len(images),
    }
    (integration / "disposition-verification.json").write_text(
        json.dumps(review_output), encoding="utf-8")
    review = {
        "schema_version": 1, "artifact_name": R5.REVIEW_ARTIFACT,
        "verification_file": "integration/disposition-verification.json",
        "verification_sha256": "sha256:" + R5.hash_file(
            integration / "disposition-verification.json"),
        "dispositions_sha256": R5.canonical_hash(review_doc),
        "review_workflow": R5.REVIEW_WORKFLOW,
        "review_run_id": 45678,
        "verified_at": stamp(now - dt.timedelta(hours=1)),
    }
    security_review = dict(review, verification_file="disposition-verification.json")
    (folder / "security-contract.json").write_text(
        json.dumps({"schema_version": 2, "disposition_review": security_review}),
        encoding="utf-8")
    for name in ("scanner.json", "rendered-release-compose.json"):
        (folder / name).write_text(json.dumps({"fixture": name}), encoding="utf-8")
    records = [p for p in folder.rglob("*") if p.is_file()]
    files = {str(p.relative_to(folder)): R5.hash_file(p) for p in records}
    verified = {
        "schema_version": 1, "version": "1.0.0", "source_sha": SHA,
        "r4_run_id": R4, "r3_run_id": R3,
        "decision": "pass", "rollback_verified": True,
        "first_release_initialization": {
            "authorization_sha256": hashlib.sha256(init_raw).hexdigest(),
            "signature_sha256": hashlib.sha256(sig_raw).hexdigest(),
            "baseline_manifest_sha256": baseline_digest(),
            "lock_sha256": hashlib.sha256(lock_raw).hexdigest(),
            "receipt_sha256": hashlib.sha256(receipt_raw).hexdigest(),
        },
        "security_policy_result": "pass", "no_rebuild_integration": "passed",
        "security_policy_version": "v1:" + "9" * 64,
        "high_critical_unaccepted": 0,
        "source_promotion_approval": {
            "decision": "approved", "approved_by": "ItsFoxxin",
            "source_sha": SHA,
            "record_url": "https://github.com/ItsFoxxin/Fox_Den_Media/issues/123",
        },
        "github_security_review": "pass", "unapproved_security_findings": 0,
        "image_evidence": evidence,
        "exceptions": [], "files": files,
        "disposition_review": review,
    }
    (folder / "verification.json").write_text(
        json.dumps(verified, indent=2) + "\n", encoding="utf-8")
    refresh_manifest(folder, verified)
    return lock, verified


def refresh_manifest(folder: Path, verified: dict) -> dict:
    files = dict(verified["files"])
    files["verification.json"] = R5.hash_file(folder / "verification.json")
    manifest = {
        "schema_version": R5.RELEASE_READY_SCHEMA,
        "version": "1.0.0",
        "repository": R5.REPOSITORY,
        "workflow": R5.R4_WORKFLOW,
        "source_sha": SHA,
        "r3_run_id": R3,
        "r4_run_id": R4,
        "files": files,
    }
    (folder / "release-ready.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.lock, self.verified = make_bundle(self.root)

    def update_verification(self, **updates):
        self.verified.update(updates)
        (self.root / "verification.json").write_text(
            json.dumps(self.verified), encoding="utf-8")
        refresh_manifest(self.root, self.verified)

    def update_lock(self, **updates):
        self.lock.update(updates)
        (self.root / "release-lock.json").write_text(
            json.dumps(self.lock), encoding="utf-8")
        self.verified["files"]["release-lock.json"] = R5.hash_file(
            self.root / "release-lock.json")
        self.update_verification()

    def assert_blocked(self):
        with self.assertRaises(R5.ReleaseBlocked):
            R5.validate_bundle(self.root, SHA, R4)


    def refresh_review(self, *, document=None, result=None, binding=None):
        """Rehash synthetic evidence; never invents genuine signatures."""
        doc_path = self.root / "integration/security-dispositions.json"
        result_path = self.root / "integration/disposition-verification.json"
        if document is None:
            document = R5.read_json(doc_path)
        doc_path.write_text(json.dumps(document), encoding="utf-8")
        result = result or R5.read_json(result_path)
        result["disposition_document_sha256"] = R5.canonical_hash(document)
        result["source_sha"] = document["source_sha"]
        result["reviewed_at"] = document["reviewed_at"]
        result["expires_at"] = document["expires_at"]
        result_path.write_text(json.dumps(result), encoding="utf-8")
        signatures = self.root / "integration/security-disposition-signatures.json"
        statement = R5.read_json(signatures)
        statement["document_sha256"] = R5.canonical_hash(document)
        signatures.write_text(json.dumps(statement), encoding="utf-8")
        b = binding or self.verified["disposition_review"]
        b["dispositions_sha256"] = R5.canonical_hash(document)
        b["verification_sha256"] = "sha256:" + R5.hash_file(result_path)
        security_path = self.root / "security-contract.json"
        contract = R5.read_json(security_path)
        contract["disposition_review"] = dict(
            b, verification_file="disposition-verification.json")
        security_path.write_text(json.dumps(contract), encoding="utf-8")
        self.verified["files"].update({
            name: R5.hash_file(self.root / name)
            for name in (
                "integration/security-dispositions.json",
                "integration/security-disposition-signatures.json",
                "integration/disposition-verification.json",
                "security-contract.json",
            )
        })
        self.update_verification(disposition_review=b)

    def test_review_expired_after_r4_acceptance_fails(self):
        doc = R5.read_json(self.root / "integration/security-dispositions.json")
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        stamp = lambda x: x.strftime("%Y-%m-%dT%H:%M:%SZ")
        doc["created_at"] = stamp(now - dt.timedelta(days=6))
        doc["reviewed_at"] = stamp(now - dt.timedelta(days=5))
        doc["expires_at"] = stamp(now - dt.timedelta(minutes=1))
        self.refresh_review(document=doc)
        self.assert_blocked()

    def test_signed_review_v1_fallback_never_allowed(self):
        contract = self.root / "security-contract.json"
        value = R5.read_json(contract)
        value["schema_version"] = 1
        contract.write_text(json.dumps(value), encoding="utf-8")
        self.verified["files"]["security-contract.json"] = R5.hash_file(contract)
        self.update_verification()
        self.assert_blocked()

    def test_signed_review_binding_wrong_run_or_hash_fails(self):
        for changed in (
            {"review_run_id": -1}, {"review_workflow": ".github/workflows/other.yml"},
            {"dispositions_sha256": "sha256:" + "0" * 64},
            {"verification_file": "disposition-verification.json"},
        ):
            with self.subTest(changed=changed):
                old = dict(self.verified["disposition_review"])
                self.update_verification(disposition_review={**old, **changed})
                self.assert_blocked()
                self.update_verification(disposition_review=old)

    def test_missing_or_unsigned_review_parts_fail(self):
        for rel in (
            "integration/disposition-verification.json",
            "integration/security-dispositions.json",
            "integration/security-disposition-signatures.json",
        ):
            with self.subTest(file=rel):
                target = self.root / rel
                data = target.read_bytes()
                target.unlink()
                self.assert_blocked()
                target.write_bytes(data)

    def test_review_original_proof_must_be_in_signed_file_map(self):
        doc = R5.read_json(self.root / "integration/security-dispositions.json")
        proof = {"fixture": "proof"}
        p = self.root / "integration/disposition-proof-case1.json"
        p.write_text(json.dumps(proof))
        doc["records"] = [{
            "status": "FIXED", "subject": {}, "reviewer_id": "github:reviewer",
            "proof_path": "proofs/case1.json",
            "proof_sha256": "sha256:" + R5.hash_file(p),
        }]
        result = R5.read_json(self.root / "integration/disposition-verification.json")
        result["cleared_finding_count"] = 1
        self.refresh_review(document=doc, result=result)
        self.assert_blocked()
        self.verified["files"]["integration/disposition-proof-case1.json"] = R5.hash_file(p)
        self.update_verification()
        R5.validate_bundle(self.root, SHA, R4)
        p.write_text('{"tampered":true}')
        self.assert_blocked()

    def test_clean_verified_artifacts_pass(self):
        summary = R5.validate_bundle(self.root, SHA, R4)
        self.assertEqual(summary["lock"]["services"]["music-worker"], "music")

    def test_legacy_list_shaped_lock_is_not_r2_and_fails(self):
        self.update_lock(images=list(self.lock["images"].values()))
        self.assert_blocked()

    def test_missing_upstream_security_evidence_fails(self):
        del self.verified["image_evidence"]["nginx"]
        self.update_verification()
        self.assert_blocked()

    def test_missing_release_artifact_fails(self):
        (self.root / "reports/portal.sbom.spdx.json").unlink()
        self.assert_blocked()

    def test_modified_release_artifact_fails(self):
        (self.root / "reports/media.vuln.json").write_text("tampered")
        self.assert_blocked()

    def test_unlisted_evidence_fails(self):
        (self.root / "extra.txt").write_text("unexpected")
        self.assert_blocked()

    def test_symlink_evidence_fails(self):
        target = self.root / "reports/music.vuln.json"
        target.unlink()
        target.symlink_to(self.root / "reports/media.vuln.json")
        self.assert_blocked()

    def test_missing_or_wrong_source_promotion_approval_fails(self):
        self.update_verification(source_promotion_approval={})
        self.assert_blocked()
        self.update_verification(source_promotion_approval={
            "decision": "approved", "approved_by": "ItsFoxxin",
            "source_sha": "0" * 40,
            "record_url": "https://github.com/ItsFoxxin/Fox_Den_Media/issues/123",
        })
        self.assert_blocked()

    def test_original_policy_cannot_bypass_adopted_order(self):
        with self.assertRaises(R5.ReleaseBlocked):
            R5.validate_adopted_policy("old checklist: stabilize before source promotion")
        R5.validate_adopted_policy(
            "PR #63\nBefore source promotion\n"
            "After independent source-promotion approval\n"
            "Before NAS production cutover\nAfter authorized cutover\n")

    def test_wrong_source_fails(self):
        with self.assertRaises(R5.ReleaseBlocked):
            R5.validate_bundle(self.root, "0" * 40, R4)

    def test_wrong_r4_run_fails(self):
        with self.assertRaises(R5.ReleaseBlocked):
            R5.validate_bundle(self.root, SHA, R4 + 1)

    def test_unaccepted_critical_fails(self):
        self.update_verification(high_critical_unaccepted=1)
        self.assert_blocked()

    def test_native_security_alerts_must_be_dispositioned(self):
        self.update_verification(github_security_review="unknown")
        self.assert_blocked()
        self.update_verification(github_security_review="pass",
                                 unapproved_security_findings=2)
        self.assert_blocked()

    def test_failed_policy_fails(self):
        self.update_verification(security_policy_result="failed")
        self.assert_blocked()

    def test_no_rebuild_evidence_missing_fails(self):
        self.update_verification(no_rebuild_integration="unknown")
        self.assert_blocked()

    def test_invalid_signature_status_fails(self):
        self.verified["image_evidence"]["portal"]["security_decision"] = "unknown"
        self.update_verification()
        self.assert_blocked()

    def test_music_web_worker_must_share_digest(self):
        self.lock["services"]["music-worker"] = "portal"
        self.update_lock(services=self.lock["services"])
        self.assert_blocked()

    def test_missing_first_party_image_fails(self):
        del self.lock["images"]["portal"]
        self.update_lock(images=self.lock["images"])
        self.assert_blocked()

    def test_mutable_digest_fails(self):
        self.lock["images"]["portal"]["ref"] = R5.FIRST_PARTY["portal"] + ":latest"
        self.update_lock(images=self.lock["images"])
        self.assert_blocked()

    def test_unapproved_upstream_fails(self):
        self.verified["image_evidence"]["nginx"]["approved_upstream"] = False
        self.update_verification()
        self.assert_blocked()

    def test_wrong_platform_fails(self):
        self.lock["images"]["portal"]["platform"] = "linux/armv7"
        self.update_lock(images=self.lock["images"])
        self.assert_blocked()

    def test_unverified_rollback_fails(self):
        self.update_verification(rollback_verified=False)
        self.assert_blocked()

    def test_expired_security_exception_fails(self):
        self.update_verification(exceptions=[{
            "issue": 70, "approved_by": "ItsFoxxin",
            "expires_at": "2020-01-01T00:00:00Z",
        }])
        self.assert_blocked()

    def test_unknown_exception_approver_fails(self):
        self.update_verification(exceptions=[{
            "issue": 70, "expires_at": "2099-01-01T00:00:00Z",
        }])
        self.assert_blocked()

    def test_missing_release_notes_section_fails(self):
        path = self.root / "release-notes.md"
        path.write_text(path.read_text().replace("## Rollback", "## Other"))
        self.verified["files"]["release-notes.md"] = R5.hash_file(path)
        self.update_verification()
        self.assert_blocked()

    def test_unfinished_notes_fails(self):
        path = self.root / "release-notes.md"
        path.write_text(path.read_text() + "TODO: add details\n")
        self.verified["files"]["release-notes.md"] = R5.hash_file(path)
        self.update_verification()
        self.assert_blocked()

    def test_release_ready_manifest_wrong_run_source_or_signer_fails(self):
        for key, altered in (
            ("source_sha", "0" * 40),
            ("r3_run_id", R3 + 1),
            ("r4_run_id", R4 + 1),
            ("workflow", ".github/workflows/untrusted.yml"),
            ("repository", "other/repository"),
            ("schema_version", "foxden.r4.release-ready.v2"),
        ):
            with self.subTest(key=key):
                manifest = refresh_manifest(self.root, self.verified)
                manifest[key] = altered
                (self.root / "release-ready.json").write_text(json.dumps(manifest))
                self.assert_blocked()
        refresh_manifest(self.root, self.verified)

    def test_manifest_missing_and_wrong_exact_file_digest_fail(self):
        (self.root / "release-ready.json").unlink()
        self.assert_blocked()
        manifest = refresh_manifest(self.root, self.verified)
        manifest["files"]["release-lock.json"] = "0" * 64
        (self.root / "release-ready.json").write_text(json.dumps(manifest))
        self.assert_blocked()

    def test_unsigned_security_top_level_file_not_optional(self):
        (self.root / "scanner.json").unlink()
        self.assert_blocked()

    def test_wrong_digest_subject_even_with_recomputed_envelope_fails(self):
        self.verified["image_evidence"]["portal"]["ref"] = (
            R5.FIRST_PARTY["portal"] + "@sha256:" + "f" * 64)
        self.update_verification()
        self.assert_blocked()

    def test_reject_unknown_json_keys_and_duplicate_keys(self):
        path = self.root / "release-ready.json"
        path.write_text(path.read_text().replace(
            '"version": "1.0.0",', '"version": "1.0.0", "version": "1.0.0",'))
        self.assert_blocked()
        manifest = refresh_manifest(self.root, self.verified)
        manifest["unknown"] = "unreviewed"
        path.write_text(json.dumps(manifest))
        self.assert_blocked()

    def test_nonempty_security_exceptions_fail_even_if_unexpired(self):
        self.update_verification(exceptions=[{
            "issue": 70, "approved_by": "ItsFoxxin",
            "expires_at": "2099-01-01T00:00:00Z",
        }])
        self.assert_blocked()

    def test_output_assets_with_sha256_sums(self):
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch)
            R5.stage_assets(self.root, out)
            self.assertTrue((out / "assets.sha256").is_file())
            self.assertTrue((out / "release-lock.json").is_file())
            self.assertTrue((out / "reports--portal.sbom.spdx.json").is_file())
            with self.assertRaises(R5.ReleaseBlocked):
                R5.stage_assets(self.root, out)

    def test_idempotent_existing_release_verification(self):
        assets = {}
        for path in self.root.rglob("*"):
            if path.is_file():
                assets[str(path.relative_to(self.root)).replace("/", "--")] = R5.hash_file(path)
        lines = "".join(h + "  " + n + "\n" for n, h in sorted(assets.items()))
        assets["assets.sha256"] = hashlib.sha256(lines.encode()).hexdigest()
        tag_ref = {"ref": "refs/tags/v1.0.0",
                   "object": {"type": "tag", "sha": "f" * 40}}
        annotated = {"tag": "v1.0.0", "object": {"type": "commit", "sha": SHA}}
        release = {"tag_name": "v1.0.0", "draft": False, "prerelease": False,
                   "body": "Main " + SHA,
                   "assets": [{"name": n, "digest": "sha256:" + h}
                              for n, h in assets.items()]}
        R5.verify_published_records(tag_ref, annotated, release, SHA, assets)
        R5.verify_published_records(tag_ref, annotated, release, SHA, assets)
        release["assets"][0]["digest"] = "sha256:" + "0" * 64
        with self.assertRaises(R5.ReleaseBlocked):
            R5.verify_published_records(tag_ref, annotated, release, SHA, assets)
        release["assets"][0]["digest"] = "sha256:" + next(iter(assets.values()))
        annotated["object"]["sha"] = "0" * 40
        with self.assertRaises(R5.ReleaseBlocked):
            R5.verify_published_records(tag_ref, annotated, release, SHA, assets)



@pytest.mark.parametrize("severity,status", [
    ("HIGH", "FIXED"),
    ("CRITICAL", "NOT_AFFECTED"),
    ("CLEAN", "FIXED"),
])
def test_merged_r4_v2_signed_bundle_handoff_to_r5(tmp_path, severity, status):
    """Real merged A/C producer + B Ed25519 verifier -> R4 flattened files -> R5.

    Offline synthetic evidence: tests real functions, not GitHub OIDC or NAS.
    """
    from test_r4_integrated_v2_consumer import (
        evidence as authentic_evidence, accept,
    )
    from scripts import r4_release_ready as r4
    from scripts import verify_security_dispositions as independent

    case = authentic_evidence(tmp_path, severity, status)
    signed, document = accept(case)
    binding = r4.stage_independent_dispositions(
        review_dir=case["review"], output=case["output"],
        dispositions=document, signed_result=signed,
        binding=case["contract"]["disposition_review"], review_id=236,
    )
    original_files = {
        path.relative_to(case["output"]).as_posix(): r4.sha_file(path)
        for path in case["output"].rglob("*.json")
    }
    r4.validate_disposition_file_map(
        files=original_files, output=case["output"],
        dispositions=document, binding=binding,
    )
    (case["output"] / "security-contract.json").write_text(
        json.dumps(case["contract"]), encoding="utf-8")
    original_files["security-contract.json"] = R5.hash_file(
        case["output"] / "security-contract.json")
    verification = {"disposition_review": binding, "files": original_files}
    source_sha = document["source_sha"]
    lock_sha = R5.hash_file(case["scan"] / "release-lock.json")
    result = R5.validate_disposition_bundle(
        case["output"], verification, source_sha, lock_sha,
        case["lock"],
    )
    assert result["document"] == document
    assert result["result"]["image_count"] == len(case["lock"]["images"])
    assert result["result"]["cleared_finding_count"] == len(document["records"])
    # Genuine Ed25519 reviewer/owner and current owner-signed lifecycle check.
    fresh = independent.verify(
        context=case["context"], dispositions=document,
        signatures=independent.load_json(
            case["review"] / "review/signatures.json"),
        **__import__("lifecycle_fixtures").verify_kwargs(case["owner_lifecycle"]),
        trust=independent.load_json(case["trust"] / "trust.json"),
        evidence_dir=case["scan"], proofs_dir=case["review"] / "review",
        lock_path=case["scan"] / "release-lock.json",
        scanner=case["scanner"], scanner_path=case["scan"] / "scanner.json",
        exceptions=case["policy"], expected_source_sha=source_sha,
        expected_r3_run_id=113, expected_scan_run_id=235,
        expected_producer_actor="github:scan-bot",
    )
    assert all(result["result"][key] == value
               for key, value in fresh.items()
               if key != "lifecycle_sha256")
    proofs = [p for p in original_files if p.startswith(
        "integration/disposition-proof-")]
    assert len(proofs) == len(document["records"])
    if proofs:
        (case["output"] / proofs[0]).write_bytes(b'{"tampered":true}')
        with pytest.raises(R5.ReleaseBlocked):
            R5.validate_disposition_bundle(
                case["output"], verification, source_sha, lock_sha,
                case["lock"])
    else:
        # Zero-record clean review is valid only with an empty proof inventory.
        fake = "integration/disposition-proof-orphan.json"
        (case["output"] / fake).write_text("{}")
        verification["files"][fake] = R5.hash_file(case["output"] / fake)
        with pytest.raises(R5.ReleaseBlocked):
            R5.validate_disposition_bundle(
                case["output"], verification, source_sha, lock_sha,
                case["lock"])


class SignedEnvelopeTests(unittest.TestCase):
    """Offline validation of the required exact R4 signing verification call."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        make_bundle(self.root)
        self.manifest_digest = R5.hash_file(self.root / "release-ready.json")
        self.r4_run = {
            "id": R4, "run_attempt": 1,
            "repository": {"full_name": R5.REPOSITORY},
            "path": R5.R4_WORKFLOW, "head_branch": "main",
            "head_sha": SHA, "event": "workflow_dispatch",
            "status": "completed", "conclusion": "success",
        }

    def attestation(self, digest=None, invocation=None):
        invocation = invocation or (
            "https://github.com/" + R5.REPOSITORY +
            "/actions/runs/" + str(R4) + "/attempts/1")
        return json.dumps([{"verificationResult": {"statement": {
            "subject": [{"digest": {"sha256":
                digest if digest is not None else self.manifest_digest}}],
            "predicate": {"runDetails": {"metadata": {
                "invocationId": invocation,
            }}},
        }}}])

    def test_verified_signature_requires_exact_repo_workflow_source(self):
        with patch.object(R5, "run_command", side_effect=[
            "gh version 2.102.0 (synthetic)\n", self.attestation()
        ]) as run:
            R5.verify_signed_release_ready(self.root, SHA, R4, run=self.r4_run)
        cmd = run.call_args_list[1].args[0]
        self.assertEqual(cmd[:3], ["gh", "attestation", "verify"])
        for flag, required in (
            ("--repo", R5.REPOSITORY),
            ("--source-ref", "refs/heads/main"),
            ("--source-digest", SHA),
            ("--signer-workflow", R5.R4_SIGNER_WORKFLOW),
            ("--predicate-type", "https://slsa.dev/provenance/v1"),
            ("--format", "json"),
        ):
            self.assertEqual(cmd[cmd.index(flag) + 1], required)

    def test_missing_signature_or_mismatched_signed_digest_fails(self):
        for response in ("[]", "{}", "not-json", self.attestation("f" * 64)):
            with self.subTest(response=response[:40]):
                with patch.object(R5, "run_command", side_effect=[
                    "gh version 2.102.0\n", response,
                ]), self.assertRaises(R5.ReleaseBlocked):
                    R5.verify_signed_release_ready(self.root, SHA, R4, run=self.r4_run)

    def test_r4_signed_manifest_rejects_other_run_attempt(self):
        with patch.object(R5, "run_command", side_effect=[
            "gh version 2.102.0\n",
            self.attestation(invocation="https://github.com/" + R5.REPOSITORY +
                             "/actions/runs/" + str(R4) + "/attempts/2"),
        ]), self.assertRaises(R5.ReleaseBlocked):
            R5.verify_signed_release_ready(self.root, SHA, R4, run=self.r4_run)

    def test_untrusted_attestation_verifier_failure_fails(self):
        with patch.object(R5, "run_command", side_effect=[
            "gh version 2.102.0\n",
            R5.ReleaseBlocked("untrusted signer or missing signature"),
        ]), self.assertRaises(R5.ReleaseBlocked):
            R5.verify_signed_release_ready(self.root, SHA, R4, run=self.r4_run)

    def test_vulnerable_gh_or_missing_manifest_fails(self):
        for version in ("gh version 2.101.0\n", "gh version unknown\n"):
            with patch.object(R5, "run_command", return_value=version):
                with self.assertRaises(R5.ReleaseBlocked):
                    R5.verify_signed_release_ready(self.root, SHA, R4, run=self.r4_run)
        (self.root / "release-ready.json").unlink()
        with self.assertRaises(R5.ReleaseBlocked):
            R5.verify_signed_release_ready(self.root, SHA, R4, run=self.r4_run)



class DispositionContractRuntimeTests(unittest.TestCase):
    """Mocked network/run boundaries. PR #93 owns real Ed25519 test vectors."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "bundle"
        self.root.mkdir()
        self.lock, self.verified = make_bundle(self.root)
        self.summary = R5.validate_bundle(self.root, SHA, R4)
        self.document = self.summary["disposition"]["document"]
        self.scan_id = self.document["scan_run_id"]
        self.review_id = self.summary["disposition"]["binding"]["review_run_id"]

    def mock_run(self, ident, workflow, *, at="2026-11-01T00:00:00Z",
                 actor="scan-producer", inputs=None):
        return {
            "id": ident, "repository": {"full_name": R5.REPOSITORY},
            "head_branch": "main", "head_sha": SHA, "event": "workflow_dispatch",
            "path": workflow, "status": "completed", "conclusion": "success",
            "run_attempt": 1, "actor": {"login": actor},
            "created_at": at, "inputs": inputs or {"source_sha": SHA},
        }

    def chain_runs(self):
        a, b, c = self.scan_id, self.review_id, 56789
        ids = {"publisher_run_id": str(R3), "scan_run_id": str(a),
               "review_run_id": str(b)}
        return {
            R3: self.mock_run(R3, R5.CHAIN_R3),
            a: self.mock_run(a, R5.SCAN_WORKFLOW,
                             at="2026-11-02T00:00:00Z",
                             inputs={"source_sha": SHA, "stage": "collect",
                                     "publisher_run_id": str(R3)}),
            b: self.mock_run(b, R5.REVIEW_WORKFLOW,
                             at="2026-11-03T00:00:00Z",
                             actor="independent-reviewer",
                             inputs={"source_sha": SHA, "r3_run_id": str(R3),
                                     "scan_run_id": str(a)}),
            c: self.mock_run(c, R5.SCAN_WORKFLOW,
                             at="2026-11-04T00:00:00Z",
                             inputs={"source_sha": SHA, "stage": "finalize", **ids}),
            R4: self.mock_run(R4, R5.R4_WORKFLOW,
                              at="2026-11-05T00:00:00Z",
                              inputs={"source_sha": SHA,
                                      "security_run_id": str(c), **ids}),
        }

    def assert_chain(self, runs):
        R5.authenticated_chain(
            source_sha=SHA, r4_run=runs[R4], r3_run=runs[R3],
            scan_run=runs[self.scan_id], review_run=runs[self.review_id],
            final_run=runs[56789], r3_id=R3, scan_id=self.scan_id,
            review_id=self.review_id, final_id=56789,
        )

    def test_authenticate_complete_r3_a_b_c_r4_chain(self):
        self.assert_chain(self.chain_runs())

    def test_reject_stale_misordered_or_wrong_stage_chain(self):
        for ident, field, altered in (
            (R4, "inputs", {"source_sha": SHA, "publisher_run_id": str(R3),
                             "scan_run_id": str(self.scan_id),
                             "review_run_id": str(self.review_id),
                             "security_run_id": "8"}),
            (56789, "inputs", {"source_sha": SHA, "stage": "collect",
                               "publisher_run_id": str(R3),
                               "scan_run_id": str(self.scan_id),
                               "review_run_id": str(self.review_id)}),
            (self.review_id, "created_at", "2026-10-29T00:00:00Z"),
            (R3, "head_sha", "0" * 40),
            (self.scan_id, "inputs", {"source_sha": SHA, "stage": "finalize",
                                      "publisher_run_id": str(R3)}),
            (self.review_id, "actor", {"login": "scan-producer"}),
        ):
            with self.subTest(ident=ident, field=field):
                runs = self.chain_runs()
                runs[ident][field] = altered
                with self.assertRaises(R5.ReleaseBlocked):
                    self.assert_chain(runs)

    def test_disposition_workflow_run_source_and_identity_must_match(self):
        good = self.mock_run(self.review_id, R5.REVIEW_WORKFLOW)
        R5.validate_authenticated_run(good, SHA, self.review_id, R5.REVIEW_WORKFLOW)
        for bad in (
            dict(good, head_sha="0" * 40),
            dict(good, path=R5.SCAN_WORKFLOW),
            dict(good, id=self.review_id + 1),
            dict(good, conclusion="skipped"),
            dict(good, run_attempt=0),
        ):
            with self.subTest(bad=bad), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_authenticated_run(
                    bad, SHA, self.review_id, R5.REVIEW_WORKFLOW)

    def test_attestation_requires_correct_run_invocation_and_exact_hash(self):
        result = self.root / "integration/disposition-verification.json"
        run = self.mock_run(self.review_id, R5.REVIEW_WORKFLOW)
        expected = ("https://github.com/" + R5.REPOSITORY +
                    "/actions/runs/" + str(self.review_id) + "/attempts/1")
        def envelope(invocation, digest):
            return json.dumps([{"verificationResult": {
                "statement": {
                    "subject": [{"digest": {"sha256": digest}}],
                    "predicate": {"runDetails": {
                        "metadata": {"invocationId": invocation}}},
                },
            }}])
        with patch.object(R5, "run_command", side_effect=[
            "gh version 2.102.0\n", envelope(expected, R5.hash_file(result)),
        ]) as mocked:
            R5.verify_attested_review_file(result, SHA, R5.REVIEW_WORKFLOW, run)
        cmd = mocked.call_args_list[1].args[0]
        for key, value in (
            ("--repo", R5.REPOSITORY),
            ("--source-ref", "refs/heads/main"),
            ("--source-digest", SHA),
            ("--signer-workflow", R5.REPOSITORY + "/" + R5.REVIEW_WORKFLOW),
        ):
            self.assertEqual(cmd[cmd.index(key) + 1], value)
        for invocation, digest in (
            (expected.replace("/attempts/1", "/attempts/2"), R5.hash_file(result)),
            (expected.replace(str(self.review_id), str(self.review_id + 1)),
             R5.hash_file(result)),
            (expected, "0" * 64),
        ):
            with self.subTest(invocation=invocation), patch.object(
                R5, "run_command", side_effect=[
                    "gh version 2.102.0\n", envelope(invocation, digest),
                ]), self.assertRaises(R5.ReleaseBlocked):
                R5.verify_attested_review_file(
                    result, SHA, R5.REVIEW_WORKFLOW, run)

    def test_owner_latest_state_rejects_stale_revocation_and_trust(self):
        values = {
            name: base64.b64encode((name + ":synthetic").encode()).decode()
            for name in R5.OWNER_STATE_VARIABLES[:-1]
        }
        values["SECURITY_DISPOSITION_LIFECYCLE_SHA256"] = (
            "sha256:" + hashlib.sha256(
                base64.b64decode(values["SECURITY_DISPOSITION_LIFECYCLE_B64"])
            ).hexdigest())
        values["SECURITY_DISPOSITION_STATE_READ_TOKEN"] = "read-only-fixture"
        with patch.dict(os.environ, values):
            def api_ok(path, *, token=None, **kwargs):
                name = path.rsplit("/", 1)[-1]
                self.assertEqual(token, "read-only-fixture")
                return {"name": name, "value": values[name],
                        "updated_at": "2026-11-10T01:00:00Z"}
            with patch.object(R5, "api", side_effect=api_ok):
                current = R5.owner_disposition_state(latest=True)
                self.assertTrue(current["SECURITY_DISPOSITION_TRUST_B64"])
            for changed in (
                "SECURITY_DISPOSITION_TRUST_B64",
                "SECURITY_DISPOSITION_LIFECYCLE_B64",
                "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64",
                "SECURITY_DISPOSITION_LIFECYCLE_SHA256",
            ):
                with self.subTest(changed=changed):
                    def api_changed(path, *, token=None, **kwargs):
                        name = path.rsplit("/", 1)[-1]
                        return {"name": name,
                                "value": "replaced" if name == changed else values[name],
                                "updated_at": "2026-11-10T01:01:00Z"}
                    with patch.object(R5, "api", side_effect=api_changed):
                        with self.assertRaises(R5.ReleaseBlocked):
                            R5.owner_disposition_state(latest=True)
            with patch.dict(os.environ, {
                "SECURITY_DISPOSITION_LIFECYCLE_SHA256": "sha256:" + "0" * 64
            }):
                with patch.object(R5, "api", side_effect=lambda path, *, token=None:
                                  {"name": path.rsplit("/", 1)[-1],
                                   "value": os.environ[path.rsplit("/", 1)[-1]],
                                   "updated_at": "2026-11-10T01:00:00Z"}):
                    with self.assertRaises(R5.ReleaseBlocked):
                        R5.owner_disposition_state(latest=True)

    def test_missing_latest_state_credential_rejected(self):
        with patch.dict(os.environ, {"SECURITY_DISPOSITION_STATE_READ_TOKEN": ""},
                        clear=True), self.assertRaises(R5.ReleaseBlocked):
            R5.owner_disposition_state(latest=True)

    def test_live_recheck_runs_original_cli_and_rejects_revoked_review(self):
        scans = self.chain_runs()
        old_result = self.summary["disposition"]["result"]
        context = {
            "source_sha": SHA, "r3_run_id": R3, "scan_run_id": self.scan_id,
            "producer_actor": self.document["producer_actor"],
            "release_lock_sha256": "sha256:" + self.summary["lock_sha256"],
        }
        def mock_api(path, **kwargs):
            return scans[int(path.rsplit("/", 1)[-1])]

        def runner(command, *, output=False):
            if command[:3] == ["gh", "run", "download"]:
                dst = Path(command[command.index("--dir") + 1])
                artifact = command[command.index("--name") + 1]
                (dst / "context.json").write_text(json.dumps(context))
                for file in ("release-lock.json", "scanner.json"):
                    shutil.copyfile(self.root / file, dst / file)
                (dst / "vulnerability-exceptions.json").write_bytes(
                    (ROOT / "security/vulnerability-exceptions.json").read_bytes())
                shutil.copytree(self.root / "reports", dst / "reports")
                if artifact == "ghcr-security-contract-v2":
                    for file in ("security-contract.json",
                                 "rendered-release-compose.json"):
                        shutil.copyfile(self.root / file, dst / file)
                    (dst / "review").mkdir()
                    shutil.copyfile(
                        self.root / "integration/disposition-verification.json",
                        dst / "review/disposition-verification.json")
            if "-m" in command and "scripts.verify_security_dispositions" in command:
                out = Path(command[command.index("--output") + 1])
                out.write_text(json.dumps(dict(
                    old_result, lifecycle_sha256="sha256:" + "c" * 64)))
                state_out = Path(command[command.index("--owner-state-output") + 1])
                state_out.write_text(json.dumps(owner_state))
                # The independent ledger and pinned source policy are inputs.
                policy = Path(command[command.index("--key-policy") + 1])
                ledger = Path(command[command.index("--ledger") + 1])
                assert policy.read_bytes() == b'{"synthetic":"pinned-policy"}'
                assert json.loads(ledger.read_text()) == ledger_snapshot
            return ""
        owner_state = {
            "schema_version": 1, "lifecycle_sequence": 7,
            "lifecycle_sha256": "sha256:" + "c" * 64,
            "key_policy_sha256": "sha256:" + "d" * 64,
            "trust_sha256": "sha256:" + "e" * 64, "owner_key_id": "owner-test",
            "revoked_document_sha256": [], "superseded_document_sha256": [],
            "expires_at": "2099-01-01T00:00:00Z",
        }
        ledger_snapshot = {"synthetic": "ledger"}
        state = {
            name: b"synthetic-owner-" + name.encode()
            for name in R5.OWNER_STATE_VARIABLES[:-1]
        }
        self.enterContext(patch.object(
            R5, "source_key_policy", return_value=b'{"synthetic":"pinned-policy"}'))
        ledger_reads = self.enterContext(patch.object(
            R5, "lifecycle_ledger_snapshot", return_value=ledger_snapshot))
        with patch.object(R5, "api", side_effect=mock_api), patch.object(
            R5, "verify_attested_review_file"
        ), patch.object(R5, "owner_disposition_state", return_value=state), patch.object(
            R5, "run_command", side_effect=runner
        ) as invoked:
            verified = R5.revalidate_current_dispositions(
                self.root, self.summary, SHA, latest=True)
            self.assertTrue(any("scripts.verify_security_dispositions" in c.args[0]
                                for c in invoked.call_args_list))
        # C4: verified lifecycle identity exposed for later F-03 binding.
        self.assertEqual(verified, {"lifecycle_sequence": 7,
                                    "lifecycle_sha256": "sha256:" + "c" * 64})
        # Final mode re-reads the independent ledger after verification.
        self.assertEqual(ledger_reads.call_count, 2)
        ledger_reads.side_effect = [ledger_snapshot, {"synthetic": "advanced"}]
        with patch.object(R5, "api", side_effect=mock_api), patch.object(
            R5, "verify_attested_review_file"
        ), patch.object(R5, "owner_disposition_state", return_value=state), patch.object(
            R5, "run_command", side_effect=runner
        ), self.assertRaisesRegex(R5.ReleaseBlocked, "ledger changed"):
            R5.revalidate_current_dispositions(
                self.root, self.summary, SHA, latest=True)
        ledger_reads.side_effect = None
        inconsistent = dict(owner_state, lifecycle_sha256="sha256:" + "9" * 64)
        def wrong_state(command, *, output=False):
            result = runner(command, output=output)
            if "-m" in command and "scripts.verify_security_dispositions" in command:
                Path(command[command.index("--owner-state-output") + 1]).write_text(
                    json.dumps(inconsistent))
            return result
        with patch.object(R5, "api", side_effect=mock_api), patch.object(
            R5, "verify_attested_review_file"
        ), patch.object(R5, "owner_disposition_state", return_value=state), patch.object(
            R5, "run_command", side_effect=wrong_state
        ), self.assertRaisesRegex(R5.ReleaseBlocked, "owner lifecycle state"):
            R5.revalidate_current_dispositions(
                self.root, self.summary, SHA, latest=True)
        def revoked(command, *, output=False):
            if "-m" in command and "scripts.verify_security_dispositions" in command:
                raise R5.ReleaseBlocked("revoked independent signature")
            return runner(command, output=output)
        with patch.object(R5, "api", side_effect=mock_api), patch.object(
            R5, "verify_attested_review_file"
        ), patch.object(R5, "owner_disposition_state", return_value=state), patch.object(
            R5, "run_command", side_effect=revoked
        ), self.assertRaises(R5.ReleaseBlocked):
            R5.revalidate_current_dispositions(
                self.root, self.summary, SHA, latest=True)
        def tampered_final(command, *, output=False):
            result = runner(command, output=output)
            if (command[:3] == ["gh", "run", "download"]
                    and command[command.index("--name") + 1]
                    == "ghcr-security-contract-v2"):
                dst = Path(command[command.index("--dir") + 1])
                (dst / "security-contract.json").write_bytes(
                    b'{"schema_version":1,"tampered":true}')
            return result
        with patch.object(R5, "api", side_effect=mock_api), patch.object(
            R5, "verify_attested_review_file"
        ), patch.object(R5, "owner_disposition_state", return_value=state), patch.object(
            R5, "run_command", side_effect=tampered_final
        ), self.assertRaisesRegex(R5.ReleaseBlocked, "Final C"):
            R5.revalidate_current_dispositions(
                self.root, self.summary, SHA, latest=True)




class R5RequiredCheckProvenanceTests(unittest.TestCase):
    """Synthetic API payloads; no external GitHub accounts or approval."""

    @staticmethod
    def authentic():
        return [
            {"id": i + 100, "name": name, "head_sha": SHA,
             "status": "completed", "conclusion": "success",
             "app": {"id": R5.PROTECTED_MAIN_CHECK_APPS[name]}}
            for i, name in enumerate(R5.REQUIRED_CHECKS)
        ]

    def test_all_four_apps_and_newest_run_pass(self):
        runs = self.authentic()
        # A newer genuine check replaces a previous failing attempt.
        runs.append(dict(runs[0], id=200, conclusion="success"))
        payload = {"total_count": len(runs), "check_runs": runs}
        R5.validate_checks(payload, SHA)

    def test_wrong_or_missing_app_rejected(self):
        for app in (None, {}, {"id": 57789}, {"id": "15368"},
                    {"id": True}):
            with self.subTest(app=app):
                runs = self.authentic()
                runs[0]["app"] = app
                with self.assertRaises(R5.ReleaseBlocked):
                    R5.validate_checks(
                        {"total_count": len(runs), "check_runs": runs}, SHA)

    def test_newer_failed_or_untrusted_run_cannot_be_hidden(self):
        for status, conclusion, app in (
            ("completed", "failure", 15368),
            ("completed", "cancelled", 15368),
            ("completed", "skipped", 15368),
            ("queued", None, 15368),
            ("completed", "success", 57789),
        ):
            with self.subTest(status=status, conclusion=conclusion, app=app):
                runs = self.authentic()
                runs.append(dict(
                    runs[0], id=999, status=status, conclusion=conclusion,
                    app={"id": app}))
                with self.assertRaises(R5.ReleaseBlocked):
                    R5.validate_checks(
                        {"total_count": len(runs), "check_runs": runs}, SHA)

    def test_malformed_duplicate_truncated_and_wrong_sha_rejected(self):
        valid = self.authentic()
        mutants = [
            (valid + [dict(valid[0])], len(valid) + 1),
            ([dict(valid[0], id=0)] + valid[1:], len(valid)),
            ([dict(valid[0], id="100")] + valid[1:], len(valid)),
            ([dict(valid[0], id=True)] + valid[1:], len(valid)),
            ([dict(valid[0], head_sha="0" * 40)] + valid[1:], len(valid)),
            ([dict(valid[0], name="untrusted")] + valid[1:], len(valid)),
            (valid[:-1], len(valid)),
            (valid, len(valid) + 1),
            (valid, "4"),
        ]
        for runs, count in mutants:
            with self.subTest(count=count, runs=runs), self.assertRaises(
                R5.ReleaseBlocked
            ):
                R5.validate_checks(
                    {"total_count": count, "check_runs": runs}, SHA)

    def test_filter_all_complete_109_checks_across_two_api_pages(self):
        checks = self.authentic() + [
            {"id": 1000 + i, "name": "other-context-" + str(i),
             "head_sha": SHA, "status": "completed", "conclusion": "success"}
            for i in range(105)
        ]
        requests = []
        def fake_api(path):
            requests.append(path)
            self.assertIn("filter=all&per_page=100&page=", path)
            page = int(path.rsplit("page=", 1)[1])
            return {"total_count": len(checks),
                    "check_runs": checks[(page-1)*100:page*100]}
        with patch.object(R5, "api", side_effect=fake_api):
            result = R5.fetch_all_check_runs(SHA)
        self.assertEqual(result["total_count"], 109)
        self.assertEqual(len(result["check_runs"]), 109)
        self.assertEqual(len(requests), 2)
        self.assertTrue(requests[0].endswith("page=1"))
        self.assertTrue(requests[1].endswith("page=2"))

    def test_api_pagination_fails_closed_for_partial_drift_and_duplicate(self):
        base = self.authentic() + [
            {"id": 500 + i, "name": "other-" + str(i),
             "head_sha": SHA, "status": "completed", "conclusion": "success"}
            for i in range(102)
        ]
        first = {"total_count": 106, "check_runs": base[:100]}
        cases = [
            {"total_count": 106, "check_runs": base[100:-1]},
            {"total_count": 107, "check_runs": base[100:]},
            {"total_count": 106, "check_runs": base[:6]},
            {"total_count": "106", "check_runs": base[100:]},
            {"total_count": 106, "check_runs": base[100:] + [base[100]]},
        ]
        for page_two in cases:
            with self.subTest(page_two=page_two), patch.object(
                R5, "api", side_effect=[first, page_two]
            ), self.assertRaises(R5.ReleaseBlocked):
                R5.fetch_all_check_runs(SHA)
        duplicate = dict(base[100], id=base[0]["id"])
        with patch.object(R5, "api", side_effect=[
            first, {"total_count": 106, "check_runs": [duplicate] + base[101:]}
        ]), self.assertRaises(R5.ReleaseBlocked):
            R5.fetch_all_check_runs(SHA)

    def test_preflight_and_publication_both_query_full_check_history(self):
        checks = self.authentic() + [
            {"id": 2000 + i, "name": "unrelated-" + str(i),
             "head_sha": SHA, "status": "completed", "conclusion": "success"}
            for i in range(101)
        ]
        calls = []
        def fake_api(path, **kwargs):
            calls.append(path)
            if "/check-runs?" in path:
                page = int(path.rsplit("page=", 1)[1])
                return {"total_count": len(checks),
                        "check_runs": checks[(page-1)*100:page*100]}
            if path.endswith("/branches/main"):
                return {"commit": {"sha": SHA}}
            if path.endswith("/issues/18"):
                return {"number": 18, "state": "closed", "pull_request": None}
            if path.endswith("/actions/runs/" + str(R4)):
                return {"id": R4, "repository": {"full_name": R5.REPOSITORY},
                        "path": R5.R4_WORKFLOW, "event": "workflow_dispatch",
                        "head_branch": "main", "head_sha": SHA,
                        "status": "completed", "conclusion": "success",
                        "updated_at": "2026-11-12T00:00:00Z"}
            raise AssertionError("unexpected synthetic API request: " + path)
        with patch.dict(os.environ, {
            "GITHUB_REPOSITORY": R5.REPOSITORY,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_SHA": SHA,
        }), patch.object(R5.Path, "read_text", return_value="1.0.0"), patch.object(
            R5, "validate_adopted_policy"
        ), patch.object(R5, "api", side_effect=fake_api), patch.object(
            R5, "pages", return_value=[]
        ):
            R5.live_check(SHA, R4)
            R5.live_check(SHA, R4)
        requests = [path for path in calls if "/check-runs?" in path]
        self.assertEqual(len(requests), 4)
        self.assertFalse([p for p in calls if "/git/ref/tags/" in p
                          or "/releases" in p or "/comments" in p])
        self.assertTrue(all("filter=all" in path for path in requests))


class R5ArtifactExtractionAndWorkflowOrderTests(unittest.TestCase):
    def test_extraction_accepts_normal_signed_bundle_and_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "isolated"
            root.mkdir()
            make_bundle(root)
            R5.validate_extracted_artifact(root)
            (root / "integration" / "evil.json").symlink_to(
                root / "release-ready.json")
            with self.assertRaises(R5.ReleaseBlocked):
                R5.validate_extracted_artifact(root)

    def test_extraction_rejects_unsafe_paths_and_missing_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "isolated"
            root.mkdir()
            (root / "release-ready.json").write_text("{}")
            bad = root / ".hidden.json"
            bad.write_text("{}")
            with self.assertRaises(R5.ReleaseBlocked):
                R5.validate_extracted_artifact(root)
            bad.unlink()
            (root / "release-ready.json").unlink()
            with self.assertRaises(R5.ReleaseBlocked):
                R5.validate_extracted_artifact(root)

    def test_old_invalid_and_supported_cli_versions(self):
        from scripts.ghcr_digest_security import check_gh_cli_version
        for version in ("2.102.0", "2.103.7"):
            check_gh_cli_version(version)
        for version in ("2.101.99", "unknown", "2.102", "2.102.0.1",
                        "2.102.0-rc1", ""):
            with self.subTest(version=version), self.assertRaises(ValueError):
                check_gh_cli_version(version)
        # Exercise the command executed before both workflow downloads.
        for version, success in (("2.102.0", True), ("2.101.9", False),
                                 ("garbage", False)):
            completed = subprocess.run([
                sys.executable, str(ROOT / "scripts/ghcr_digest_security.py"),
                "check-gh-version", version,
            ], capture_output=True, text=True, cwd=ROOT, check=False)
            self.assertEqual(completed.returncode == 0, success)

    def test_each_gh_run_download_follows_early_cli_gate_in_same_job(self):
        source = (ROOT / ".github/workflows/release-publish.yml").read_text()
        self.assertEqual(source.count("gh run download"), 2)
        sections = re.split(r"(?m)^  (preflight|publish):\s*$", source)
        for job_name in ("preflight", "publish"):
            idx = sections.index(job_name)
            job = sections[idx + 1]
            gate = job.find("- name: Require patched gh CLI before any artifact download")
            download = job.find("gh run download")
            self.assertGreaterEqual(gate, 0, job_name)
            self.assertGreater(download, gate, job_name)
            self.assertIn('check-gh-version "$gh_version"', job[gate:download])
            self.assertIn('mktemp -d "', job[gate:download])
            self.assertIn("scripts.release_publication extracted", job[gate:])
            self.assertIn("mv -- \"$staging\" release-evidence", job)



class R5CleanEnvironmentCliTests(unittest.TestCase):
    """Run the supported R5 workflow entrypoint in a clean child interpreter.

    Loading release_publication through importlib/pytest alone cannot prove
    that its imports resolve when launched as a GitHub Actions CLI command.
    """

    @staticmethod
    def invoke(*arguments):
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-m", "scripts.release_publication", *arguments],
            cwd=ROOT, env=env, capture_output=True, text=True,
            check=False, timeout=30,
        )

    def test_module_help_without_pythonpath(self):
        result = self.invoke("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usage:", result.stdout.lower())
        self.assertIn("--source-sha", result.stdout)
        self.assertIn("--r4-run-id", result.stdout)
        self.assertIn("extracted", result.stdout)
        self.assertIn("dispositions", result.stdout)
        self.assertNotIn("ModuleNotFoundError", result.stderr)
        self.assertNotIn("ImportError", result.stderr)

    def test_extracted_cli_dispatch_succeeds_and_fails_closed_without_pythonpath(self):
        with tempfile.TemporaryDirectory(prefix="r5-cli-fixture-") as td:
            evidence = Path(td) / "isolated"
            evidence.mkdir()
            args = (
                "extracted", "--source-sha", SHA, "--r4-run-id", str(R4),
                "--evidence-dir", str(evidence),
            )
            # Extraction validation is structural only. This harmless fixture
            # does not substitute for later signed R4 bundle verification.
            (evidence / "release-ready.json").write_text("{}\n", encoding="utf-8")
            good = self.invoke(*args)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertIn("R5 extracted checks passed", good.stdout)
            self.assertNotIn("ModuleNotFoundError", good.stderr)

            (evidence / "release-ready.json").unlink()
            missing = self.invoke(*args)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("R5 BLOCKED:", missing.stderr)
            self.assertNotIn("ModuleNotFoundError", missing.stderr)

    def test_every_workflow_r5_entrypoint_uses_module_execution(self):
        workflow = (ROOT / ".github/workflows/release-publish.yml").read_text(
            encoding="utf-8")
        self.assertNotIn("python scripts/release_publication.py", workflow)
        sections = re.split(r"(?m)^  (preflight|publish):\s*$", workflow)
        expected = {
            "preflight": ("live", "extracted", "bundle",
                          "dispositions", "registry"),
            "publish": ("environment", "extracted", "bundle",
                        "registry", "assets", "publish"),
        }
        commands = re.findall(
            r"(?m)^\s*python(?:3)?\s+(?:-m\s+scripts\.release_publication|"
            r"scripts/release_publication\.py)\s+(\w+)", workflow)
        self.assertEqual(len(commands), sum(map(len, expected.values())))
        for job, required_commands in expected.items():
            index = sections.index(job)
            section = sections[index + 1]
            seen = re.findall(
                r"(?m)^\s*python -m scripts\.release_publication\s+(\w+)",
                section,
            )
            self.assertEqual(tuple(seen), required_commands, job)



class ExternalGateTests(unittest.TestCase):
    def test_r4_workflow_identity_matches_r3_r4_workstream(self):
        self.assertEqual(R5.R4_WORKFLOW, ".github/workflows/ghcr-verify.yml")
        self.assertEqual(
            R5.R3_WORKFLOW,
            "ItsFoxxin/Fox_Den_Media/.github/workflows/ghcr-candidates.yml",
        )
        good = {
            "id": R4, "repository": {"full_name": R5.REPOSITORY},
            "path": R5.R4_WORKFLOW, "event": "workflow_dispatch",
            "head_branch": "main", "head_sha": SHA,
            "status": "completed", "conclusion": "success",
        }
        R5.validate_r4_run(good, SHA, R4)
        with self.assertRaises(R5.ReleaseBlocked):
            R5.validate_r4_run(
                dict(good, path=".github/workflows/release-verify.yml"), SHA, R4
            )

    def test_required_checks_all_success(self):
        items = {"check_runs": [
            {"id": index + 1, "name": name, "status": "completed",
             "conclusion": "success", "head_sha": SHA,
             "app": {"id": R5.PROTECTED_MAIN_CHECK_APPS[name]}}
            for index, name in enumerate(R5.REQUIRED_CHECKS)
        ], "total_count": len(R5.REQUIRED_CHECKS)}
        R5.validate_checks(items, SHA)
        for index in range(len(items["check_runs"])):
            test = json.loads(json.dumps(items))
            test["check_runs"][index]["conclusion"] = "failure"
            with self.assertRaises(R5.ReleaseBlocked):
                R5.validate_checks(test, SHA)

    def test_missing_stale_or_skipped_checks_fail(self):
        checks = {"check_runs": [
            {"id": index + 1, "name": name, "status": "completed",
             "conclusion": "success", "head_sha": SHA,
             "app": {"id": R5.PROTECTED_MAIN_CHECK_APPS[name]}}
            for index, name in enumerate(R5.REQUIRED_CHECKS)
        ], "total_count": len(R5.REQUIRED_CHECKS)}
        with self.assertRaises(R5.ReleaseBlocked):
            R5.validate_checks(
                {"check_runs": checks["check_runs"][:2], "total_count": 2},
                SHA)
        checks["check_runs"][0]["head_sha"] = "0" * 40
        with self.assertRaises(R5.ReleaseBlocked):
            R5.validate_checks(checks, SHA)
        checks["check_runs"][0]["head_sha"] = SHA
        for status, conclusion in (
            ("completed", "skipped"), ("in_progress", None),
            ("completed", "cancelled"),
        ):
            with self.subTest(status=status, conclusion=conclusion):
                check = json.loads(json.dumps(checks))
                check["check_runs"][0].update(status=status, conclusion=conclusion)
                with self.assertRaises(R5.ReleaseBlocked):
                    R5.validate_checks(check, SHA)

    def test_master_issue_18_cannot_be_bypassed_by_label_removal(self):
        R5.validate_master_acceptance_issue({"number": 18, "state": "closed"})
        for issue in (
            {"number": 18, "state": "open"},
            {"number": 18, "state": "open", "labels": []},
            {"number": 19, "state": "closed"},
            {"number": 18, "state": "closed", "pull_request": {}},
            {},
        ):
            with self.subTest(issue=issue), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_master_acceptance_issue(issue)

    def test_open_release_blocker_fails(self):
        with self.assertRaises(R5.ReleaseBlocked):
            R5.validate_blockers([{"number": 18, "state": "open"}])
        R5.validate_blockers([{"number": 18, "state": "closed"}])

    def test_mismatched_or_untrusted_r4_run_fails(self):
        good = {
            "id": R4, "repository": {"full_name": R5.REPOSITORY},
            "path": R5.R4_WORKFLOW, "event": "workflow_dispatch",
            "head_branch": "main", "head_sha": SHA,
            "status": "completed", "conclusion": "success",
        }
        R5.validate_r4_run(good, SHA, R4)
        for field, replacement in (
            ("path", ".github/workflows/other.yml"),
            ("event", "pull_request"),
            ("head_branch", "dev"),
            ("head_sha", "0" * 40),
            ("conclusion", "failure"),
        ):
            tampered = dict(good, **{field: replacement})
            with self.subTest(field=field), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_r4_run(tampered, SHA, R4)

    def test_registry_manifest_tag_drift_blocks(self):
        lock = {"images": [{
            "kind": "first-party", "name": R5.FIRST_PARTY["portal"],
            "digest": DIGESTS["portal"], "candidate_tag": "sha-" + SHA,
        }]}
        with patch.object(R5, "run_command", side_effect=[
            "Name: x\nDigest: " + DIGESTS["portal"],
            "Name: x\nDigest: sha256:" + "1" * 64,
        ]):
            with self.assertRaises(R5.ReleaseBlocked):
                R5.verify_registry(lock, SHA)

    def test_provenance_verification_is_mandatory(self):
        lock = {"images": [{
            "kind": "first-party", "name": R5.FIRST_PARTY["portal"],
            "digest": DIGESTS["portal"], "candidate_tag": "sha-" + SHA,
        }]}
        with patch.object(R5, "run_command", side_effect=[
            "Name: x\nDigest: " + DIGESTS["portal"],
            "Name: x\nDigest: " + DIGESTS["portal"],
            R5.ReleaseBlocked("missing cryptographic provenance"),
        ]):
            with self.assertRaises(R5.ReleaseBlocked):
                R5.verify_registry(lock, SHA)

    def test_workflow_is_manual_and_has_no_production_access(self):
        workflow = (ROOT / ".github/workflows/release-publish.yml").read_text()
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotRegex(workflow, r"(?m)^  (push|release|registry_package):")
        self.assertIn("name: release-publication", workflow)
        self.assertIn("RELEASE_PUBLICATION_ARMED", workflow)
        self.assertNotIn("production-nas", workflow)
        self.assertNotIn("ssh ", workflow)
        self.assertNotIn("docker compose up", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertNotIn("packages: write", workflow)



# ---------------------------------------------------------------------------
# F-03 (Issue #100): run-bound publication authorization v2 and the
# resumable reconciler. Synthetic keys-free fixtures, an in-memory fake of
# GitHub's release API and mocked authorization sources only. No network, tag,
# release or credential is touched.
# ---------------------------------------------------------------------------
ISSUE = 321
OWNER = "ItsFoxxin"
LIFECYCLE = {"lifecycle_sequence": 7, "lifecycle_sha256": "sha256:" + "c" * 64}
PREFLIGHT_DONE = "2026-12-04T10:00:00Z"
APPROVED_AT = "2026-12-04T10:05:00Z"
NOW = dt.datetime(2026, 12, 4, 10, 10, tzinfo=dt.timezone.utc)
EXPIRES = "2026-12-05T10:00:00Z"
RUN = 5550001


class FakeRemote:
    """In-memory GitHub tag/release state with write recording and faults.

    Every actual write must be covered by one fresh authorization grant:
    ``grants`` is incremented by the harness each time authorization succeeds
    and each write consumes exactly one (checked in ``_write``).
    """

    def __init__(self, source_sha=SHA):
        self.source_sha = source_sha
        self.tag_ref = None
        self.tag = None
        self.tag_objects = {}
        self.releases = []
        self.events = []
        self.reads = []
        self.grants = 0
        self.consumed = 0
        self.seeding = False
        self.fail_before = {}   # event index -> exception (write not applied)
        self.fail_after = {}    # event index -> exception (write applied)
        self.after_write = None  # callable(remote) run after each applied write
        self.next_asset_id = 1000

    def snapshot(self):
        self.reads.append("snapshot")
        return json.loads(json.dumps({"tag_ref": self.tag_ref, "tag": self.tag,
                                      "releases": self.releases}))

    def _write(self, name, apply):
        if not self.seeding:
            assert self.grants > self.consumed, "write without a fresh authorization: " + name
            self.consumed += 1
        index = len(self.events)
        self.events.append(name)
        if index in self.fail_before:
            raise self.fail_before[index]
        apply()
        if self.after_write:
            self.after_write(self)
        if index in self.fail_after:
            raise self.fail_after[index]

    def create_tag_object(self, expected):
        sha = R5.annotated_tag_sha(expected)
        def apply():
            self.tag_objects[sha] = {
                "tag": "v1.0.0", "sha": sha,
                "object": {"type": "commit", "sha": expected["source_sha"]},
                "message": expected["tag_message"] + "\n"}
        self._write("tag-object", apply)
        return sha

    def read_tag_object(self, sha):
        self.reads.append("tag-object:" + sha)
        found = self.tag_objects.get(sha)
        return json.loads(json.dumps(found)) if found else None

    def create_tag_ref(self, sha):
        def apply():
            self.tag_ref = {"ref": "refs/tags/v1.0.0",
                            "object": {"type": "tag", "sha": sha}}
            self.tag = self.tag_objects[sha]
        self._write("tag-ref", apply)

    def create_draft(self, expected):
        def apply():
            self.releases.append({
                "id": 9, "tag_name": "v1.0.0", "name": expected["title"],
                "body": expected["notes"], "draft": True, "prerelease": False,
                "assets": []})
        self._write("draft", apply)

    def upload_asset(self, release_id, name, path):
        def apply():
            self.next_asset_id += 1
            self.releases[0]["assets"].append({
                "id": self.next_asset_id, "name": name, "state": "uploaded",
                "digest": "sha256:" + R5.hash_file(path)})
        self._write("asset:" + name, apply)

    def publish(self, release_id):
        def apply():
            self.releases[0]["draft"] = False
        self._write("publish", apply)


class PublicationHarness(unittest.TestCase):
    """Real bundle, real identities and real authorization validation."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "evidence"
        self.root.mkdir()
        make_bundle(self.root)
        self.assets = Path(self.tmp.name) / "assets"
        self.assets.mkdir()
        R5.stage_assets(self.root, self.assets)
        self.summary = R5.validate_bundle(self.root, SHA, R4)
        self.content, self.content_digest = R5.content_identity(
            self.summary, self.root, SHA, R4)
        self.expected = R5.expected_release(self.content_digest, SHA, self.root,
                                            tagger_epoch=1764842400)
        self.comments = []
        self.lifecycle = dict(LIFECYCLE)
        self.recheck_error = None
        self.during_authorization = None  # callable run inside every recheck
        self.rechecks = []
        self.now = NOW

    def intent(self, run=RUN, attempt=1, lifecycle=None, content=None):
        content = content or self.content
        return R5.authorization_intent(
            content, R5.canonical_hash(content), lifecycle or self.lifecycle,
            run, attempt, ISSUE)[1]

    def directive(self, run=RUN, attempt=1, *, intent=None, lifecycle=None,
                  expires=EXPIRES):
        lifecycle = lifecycle or self.lifecycle
        return ("APPROVE_FOXDEN_RELEASE_V2 v1.0.0 run=" + str(run) + "." +
                str(attempt) + " intent=" + (intent or self.intent(run, attempt)) +
                " lifecycle=" + str(lifecycle["lifecycle_sequence"]) + ":" +
                lifecycle["lifecycle_sha256"] + " expires=" + expires)

    def comment(self, body, *, ident=None, created=APPROVED_AT, updated=None,
                login=OWNER, association="OWNER"):
        item = {"id": ident or len(self.comments) + 1, "body": body,
                "user": {"login": login}, "author_association": association,
                "created_at": created, "updated_at": updated or created}
        self.comments.append(item)
        return item

    def approve(self, run=RUN, attempt=1, **kw):
        return self.comment(self.directive(run, attempt), **kw)

    def ctx(self, run=RUN, attempt=1):
        def recheck():
            self.rechecks.append(True)
            if self.during_authorization:
                self.during_authorization()
            if self.recheck_error:
                raise self.recheck_error
            content, _ = R5.content_identity(self.summary, self.root, SHA, R4)
            return {"lifecycle": dict(self.lifecycle), "content": content}
        return R5.AuthorizationContext(
            owner=OWNER, run_id=run, attempt=attempt, approval_issue=ISSUE,
            preflight_completed_at=PREFLIGHT_DONE,
            fetch_comments=lambda: json.loads(json.dumps(self.comments)),
            recheck=recheck, now=lambda: self.now)

    def publish(self, remote, run=RUN, attempt=1, verify_env=lambda: None,
                ctx=None):
        original = R5.validate_authorization_v2
        def granting(*args, **kwargs):
            result = original(*args, **kwargs)
            remote.grants += 1   # one grant per successful authorization
            return result
        with patch.object(R5, "validate_authorization_v2", side_effect=granting):
            return R5.run_publication(
                expected=self.expected, remote=remote,
                ctx=ctx or self.ctx(run, attempt),
                verify_env=verify_env, assets_dir=self.assets)

    def total_writes(self):
        return 4 + len(self.expected["assets"])

    def seed(self, stage):
        remote = FakeRemote()
        remote.seeding = True
        if stage >= 1:
            sha = remote.create_tag_object(self.expected)
            remote.create_tag_ref(sha)
        if stage >= 2:
            remote.create_draft(self.expected)
        if stage >= 3:
            for name in sorted(self.expected["assets"]):
                remote.upload_asset(9, name, self.assets / name)
        if stage >= 4:
            remote.publish(9)
        remote.events.clear()
        remote.seeding = False
        return remote

    def assert_published(self, remote):
        state = R5.classify_remote_state(remote.snapshot(), self.expected)
        self.assertEqual(state["state"], R5.PUBLISHED, state)


class AuthorizationV2Tests(PublicationHarness):
    def test_p1_valid_first_publication_completes_and_verifies(self):
        self.approve()
        remote = FakeRemote()
        writes = self.publish(remote)
        expected_steps = (["create annotated tag object",
                           "create annotated tag reference",
                           "create draft release"] +
                          ["upload asset " + n for n in sorted(self.expected["assets"])] +
                          ["publish draft release"])
        self.assertEqual(writes, expected_steps)
        self.assert_published(remote)
        self.assertEqual(remote.tag["object"]["sha"], SHA)

    def assert_rejected_without_writes(self, pattern, *, run=RUN, attempt=1):
        remote = FakeRemote()
        with self.assertRaisesRegex(R5.ReleaseBlocked, pattern):
            self.publish(remote, run, attempt)
        self.assertEqual(remote.events, [])

    def test_p2_approval_replayed_by_another_run_is_rejected(self):
        self.approve(RUN)
        self.assert_rejected_without_writes("No run-bound", run=RUN + 1)

    def test_p3_same_run_new_attempt_cannot_use_old_approval(self):
        self.approve(RUN, 1)
        self.assert_rejected_without_writes("No run-bound", attempt=2)
        self.publish(FakeRemote(), attempt=1)  # attempt 1 itself was valid

    def test_p4_expired_approval_is_rejected(self):
        self.approve()
        self.now = dt.datetime(2026, 12, 5, 10, 0, 0, tzinfo=dt.timezone.utc)
        self.assert_rejected_without_writes("expired")

    def test_p5_wrong_source_tag_version_or_evidence_identity_is_rejected(self):
        self.approve()
        for field, value in (
            ("source_sha", "b" * 40), ("tag", "v1.0.1"), ("version", "1.0.1"),
            ("r4_run_id", R4 + 1), ("r4_evidence_sha256", "sha256:" + "1" * 64),
            ("asset_manifest_sha256", "sha256:" + "2" * 64),
            ("release_notes_sha256", "sha256:" + "3" * 64),
        ):
            with self.subTest(field=field):
                wrong = dict(self.content, **{field: value})
                ctx = self.ctx()
                ctx.recheck = lambda wrong=wrong: {
                    "lifecycle": dict(self.lifecycle), "content": wrong}
                remote = FakeRemote()
                with self.assertRaisesRegex(R5.ReleaseBlocked, "recomputed"):
                    R5.run_publication(expected=self.expected, remote=remote,
                                       ctx=ctx, verify_env=lambda: None,
                                       assets_dir=self.assets)
                self.assertEqual(remote.events, [])

    def test_p6_release_lock_or_image_identity_change_is_rejected(self):
        self.approve()
        lock_path = self.root / "release-lock.json"
        lock = json.loads(lock_path.read_text())
        lock["images"]["portal"]["ref"] = (
            R5.FIRST_PARTY["portal"] + "@sha256:" + "9" * 64)
        lock_path.write_text(json.dumps(lock))
        # The recheck recomputes identity from the (now changed) lock.
        self.summary = dict(self.summary, lock_sha256=R5.hash_file(lock_path))
        self.assert_rejected_without_writes("recomputed")

    def test_p7_edited_or_non_owner_association_approval_is_rejected(self):
        self.approve(updated="2026-12-04T10:06:00Z")
        self.assert_rejected_without_writes("edited")
        self.comments.clear()
        self.approve(association="COLLABORATOR")
        self.assert_rejected_without_writes("OWNER")
        self.comments.clear()
        self.approve(association="NONE")
        self.assert_rejected_without_writes("OWNER")
        self.comments.clear()
        self.approve(login="SomeoneElse")  # inert: not the owner
        self.assert_rejected_without_writes("No run-bound")

    def test_p8_newer_revocation_rejects_before_and_between_mutations(self):
        self.approve()
        self.comment("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % RUN,
                     created="2026-12-04T10:06:00Z")
        self.assert_rejected_without_writes("revoked")
        # Revocation arriving between mutations stops the very next write.
        self.comments.clear()
        self.approve()
        remote = FakeRemote()
        def revoke_after_tag(r):
            if r.events == ["tag-object"]:
                self.comment("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % RUN,
                             created="2026-12-04T10:07:00Z")
        remote.after_write = revoke_after_tag
        with self.assertRaisesRegex(R5.ReleaseBlocked, "revoked"):
            self.publish(remote)
        self.assertEqual(remote.events, ["tag-object"])  # reference never created
        self.assertIsNone(remote.tag_ref)

    def test_p8b_revocation_between_individual_asset_uploads(self):
        self.approve()
        remote = self.seed(2)
        def revoke_after_second_upload(r):
            if len(r.events) == 2:
                self.comment("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % RUN,
                             created="2026-12-04T10:07:00Z")
        remote.after_write = revoke_after_second_upload
        with self.assertRaisesRegex(R5.ReleaseBlocked, "revoked"):
            self.publish(remote)
        self.assertEqual(len(remote.events), 2)
        self.assertTrue(all(e.startswith("asset:") for e in remote.events))
        self.assertNotIn("publish", remote.events)

    def test_p9_only_the_authorized_run_may_write(self):
        self.approve(RUN)
        remote = FakeRemote()
        with self.assertRaises(R5.ReleaseBlocked):
            self.publish(remote, run=RUN + 7)
        self.assertEqual(remote.events, [])
        self.publish(remote, run=RUN)
        self.assert_published(remote)
        # Another run later finds PUBLISHED and performs no write at all.
        before = list(remote.events)
        self.assertEqual(self.publish(remote, run=RUN + 7), [])
        self.assertEqual(remote.events, before)

    def test_p9b_directives_for_other_runs_cannot_authorize_or_revoke(self):
        self.approve(RUN + 1)  # another run's approval
        self.assert_rejected_without_writes("No run-bound")
        self.approve(RUN)
        self.comment("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % (RUN + 1),
                     created="2026-12-04T10:08:00Z")
        self.comment("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % RUN,
                     created="2026-12-04T10:09:00Z", login="Stranger")
        self.publish(FakeRemote())

    def test_p10_matching_tag_without_release_resumes_under_new_approval(self):
        remote = self.seed(1)
        self.approve(RUN + 20, 3)  # a brand-new run/attempt
        writes = self.publish(remote, RUN + 20, 3)
        self.assertNotIn("create annotated tag", writes)
        self.assertEqual(writes[0], "create draft release")
        self.assert_published(remote)
        # Without a fresh approval nothing resumes.
        remote2 = self.seed(1)
        self.comments.clear()
        with self.assertRaises(R5.ReleaseBlocked):
            self.publish(remote2)
        self.assertEqual(remote2.events, [])

    def test_p11_matching_partial_draft_uploads_missing_assets_only(self):
        remote = self.seed(2)
        names = sorted(self.expected["assets"])
        remote.seeding = True
        for name in names[:3]:
            remote.upload_asset(9, name, self.assets / name)
        remote.seeding = False
        remote.events.clear()
        self.approve()
        writes = self.publish(remote)
        self.assertEqual(writes, ["upload asset " + n for n in names[3:]] +
                         ["publish draft release"])
        self.assert_published(remote)

    def conflict_cases(self):
        def lightweight(r):
            r.tag_ref["object"]["type"] = "commit"
        def wrong_target(r):
            r.tag["object"]["sha"] = "b" * 40
        def nested_tag(r):
            r.tag["object"]["type"] = "tag"
        def other_identity(r):
            r.tag["message"] = "foxden-release-content: sha256:" + "0" * 64
        def foreign_asset(r):
            r.releases[0]["assets"].append(
                {"name": "evil.bin", "state": "uploaded", "digest": "sha256:" + "0" * 64})
        def bad_digest(r):
            r.releases[0]["assets"][0]["digest"] = "sha256:" + "0" * 64
        def missing_digest(r):
            r.releases[0]["assets"][0]["digest"] = None
        def duplicate_asset(r):
            r.releases[0]["assets"].append(dict(r.releases[0]["assets"][0]))
        def starter_asset(r):
            r.releases[0]["assets"][0]["state"] = "starter"
        def wrong_title(r):
            r.releases[0]["name"] = "Another title"
        def wrong_notes(r):
            r.releases[0]["body"] += "\nextra"
        def prerelease(r):
            r.releases[0]["prerelease"] = True
        def two_releases(r):
            r.releases.append(dict(r.releases[0], id=10))
        def release_without_tag(r):
            r.tag_ref = r.tag = None
        return [("lightweight", 2, lightweight), ("wrong target", 2, wrong_target),
                ("nested tag", 2, nested_tag), ("other content", 2, other_identity),
                ("foreign asset", 2, foreign_asset), ("bad digest", 3, bad_digest),
                ("no digest", 3, missing_digest), ("duplicate", 3, duplicate_asset),
                ("not uploaded", 3, starter_asset), ("title", 2, wrong_title),
                ("notes", 2, wrong_notes), ("prerelease", 2, prerelease),
                ("two releases", 2, two_releases),
                ("release without tag", 2, release_without_tag)]

    def test_p12_conflicting_remote_state_stops_without_any_write(self):
        self.approve()
        for label, stage, mutate in self.conflict_cases():
            with self.subTest(label):
                remote = self.seed(stage)
                if label == "lightweight":
                    remote.tag = None
                mutate(remote)
                if label == "lightweight":
                    remote.tag = None
                with self.assertRaisesRegex(R5.ReleaseBlocked, "conflict"):
                    self.publish(remote)
                self.assertEqual(remote.events, [])

    def test_conflicts_in_published_and_complete_drafts_never_publish(self):
        self.approve()
        for stage in (3, 4):
            with self.subTest(stage=stage):
                remote = self.seed(stage)
                remote.releases[0]["assets"][1]["digest"] = "sha256:" + "0" * 64
                with self.assertRaises(R5.ReleaseBlocked):
                    self.publish(remote)
                self.assertEqual(remote.events, [])
        remote = self.seed(4)
        remote.releases[0]["assets"].pop()
        with self.assertRaisesRegex(R5.ReleaseBlocked, "incomplete"):
            self.publish(remote)
        self.assertEqual(remote.events, [])

    def test_p13_valid_published_release_succeeds_without_writes_or_approval(self):
        remote = self.seed(4)
        self.comments.clear()  # no approval needed to merely verify
        self.assertEqual(self.publish(remote), [])
        self.assertEqual(remote.events, [])

    def test_p14_api_unavailable_or_incomplete_results_fail_closed(self):
        self.approve()
        class Broken(FakeRemote):
            def snapshot(self):
                raise R5.ReleaseBlocked("GitHub verification API unavailable")
        with self.assertRaises(R5.ReleaseBlocked):
            self.publish(Broken())
        for bad in ({}, {"releases": None}, {"tag_ref": None, "releases": "x"}):
            with self.assertRaises(R5.ReleaseBlocked):
                R5.classify_remote_state(bad, self.expected)
        # An approval listing that cannot be completed stops before any write.
        def unavailable():
            raise R5.ReleaseBlocked("GitHub pagination limit hit")
        ctx = self.ctx()
        ctx.fetch_comments = unavailable
        remote = FakeRemote()
        with self.assertRaises(R5.ReleaseBlocked):
            R5.run_publication(expected=self.expected, remote=remote, ctx=ctx,
                               verify_env=lambda: None, assets_dir=self.assets)
        self.assertEqual(remote.events, [])
        # Real paginator: a never-ending page stream cannot be proven complete.
        with patch.object(R5, "api", return_value=[{}] * 100), \
                self.assertRaisesRegex(R5.ReleaseBlocked, "pagination limit"):
            R5.pages("repos/x/y/releases")
        with patch.object(R5, "api", return_value={"not": "a list"}), \
                self.assertRaisesRegex(R5.ReleaseBlocked, "Malformed paginated"):
            R5.pages("repos/x/y/releases")

    # -- supplemental -------------------------------------------------------
    def test_stable_content_identity_but_distinct_authorization_identities(self):
        digests = {self.intent(run, attempt) for run in (RUN, RUN + 1)
                   for attempt in (1, 2)}
        self.assertEqual(len(digests), 4)
        for run, attempt in ((RUN, 1), (RUN + 1, 2)):
            content, digest = R5.content_identity(self.summary, self.root, SHA, R4)
            self.assertEqual(digest, self.content_digest)
            self.assertEqual(set(content), {
                "schema", "repository", "version", "tag", "source_sha",
                "release_lock_sha256", "r4_run_id", "r4_evidence_sha256",
                "asset_manifest_sha256", "release_notes_sha256"})
        # Only the R4 run is bound; no R5 run, attempt or lifecycle data.
        for forbidden in ("r5", "attempt", "lifecycle", "approval", "expires"):
            self.assertFalse([k for k in self.content if forbidden in k])
        # A different lifecycle changes the authorization, never the content.
        other = dict(LIFECYCLE, lifecycle_sequence=8)
        self.assertNotEqual(self.intent(lifecycle=other), self.intent())
        # The tag records only the stable content identity.
        self.assertIn(self.content_digest, self.expected["tag_message"])
        self.assertNotIn(self.intent(), self.expected["tag_message"])

    def test_recovery_run_matches_interrupted_publication_via_stable_identity(self):
        self.approve(RUN, 1)
        remote = FakeRemote()
        remote.fail_before[3] = R5.ReleaseBlocked("connection reset")
        with self.assertRaises(R5.ReleaseBlocked):
            self.publish(remote, RUN, 1)
        self.assertEqual(R5.classify_remote_state(
            remote.snapshot(), self.expected)["state"], R5.DRAFT_PARTIAL)
        # New run, new attempt, new authorization identity, same content.
        self.assertNotEqual(self.intent(RUN + 1, 1), self.intent(RUN, 1))
        self.approve(RUN + 1, 1)
        remote.fail_before.clear()
        self.publish(remote, RUN + 1, 1)
        self.assert_published(remote)

    def test_approval_created_before_preflight_completion_is_rejected(self):
        self.approve(created="2026-12-04T09:59:59Z")
        self.assert_rejected_without_writes("predates")
        self.comments.clear()
        self.approve(created=PREFLIGHT_DONE)  # not strictly after
        self.assert_rejected_without_writes("predates")

    def test_expiration_beyond_24_hours_or_before_creation_is_rejected(self):
        created = dt.datetime(2026, 12, 4, 10, 5, tzinfo=dt.timezone.utc)
        for delta, ok in ((dt.timedelta(hours=24), True),
                          (dt.timedelta(hours=24, seconds=1), False),
                          (dt.timedelta(days=7), False),
                          (dt.timedelta(0), False), (dt.timedelta(minutes=-5), False)):
            with self.subTest(delta=delta):
                self.comments.clear()
                stamp = (created + delta).strftime("%Y-%m-%dT%H:%M:%SZ")
                self.comment(self.directive(expires=stamp))
                if ok:
                    self.publish(FakeRemote())
                else:
                    self.assert_rejected_without_writes("lifetime|expired")

    def test_malformed_or_ambiguous_owner_directives_are_rejected(self):
        good = self.directive()
        cases = [
            good + "\nextra line", "prefix " + good, good.replace("V2 v1", "V2 v2"),
            good.replace("run=%d.1" % RUN, "run=%d" % RUN),
            good.replace("run=%d.1" % RUN, "run=0%d.1" % RUN),
            good.replace("sha256:", "sha1:", 1),
            good.replace(" expires=" + EXPIRES, ""),
            good.replace(EXPIRES, "2026-12-05T10:00:00+00:00"),
            good + " expires=" + EXPIRES, good.lower(),
            "REVOKE_FOXDEN_RELEASE_V2 run=%d" % RUN,
            "REVOKE_FOXDEN_RELEASE_V2 run=%d.1 please" % RUN,
            "APPROVE_FOXDEN_RELEASE_V2",
        ]
        for body in cases:
            with self.subTest(body=body):
                self.comments.clear()
                self.comment(body)
                self.assert_rejected_without_writes(
                    "Malformed|No run-bound")

    def test_malformed_owner_directive_cannot_be_hidden_behind_a_valid_one(self):
        self.approve()
        self.comment("REVOKE_FOXDEN_RELEASE_V2 run=oops",
                     created="2026-12-04T10:06:00Z")
        self.assert_rejected_without_writes("Malformed")

    def test_legacy_reusable_approval_is_not_accepted_anywhere(self):
        legacy = ("APPROVE_FOXDEN_RELEASE v1.0.0 main=" + SHA + " lock_sha256=" +
                  self.summary["lock_sha256"] + " r4_run_id=" + str(R4))
        self.comment(legacy)
        self.assert_rejected_without_writes("No run-bound")
        self.assertFalse(hasattr(R5, "validate_approval"))
        self.assertFalse(hasattr(R5, "validate_release_absence"))
        source = (ROOT / "scripts/release_publication.py").read_text()
        self.assertNotIn("APPROVE_FOXDEN_RELEASE v", source.replace(
            "APPROVE_FOXDEN_RELEASE_V2", ""))
        result = R5CleanEnvironmentCliTests.invoke("approval", "--source-sha", SHA,
                                                   "--r4-run-id", "1")
        self.assertNotEqual(result.returncode, 0)

    def test_newest_directive_wins_deterministically(self):
        self.approve(ident=10)
        self.comment("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % RUN, ident=11,
                     created=APPROVED_AT)  # same second, higher id: revoke wins
        self.assert_rejected_without_writes("revoked")
        self.comments.clear()
        self.comment("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % RUN, ident=3,
                     created="2026-12-04T10:04:00Z")  # older revoke is inert
        self.approve(ident=4)
        self.publish(FakeRemote())
        order = list(self.comments)
        self.comments[:] = list(reversed(order))  # listing order is irrelevant
        self.publish(FakeRemote())

    def test_lifecycle_advancement_after_approval_rejects(self):
        self.approve()
        self.lifecycle = dict(LIFECYCLE, lifecycle_sequence=8,
                              lifecycle_sha256="sha256:" + "d" * 64)
        self.assert_rejected_without_writes("lifecycle|recomputed")

    def test_lifecycle_expiry_or_revocation_after_approval_rejects_midway(self):
        self.approve()
        remote = self.seed(2)
        def lifecycle_revoked(r):
            if len(r.events) == 1:
                self.recheck_error = R5.ReleaseBlocked(
                    "Lifecycle or protected-source state no longer acceptable")
        remote.after_write = lifecycle_revoked
        with self.assertRaisesRegex(R5.ReleaseBlocked, "no longer acceptable"):
            self.publish(remote)
        self.assertEqual(len(remote.events), 1)

    def test_changed_protected_source_state_before_mutation_rejects(self):
        self.approve()
        self.recheck_error = R5.ReleaseBlocked("Protected main advanced")
        self.assert_rejected_without_writes("Protected main advanced")

    def test_interrupted_at_every_mutating_boundary_then_recovered(self):
        for boundary in range(self.total_writes()):
            for mode in ("fail_before", "fail_after"):
                with self.subTest(boundary=boundary, mode=mode):
                    self.comments.clear()
                    self.approve(RUN, 1)
                    remote = FakeRemote()
                    getattr(remote, mode)[boundary] = R5.ReleaseBlocked(
                        "502 ambiguous response")
                    if mode == "fail_before":
                        # No observable effect: stop, do not blindly repeat.
                        with self.assertRaisesRegex(R5.ReleaseBlocked,
                                                    "no observable effect"):
                            self.publish(remote, RUN, 1)
                        self.assertEqual(len(remote.events), boundary + 1)
                        self.approve(RUN + 1, 1, ident=500)
                        remote.fail_before.clear()
                        self.publish(remote, RUN + 1, 1)
                    else:
                        # Applied but ambiguous: re-read and carry on, once each.
                        self.publish(remote, RUN, 1)
                        self.assertEqual(len(remote.events), self.total_writes())
                    self.assert_published(remote)
                    self.assertEqual(len(set(
                        e for e in remote.events if e.startswith("asset:"))),
                        len(self.expected["assets"]))

    def test_environment_verification_failure_precedes_every_mutation(self):
        self.approve()
        remote = FakeRemote()
        def failing():
            raise R5.ReleaseBlocked("Publication environment has no required reviewers")
        with self.assertRaisesRegex(R5.ReleaseBlocked, "required reviewers"):
            self.publish(remote, verify_env=failing)
        self.assertEqual(remote.events, [])

    def test_local_asset_tampering_blocks_upload(self):
        self.approve()
        remote = self.seed(2)
        victim = sorted(self.expected["assets"])[0]
        (self.assets / victim).write_bytes(b"tampered")
        with self.assertRaisesRegex(R5.ReleaseBlocked, "Local release asset"):
            self.publish(remote)
        self.assertEqual(remote.events, [])

    def test_expected_assets_match_the_staged_release_assets(self):
        staged = {p.name: R5.hash_file(p) for p in self.assets.iterdir()}
        self.assertEqual(staged, self.expected["assets"])
        self.assertIn("assets.sha256", staged)

    def test_no_destructive_operations_exist_in_the_remote_client(self):
        for forbidden in ("delete", "remove", "overwrite", "force"):
            self.assertFalse([n for n in dir(R5.GitHubRemote)
                              if forbidden in n.lower()])
        source = (ROOT / "scripts/release_publication.py").read_text()
        self.assertNotIn('"DELETE"', source)
        self.assertNotIn("--force", source)



class ReviewCorrectionTests(PublicationHarness):
    """Independent-review corrections F03-R01 .. F03-R06."""

    def revoke(self, created="2026-12-04T10:07:00Z"):
        return self.comment("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % RUN, created=created)

    def assert_rejected_without_writes(self, pattern, run=RUN, attempt=1):
        remote = FakeRemote()
        with self.assertRaisesRegex(R5.ReleaseBlocked, pattern):
            self.publish(remote, run, attempt)
        self.assertEqual(remote.events, [])

    def after(self, remote, event, action):
        done = []
        def hook(r):
            if r.events and r.events[-1] == event and not done:
                done.append(True)
                action(r)
        remote.after_write = hook

    def during(self, nth, action):
        """Run ``action`` inside the nth authorization (a slow check)."""
        counter = []
        def hook():
            counter.append(1)
            if len(counter) == nth:
                action()
        self.during_authorization = hook

    # -- per-write authorization coverage (R01) ------------------------------
    def test_every_actual_write_has_its_own_authorization_and_step_matrix(self):
        self.approve()
        remote = FakeRemote()
        writes = self.publish(remote)
        self.assertEqual(remote.events, [
            "tag-object", "tag-ref", "draft"] +
            ["asset:" + n for n in sorted(self.expected["assets"])] + ["publish"])
        self.assertEqual(len(writes), len(remote.events))
        # One fresh grant per actual request; the fake asserts this per write.
        self.assertEqual(remote.grants, len(remote.events))
        self.assertEqual(remote.consumed, len(remote.events))
        # The one complete recheck chain runs for every write, uploads included.
        self.assertEqual(self.rechecks, [True] * len(remote.events))

    def test_protections_are_verified_uncached_before_every_write(self):
        self.approve()
        calls = []
        remote = FakeRemote()
        self.publish(remote, verify_env=lambda: calls.append(1))
        self.assertEqual(len(calls), len(remote.events) + 1)  # up front + each write

    def test_rate_budget_and_unwritten_failures_stop_before_the_write(self):
        self.approve()
        ctx = self.ctx()
        def starved():
            raise R5.ReleaseBlocked("GitHub API budget too low to continue safely")
        ctx.rate_check = starved
        remote = FakeRemote()
        with self.assertRaisesRegex(R5.ReleaseBlocked, "budget"):
            self.publish(remote, ctx=ctx)
        self.assertEqual(remote.events, [])

    # -- R01: the two tag writes ---------------------------------------------
    def assert_stops_after_tag_object(self, remote, pattern):
        with self.assertRaisesRegex(R5.ReleaseBlocked, pattern):
            self.publish(remote)
        self.assertEqual(remote.events, ["tag-object"])
        self.assertIsNone(remote.tag_ref)  # reference never created
        self.assertEqual(len(remote.tag_objects), 1)  # orphan left in place

    def test_revocation_between_tag_object_and_reference(self):
        self.approve()
        remote = FakeRemote()
        self.after(remote, "tag-object", lambda r: self.revoke())
        self.assert_stops_after_tag_object(remote, "revoked")

    def test_approval_expiry_between_tag_object_and_reference(self):
        self.approve()
        remote = FakeRemote()
        def expire(r):
            self.now = dt.datetime(2026, 12, 5, 10, 0, 1, tzinfo=dt.timezone.utc)
        self.after(remote, "tag-object", expire)
        self.assert_stops_after_tag_object(remote, "expired")

    def test_lifecycle_advancement_between_tag_object_and_reference(self):
        self.approve()
        remote = FakeRemote()
        def advance(r):
            self.lifecycle = dict(LIFECYCLE, lifecycle_sequence=8,
                                  lifecycle_sha256="sha256:" + "d" * 64)
        self.after(remote, "tag-object", advance)
        self.assert_stops_after_tag_object(remote, "lifecycle|recomputed")

    def test_protected_source_advancement_between_tag_object_and_reference(self):
        self.approve()
        remote = FakeRemote()
        def advance(r):
            self.recheck_error = R5.ReleaseBlocked("Protected main advanced")
        self.after(remote, "tag-object", advance)
        self.assert_stops_after_tag_object(remote, "Protected main advanced")

    def test_conflicting_reference_appearing_before_reference_creation(self):
        self.approve()
        def lightweight(r):
            r.tag_ref = {"ref": "refs/tags/v1.0.0",
                         "object": {"type": "commit", "sha": SHA}}
        def matching_elsewhere(r):
            sha = next(iter(r.tag_objects))
            r.tag_ref = {"ref": "refs/tags/v1.0.0", "object": {"type": "tag", "sha": sha}}
            r.tag = r.tag_objects[sha]
        # Appearing while the reference write is being authorized (2nd check).
        for label, make, pattern in (("lightweight", lightweight, "conflict before"),
                                     ("matching elsewhere", matching_elsewhere,
                                      "no longer applicable")):
            with self.subTest("during authorization: " + label):
                remote = FakeRemote()
                self.during(2, lambda m=make, r=remote: m(r))
                with self.assertRaisesRegex(R5.ReleaseBlocked, pattern):
                    self.publish(remote)
                self.assertEqual(remote.events, ["tag-object"])  # no reference write
                self.during_authorization = None
        # Appearing right after the tag object is written: also no reference write.
        with self.subTest("immediately after the tag object"):
            remote = FakeRemote()
            self.after(remote, "tag-object", lightweight)
            with self.assertRaisesRegex(R5.ReleaseBlocked, "conflict"):
                self.publish(remote)
            self.assertEqual(remote.events, ["tag-object"])

    def test_returned_tag_object_is_validated_before_the_reference_is_created(self):
        self.approve()
        for tamper in (lambda o: o["object"].update(sha="b" * 40),
                       lambda o: o.update(message="other\n"),
                       lambda o: o.update(tag="v9.9.9"),
                       lambda o: o["object"].update(type="tree")):
            with self.subTest():
                remote = FakeRemote()
                original = remote.create_tag_object
                def create(expected, original=original, tamper=tamper):
                    sha = original(expected)
                    tamper(remote.tag_objects[sha])
                    return sha
                remote.create_tag_object = create
                with self.assertRaisesRegex(R5.ReleaseBlocked, "differs from the approved"):
                    self.publish(remote)
                self.assertEqual(remote.events, ["tag-object"])
                self.assertIsNone(remote.tag_ref)

    def test_lost_response_after_tag_object_creation_resumes_once(self):
        self.approve()
        remote = FakeRemote()
        remote.fail_after[0] = R5.ReleaseBlocked("502 lost response")
        self.publish(remote)
        self.assert_published(remote)
        self.assertEqual(remote.events.count("tag-object"), 1)  # never repeated
        self.assertEqual(remote.events.count("tag-ref"), 1)

    def test_lost_response_with_unfindable_tag_object_stops_without_repeating(self):
        self.approve()
        remote = FakeRemote()
        remote.fail_after[0] = R5.ReleaseBlocked("502 lost response")
        remote.read_tag_object = lambda sha: None  # serialization differs: not found
        with self.assertRaisesRegex(R5.ReleaseBlocked, "no observable effect"):
            self.publish(remote)
        self.assertEqual(remote.events, ["tag-object"])

    def test_lost_response_after_reference_creation_resumes_once(self):
        self.approve()
        remote = FakeRemote()
        remote.fail_after[1] = R5.ReleaseBlocked("502 lost response")
        self.publish(remote)
        self.assert_published(remote)
        self.assertEqual(remote.events.count("tag-ref"), 1)

    def test_failed_reference_write_with_no_effect_is_not_repeated(self):
        self.approve()
        remote = FakeRemote()
        remote.fail_before[1] = R5.ReleaseBlocked("503")
        with self.assertRaisesRegex(R5.ReleaseBlocked, "no observable effect"):
            self.publish(remote)
        self.assertEqual(remote.events, ["tag-object", "tag-ref"])

    # -- R02: refresh the exact target immediately before every write -------
    def test_state_is_re_observed_after_authorization_before_each_write(self):
        self.approve()
        remote = FakeRemote()
        self.publish(remote)
        # snapshot taken: once initially, then after authorization for every
        # write and again after every write.
        self.assertGreaterEqual(remote.reads.count("snapshot"), 2 * len(remote.events))

    def test_draft_metadata_or_assets_changing_during_authorization(self):
        self.approve()
        cases = {
            "metadata": (2, lambda r: r.releases[0].update(name="Substituted"),
                         "conflict before"),
            "extra asset": (3, lambda r: r.releases[0]["assets"].append(
                {"id": 7, "name": "evil.bin", "state": "uploaded",
                 "digest": "sha256:" + "0" * 64}), "conflict before"),
            "asset removed": (3, lambda r: r.releases[0]["assets"].pop(),
                              "no longer applicable"),
            "asset replaced": (3, lambda r: r.releases[0]["assets"][0].update(id=4242),
                               "no longer applicable"),
            "notes changed": (2, lambda r: r.releases[0].update(body="changed"),
                              "conflict before"),
        }
        for label, (stage, mutate, pattern) in cases.items():
            with self.subTest(label):
                remote = self.seed(stage)
                self.during(1, lambda m=mutate, r=remote: m(r))
                with self.assertRaisesRegex(R5.ReleaseBlocked, pattern):
                    self.publish(remote)
                self.assertEqual(remote.events, [])
                self.during_authorization = None

    def test_publish_is_not_based_on_stale_release_metadata(self):
        self.approve()
        remote = self.seed(3)
        self.during(1, lambda: remote.releases[0]["assets"][2].update(id=999))
        with self.assertRaisesRegex(R5.ReleaseBlocked, "no longer applicable"):
            self.publish(remote)
        self.assertNotIn("publish", remote.events)

    def test_release_identity_changing_before_an_upload(self):
        self.approve()
        remote = self.seed(2)
        self.during(1, lambda: remote.releases[0].update(id=10))  # draft re-created
        with self.assertRaisesRegex(R5.ReleaseBlocked, "no longer applicable"):
            self.publish(remote)
        self.assertEqual(remote.events, [])
        self.during_authorization = None
        self.during(1, lambda: remote.releases.append(dict(remote.releases[0], id=11)))
        with self.assertRaisesRegex(R5.ReleaseBlocked, "conflict before"):
            self.publish(remote)
        self.assertEqual(remote.events, [])

    # -- R03: revocation durability -------------------------------------------
    def test_revocation_is_sticky_within_an_attempt(self):
        self.approve()
        ctx = self.ctx()
        remote = FakeRemote()
        self.after(remote, "tag-object", lambda r: self.revoke())
        with self.assertRaisesRegex(R5.ReleaseBlocked, "revoked"):
            self.publish(remote, ctx=ctx)
        # The owner deletes the revocation: the approval must NOT come back.
        self.comments[:] = [c for c in self.comments
                            if not c["body"].startswith("REVOKE")]
        self.assertEqual(len(self.comments), 1)
        for _ in range(2):
            with self.assertRaisesRegex(R5.ReleaseBlocked, "already failed"):
                R5.authorize_mutation(ctx, "create annotated tag reference")
        remote.after_write = None
        with self.assertRaisesRegex(R5.ReleaseBlocked, "already failed"):
            self.publish(remote, ctx=ctx)
        self.assertEqual(remote.events, ["tag-object"])

    def test_observed_directive_cannot_disappear_or_change(self):
        self.comment("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % RUN, ident=3,
                     created="2026-12-04T10:04:00Z")  # older, inert revoke
        self.approve(ident=4)
        remote = self.seed(2)
        self.after(remote, remote.events[-1] if remote.events else "asset:" +
                   sorted(self.expected["assets"])[0],
                   lambda r: self.comments.__setitem__(
                       slice(None), [c for c in self.comments if c["id"] != 3]))
        with self.assertRaisesRegex(R5.ReleaseBlocked, "previously observed"):
            self.publish(remote)
        self.assertEqual(len(remote.events), 1)

    def test_new_attempt_needs_new_explicit_approval_after_revocation(self):
        self.approve(RUN, 1)
        self.revoke()
        self.assert_rejected_without_writes("revoked")
        self.comments[:] = [c for c in self.comments if not c["body"].startswith("REVOKE")]
        remote = FakeRemote()
        with self.assertRaisesRegex(R5.ReleaseBlocked, "No run-bound"):
            self.publish(remote, RUN, 2)  # deletion is not reauthorization of a new attempt
        self.assertEqual(remote.events, [])
        self.approve(RUN, 2)
        self.publish(remote, RUN, 2)
        self.assert_published(remote)

    def test_residual_unobserved_revocation_deleted_before_any_read(self):
        # Documented limit of comment-based evidence: a revocation that is
        # created and deleted before this attempt reads the list leaves no
        # trace, exactly as if it never existed.
        self.approve()
        self.revoke()
        self.comments[:] = [c for c in self.comments if not c["body"].startswith("REVOKE")]
        self.publish(FakeRemote())

    # -- R05: protection changes between writes ------------------------------
    def test_protection_changes_between_writes_stop_the_next_write(self):
        self.approve()
        for failing_call in (2, 3, 6):
            with self.subTest(call=failing_call):
                calls = []
                def verify():
                    calls.append(1)
                    if len(calls) == failing_call:
                        raise R5.ReleaseBlocked("No active release tag ruleset restricts update")
                remote = FakeRemote()
                with self.assertRaisesRegex(R5.ReleaseBlocked, "ruleset"):
                    self.publish(remote, verify_env=verify)
                self.assertEqual(len(remote.events), failing_call - 2)

    def test_protection_api_becoming_unavailable_mid_publication_stops(self):
        self.approve()
        calls = []
        def verify():
            calls.append(1)
            if len(calls) == 4:
                raise R5.ReleaseBlocked("GitHub verification API unavailable (HTTP 403)")
        remote = FakeRemote()
        with self.assertRaisesRegex(R5.ReleaseBlocked, "HTTP 403"):
            self.publish(remote, verify_env=verify)
        self.assertEqual(remote.events, ["tag-object", "tag-ref"])

    # -- R06: exact release-note contract ------------------------------------
    def notes_root(self, data: bytes):
        folder = Path(self.tmp.name) / "notes"
        folder.mkdir(exist_ok=True)
        (folder / "release-notes.md").write_bytes(data)
        return folder

    def test_release_body_is_exact_utf8_text_without_trailing_newlines(self):
        self.assertEqual(R5.release_body(self.notes_root("# Notes\n\nÅ ünï\n\n".encode())),
                         "# Notes\n\nÅ ünï")
        self.assertEqual(R5.release_body(self.notes_root(b"keep  \n inner  space")),
                         "keep  \n inner  space")
        for bad in (b"line\r\nline", b"a\x00b", b"\xff\xfe bad", b"   \n\n", b""):
            with self.subTest(bad=bad), self.assertRaises(R5.ReleaseBlocked):
                R5.release_body(self.notes_root(bad))

    def test_one_representation_is_used_for_identity_draft_and_classification(self):
        body = R5.release_body(self.root)
        self.assertEqual(self.expected["notes"], body)
        self.assertEqual(self.content["release_notes_sha256"],
                         R5.sha256_bytes(body.encode("utf-8")))
        remote = FakeRemote()
        self.approve()
        self.publish(remote)
        self.assertEqual(remote.releases[0]["body"], body)  # draft creation payload
        self.assert_published(remote)
        # Recovery and final verification apply the very same exact comparison.
        for variant in (body + "\n", body + " ", body.replace("\n", "\r\n"),
                        " " + body, body[:-1]):
            with self.subTest(variant=variant[-12:]):
                other = self.seed(4)
                other.releases[0]["body"] = variant
                state = R5.classify_remote_state(other.snapshot(), self.expected)
                self.assertEqual(state["state"], R5.CONFLICT)

    def test_changed_note_text_changes_the_content_identity(self):
        edited = self.notes_root((R5.release_body(self.root) + " edited").encode())
        content, digest = R5.content_identity(self.summary, self.root, SHA, R4)
        shutil.copyfile(edited / "release-notes.md", self.root / "release-notes.md")
        _, changed = R5.content_identity(self.summary, self.root, SHA, R4)
        self.assertNotEqual(digest, changed)

    # -- partial rerun / previous attempt (outstanding review areas) -----------
    def test_partial_rerun_cannot_reuse_the_previous_attempts_preflight(self):
        previous = {"name": R5.PREFLIGHT_JOB_NAME, "status": "completed",
                    "conclusion": "success", "run_attempt": 1,
                    "completed_at": PREFLIGHT_DONE}
        # "Re-run failed jobs": the attempt-2 listing shows the old preflight.
        with patch.object(R5, "api", return_value={"total_count": 1, "jobs": [previous]}), \
                self.assertRaisesRegex(R5.ReleaseBlocked, "this attempt"):
            R5.preflight_completion(RUN, 2)
        # "Re-run all jobs": the attempt-2 preflight is its own job.
        with patch.object(R5, "api", return_value={"total_count": 1, "jobs": [
                dict(previous, run_attempt=2)]}):
            self.assertEqual(R5.preflight_completion(RUN, 2), PREFLIGHT_DONE)

    def test_evidence_artifact_is_selected_per_attempt_in_both_jobs(self):
        text = (ROOT / ".github/workflows/release-publish.yml").read_text()
        self.assertIn("name: r5-validated-evidence-${{ github.run_attempt }}", text)
        self.assertIn('--name "r5-validated-evidence-${GITHUB_RUN_ATTEMPT}"', text)
        self.assertNotRegex(text, r"r5-validated-evidence(?![-])")

    def test_exact_already_published_content_causes_no_write_and_no_authorization(self):
        remote = self.seed(4)
        self.assertEqual(self.publish(remote), [])
        self.assertEqual((remote.events, remote.grants, self.rechecks), ([], 0, []))
        # A late approval, revocation or lifecycle change cannot affect it.
        self.lifecycle = dict(LIFECYCLE, lifecycle_sequence=99)
        self.revoke()
        self.assertEqual(self.publish(remote), [])
        self.assertEqual(remote.events, [])


class GitHubRemoteClientTests(PublicationHarness):
    def test_writes_use_expected_endpoints_and_payloads(self):
        calls = []
        def record(method, url, **kw):
            calls.append((method, url, kw))
            return {"sha": "7" * 40, "id": 9}
        remote = R5.GitHubRemote()
        with patch.object(R5, "api_write", side_effect=record):
            sha = remote.create_tag_object(self.expected)
            remote.create_tag_ref(sha)
            remote.create_draft(self.expected)
            remote.upload_asset(9, "release-lock.json", self.assets / "release-lock.json")
            remote.publish(9)
        # Five actual GitHub writes, each its own request.
        self.assertEqual(len(calls), 5)
        (m1, u1, k1), (m2, u2, k2), (m3, u3, k3), (m4, u4, k4), (m5, u5, k5) = calls
        self.assertEqual((m1, u1), ("POST", R5.API_ROOT + "repos/" + R5.REPOSITORY + "/git/tags"))
        self.assertEqual(sha, "7" * 40)
        self.assertEqual(k1["body"]["object"], SHA)
        self.assertEqual(k1["body"]["type"], "commit")
        self.assertEqual(k1["body"]["message"], self.expected["tag_message"] + "\n")
        self.assertEqual(k1["body"]["tagger"]["date"], "2025-12-04T10:00:00Z")
        self.assertEqual(u2, R5.API_ROOT + "repos/" + R5.REPOSITORY + "/git/refs")
        self.assertEqual(k2["body"], {"ref": "refs/tags/v1.0.0", "sha": "7" * 40})
        self.assertEqual(m3, "POST")
        self.assertTrue(k3["body"]["draft"] and not k3["body"]["prerelease"])
        self.assertEqual(k3["body"]["target_commitish"], SHA)
        self.assertEqual(k3["body"]["body"], self.expected["notes"])
        self.assertTrue(u4.startswith(R5.UPLOAD_ROOT + "repos/" + R5.REPOSITORY +
                                      "/releases/9/assets?name=release-lock.json"))
        self.assertEqual(k4["raw"], (self.assets / "release-lock.json").read_bytes())
        self.assertEqual((m5, k5["body"]), ("PATCH", {"draft": False, "prerelease": False}))

    def test_tag_object_probe_id_matches_git_object_hashing(self):
        # Independent construction of the git object id for the exact object.
        import subprocess
        raw = ("object " + SHA + "\ntype commit\ntag v1.0.0\ntagger " + R5.TAGGER_NAME +
               " <" + R5.TAGGER_EMAIL + "> 1764842400 +0000\n\n" +
               self.expected["tag_message"] + "\n")
        git_id = subprocess.run(["git", "hash-object", "-t", "tag", "--stdin"],
                                input=raw, capture_output=True, text=True,
                                check=True, cwd=ROOT).stdout.strip()
        self.assertEqual(R5.annotated_tag_sha(self.expected), git_id)

    def test_snapshot_assembles_drafts_assets_and_annotated_tag(self):
        def fake_api(path, **kw):
            if path.endswith("git/ref/tags/v1.0.0"):
                return {"ref": "refs/tags/v1.0.0",
                        "object": {"type": "tag", "sha": "7" * 40}}
            if path.endswith("git/tags/" + "7" * 40):
                return {"tag": "v1.0.0", "sha": "7" * 40,
                        "object": {"type": "commit", "sha": SHA}, "message": "m"}
            raise AssertionError(path)
        def fake_pages(path):
            if path.endswith("/releases"):
                return [{"id": 9, "tag_name": "v1.0.0", "draft": True},
                        {"id": 8, "tag_name": "v0.9.0"}]
            if path.endswith("/releases/9/assets"):
                return [{"name": "a"}]
            raise AssertionError(path)
        with patch.object(R5, "api", side_effect=fake_api), \
                patch.object(R5, "pages", side_effect=fake_pages):
            snapshot = R5.GitHubRemote().snapshot()
        self.assertEqual([r["id"] for r in snapshot["releases"]], [9])
        self.assertEqual(snapshot["releases"][0]["assets"], [{"name": "a"}])
        self.assertEqual(snapshot["tag"]["object"]["sha"], SHA)

    def test_snapshot_fails_closed_on_malformed_listing(self):
        with patch.object(R5, "api", return_value=None), \
                patch.object(R5, "pages", return_value=["not-a-dict"]), \
                self.assertRaises(R5.ReleaseBlocked):
            R5.GitHubRemote().snapshot()

    def test_write_failures_are_reported_not_swallowed(self):
        import urllib.error
        err = urllib.error.HTTPError("u", 502, "bad", {}, None)
        with patch.dict(os.environ, {"GH_TOKEN": "x"}), \
                patch.object(R5.urllib.request, "urlopen", side_effect=err), \
                self.assertRaisesRegex(R5.ReleaseBlocked, "HTTP 502"):
            R5.api_write("POST", "https://api.github.com/x", body={})
        with patch.dict(os.environ, {"GH_TOKEN": "x"}), \
                patch.object(R5.urllib.request, "urlopen", side_effect=TimeoutError()), \
                self.assertRaisesRegex(R5.ReleaseBlocked, "unknown"):
            R5.api_write("POST", "https://api.github.com/x", body={})


class EnvironmentVerificationTests(unittest.TestCase):
    ENV = {"name": "release-publication",
           "can_admins_bypass": False,
           "protection_rules": [{"type": "required_reviewers",
                                 "prevent_self_review": False,
                                 "reviewers": [{"type": "User", "reviewer": {
                                     "id": 178444240, "login": "ItsFoxxin"}}]}],
           "deployment_branch_policy": {"protected_branches": False,
                                        "custom_branch_policies": True}}
    POLICIES = {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]}
    PROTECTION_TOKEN = "synthetic-protection-check-credential"
    RULESET = {"target": "tag", "enforcement": "active", "bypass_actors": [],
               "current_user_can_bypass": "never",
               "conditions": {"ref_name": {"include": ["refs/tags/v*", "refs/tags/foxden-init-nonce/*"], "exclude": []}},
               "rules": [{"type": "deletion"}, {"type": "update"},
                         {"type": "non_fast_forward"}]}

    def setUp(self):
        # Synthetic credentials only; the job and Variables-read tokens differ.
        patcher = patch.dict(os.environ, {
            "RELEASE_PROTECTION_CHECK_TOKEN": self.PROTECTION_TOKEN,
            "GH_TOKEN": "synthetic-job-token",
            "GITHUB_TOKEN": "synthetic-job-token",
            "SECURITY_DISPOSITION_STATE_READ_TOKEN": "synthetic-variables-token"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_complete_protection_set_passes(self):
        self.assertIsNone(R5.validate_publication_environment(self.ENV, self.POLICIES))
        R5.validate_tag_ruleset([{"target": "branch"}, self.RULESET])
        R5.validate_immutable_releases({"enabled": True})

    def test_environment_gaps_fail_closed(self):
        import copy
        def env(**changes):
            e = copy.deepcopy(self.ENV)
            e.update(changes)
            return e
        cases = [
            (None, self.POLICIES),
            (env(protection_rules=[]), self.POLICIES),
            (env(protection_rules=[{"type": "required_reviewers", "reviewers": []}]),
             self.POLICIES),
            (env(deployment_branch_policy={"protected_branches": True,
                                           "custom_branch_policies": False}),
             self.POLICIES),
            (env(deployment_branch_policy=None), self.POLICIES),
            (self.ENV, {"total_count": 2, "branch_policies": [
                {"name": "main"}, {"name": "dev"}]}),
            (self.ENV, {"total_count": 1, "branch_policies": [{"name": "dev"}]}),
            (self.ENV, {"total_count": 1, "branch_policies": [
                {"name": "main", "type": "tag"}]}),
            (self.ENV, None),
            (env(name="other"), self.POLICIES),
        ]
        for environment, policies in cases:
            with self.subTest(environment=environment, policies=policies), \
                    self.assertRaises(R5.ReleaseBlocked):
                R5.validate_publication_environment(environment, policies)

    def test_tag_ruleset_gaps_fail_closed(self):
        import copy
        def variant(**changes):
            r = copy.deepcopy(self.RULESET)
            r.update(changes)
            return r
        bad = [
            [], None, [variant(enforcement="disabled")], [variant(target="branch")],
            [variant(bypass_actors=[{"actor_id": 5}])],
            [variant(rules=[{"type": "deletion"}])],
            [variant(rules=[{"type": "update"}])],
            [variant(conditions={"ref_name": {"include": ["refs/tags/release-*"],
                                              "exclude": []}})],
            [variant(conditions={"ref_name": {"include": ["refs/tags/v*"],
                                              "exclude": ["refs/tags/v1.0.0"]}})],
            [variant(conditions={})],
        ]
        for rulesets in bad:
            with self.subTest(rulesets=rulesets), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_tag_ruleset(rulesets)

    def test_immutable_releases_must_be_enabled(self):
        for doc in (None, {}, {"enabled": False}, {"enabled": "true"}, []):
            with self.subTest(doc=doc), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_immutable_releases(doc)

    def live_responses(self):
        return {
            "environments/release-publication": self.ENV,
            "environments/release-publication/deployment-branch-policies": self.POLICIES,
            "rulesets": [{"id": 4, "source_type": "Repository"}],
            "rulesets/4": self.RULESET,
            "immutable-releases": {"enabled": True},
        }

    def fake_api(self, responses, calls=None):
        def fake(path, **kw):
            if calls is not None:
                calls.append(path)
            key = path.split("repos/" + R5.REPOSITORY + "/", 1)[-1].split("?", 1)[0]
            if key not in responses:
                raise AssertionError("unexpected protection request: " + path)
            value = responses[key]
            if isinstance(value, Exception):
                raise value
            return value
        return fake

    def test_verify_environment_reads_live_state_every_time_without_caching(self):
        calls = []
        with patch.object(R5, "api", side_effect=self.fake_api(self.live_responses(), calls)):
            self.assertIsNone(R5.verify_environment())
            first = len(calls)
            R5.verify_environment()
        self.assertEqual(len(calls), 2 * first)  # nothing reused between calls
        self.assertTrue(any("includes_parents=true" in c for c in calls))

    def test_every_protection_endpoint_failure_is_fail_closed(self):
        for endpoint in self.live_responses():
            for failure in (R5.ReleaseBlocked("GitHub verification API unavailable (HTTP 403)"),
                            None):
                with self.subTest(endpoint=endpoint, failure=failure):
                    responses = self.live_responses()
                    responses[endpoint] = failure if failure else {"unexpected": "shape"}
                    if endpoint == "rulesets" and not failure:
                        responses[endpoint] = {"not": "a list"}
                    with patch.object(R5, "api", side_effect=self.fake_api(responses)), \
                            self.assertRaises(R5.ReleaseBlocked):
                        R5.verify_environment()

    def test_ruleset_bypass_actors_unreadable_without_write_access_fails_closed(self):
        responses = self.live_responses()
        detail = dict(self.RULESET)
        del detail["bypass_actors"]   # GitHub omits it for tokens without write access
        responses["rulesets/4"] = detail
        with patch.object(R5, "api", side_effect=self.fake_api(responses)), \
                self.assertRaisesRegex(R5.ReleaseBlocked, "write access"):
            R5.verify_environment()

    # -- Issue #124: dedicated environment-only protection-check credential ----
    def test_missing_or_unsuitable_protection_credential_blocks_before_any_request(self):
        base = {"GH_TOKEN": "synthetic-job-token", "GITHUB_TOKEN": "synthetic-job-token",
                "SECURITY_DISPOSITION_STATE_READ_TOKEN": "synthetic-variables-token"}
        cases = {
            "absent": None, "empty": "", "blank": "   ", "inner space": "abc def",
            "padded": " tok ", "newline": "tok\n",
            "same as job token": "synthetic-job-token",
            "same as variables token": "synthetic-variables-token",
        }
        for label, value in cases.items():
            env = dict(base)
            if value is not None:
                env["RELEASE_PROTECTION_CHECK_TOKEN"] = value
            with self.subTest(label=label), \
                    patch.dict(os.environ, env), \
                    patch.object(R5, "api", side_effect=AssertionError("request made")) as api, \
                    patch.object(R5, "pages", side_effect=AssertionError("request made")):
                if value is None:
                    os.environ.pop("RELEASE_PROTECTION_CHECK_TOKEN", None)
                with self.assertRaises(R5.ReleaseBlocked) as caught:
                    R5.verify_environment()
                api.assert_not_called()
                for secret in ("synthetic-job-token", "synthetic-variables-token",
                               "abc def"):
                    self.assertNotIn(secret, str(caught.exception))

    def test_dedicated_credential_is_used_only_for_every_protection_call(self):
        seen = []
        responses = self.live_responses()
        responses["rulesets"] = [{"id": 4, "source_type": "Repository"},
                                 {"id": 8, "source_type": "Organization",
                                  "source": "ExampleOrg"}]
        responses["orgs/ExampleOrg/rulesets/8"] = self.RULESET
        fake = self.fake_api(responses)
        def spy(path, **kw):
            seen.append((path, kw.get("token")))
            return fake(path.replace("orgs/ExampleOrg",
                                     "repos/" + R5.REPOSITORY + "/orgs/ExampleOrg"), **kw)
        with patch.object(R5, "api", side_effect=spy):
            R5.verify_environment()
        self.assertEqual(len(seen), 6)  # env, policies, list, two details, immutable
        for path, token in seen:
            self.assertEqual(token, self.PROTECTION_TOKEN, path)

    def test_real_request_carries_dedicated_credential_and_never_the_job_token(self):
        headers = []
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def __init__(self, body): self.body = body
            def read(self, *a): return self.body
        responses = self.live_responses()
        def urlopen(request, timeout=None):
            headers.append(request.get_header("Authorization"))
            key = request.full_url.split("repos/" + R5.REPOSITORY + "/", 1)[-1] \
                .split("?", 1)[0]
            return Response(json.dumps(responses[key]).encode())
        with patch.object(R5.urllib.request, "urlopen", side_effect=urlopen):
            R5.verify_environment()
        self.assertTrue(headers)
        self.assertEqual(set(headers), {"Bearer " + self.PROTECTION_TOKEN})

    def test_failures_never_echo_the_credential(self):
        import io, contextlib
        for failure in (R5.ReleaseBlocked("GitHub verification API unavailable (HTTP 403)"),
                        R5.ReleaseBlocked("GitHub verification API unavailable (HTTP 404)")):
            responses = self.live_responses()
            responses["environments/release-publication"] = failure
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                    patch.object(R5, "api", side_effect=self.fake_api(responses)), \
                    self.assertRaises(R5.ReleaseBlocked) as caught:
                R5.verify_environment()
            self.assertNotIn(self.PROTECTION_TOKEN, str(caught.exception) + out.getvalue())

    def test_child_processes_never_receive_the_protection_credential(self):
        seen = []
        class Done:
            returncode = 0
            stdout = b"x" * 10
        def capture(*args, **kwargs):
            seen.append(kwargs.get("env"))
            return Done()
        with patch.object(R5.subprocess, "run", side_effect=capture):
            R5.run_command(["true"], output=True)
            R5.source_key_policy(SHA)
        from scripts import lifecycle_final_gate as gate
        with patch.object(gate.subprocess, "run", side_effect=capture):
            gate.git_show(SHA, "x")
        self.assertEqual(len(seen), 3)
        for env in seen:
            self.assertIsInstance(env, dict)
            self.assertNotIn("RELEASE_PROTECTION_CHECK_TOKEN", env)
            self.assertEqual(env.get("GH_TOKEN"), "synthetic-job-token")  # others pass through
        self.assertEqual(R5.child_environment().get("GH_TOKEN"), "synthetic-job-token")
        self.assertNotIn("RELEASE_PROTECTION_CHECK_TOKEN", R5.child_environment())
        self.assertIn("RELEASE_PROTECTION_CHECK_TOKEN", os.environ)  # parent keeps it

    def test_every_child_process_launch_scrubs_the_credential(self):
        # Static guard: a new subprocess launch in the F-03/F-04 publisher code
        # that does not pass an explicit scrubbed env would inherit the secret.
        for name in ("scripts/release_publication.py", "scripts/lifecycle_final_gate.py"):
            source = (ROOT / name).read_text()
            launches = re.findall(r"subprocess\.(?:run|Popen|check_output|check_call|call)\(",
                                  source)
            scrubbed = source.count("env=child_environment()") + source.count("check=False, env=env)")
            self.assertEqual(len(launches), scrubbed, name)

    def test_omitted_bypass_actors_is_distinguished_from_an_empty_list(self):
        omitted = dict(self.RULESET)
        del omitted["bypass_actors"]
        with self.assertRaisesRegex(R5.ReleaseBlocked, "omitted by GitHub"):
            R5.validate_tag_ruleset([omitted])
        self.assertIsNone(R5.validate_tag_ruleset([self.RULESET]))  # genuinely empty
        # A hidden ruleset is never rescued by another ruleset that does not cover v*.
        other = dict(self.RULESET, conditions={"ref_name": {
            "include": ["refs/tags/other"], "exclude": []}})
        with self.assertRaisesRegex(R5.ReleaseBlocked, "omitted by GitHub"):
            R5.validate_tag_ruleset([other, omitted])
        # null, false and a non-list are not an empty list either.
        for value in (None, False, "", 0, {}):
            with self.subTest(value=value), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_tag_ruleset([dict(self.RULESET, bypass_actors=value)])

    def test_current_user_can_bypass_must_be_explicit_never(self):
        missing = dict(self.RULESET)
        del missing["current_user_can_bypass"]
        for ruleset in (missing, dict(self.RULESET, current_user_can_bypass="always"),
                        dict(self.RULESET, current_user_can_bypass="pull_request"),
                        dict(self.RULESET, current_user_can_bypass=None)):
            with self.subTest(ruleset=ruleset), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_tag_ruleset([ruleset])

    def test_inherited_organization_rulesets_are_evaluated_and_paginated(self):
        responses = self.live_responses()
        responses["rulesets"] = [{"id": 4, "source_type": "Repository"},
                                 {"id": 8, "source_type": "Organization", "source": "ExampleOrg"}]
        responses["rulesets/4"] = dict(self.RULESET, rules=[{"type": "deletion"}])
        calls = []
        fake = self.fake_api(dict(responses, **{"orgs/ExampleOrg/rulesets/8": self.RULESET}), calls)
        def routed(path, **kw):
            path = path.replace("orgs/ExampleOrg", "repos/" + R5.REPOSITORY + "/orgs/ExampleOrg")
            return fake(path, **kw)
        with patch.object(R5, "api", side_effect=routed):
            R5.verify_environment()   # the inherited ruleset alone satisfies it
        # A full page that cannot be proven complete fails closed.
        with patch.object(R5, "api", return_value=[{"id": 1}] * 100), \
                self.assertRaises(R5.ReleaseBlocked):
            R5.verify_environment()
        bad = self.live_responses()
        bad["rulesets"] = [{"id": 8, "source_type": "Organization"}]
        with patch.object(R5, "api", side_effect=self.fake_api(bad)), \
                self.assertRaises(R5.ReleaseBlocked):
            R5.verify_environment()

    # -- R04: the approved single-owner policy (D-F03-03) is mandatory --------
    def env_variant(self, edit):
        import copy
        env = copy.deepcopy(self.ENV)
        edit(env)
        return env

    def test_owner_policy_matrix_each_condition_is_enforced(self):
        rule = lambda e: e["protection_rules"][0]
        reviewer = lambda e: rule(e)["reviewers"][0]
        def drop(key, where):
            return lambda e: where(e).pop(key)
        def setv(key, value, where):
            return lambda e: where(e).__setitem__(key, value)
        top = lambda e: e
        rejected = {
            "admin bypass enabled": setv("can_admins_bypass", True, top),
            "admin bypass missing": drop("can_admins_bypass", top),
            "admin bypass null": setv("can_admins_bypass", None, top),
            "admin bypass string false": setv("can_admins_bypass", "false", top),
            "admin bypass zero": setv("can_admins_bypass", 0, top),
            "self-review prevented": setv("prevent_self_review", True, rule),
            "self-review field missing": drop("prevent_self_review", rule),
            "self-review null": setv("prevent_self_review", None, rule),
            "self-review string false": setv("prevent_self_review", "false", rule),
            "self-review zero": setv("prevent_self_review", 0, rule),
            "owner not a reviewer": lambda e: reviewer(e)["reviewer"].__setitem__("login", "someone-else"),
            "owner only as a team": lambda e: reviewer(e).__setitem__("type", "Team"),
            "owner login missing": lambda e: reviewer(e)["reviewer"].pop("login"),
            "owner login not a string": lambda e: reviewer(e)["reviewer"].__setitem__("login", 7),
            "reviewers missing": drop("reviewers", rule),
            "reviewers empty": setv("reviewers", [], rule),
            "reviewers malformed": setv("reviewers", ["ItsFoxxin"], rule),
            "reviewer id not an integer": lambda e: reviewer(e)["reviewer"].__setitem__("id", "1"),
            "reviewer id boolean": lambda e: reviewer(e)["reviewer"].__setitem__("id", True),
            "no required reviewers rule": setv("protection_rules", [], top),
            "protection rules missing": drop("protection_rules", top),
            "ambiguous: two reviewer rules": lambda e: e["protection_rules"].append(
                {"type": "required_reviewers", "prevent_self_review": False,
                 "reviewers": [{"type": "User", "reviewer": {"id": 1, "login": "ItsFoxxin"}}]}),
            "custom branch policy off": lambda e: e["deployment_branch_policy"].__setitem__("custom_branch_policies", False),
            "protected branches policy": lambda e: e["deployment_branch_policy"].__setitem__("protected_branches", True),
            "branch policy missing": drop("deployment_branch_policy", top),
        }
        for label, edit in rejected.items():
            with self.subTest(label), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_publication_environment(self.env_variant(edit), self.POLICIES)

    def test_owner_policy_accepts_the_approved_shapes(self):
        # Positive cases: owner among several reviewers, any login case,
        # unrelated protection rule types alongside the reviewers rule.
        def edit(e):
            e["protection_rules"].insert(0, {"type": "wait_timer", "wait_timer": 5})
            e["protection_rules"][1]["reviewers"].append(
                {"type": "User", "reviewer": {"id": 9, "login": "teammate"}})
            e["protection_rules"][1]["reviewers"][0]["reviewer"]["login"] = "itsfoxxin"
        env = self.env_variant(edit)
        self.assertIsNone(R5.validate_publication_environment(env, self.POLICIES))

    def test_owner_policy_is_not_downgraded_to_warnings_and_never_returns_them(self):
        for call in (lambda: R5.validate_publication_environment(
                self.env_variant(lambda e: e.__setitem__("can_admins_bypass", True)),
                self.POLICIES),):
            with self.assertRaisesRegex(R5.ReleaseBlocked, "administrator bypass"):
                call()
        self.assertFalse(hasattr(R5, "report_warnings"))

    def test_main_only_deployment_remains_mandatory(self):
        for policies in ({"total_count": 2, "branch_policies": [{"name": "main"}, {"name": "dev"}]},
                         {"total_count": 0, "branch_policies": []},
                         {"total_count": 1, "branch_policies": [{"name": "release"}]},
                         {"branch_policies": [{"name": "main"}]}, None, []):
            with self.subTest(policies=policies), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_publication_environment(self.ENV, policies)

    def test_branch_policy_type_must_be_explicitly_branch(self):
        def policies(entry):
            return {"total_count": 1, "branch_policies": [entry]}
        # Explicit type "branch" passes.
        self.assertIsNone(R5.validate_publication_environment(
            self.ENV, policies({"name": "main", "type": "branch"})))
        missing = {"name": "main"}
        null = {"name": "main", "type": None}
        for label, entry in {
                "type missing": missing, "type null": null,
                "type tag": {"name": "main", "type": "tag"},
                "type empty": {"name": "main", "type": ""},
                "type wrong case": {"name": "main", "type": "Branch"},
                "type not a string": {"name": "main", "type": 1},
                "type list": {"name": "main", "type": ["branch"]},
                "name not main": {"name": "dev", "type": "branch"},
                "name wildcard": {"name": "*", "type": "branch"}}.items():
            with self.subTest(label), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_publication_environment(self.ENV, policies(entry))

    def test_owner_policy_is_enforced_at_every_verification_boundary(self):
        """verify_environment is the one boundary: up front, before each write,
        and for the standalone ``environment`` workflow step."""
        bad = self.live_responses()
        bad["environments/release-publication"] = self.env_variant(
            lambda e: e.__setitem__("can_admins_bypass", True))
        with patch.object(R5, "api", side_effect=self.fake_api(bad)), \
                self.assertRaisesRegex(R5.ReleaseBlocked, "administrator bypass"):
            R5.verify_environment()
        with patch.object(R5, "api", side_effect=self.fake_api(bad)), \
                patch.object(sys, "argv", ["rp", "environment", "--source-sha", SHA,
                                           "--r4-run-id", str(R4)]):
            self.assertNotEqual(R5.main(), 0)
        source = (ROOT / "scripts/release_publication.py").read_text()
        # no code path calls the environment validators except through verify_environment
        self.assertEqual(source.count("validate_publication_environment("), 2)  # def + one call
        self.assertIn("verify_env=verify_environment", source)

    def test_bypass_actors_must_be_present_and_empty_never_defaulted(self):
        for bypass in (None, [{"actor_id": 1}], "", 0):
            ruleset = dict(self.RULESET)
            if bypass is None:
                del ruleset["bypass_actors"]
            else:
                ruleset["bypass_actors"] = bypass
            with self.subTest(bypass=bypass), self.assertRaises(R5.ReleaseBlocked):
                R5.validate_tag_ruleset([ruleset])
        R5.validate_tag_ruleset([self.RULESET])

    def test_rate_budget_is_checked_and_fails_closed(self):
        with patch.object(R5, "api", return_value={"resources": {"core": {"remaining": 5000}}}):
            R5.check_rate_budget()
        for reply in ({"resources": {"core": {"remaining": R5.RATE_FLOOR - 1}}},
                      {"resources": {}}, {}, None, {"resources": {"core": {"remaining": "x"}}}):
            with self.subTest(reply=reply), patch.object(R5, "api", return_value=reply), \
                    self.assertRaises(R5.ReleaseBlocked):
                R5.check_rate_budget()
        def down(*a, **k):
            raise R5.ReleaseBlocked("GitHub verification API unavailable")
        with patch.object(R5, "api", side_effect=down), self.assertRaises(R5.ReleaseBlocked):
            R5.check_rate_budget()


class ProductionWiringTests(PublicationHarness):
    def args(self):
        import types
        return types.SimpleNamespace(
            source_sha=SHA, r4_run_id=R4, evidence_dir=self.root,
            assets_dir=self.assets, approval_issue=ISSUE)

    def test_preflight_completion_requires_this_attempt_success(self):
        job = {"name": R5.PREFLIGHT_JOB_NAME, "status": "completed",
               "conclusion": "success", "run_attempt": 2,
               "completed_at": PREFLIGHT_DONE}
        def reply(jobs):
            return {"total_count": len(jobs), "jobs": jobs}
        with patch.object(R5, "api", return_value=reply([job])) as call:
            self.assertEqual(R5.preflight_completion(RUN, 2), PREFLIGHT_DONE)
            self.assertIn("/actions/runs/%d/attempts/2/jobs" % RUN, call.call_args.args[0])
        for jobs in ([], [dict(job, conclusion="failure")],
                     [dict(job, run_attempt=1)], [job, job],
                     [dict(job, completed_at=None)],
                     [dict(job, name="another job")]):
            with self.subTest(jobs=jobs), patch.object(R5, "api", return_value=reply(jobs)), \
                    self.assertRaises(R5.ReleaseBlocked):
                R5.preflight_completion(RUN, 2)
        with patch.object(R5, "api", return_value={"total_count": 3, "jobs": [job]}), \
                self.assertRaises(R5.ReleaseBlocked):
            R5.preflight_completion(RUN, 2)

    def test_approval_target_must_be_an_open_issue(self):
        for issue in ({"state": "closed", "pull_request": None},
                      {"state": "open", "pull_request": {}}, None):
            with self.subTest(issue=issue), \
                    patch.object(R5, "api", return_value=issue), \
                    self.assertRaises(R5.ReleaseBlocked):
                R5.approval_comments(ISSUE)
        with patch.object(R5, "api", return_value={"state": "open", "pull_request": None}), \
                patch.object(R5, "pages", return_value=[1]) as pages:
            self.assertEqual(R5.approval_comments(ISSUE), [1])
            self.assertIn("/issues/%d/comments" % ISSUE, pages.call_args.args[0])

    def test_run_identity_is_taken_from_the_workflow_environment_only(self):
        with patch.dict(os.environ, {"GITHUB_RUN_ID": "77", "GITHUB_RUN_ATTEMPT": "3"}):
            self.assertEqual(R5.run_identity(), (77, 3))
        for env in ({}, {"GITHUB_RUN_ID": "77"},
                    {"GITHUB_RUN_ID": "0", "GITHUB_RUN_ATTEMPT": "1"},
                    {"GITHUB_RUN_ID": "7x", "GITHUB_RUN_ATTEMPT": "1"}):
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True), \
                    self.assertRaises(R5.ReleaseBlocked):
                R5.run_identity()

    def test_recheck_reuses_the_merged_f04_gate_and_rejects_its_failure(self):
        from scripts import lifecycle_final_gate as gate
        material = {
            "state": {"SECURITY_DISPOSITION_TRUST_B64": b"t",
                      "SECURITY_DISPOSITION_LIFECYCLE_B64": b"l",
                      "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64": b"s"},
            "key_policy": b"{}", "owner_state": {"synthetic": True}}
        fresh = {"lifecycle_sequence": 7, "lifecycle_sha256": LIFECYCLE["lifecycle_sha256"]}
        env = {"SECURITY_DISPOSITION_STATE_READ_TOKEN": "tok", "GITHUB_SHA": SHA}
        with patch.dict(os.environ, env), \
                patch.object(R5, "live_check", return_value={}) as live, \
                patch.object(gate, "final_gate", return_value=fresh) as final:
            recheck = R5.make_recheck(self.args(), material, LIFECYCLE)
            result = recheck()
            self.assertEqual(result["lifecycle"], LIFECYCLE)
            self.assertEqual(result["content"], self.content)
            live.assert_called_once_with(SHA, R4)
            kwargs = final.call_args.kwargs
            self.assertEqual(kwargs["owner_state"], {"synthetic": True})
            self.assertEqual(kwargs["bound_results"], [])
            self.assertEqual(kwargs["source_sha"], SHA)
            self.assertIsNotNone(kwargs["delivery_api"])
            final.side_effect = gate.FinalGateError("Protected main advanced")
            with self.assertRaisesRegex(R5.ReleaseBlocked, "no longer acceptable"):
                recheck()
            final.side_effect = None
            # A reopened blocker, changed R4 run or acceptance reversal stops it.
            live.side_effect = R5.ReleaseBlocked("Unresolved release-blocker issues: #5")
            with self.assertRaisesRegex(R5.ReleaseBlocked, "blocker"):
                recheck()
            live.side_effect = None
            # Modified evidence also stops it.
            with patch.object(R5, "validate_bundle", side_effect=R5.ReleaseBlocked("evidence")), \
                    self.assertRaises(R5.ReleaseBlocked):
                recheck()
        with patch.dict(os.environ, {"GITHUB_SHA": SHA}, clear=True), \
                self.assertRaisesRegex(R5.ReleaseBlocked, "credential"):
            R5.make_recheck(self.args(), material, LIFECYCLE)

    def test_intent_summary_prints_the_exact_owner_directive(self):
        snapshot = FakeRemote()
        with patch.dict(os.environ, {"GITHUB_RUN_ID": str(RUN), "GITHUB_RUN_ATTEMPT": "1"}), \
                patch.object(R5.GitHubRemote, "snapshot", return_value=snapshot.snapshot()):
            text = R5.intent_summary(self.args(), self.summary, LIFECYCLE)
        self.assertIn(self.directive(expires="<UTC YYYY-MM-DDTHH:MM:SSZ>"), text)
        self.assertIn(self.content_digest, text)
        self.assertIn("REVOKE_FOXDEN_RELEASE_V2 run=%d.1" % RUN, text)
        broken = self.seed(1)
        broken.tag["object"]["sha"] = "b" * 40
        with patch.dict(os.environ, {"GITHUB_RUN_ID": str(RUN), "GITHUB_RUN_ATTEMPT": "1"}), \
                patch.object(R5.GitHubRemote, "snapshot", return_value=broken.snapshot()), \
                self.assertRaisesRegex(R5.ReleaseBlocked, "conflict"):
            R5.intent_summary(self.args(), self.summary, LIFECYCLE)

    # -- R07: the production chain covers every actual mutation ---------------
    CHAIN = ["rate", "protections", "final_gate", "live_check", "evidence", "comments"]

    def production_chain(self, remote, *, fail_at=None):
        """Run the real run_publication with the real make_recheck, the real
        AuthorizationContext and validators; only the network edge is mocked.
        Records, per actual write, which authorization components executed."""
        from scripts import lifecycle_final_gate as gate
        log = []
        material = {
            "state": {"SECURITY_DISPOSITION_TRUST_B64": b"t",
                      "SECURITY_DISPOSITION_LIFECYCLE_B64": b"l",
                      "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64": b"s"},
            "key_policy": b"{}", "owner_state": {}}
        fresh = {"lifecycle_sequence": LIFECYCLE["lifecycle_sequence"],
                 "lifecycle_sha256": LIFECYCLE["lifecycle_sha256"]}
        def final_gate(**kw):
            log.append("final_gate")
            if fail_at == "final_gate":
                raise gate.FinalGateError("main advanced")
            return fresh
        def live_check(source_sha, r4_id):
            log.append("live_check")
            if fail_at == "live_check":
                raise R5.ReleaseBlocked("blocker reopened")
            self.assertEqual((source_sha, r4_id), (SHA, R4))
            return {}
        real_bundle = R5.validate_bundle
        def validate_bundle(*a, **k):
            log.append("evidence")
            return real_bundle(*a, **k)
        def rate():
            log.append("rate")
        def protections():
            log.append("protections")
        def comments():
            log.append("comments")
            return json.loads(json.dumps(self.comments))
        grants = []
        original = R5.validate_authorization_v2
        def granting(*a, **k):
            result = original(*a, **k)
            grants.append(len(log))
            remote.grants += 1
            return result
        env = {"SECURITY_DISPOSITION_STATE_READ_TOKEN": "tok", "GITHUB_SHA": SHA}
        args = self.args()
        with patch.dict(os.environ, env), \
                patch.object(gate, "final_gate", side_effect=final_gate), \
                patch.object(R5, "live_check", side_effect=live_check), \
                patch.object(R5, "validate_bundle", side_effect=validate_bundle), \
                patch.object(R5, "validate_authorization_v2", side_effect=granting):
            ctx = R5.AuthorizationContext(
                owner=OWNER, run_id=RUN, attempt=1, approval_issue=ISSUE,
                preflight_completed_at=PREFLIGHT_DONE, fetch_comments=comments,
                recheck=R5.make_recheck(args, material, LIFECYCLE),
                now=lambda: self.now, rate_check=rate)
            try:
                R5.run_publication(expected=self.expected, remote=remote, ctx=ctx,
                                   verify_env=protections, assets_dir=self.assets)
            except R5.ReleaseBlocked as exc:
                return log, exc
        return log, None

    def test_every_actual_mutation_receives_the_complete_authorization_chain(self):
        self.approve()
        remote = FakeRemote()
        log, error = self.production_chain(remote)
        self.assertIsNone(error)
        writes = len(remote.events)
        self.assertEqual(writes, 4 + len(self.expected["assets"]))
        uploads = [e for e in remote.events if e.startswith("asset:")]
        self.assertEqual(len(uploads), len(self.expected["assets"]))
        # one up-front protection check, then one full chain per write
        authorization = [x for x in log]
        self.assertEqual(authorization.count("rate"), writes)
        self.assertEqual(authorization.count("final_gate"), writes)
        self.assertEqual(authorization.count("live_check"), writes)  # #18, blockers, R4, source checks
        self.assertEqual(authorization.count("evidence"), writes)
        self.assertEqual(authorization.count("comments"), writes)
        self.assertEqual(authorization.count("protections"), writes + 1)
        # identical, ordered chain for each write including each asset upload
        per_write = [x for x in authorization[1:]]
        chain = ["rate", "protections", "final_gate", "live_check", "evidence", "comments"]
        self.assertEqual(per_write, chain * writes)
        self.assertEqual(remote.grants, writes)
        self.assertEqual(remote.consumed, writes)

    def test_gate_failures_during_asset_uploads_stop_the_publication_there(self):
        for component in ("live_check", "final_gate"):
            with self.subTest(component=component):
                self.comments.clear()
                self.approve()
                remote = FakeRemote()
                state = {"n": 0}
                uploads_before = 3  # tag-object, tag-ref, draft
                original_chain = R5.make_recheck
                original_auth = R5.validate_authorization_v2
                def granting(*a, **k):
                    result = original_auth(*a, **k)
                    remote.grants += 1
                    return result
                def late_failure(args, material, authorized):
                    inner = original_chain(args, material, authorized)
                    def recheck():
                        state["n"] += 1
                        if state["n"] == uploads_before + 2:   # the 2nd asset upload
                            raise R5.ReleaseBlocked(component + " no longer acceptable")
                        return inner()
                    return recheck
                from scripts import lifecycle_final_gate as gate
                env = {"SECURITY_DISPOSITION_STATE_READ_TOKEN": "tok", "GITHUB_SHA": SHA}
                with patch.dict(os.environ, env), \
                        patch.object(gate, "final_gate", return_value={
                            "lifecycle_sequence": LIFECYCLE["lifecycle_sequence"],
                            "lifecycle_sha256": LIFECYCLE["lifecycle_sha256"]}), \
                        patch.object(R5, "live_check", return_value={}), \
                        patch.object(R5, "validate_authorization_v2", side_effect=granting), \
                        patch.object(R5, "make_recheck", late_failure):
                    material = {"state": {"SECURITY_DISPOSITION_TRUST_B64": b"t",
                                          "SECURITY_DISPOSITION_LIFECYCLE_B64": b"l",
                                          "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64": b"s"},
                                "key_policy": b"{}", "owner_state": {}}
                    ctx = R5.AuthorizationContext(
                        owner=OWNER, run_id=RUN, attempt=1, approval_issue=ISSUE,
                        preflight_completed_at=PREFLIGHT_DONE,
                        fetch_comments=lambda: json.loads(json.dumps(self.comments)),
                        recheck=R5.make_recheck(self.args(), material, LIFECYCLE),
                        now=lambda: self.now)
                    with self.assertRaisesRegex(R5.ReleaseBlocked, "no longer acceptable"):
                        R5.run_publication(expected=self.expected, remote=remote, ctx=ctx,
                                           verify_env=lambda: None, assets_dir=self.assets)
                names = sorted(self.expected["assets"])
                self.assertEqual(remote.events, ["tag-object", "tag-ref", "draft",
                                                 "asset:" + names[0]])

    def test_no_authorization_path_distinguishes_asset_uploads(self):
        import inspect
        source = inspect.getsource(R5.authorize_mutation) + inspect.getsource(R5.make_recheck)
        for needle in ("critical", 'startswith("upload asset', "startswith('upload asset"):
            self.assertNotIn(needle, source)
        self.assertEqual(list(inspect.signature(
            R5.AuthorizationContext.__init__).parameters).count("recheck"), 1)

    # -- API request-budget evidence (measured pieces, documented formula) ----
    def test_job_token_request_budget_per_write_is_measured(self):
        def counting(responses):
            calls = []
            def fake(path, **kw):
                calls.append(path)
                return responses(path)
            return calls, fake
        # protections: environment, policies, ruleset list, one ruleset, immutable
        env_tests = EnvironmentVerificationTests("test_complete_protection_set_passes")
        env_tests.setUp()
        self.addCleanup(env_tests.doCleanups)
        responses = env_tests.live_responses()
        calls, fake = counting(lambda path: responses[
            path.split("repos/" + R5.REPOSITORY + "/", 1)[-1].split("?", 1)[0]])
        with patch.object(R5, "api", side_effect=fake):
            R5.verify_environment()
        protections = len(calls)
        self.assertEqual(protections, 5)
        # approval: the issue plus one comments page
        calls, fake = counting(lambda p: {"state": "open", "pull_request": None})
        with patch.object(R5, "api", side_effect=fake), \
                patch.object(R5, "pages", side_effect=lambda p: (calls.append(p), [])[1]):
            R5.approval_comments(ISSUE)
        comments = len(calls)
        self.assertEqual(comments, 2)
        # remote observation with a release present: ref, tag, releases page, assets page
        remote = self.seed(2)
        seen = []
        def fake_remote_api(path, **kw):
            seen.append(path)
            if "/git/ref/tags/" in path:
                return remote.tag_ref
            if "/git/tags/" in path:
                return remote.tag
            raise AssertionError(path)
        def fake_pages(path):
            seen.append(path)
            return remote.releases if path.endswith("/releases") else remote.releases[0]["assets"]
        with patch.object(R5, "api", side_effect=fake_remote_api), \
                patch.object(R5, "pages", side_effect=fake_pages):
            R5.GitHubRemote().snapshot()
        observation = len(seen)
        self.assertEqual(observation, 4)
        # live readiness: main tip, one check-run page, #18, blockers page, R4 run
        live = 4 + 1
        # F-04 final gate (job token): main tip twice, ledger listing, successor ref
        # (git tag objects are cached after the first write); delivery variables use
        # the separate state-read token.
        gate_job_token = 4
        # three observations per write (select, re-observe, re-read)
        per_write = protections + gate_job_token + live + comments + 3 * observation
        self.assertEqual(per_write, 5 + 4 + 5 + 2 + 12)
        self.assertEqual(per_write, 28)
        # With the 1,000/hour GITHUB_TOKEN limit and the 150 floor, one attempt
        # completes (1000 - 150 - fixed overhead) / per_write writes.
        capacity = (1000 - R5.RATE_FLOOR - 60) // per_write
        self.assertEqual(capacity, 28)
        self.assertGreater(capacity, 4)

    def test_f04_interface_is_consumed_not_reimplemented(self):
        import inspect
        parameters = inspect.signature(R5.revalidate_current_dispositions).parameters
        self.assertIsNone(parameters["capture"].default)
        source = (ROOT / "scripts/release_publication.py").read_text()
        self.assertIn("from scripts import lifecycle_final_gate as gate", source)
        self.assertNotIn("def verify_owner_state", source)
        self.assertNotIn("def verify_ledger_history", source)


class R5WorkflowStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import yaml
        cls.text = (ROOT / ".github/workflows/release-publish.yml").read_text()
        cls.workflow = yaml.safe_load(cls.text)
        cls.publish = cls.workflow["jobs"]["publish"]
        cls.preflight = cls.workflow["jobs"]["preflight"]

    def step_index(self, job, needle):
        for index, step in enumerate(job["steps"]):
            if needle in step.get("run", "") or needle in step.get("name", ""):
                return index
        self.fail("missing workflow step: " + needle)

    def test_environment_verification_precedes_evidence_and_every_write(self):
        steps = self.publish["steps"]
        armed = self.step_index(self.publish, "PUBLISH v1.0.0")
        environment = self.step_index(self.publish, "release_publication environment")
        download = self.step_index(self.publish, "gh run download")
        publish = self.step_index(self.publish, "release_publication publish")
        self.assertLess(armed, environment)
        self.assertLess(environment, download)
        self.assertLess(download, publish)
        self.assertEqual(publish, len(steps) - 1)
        writers = [i for i, s in enumerate(steps)
                   if "release_publication publish" in s.get("run", "")]
        self.assertEqual(writers, [publish])

    def test_no_shell_level_mutation_or_legacy_approval_remains(self):
        for forbidden in ("git push", "git tag", "gh release create",
                          "gh release upload", "gh release delete",
                          "release_publication approval", "--force", "gh auth setup-git",
                          "APPROVE_FOXDEN_RELEASE v1"):
            code = "\n".join(line for line in self.text.splitlines()
                             if not line.lstrip().startswith("#"))
            self.assertNotIn(forbidden, code)

    def test_permissions_concurrency_environment_and_secrets_are_preserved(self):
        self.assertEqual(self.workflow["permissions"], {})
        self.assertEqual(self.workflow["concurrency"], {
            "group": "foxden-r5-publish-v1.0.0", "cancel-in-progress": False})
        read_only = {"contents": "read", "actions": "read", "checks": "read",
                     "issues": "read", "packages": "read", "attestations": "read"}
        self.assertEqual(self.preflight["permissions"], read_only)
        self.assertEqual(self.publish["permissions"], dict(read_only, contents="write"))
        self.assertEqual(self.publish["environment"], {"name": "release-publication"})
        self.assertEqual(self.publish["needs"], "preflight")
        self.assertEqual(self.preflight["name"], R5.PREFLIGHT_JOB_NAME)
        self.assertEqual(sorted(set(re.findall(r"secrets\.([A-Z_]+)", self.text))),
                         ["RELEASE_PROTECTION_CHECK_TOKEN",
                          "RELEASE_PUBLICATION_ARMED",
                          "SECURITY_DISPOSITION_STATE_READ_TOKEN"])
        # B-1: the protection-check credential is assigned ONLY at step level, on
        # exactly the two authorized steps; never at workflow, job or other steps.
        secret = "RELEASE_PROTECTION_CHECK_TOKEN"
        self.assertNotIn(secret, json.dumps({k: v for k, v in self.workflow.items()
                                             if k != "jobs"}))
        for name, job in self.workflow["jobs"].items():
            self.assertNotIn(secret, json.dumps(job.get("env", {})), name)
        self.assertNotIn(secret, json.dumps(self.preflight))
        holders = [step.get("name") for step in self.publish["steps"]
                   if secret in json.dumps(step.get("env", {}))]
        self.assertEqual(holders, [
            "Verify publication environment and release protections before any write",
            "Reconcile and publish under a fresh run-bound owner approval"])
        for step in self.publish["steps"]:
            if step.get("name") in holders:
                self.assertEqual(step["env"], {secret: "${{ secrets." + secret + " }}"})
                # Only the publisher entrypoint runs here: no pip, gh, docker or
                # other tool inherits the credential from the shell.
                commands = [line.strip() for line in step["run"].splitlines()
                            if line.strip() and not line.strip().startswith("#")]
                for line in commands:
                    for forbidden in ("pip ", "docker ", "gh ", "curl ", "wget ", "printf"):
                        self.assertNotIn(forbidden, line, step["name"])
            else:
                self.assertNotIn(secret, json.dumps(step), step.get("name"))
        # The only references to the secret anywhere are those two assignments
        # plus explanatory comments.
        self.assertEqual(len(re.findall(r"\$\{\{\s*secrets\." + secret, self.text)), 2)
        triggers = self.workflow.get("on", self.workflow.get(True))
        self.assertEqual(list(triggers), ["workflow_dispatch"])
        for forbidden in ("packages: write", "id-token", "actions: write",
                          "administration", "pull-requests: write"):
            self.assertNotIn(forbidden, self.text)

    def test_preflight_emits_the_intent_read_only(self):
        step = self.step_index(self.preflight, "--emit-intent")
        self.assertIn("release_publication dispositions", self.preflight["steps"][step]["run"])
        self.assertEqual(self.preflight["env"]["APPROVAL_ISSUE"],
                         "${{ inputs.approval_issue }}")
        self.assertNotIn("contents: write", json.dumps(self.preflight))
        self.assertNotIn("release_publication publish", json.dumps(self.preflight))


if __name__ == "__main__":
    unittest.main()
