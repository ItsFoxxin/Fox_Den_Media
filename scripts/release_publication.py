#!/usr/bin/env python3
"""Fox Den Media R5: validate already-published evidence; never build or deploy.

R3/R4 own image creation, scanning and artifact attestation. This script can
only consume their immutable evidence. The workflow supplies the authorization
boundary, then re-runs these checks immediately before publishing.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import stat
import time
import urllib.error
import urllib.parse
import urllib.request

from scripts import init_authorization, release_contracts_v2 as contracts
from scripts.lifecycle_ledger import fetch_ledger as fetch_lifecycle_ledger
from scripts.verify_publisher_checks import (
    REQUIRED as REQUIRED_CHECK_APPS,
    RequiredChecksError,
    verify_checks as verify_publisher_checks,
)

REPOSITORY = "ItsFoxxin/Fox_Den_Media"
VERSION = "1.0.0"
TAG = "v1.0.0"
R4_WORKFLOW = ".github/workflows/ghcr-verify.yml"
R4_SIGNER_WORKFLOW = REPOSITORY + "/" + R4_WORKFLOW
RELEASE_READY_SCHEMA = "foxden.r4.release-ready.v1"
R3_WORKFLOW = "ItsFoxxin/Fox_Den_Media/.github/workflows/ghcr-candidates.yml"
R4_ARTIFACT = "foxden-r4-release-ready-v1.0.0"  # Signed R4-owned artifact
REVIEW_WORKFLOW = ".github/workflows/security-disposition-review.yml"
SCAN_WORKFLOW = ".github/workflows/trivy-digest-security.yml"
REVIEW_ARTIFACT = "security-disposition-review-v1"
REVIEW_FIELDS = {"schema_version", "artifact_name", "verification_file",
                 "verification_sha256", "dispositions_sha256",
                 "review_workflow", "review_run_id", "verified_at"}
RESULT_FIELDS = {"schema_version", "decision", "disposition_document_sha256",
                 "lifecycle_sha256", "source_sha", "release_lock_sha256",
                 "r3_run_id", "scan_run_id", "reviewed_at", "expires_at",
                 "cleared_finding_count", "image_count"}
RESULT_FIELDS_RESIDUAL = RESULT_FIELDS | {"residual_risk"}
RESIDUAL_RESULT_FIELDS = {"count", "policy_sha256", "authorization_sha256",
                          "earliest_reassess_by"}
RESIDUAL_POLICY_PATH = "security/residual-risk-policy.json"
RESIDUAL_BUNDLE_FILES = ("integration/residual-risk-policy.json",
                         "integration/residual-risk-authorization.json")
OWNER_STATE_VARIABLES = ("SECURITY_DISPOSITION_TRUST_B64",
                         "SECURITY_DISPOSITION_LIFECYCLE_B64",
                         "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64",
                         "SECURITY_DISPOSITION_LIFECYCLE_SHA256")
KEY_POLICY_PATH = "security/disposition-owner-keys.json"
OWNER_STATE_FIELDS = {"schema_version", "lifecycle_sequence", "lifecycle_sha256",
                      "key_policy_sha256", "trust_sha256", "owner_key_id",
                      "revoked_document_sha256", "superseded_document_sha256",
                      "expires_at"}
REVIEW_PROOF = re.compile(r"proofs/([a-z0-9_-]+)\.json\Z")
UTC_SECONDS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z")
SHA = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
FIRST_PARTY = {
    "portal": "ghcr.io/itsfoxxin/fox-den-media-portal",
    "music": "ghcr.io/itsfoxxin/fox-den-media-music",
    "media": "ghcr.io/itsfoxxin/fox-den-media-media",
}
REQUIRED_CHECKS = tuple(REQUIRED_CHECK_APPS)
# Protected-main ruleset 26667058; no unapproved publisher substitution.
PROTECTED_MAIN_CHECK_APPS = {
    "Monorepo strict gate": 15368,
    "CodeQL (python)": 15368,
    "CodeQL (javascript-typescript)": 15368,
    "CodeQL": 57789,
}
CHECK_PAGE_SIZE = 100
MAX_CHECK_RUNS = 10_000
NOTE_HEADINGS = (
    "Release summary", "Major features", "Bug fixes", "Security changes",
    "Compatibility", "Installation and upgrade", "Images and immutable digests",
    "SBOM", "Build provenance", "Checksums", "Known limitations",
    "Rollback", "Documentation",
)


class ReleaseBlocked(ValueError):
    """A release precondition or source/artifact identity was not met."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ReleaseBlocked(reason)


def read_json(path: Path) -> dict:
    def reject_duplicate_keys(items):
        obj = {}
        for key, value in items:
            require(key not in obj, "Duplicate JSON key in evidence: " + key)
            obj[key] = value
        return obj
    data = json.loads(path.read_text(encoding="utf-8"),
                      object_pairs_hook=reject_duplicate_keys)
    require(isinstance(data, dict), "Expected a JSON object: " + str(path))
    return data


def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def valid_sha(value: object) -> bool:
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def valid_digest(value: object) -> bool:
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def validate_extracted_artifact(root: Path) -> None:
    """Reject symlink/special/unsafe artifact entries before copying to workspace.

    The workflow gates gh >= 2.102.0 *before* any gh run download and extracts
    into a fresh private RUNNER_TEMP directory, never directly into repo state.
    """
    require(root.is_dir() and not root.is_symlink(),
            "Missing or unsafe isolated R5 artifact extraction directory")
    root_resolved = root.resolve()
    require((root / "release-ready.json").is_file() and
            not (root / "release-ready.json").is_symlink(),
            "Missing regular signed R4 release-ready root")
    entries = 0
    for item in root.rglob("*"):
        entries += 1
        require(entries <= 20_000,
                "Oversized untrusted artifact path inventory")
        relative = item.relative_to(root)
        require(all(re.fullmatch(r"[A-Za-z0-9_.-]+", part) and
                    part not in (".", "..") and
                    not part.startswith(".") for part in relative.parts),
                "Unsafe extracted artifact path")
        require(not item.is_symlink() and
                item.resolve().is_relative_to(root_resolved),
                "Symlink or escaping R5 artifact path")
        mode = item.stat(follow_symlinks=False).st_mode
        require(stat.S_ISDIR(mode) or stat.S_ISREG(mode),
                "Nonregular file in downloaded R5 evidence")
    require(entries > 0, "Empty extracted R5 artifact")


def safe_file(root: Path, relative: str) -> Path:
    require(isinstance(relative, str) and relative and not relative.startswith("/"),
            "Invalid artifact path")
    path = Path(relative)
    require(".." not in path.parts and "." not in path.parts and "\\" not in relative,
            "Unsafe artifact path")
    resolved_root = root.resolve()
    dest = root / path
    require(dest.is_file() and not dest.is_symlink(), "Missing or symlinked evidence: " + relative)
    require(dest.resolve().is_relative_to(resolved_root), "Evidence escapes artifact directory")
    return dest


def validate_checks(payload: dict, source_sha: str) -> None:
    """Reuse merged R3 check provenance; no weaker R5 approval shortcut."""
    require(REQUIRED_CHECK_APPS == PROTECTED_MAIN_CHECK_APPS,
            "Protected-main required publisher mapping changed; owner review required")
    try:
        verify_publisher_checks(payload, source_sha)
    except (RequiredChecksError, TypeError, AttributeError) as exc:
        raise ReleaseBlocked("Unauthenticated or incomplete required source checks: " +
                             str(exc)) from exc


def fetch_all_check_runs(source_sha: str) -> dict:
    """Fetch filter=all, every page; fail closed on incomplete/racing snapshots.

    GitHub returns a total_count on each response, but the API is not a
    transactional snapshot. Changed totals, shifted/duplicated IDs, oversized
    or truncated pages cannot be treated as proof of a successful latest run.
    """
    require(valid_sha(source_sha), "Invalid check-run source commit")
    base = ("repos/" + REPOSITORY + "/commits/" + source_sha +
            "/check-runs?filter=all&per_page=100&page=")
    total = None
    collected = []
    page = 1
    while True:
        batch = api(base + str(page))
        require(isinstance(batch, dict) and
                type(batch.get("total_count")) is int and
                0 <= batch["total_count"] <= MAX_CHECK_RUNS and
                type(batch.get("check_runs")) is list,
                "Malformed or oversized GitHub check-run page")
        count = batch["total_count"]
        if total is None:
            total = count
            require(total > 0, "Required check-run history is empty")
        require(count == total, "GitHub check-run total changed during pagination")
        expected = min(CHECK_PAGE_SIZE, total - len(collected))
        require(expected > 0 and len(batch["check_runs"]) == expected,
                "Truncated, duplicated or oversized check-run page")
        collected.extend(batch["check_runs"])
        if len(collected) == total:
            break
        page += 1
    result = {"total_count": total, "check_runs": collected}
    validate_checks(result, source_sha)
    return result


def validate_adopted_policy(content: str) -> None:
    require("PR #63" in content
            and "Before source promotion" in content
            and "After independent source-promotion approval" in content
            and "Before NAS production cutover" in content
            and "After authorized cutover" in content,
            "Current main release checklist does not contain adopted approval policy")


def validate_master_acceptance_issue(issue: dict) -> None:
    """Issue #18 is a hard release gate regardless of label changes."""
    require(isinstance(issue, dict) and issue.get("number") == 18
            and issue.get("pull_request") is None
            and issue.get("state") == "closed",
            "Master 1.0 NAS acceptance issue #18 is not closed/accepted")


def validate_blockers(items: list) -> None:
    require(isinstance(items, list), "Blocker API response must be a list")
    blockers = [x for x in items if isinstance(x, dict)
                and not x.get("pull_request") and x.get("state") == "open"]
    require(not blockers, "Unresolved release-blocker issues: " +
            ", ".join("#" + str(x.get("number")) for x in blockers))


def validate_r4_run(data: dict, source_sha: str, run_id: int) -> None:
    require(data.get("id") == run_id and run_id > 0, "R4 run ID mismatch")
    require(data.get("repository", {}).get("full_name", "").casefold() == REPOSITORY.casefold(),
            "R4 run belongs to another repository")
    require(str(data.get("path", "")).split("@")[0] == R4_WORKFLOW,
            "R4 run is not from the approved verification workflow")
    require(data.get("event") == "workflow_dispatch" and data.get("head_branch") == "main",
            "R4 run is not an approved main-branch execution")
    require(data.get("head_sha") == source_sha, "R4 run checked a different source SHA")
    require(data.get("status") == "completed" and data.get("conclusion") == "success",
            "R4 verification run has not succeeded")


def validate_notes(notes: str, source_sha: str, lock_sha: str, images: list) -> None:
    headings = set(re.findall(r"^## ([^\n]+)$", notes, flags=re.M))
    for heading in NOTE_HEADINGS:
        require(heading in headings, "Release notes missing: " + heading)
    require(source_sha in notes and lock_sha in notes,
            "Release notes do not identify the exact main source and release lock")
    for image in images:
        if image.get("kind") == "first-party":
            require(image["name"] + "@" + image["digest"] in notes,
                    "Release notes omit a first-party immutable image reference")
    require(not re.search(r"\{\{|TODO|TBD|PLACEHOLDER", notes, flags=re.I),
            "Release notes contain unresolved template placeholders")
    require(not re.search(
        r"\b(?:10|192\.168|172\.(?:1[6-9]|2[0-9]|3[01]))"
        r"\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b", notes),
        "Release notes may contain private infrastructure addresses")
    require(not re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
                          r"(?i:(?:password|api[_-]?key|secret|access[_-]?token)\s*[=:]\s*\S{8,})",
                          notes), "Release notes may contain credentials")



def utc_instant(value: object) -> dt.datetime:
    require(isinstance(value, str) and UTC_SECONDS.fullmatch(value) is not None,
            "Malformed UTC-second review timestamp")
    try:
        return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=dt.timezone.utc)
    except ValueError as exc:
        raise ReleaseBlocked("Invalid review timestamp") from exc


def canonical_hash(document: dict) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(
        document, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("utf-8")).hexdigest()


def validate_disposition_bundle(root: Path, verification: dict,
                                source_sha: str, lock_sha: str,
                                lock: dict, now: dt.datetime | None = None) -> dict:
    """Only source/byte bindings; real reviewer signatures are checked separately.

    Never infer that a signed R4 'pass' remains a valid disposition at R5 time.
    The independent PR #93 verifier re-checks every occurrence and Ed25519 key.
    """
    binding = verification.get("disposition_review")
    require(isinstance(binding, dict) and set(binding) == REVIEW_FIELDS,
            "Missing or unknown R4 independent disposition-review binding")
    require(binding["schema_version"] == 1
            and binding["artifact_name"] == REVIEW_ARTIFACT
            and binding["verification_file"] == "integration/disposition-verification.json"
            and binding["review_workflow"] == REVIEW_WORKFLOW
            and type(binding["review_run_id"]) is int and binding["review_run_id"] > 0,
            "Wrong independent review workflow, version or run")
    utc_instant(binding["verified_at"])
    require(isinstance(binding["verification_sha256"], str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", binding["verification_sha256"])
            and isinstance(binding["dispositions_sha256"], str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", binding["dispositions_sha256"]),
            "Malformed R4 signed review hashes")
    names = set(verification["files"])
    required = {"integration/disposition-verification.json",
                "integration/security-dispositions.json",
                "integration/security-disposition-signatures.json"}
    require(required <= names, "Missing signed disposition-review input files")
    output_path = safe_file(root, "integration/disposition-verification.json")
    result = read_json(output_path)
    document = read_json(safe_file(root, "integration/security-dispositions.json"))
    records_value = document.get("records") if isinstance(document, dict) else None
    residual_records = [r for r in records_value
                        if isinstance(r, dict) and r.get("status") == "RESIDUAL_RISK"
                        ] if isinstance(records_value, list) else []
    require(set(result) == (RESULT_FIELDS_RESIDUAL if residual_records else RESULT_FIELDS)
            and result["schema_version"] == 1
            and result["decision"] == "pass"
            and type(result["cleared_finding_count"]) is int
            and result["cleared_finding_count"] >= 0
            and type(result["image_count"]) is int
            and result["image_count"] == len(lock["images"]),
            "Unrecognized or incomplete independent disposition result")
    require(binding["verification_sha256"] == "sha256:" + hash_file(output_path),
            "Wrong raw signed independent review result hash")
    require(set(document) == {"schema_version", "repository", "source_sha",
             "producer_actor", "release_lock_sha256", "r3_run_id",
             "scan_run_id", "created_at", "reviewed_at", "expires_at",
             "records"} and document["schema_version"] == 1
            and document["repository"] == REPOSITORY
            and document["source_sha"] == source_sha
            and isinstance(document["producer_actor"], str)
            and re.fullmatch(r"github:[A-Za-z0-9-]{1,39}", document["producer_actor"])
            and type(document["scan_run_id"]) is int and document["scan_run_id"] > 0
            and type(document["r3_run_id"]) is int
            and document["r3_run_id"] == lock["publisher"]["run_id"]
            and document["release_lock_sha256"] == "sha256:" + lock_sha
            and type(document["records"]) is list,
            "Disposition document has incompatible schema/source/image lock")
    doc_hash = canonical_hash(document)
    require(doc_hash == binding["dispositions_sha256"]
            and result["disposition_document_sha256"] == doc_hash
            and result["source_sha"] == source_sha
            and result["release_lock_sha256"] == "sha256:" + lock_sha
            and result["r3_run_id"] == document["r3_run_id"]
            and result["scan_run_id"] == document["scan_run_id"]
            and result["reviewed_at"] == document["reviewed_at"]
            and result["expires_at"] == document["expires_at"],
            "Signed review document/result/source/R3/scan mismatch")
    utc_instant(document["created_at"])
    reviewed = utc_instant(document["reviewed_at"])
    expires = utc_instant(document["expires_at"])
    now = now or dt.datetime.now(dt.timezone.utc)
    require(utc_instant(document["created_at"]) <= reviewed <= now < expires
            and dt.timedelta(0) < expires - reviewed <= dt.timedelta(days=30),
            "Independent review expired since R4 or has invalid period")
    signatures = read_json(safe_file(root, "integration/security-disposition-signatures.json"))
    require(set(signatures) == {"schema_version", "document_sha256", "signatures"}
            and signatures["schema_version"] == 1
            and signatures["document_sha256"] == doc_hash
            and isinstance(signatures["signatures"], list),
            "Missing or mismatched signed disposition signatures")
    expected_proofs = set()
    for record in document["records"]:
        require(isinstance(record, dict)
                and set(record) == {"status", "subject", "proof_path",
                                   "proof_sha256", "reviewer_id"}
                and record["status"] in (("FIXED", "NOT_AFFECTED", "RESIDUAL_RISK")
                                         if residual_records else ("FIXED", "NOT_AFFECTED"))
                and isinstance(record["proof_path"], str),
                "Unsupported independent disposition record")
        match = REVIEW_PROOF.fullmatch(record["proof_path"])
        require(match is not None, "Unrecognized disposition proof path")
        flat = "integration/disposition-proof-" + match.group(1) + ".json"
        require(flat not in expected_proofs and flat in names,
                "Missing/duplicate original signed disposition proof")
        expected_proofs.add(flat)
        require(record.get("proof_sha256") == "sha256:" + hash_file(safe_file(root, flat)),
                "Disposition proof raw-byte SHA-256 mismatch")
    actual_proofs = {name for name in names
                     if name.startswith("integration/disposition-proof-")}
    require(expected_proofs == actual_proofs,
            "Unexpected or missing original signed disposition proof")
    require(result["cleared_finding_count"] == len(document["records"]),
            "Reviewed severe finding count does not match signed records")
    present_residual = {n for n in names if n in RESIDUAL_BUNDLE_FILES}
    if residual_records:
        require(present_residual == set(RESIDUAL_BUNDLE_FILES),
                "Residual risk evidence missing from the signed file map")
        policy = read_json(safe_file(root, RESIDUAL_BUNDLE_FILES[0]))
        envelope = read_json(safe_file(root, RESIDUAL_BUNDLE_FILES[1]))
        claim = result["residual_risk"]
        require(set(envelope) == {"schema_version", "authorization", "signature_base64"}
                and envelope["schema_version"] == 1
                and isinstance(envelope["authorization"], dict)
                and isinstance(envelope["signature_base64"], str)
                and isinstance(claim, dict) and set(claim) == RESIDUAL_RESULT_FIELDS
                and claim["count"] == len(residual_records)
                and claim["policy_sha256"] == canonical_hash(policy)
                and claim["authorization_sha256"] == canonical_hash(envelope["authorization"])
                and envelope["authorization"].get("disposition_document_sha256") == doc_hash,
                "Residual risk result is not bound to the signed policy and authorization")
        require(now < utc_instant(claim["earliest_reassess_by"]),
                "Residual risk reassessment is overdue")
    else:
        require(not present_residual and "residual_risk" not in result,
                "Residual risk evidence without residual risk records")
    contract = read_json(safe_file(root, "security-contract.json"))
    contract_binding = contract.get("disposition_review")
    require(type(contract.get("schema_version")) is int
            and contract["schema_version"] == 2
            and isinstance(contract_binding, dict)
            and set(contract_binding) == REVIEW_FIELDS,
            "Strict security contract v2 required, no v1 fallback")
    require(contract_binding == {
        **binding, "verification_file": "disposition-verification.json",
    }, "R4 v2 security contract and signed root review disagree")
    require(utc_instant(binding["verified_at"]) <= now,
            "Future R4 disposition verification timestamp")
    return {"binding": binding, "result": result, "document": document,
            "lock_sha256": lock_sha}


def validate_bundle(root: Path, source_sha: str, r4_id: int) -> dict:
    """Validate the authoritative R2 lock plus separate R4 security evidence.

    The R2 lock has a strict component-keyed images object. Security reports
    must live in R4 verification.json, never as extra fields in the R2 lock.
    """
    require(valid_sha(source_sha), "Invalid release source SHA")
    require(root.is_dir(), "R4 release-ready evidence bundle is missing")
    verification = read_json(safe_file(root, "verification.json"))
    lock_path = safe_file(root, "release-lock.json")
    lock_raw = lock_path.read_bytes()
    lock = read_json(lock_path)
    require(set(lock) == {
        "schema_version", "version", "source_sha", "compose_sha256",
        "platform", "profiles", "images", "services", "rollback", "publisher",
    }, "R4 release lock is not the authoritative R2 schema")
    require(verification.get("schema_version") == 1 and lock["schema_version"] == 2,
            "Unrecognized verification or release-lock schema (1.0.0 requires lock schema 2)")
    require(verification.get("version") == VERSION and lock["version"] == VERSION,
            "Release evidence version mismatch")
    require(verification.get("source_sha") == source_sha and lock["source_sha"] == source_sha,
            "Release evidence does not match the approved main source")
    require(verification.get("r4_run_id") == r4_id,
            "R4 verification run identity mismatch")
    publisher = lock["publisher"]
    require(isinstance(publisher, dict)
            and set(publisher) == {"workflow", "run_id", "source_sha"}
            and publisher["workflow"] == "ghcr-candidates.yml"
            and isinstance(publisher["run_id"], int)
            and publisher["run_id"] > 0
            and publisher["source_sha"] == source_sha
            and verification.get("r3_run_id") == publisher["run_id"],
            "R3 candidate publisher identity mismatch")
    require(verification.get("decision") == "pass"
            and verification.get("security_policy_result") == "pass"
            and verification.get("no_rebuild_integration") == "passed",
            "R4 security or no-rebuild integration is not approved")
    require(isinstance(verification.get("security_policy_version"), str)
            and re.fullmatch(r"v1:[0-9a-f]{64}", verification["security_policy_version"]),
            "Missing or unreviewed signed v1 security policy hash")
    require(verification.get("high_critical_unaccepted") == 0,
            "Unaccepted high/critical vulnerability findings")
    source_approval = verification.get("source_promotion_approval")
    require(isinstance(source_approval, dict)
            and source_approval.get("decision") == "approved"
            and source_approval.get("source_sha") == source_sha
            and str(source_approval.get("approved_by", "")).casefold() == "itsfoxxin"
            and isinstance(source_approval.get("record_url"), str)
            and source_approval["record_url"].startswith(
                "https://github.com/ItsFoxxin/Fox_Den_Media/"),
            "Independent source-promotion approval record missing/mismatched")
    require(verification.get("github_security_review") == "pass"
            and verification.get("unapproved_security_findings") == 0,
            "Unreviewed native CodeQL, Dependabot or secret-scanning alerts")

    require(isinstance(lock.get("compose_sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", lock["compose_sha256"]) is not None,
            "Invalid Compose source checksum")
    require(lock.get("platform") == "linux/amd64", "Unsupported release platform")
    require(isinstance(lock.get("profiles"), list), "Missing R2 profiles")
    try:
        contracts.verify_lock_bytes(lock_raw)
        binding = contracts.rollback_binding(lock)
    except contracts.ContractError as exc:
        raise ReleaseBlocked("Release lock rejected: " + exc.code) from None
    require(binding[0] == contracts.TARGET_INITIAL and verification.get("rollback_verified") is True,
            "Verified compatible rollback target absent")
    initialization = verification.get("first_release_initialization")
    require(isinstance(initialization, dict) and
            initialization.get("baseline_manifest_sha256") == binding[1] and
            initialization.get("authorization_sha256") ==
            hash_file(safe_file(root, "integration/first-release-initialization.json")) and
            initialization.get("signature_sha256") ==
            hash_file(safe_file(root, "integration/first-release-initialization-signature.json")) and
            initialization.get("lock_sha256") == hashlib.sha256(lock_raw).hexdigest() and
            initialization.get("receipt_sha256") ==
            hash_file(safe_file(root, "integration/rollback-report.json")),
            "First-release initialization authorization missing or not bound to this bundle")
    # The reviewed R4/Trivy v1 security contract categorically rejects exceptions.
    require(verification.get("exceptions") == [],
            "R4 signed security contract v1 rejects all exceptions")

    source_images = lock.get("images")
    service_map = lock.get("services")
    evidence_map = verification.get("image_evidence")
    require(isinstance(source_images, dict) and source_images,
            "R2 images must be a component-keyed object")
    require(isinstance(service_map, dict) and service_map
            and service_map.get("music") == "music"
            and service_map.get("music-worker") == "music",
            "Music web and worker must map to one image")
    require(isinstance(evidence_map, dict)
            and set(evidence_map) == set(source_images),
            "Missing security evidence for one or more enabled images")
    normalized = []
    required_components = set(FIRST_PARTY)
    for component, details in source_images.items():
        require(isinstance(details, dict) and set(details) == {
            "ref", "platform", "platform_digest", "source_sha",
        }, "Unknown image fields in R2 lock")
        ref = details["ref"]
        require(isinstance(ref, str)
                and re.fullmatch(r"[a-z0-9./_-]+@sha256:[0-9a-f]{64}", ref) is not None,
                "R2 image is missing immutable digest")
        name, digest_hex = ref.rsplit("@sha256:", 1)
        digest = "sha256:" + digest_hex
        require(details["platform"] == "linux/amd64"
                and isinstance(details["platform_digest"], str)
                and re.fullmatch(r"[0-9a-f]{64}", details["platform_digest"]) is not None,
                "Invalid image architecture/platform digest")
        evidence = evidence_map[component]
        require(isinstance(evidence, dict)
                and evidence.get("security_decision") == "pass",
                "Image security policy not approved")
        require(evidence.get("ref") == ref
                and evidence.get("platform_digest") == details["platform_digest"],
                "R4 image evidence has a different digest or platform subject")
        require(isinstance(evidence.get("sbom"), str)
                and isinstance(evidence.get("vulnerability_report"), str)
                and isinstance(evidence.get("provenance"), str)
                and evidence["provenance"],
                "Missing digest-bound scan, SBOM or provenance evidence")
        image = {
            "component": component, "name": name, "digest": digest,
            "kind": "first-party" if component in FIRST_PARTY else "upstream",
            "platform": details["platform"],
            "sbom": evidence["sbom"],
            "vulnerability_report": evidence["vulnerability_report"],
            "provenance": evidence["provenance"],
        }
        if component in FIRST_PARTY:
            require(name == FIRST_PARTY[component]
                    and details["source_sha"] == source_sha
                    and evidence.get("candidate_tag") == "sha-" + source_sha
                    , "First-party source or candidate tag missing")
            image["candidate_tag"] = evidence["candidate_tag"]
            required_components.discard(component)
        else:
            require(details["source_sha"] is None
                    and evidence.get("approved_upstream") is True,
                    "Unapproved upstream image or impersonated source identity")
        normalized.append(image)
    require(not required_components, "Missing required first-party image")
    require(set(service_map.values()) == set(source_images),
            "Service mapping and enabled release images differ")

    files = verification.get("files")
    require(isinstance(files, dict) and files, "R4 checksum manifest missing")
    required_files = {"release-lock.json", "release-notes.md",
                      "security-contract.json", "scanner.json",
                      "rendered-release-compose.json"}
    for image in normalized:
        required_files.add(image["sbom"])
        required_files.add(image["vulnerability_report"])
        required_files.add(image["provenance"])
    require(required_files.issubset(files), "Required release evidence missing")
    require("verification.json" not in files, "Self-referential checksum")
    for item in root.rglob("*"):
        require(not item.is_symlink(), "Symlink in release evidence")
    for rel, checksum in files.items():
        require(isinstance(rel, str)
                and (rel in ("release-lock.json", "release-notes.md",
                             "security-contract.json", "scanner.json",
                             "rendered-release-compose.json")
                     or re.fullmatch(
                         r"(?:sboms|provenance|reports|integration)/[A-Za-z0-9_.-]+\.json",
                         rel) is not None),
                "Unapproved or private release evidence path")
        require(isinstance(checksum, str)
                and re.fullmatch(r"[0-9a-f]{64}", checksum) is not None,
                "Malformed evidence checksum")
        require(hash_file(safe_file(root, rel)) == checksum,
                "Evidence hash mismatch: " + rel)
    # verification.json is sealed by the separately signed, versioned root manifest.
    manifest_path = safe_file(root, "release-ready.json")
    manifest = read_json(manifest_path)
    require(set(manifest) == {"schema_version", "version", "repository", "workflow",
                              "source_sha", "r3_run_id", "r4_run_id", "files"},
            "Unknown or missing release-ready manifest fields")
    require(manifest["schema_version"] == RELEASE_READY_SCHEMA
            and manifest["version"] == VERSION
            and manifest["repository"] == REPOSITORY
            and manifest["workflow"] == R4_WORKFLOW
            and manifest["source_sha"] == source_sha
            and manifest["r3_run_id"] == publisher["run_id"]
            and manifest["r4_run_id"] == r4_id,
            "Signed release-ready manifest source, run or workflow mismatch")
    manifest_files = manifest["files"]
    require(isinstance(manifest_files, dict)
            and set(manifest_files) == set(files) | {"verification.json"}
            and all(isinstance(v, str) and
                    re.fullmatch(r"[0-9a-f]{64}", v) for v in manifest_files.values()),
            "Incomplete or malformed signed release-ready file manifest")
    require(all(manifest_files[k] == v for k, v in files.items())
            and manifest_files["verification.json"] == hash_file(
                safe_file(root, "verification.json")),
            "Signed release-ready manifest hash differs from R4 evidence")
    actual_files = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}
    require(actual_files == set(manifest_files) | {"release-ready.json"},
            "Unexpected or missing signed release evidence files")
    lock_sha = hash_file(lock_path)
    validate_notes(safe_file(root, "release-notes.md").read_text(encoding="utf-8"),
                   source_sha, lock_sha, normalized)
    disposition = validate_disposition_bundle(root, verification, source_sha, lock_sha, lock)
    return {
        "lock_sha256": lock_sha,
        "lock": lock,
        "verification": verification,
        "release_ready": manifest,
        "images": normalized,
        "disposition": disposition,
    }


def api(path: str, *, missing_ok: bool = False,
        token: str | None = None) -> dict | list | None:
    token = token or os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    require(bool(token), "Missing GitHub Actions API token")
    request = urllib.request.Request(
        "https://api.github.com/" + path.lstrip("/"),
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            return json.load(response)
    except urllib.error.HTTPError as err:
        if missing_ok and err.code == 404:
            return None
        raise ReleaseBlocked("GitHub verification API unavailable (HTTP " + str(err.code) + ")") from err
    except (TimeoutError, urllib.error.URLError) as err:
        raise ReleaseBlocked("GitHub verification API unavailable") from err


def pages(path: str, *, token: str | None = None) -> list:
    items = []
    for page in range(1, 12):
        sep = "&" if "?" in path else "?"
        url = path + sep + "per_page=100&page=" + str(page)
        batch = api(url) if token is None else api(url, token=token)
        require(isinstance(batch, list), "Malformed paginated GitHub response")
        items.extend(batch)
        if len(batch) < 100:
            return items
    raise ReleaseBlocked("GitHub pagination limit hit; cannot prove completeness")


def live_check(source_sha: str, r4_id: int) -> dict:
    """Read-only source, check, blocker and R4 validation.

    Remote tag/release state is no longer judged here by absence alone; the
    run-bound reconciler (``classify_remote_state``) owns that decision and
    publication authority is the run-bound v2 approval, not this function.
    """
    require(os.environ.get("GITHUB_REPOSITORY", "").casefold() == REPOSITORY.casefold(),
            "Untrusted repository")
    require(os.environ.get("GITHUB_REF") == "refs/heads/main",
            "Release workflow must execute on main, never dev or a PR")
    require(os.environ.get("GITHUB_SHA") == source_sha and valid_sha(source_sha),
            "Workflow ref does not match exact approved main SHA")
    require(Path("VERSION").read_text(encoding="utf-8").strip() == VERSION,
            "main has not been approved/promoted to VERSION 1.0.0")
    validate_adopted_policy(
        Path("docs/release-1.0-checklist.md").read_text(encoding="utf-8"))
    branch = api("repos/" + REPOSITORY + "/branches/main")
    require(branch["commit"]["sha"] == source_sha, "main advanced since approval")
    # Both read-only preflight and final publication use the exact
    # same complete, GitHub-App-authenticated source check history.
    fetch_all_check_runs(source_sha)
    # Do not depend only on a mutable label; master acceptance is mandatory.
    master = api("repos/" + REPOSITORY + "/issues/18")
    validate_master_acceptance_issue(master)
    blockers = pages("repos/" + REPOSITORY + "/issues?state=open&labels=release-blocker")
    validate_blockers(blockers)
    run = api("repos/" + REPOSITORY + "/actions/runs/" + str(r4_id))
    validate_r4_run(run, source_sha, r4_id)
    return run


def child_environment() -> dict[str, str]:
    """Environment for child processes, without the protection-check credential.

    The credential is only needed by this process's own HTTP calls
    (``verify_environment``). Children such as gh, docker and git never need it,
    so they are not given it. Other variables are inherited unchanged.
    """
    return {key: value for key, value in os.environ.items()
            if key != "RELEASE_PROTECTION_CHECK_TOKEN"}


def run_command(command: list[str], *, output: bool = False) -> str:
    result = subprocess.run(command, text=True, capture_output=True, check=False,
                            env=child_environment())
    require(result.returncode == 0, "External image/attestation verifier failed: " + command[0:3].__repr__())
    return result.stdout if output else ""



def validate_authenticated_run(data: dict, source_sha: str, run_id: int,
                               workflow: str) -> None:
    require(type(run_id) is int and run_id > 0
            and isinstance(data, dict) and data.get("id") == run_id
            and data.get("repository", {}).get("full_name", "").casefold()
            == REPOSITORY.casefold()
            and str(data.get("path", "")).split("@")[0] == workflow
            and data.get("head_branch") == "main"
            and data.get("head_sha") == source_sha
            and data.get("event") == "workflow_dispatch"
            and data.get("status") == "completed"
            and data.get("conclusion") == "success"
            and type(data.get("run_attempt")) is int
            and data["run_attempt"] > 0,
            "Untrusted, failed, wrong-run or wrong-source disposition producer")



CHAIN_INPUTS = ("source_sha", "publisher_run_id", "scan_run_id",
                "review_run_id", "security_run_id")
CHAIN_R3 = ".github/workflows/ghcr-candidates.yml"


def run_input(run: dict, key: str, expected: str) -> None:
    inputs = run.get("inputs")
    require(isinstance(inputs, dict) and
            isinstance(inputs.get(key), str) and inputs[key] == expected,
            "Missing, stale or mismatched authenticated workflow input: " + key)


def authenticated_chain(*, source_sha: str, r4_run: dict, r3_run: dict,
                        scan_run: dict, review_run: dict, final_run: dict,
                        r3_id: int, scan_id: int, review_id: int,
                        final_id: int) -> None:
    """Independently authenticate R3/A/B/C/R4 before rechecking signed bytes.

    Workflow run inputs link C's otherwise absent ID to the independently
    authenticated R4 run. JSON reports from a producer cannot supply these.
    """
    validate_authenticated_run(r4_run, source_sha, r4_run.get("id"), R4_WORKFLOW)
    for run, ident, workflow in (
        (r3_run, r3_id, CHAIN_R3),
        (scan_run, scan_id, SCAN_WORKFLOW),
        (review_run, review_id, REVIEW_WORKFLOW),
        (final_run, final_id, SCAN_WORKFLOW),
    ):
        validate_authenticated_run(run, source_sha, ident, workflow)
        run_input(run, "source_sha", source_sha)
    require(len({r3_id, scan_id, review_id, final_id, r4_run["id"]}) == 5,
            "Reused candidate/scan/review/finalization/R4 run identity")
    for field, expected in (
        ("source_sha", source_sha), ("publisher_run_id", str(r3_id)),
        ("scan_run_id", str(scan_id)), ("review_run_id", str(review_id)),
        ("security_run_id", str(final_id)),
    ):
        run_input(r4_run, field, expected)
    run_input(scan_run, "stage", "collect")
    run_input(final_run, "stage", "finalize")
    run_input(scan_run, "publisher_run_id", str(r3_id))
    for key, value in (("publisher_run_id", str(r3_id)),
                       ("scan_run_id", str(scan_id)),
                       ("review_run_id", str(review_id))):
        run_input(final_run, key, value)
    run_input(review_run, "r3_run_id", str(r3_id))
    run_input(review_run, "scan_run_id", str(scan_id))
    require(isinstance(scan_run.get("actor"), dict)
            and isinstance(review_run.get("actor"), dict)
            and isinstance(scan_run["actor"].get("login"), str)
            and scan_run["actor"]["login"]
            and isinstance(review_run["actor"].get("login"), str)
            and review_run["actor"]["login"]
            and scan_run["actor"]["login"] != review_run["actor"]["login"],
            "Independent B reviewer workflow actor is the A producer")
    times = [utc_instant(run.get("created_at")) for run in
             (r3_run, scan_run, review_run, final_run, r4_run)]
    require(all(first < later for first, later in zip(times, times[1:])),
            "R3/A/B/C/R4 run sequence is not independent/chronological")


def verify_attested_review_file(path: Path, source_sha: str,
                                workflow: str, run: dict) -> None:
    """Validate GitHub's verified SLSA subject *and* exact workflow run.

    An arbitrary successful run next to an attestation from another run is
    insufficient; require signed SLSA invocationId identifying this run.
    """
    version = run_command(["gh", "--version"], output=True)
    match = re.search(r"^gh version (\d+)\.(\d+)\.(\d+)", version)
    require(match is not None and tuple(map(int, match.groups())) >= (2, 102, 0),
            "gh CLI >= 2.102 required for exact disposition attestation identity")
    payload = run_command([
        "gh", "attestation", "verify", str(path),
        "--repo", REPOSITORY, "--source-ref", "refs/heads/main",
        "--source-digest", source_sha,
        "--signer-workflow", REPOSITORY + "/" + workflow,
        "--predicate-type", "https://slsa.dev/provenance/v1",
        "--format", "json",
    ], output=True)
    try:
        entries = json.loads(payload)
    except (ValueError, TypeError) as exc:
        raise ReleaseBlocked("Unparseable GitHub signed review verification") from exc
    expected = "sha256:" + hash_file(path)
    prefix = f"https://github.com/{REPOSITORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}"
    require(isinstance(entries, list) and any(
        isinstance(item, dict)
        and isinstance(item.get("verificationResult"), dict)
        and isinstance(item["verificationResult"].get("statement"), dict)
        and any(isinstance(sub, dict)
                and isinstance(sub.get("digest"), dict)
                and "sha256:" + str(sub["digest"].get("sha256")) == expected
                for sub in item["verificationResult"]["statement"].get("subject", []))
        and isinstance(item["verificationResult"]["statement"].get("predicate"), dict)
        and item["verificationResult"]["statement"]["predicate"].get(
            "runDetails", {}).get("metadata", {}).get("invocationId") == prefix
        for item in entries),
        "No GitHub-verified exact review subject/signer/run invocation")


def owner_disposition_state(*, latest: bool) -> dict[str, bytes]:
    """Use job-start owner variables for preview; live API for final publish.

    No trust/lifecycle record is accepted from the R4 or review artifacts.
    The publication environment owns the variables-read credential.
    """
    encoded = {name: os.environ.get(name, "") for name in OWNER_STATE_VARIABLES}
    require(all(encoded.values()), "Missing owner-managed disposition trust/lifecycle")
    if latest:
        token = os.environ.get("SECURITY_DISPOSITION_STATE_READ_TOKEN")
        require(bool(token), "Missing protected, read-only latest owner-state credential")
        for name, snapshot in encoded.items():
            data = api("repos/" + REPOSITORY + "/actions/variables/" + name,
                       token=token)
            require(isinstance(data, dict) and data.get("name") == name
                    and isinstance(data.get("updated_at"), str)
                    and isinstance(data.get("value"), str)
                    and data["value"] == snapshot,
                    "Owner trust/lifecycle changed or current state unavailable: " + name)
    try:
        decoded = {name: base64.b64decode(encoded[name], validate=True)
                   for name in OWNER_STATE_VARIABLES[:-1]}
    except (binascii.Error, ValueError) as exc:
        raise ReleaseBlocked("Malformed owner-managed trust/lifecycle encoding") from exc
    require(all(0 < len(value) < 4 * 1024 * 1024 for value in decoded.values()),
            "Missing/oversized owner-signed disposition evidence")
    ledger_digest = encoded["SECURITY_DISPOSITION_LIFECYCLE_SHA256"]
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", ledger_digest) is not None
            and "sha256:" + hashlib.sha256(
                decoded["SECURITY_DISPOSITION_LIFECYCLE_B64"]).hexdigest() == ledger_digest,
            "Current owner lifecycle digest does not match committed state")
    return decoded


def source_key_policy(source_sha: str) -> bytes:
    """Pinned owner lifecycle keys from the authenticated source commit.

    Read from git object storage, not the worktree, so downloaded evidence
    can never substitute the policy file.
    """
    require(valid_sha(source_sha), "Invalid key policy source commit")
    raw = subprocess.run(["git", "show", source_sha + ":" + KEY_POLICY_PATH],
                         capture_output=True, check=False, env=child_environment())
    require(raw.returncode == 0 and 0 < len(raw.stdout) < 1024 * 1024,
            "Pinned owner lifecycle key policy unavailable at source commit")
    return raw.stdout


def source_residual_policy(source_sha: str) -> bytes:
    """Pinned residual-risk policy from the authenticated source commit (git object)."""
    require(valid_sha(source_sha), "Invalid residual policy source commit")
    raw = subprocess.run(["git", "show", source_sha + ":" + RESIDUAL_POLICY_PATH],
                         capture_output=True, check=False, env=child_environment())
    require(raw.returncode == 0 and 0 < len(raw.stdout) < 1024 * 1024,
            "Pinned residual risk policy unavailable at source commit")
    return raw.stdout


def lifecycle_ledger_snapshot() -> dict:
    """Complete independent lifecycle ledger snapshot; fails closed."""
    return fetch_lifecycle_ledger(REPOSITORY, api=api)


def revalidate_current_dispositions(root: Path, summary: dict,
                                    source_sha: str, *, latest: bool,
                                    capture: dict | None = None) -> dict:
    """Never reuse R4's lifecycle snapshot as approval at publication time.

    Returns the verified owner lifecycle state (sequence and digest) so a
    later publication-authorization step can bind it. That lifecycle state
    is separate from both the stable release-content identity and any
    run-specific authorization identity.

    ``capture``, when given, receives the verified inputs (delivery bytes,
    pinned key policy and the complete owner state) so that the publication
    path can re-run the F-04 final gate before every release mutation without
    recreating a second lifecycle verifier. The return value is unchanged.
    """
    disposition = summary["disposition"]
    document = disposition["document"]
    binding = disposition["binding"]
    scan_id = document["scan_run_id"]
    review_id = binding["review_run_id"]
    # The signed R4 manifest does not carry a separate C run field. R4's
    # authenticated workflow_dispatch inputs bind that C run, R3, A and B.
    r4_id = summary["release_ready"]["r4_run_id"]
    r4_run = api("repos/" + REPOSITORY + "/actions/runs/" + str(r4_id))
    r3_id = summary["lock"]["publisher"]["run_id"]
    r3_run = api("repos/" + REPOSITORY + "/actions/runs/" + str(r3_id))
    scan_run = api("repos/" + REPOSITORY + "/actions/runs/" + str(scan_id))
    review_run = api("repos/" + REPOSITORY + "/actions/runs/" + str(review_id))
    inputs = r4_run.get("inputs") if isinstance(r4_run, dict) else None
    candidate_c = inputs.get("security_run_id") if isinstance(inputs, dict) else None
    require(isinstance(candidate_c, str) and
            re.fullmatch(r"[1-9][0-9]*", candidate_c) is not None,
            "Authenticated R4 run does not identify final C security producer")
    final_id = int(candidate_c)
    final_run = api("repos/" + REPOSITORY + "/actions/runs/" + str(final_id))
    authenticated_chain(
        source_sha=source_sha, r4_run=r4_run, r3_run=r3_run,
        scan_run=scan_run, review_run=review_run, final_run=final_run,
        r3_id=r3_id, scan_id=scan_id, review_id=review_id,
        final_id=final_id,
    )
    require(document["producer_actor"] ==
            "github:" + scan_run.get("actor", {}).get("login", ""),
            "Original scan actor differs from signed disposition producer identity")
    # PR #93 independently validates human signature identities and the
    # separately submitted reviewer actor; workflow dispatchers may overlap.
    attested = safe_file(root, "integration/disposition-verification.json")
    verify_attested_review_file(attested, source_sha, REVIEW_WORKFLOW, review_run)
    state = owner_disposition_state(latest=latest)
    key_policy = source_key_policy(source_sha)
    ledger = lifecycle_ledger_snapshot()

    # Use original, separately authenticated scan inputs; never reconstruct
    # missing report hashes from current scanner results or R4 summary flags.
    with tempfile.TemporaryDirectory(prefix="r5-disposition-") as temporary:
        staging = Path(temporary)
        security = staging / "security"
        review = staging / "review"
        security.mkdir()
        review.mkdir()
        run_command(["gh", "run", "download", str(scan_id),
                     "--repo", REPOSITORY,
                     "--name", "ghcr-security-contract-v2-inputs",
                     "--dir", str(security)])
        context_path = safe_file(security, "context.json")
        verify_attested_review_file(context_path, source_sha, SCAN_WORKFLOW,
                                    scan_run)
        context = read_json(context_path)
        require(context.get("source_sha") == source_sha
                and context.get("scan_run_id") == scan_id
                and context.get("r3_run_id") == document["r3_run_id"]
                and context.get("producer_actor") == document["producer_actor"]
                and context.get("release_lock_sha256") ==
                "sha256:" + disposition["lock_sha256"],
                "Signed original scan context differs from R4 image/lock identity")
        for name in ("release-lock.json", "scanner.json", "vulnerability-exceptions.json"):
            original = safe_file(security, name)
            reference = (Path("security") / name if name == "vulnerability-exceptions.json"
                         else root / name)
            require(hash_file(original) == hash_file(safe_file(
                reference.parent, reference.name)),
                "Original scan metadata differs from signed R4/main evidence: " + name)
        for component in summary["lock"]["images"]:
            for suffix in (".vuln.json", ".sbom.spdx.json"):
                rel = "reports/" + component + suffix
                require(hash_file(safe_file(security, rel)) ==
                        hash_file(safe_file(root, rel)),
                        "Original scan report/SPDX differs from signed R4 bytes: " + rel)
        # Independently authenticate finalized C, not just R4's assertion.
        # C's OIDC signature must identify the exact finalization run.
        finalized = staging / "final-c"
        finalized.mkdir()
        run_command(["gh", "run", "download", str(final_id),
                     "--repo", REPOSITORY,
                     "--name", "ghcr-security-contract-v2",
                     "--dir", str(finalized)])
        c_contract = safe_file(finalized, "security-contract.json")
        verify_attested_review_file(c_contract, source_sha, SCAN_WORKFLOW,
                                    final_run)
        for name in ("security-contract.json", "release-lock.json",
                     "scanner.json", "rendered-release-compose.json"):
            raw_c = safe_file(finalized, name)
            require(hash_file(raw_c) == hash_file(safe_file(root, name)),
                    "Final C authenticated bytes differ from signed R4: " + name)
        for name in ("context.json", "vulnerability-exceptions.json"):
            require(hash_file(safe_file(finalized, name)) ==
                    hash_file(safe_file(security, name)),
                    "Final C altered signed original A input: " + name)
        require(hash_file(safe_file(finalized,
                                   "review/disposition-verification.json")) ==
                hash_file(attested),
                "Final C independent B review bytes differ from signed R4")
        for component in summary["lock"]["images"]:
            for suffix in (".vuln.json", ".sbom.spdx.json"):
                rel = "reports/" + component + suffix
                require(hash_file(safe_file(finalized, rel)) ==
                        hash_file(safe_file(security, rel)),
                        "Final C changed original scanned evidence: " + rel)
        # R4 maps review/proofs/foo.json to exact integration/disposition-proof-foo.json.
        (review / "proofs").mkdir()
        shutil.copyfile(safe_file(root, "integration/security-dispositions.json"),
                        review / "dispositions.json")
        shutil.copyfile(safe_file(root, "integration/security-disposition-signatures.json"),
                        review / "signatures.json")
        for record in document["records"]:
            match = REVIEW_PROOF.fullmatch(record["proof_path"])
            require(match is not None, "Unsafe signed disposition proof name")
            shutil.copyfile(safe_file(
                root, "integration/disposition-proof-" + match.group(1) + ".json"),
                review / record["proof_path"])
        residual_args: list[str] = []
        residual_active = any(r.get("status") == "RESIDUAL_RISK"
                              for r in document["records"])
        if residual_active:
            # The bundle copy must be byte-identical to the policy pinned in
            # protected source; the policy never comes from downloaded evidence.
            pinned = source_residual_policy(source_sha)
            require(safe_file(root, RESIDUAL_BUNDLE_FILES[0]).read_bytes() == pinned,
                    "Bundled residual risk policy differs from the pinned source policy")
            (review / "residual-risk-policy.json").write_bytes(pinned)
            shutil.copyfile(safe_file(root, RESIDUAL_BUNDLE_FILES[1]),
                            review / "residual-risk-authorization.json")
            residual_args = [
                "--residual-risk-policy", str(review / "residual-risk-policy.json"),
                "--residual-risk-authorization",
                str(review / "residual-risk-authorization.json")]
        (review / "trust.json").write_bytes(
            state["SECURITY_DISPOSITION_TRUST_B64"])
        (review / "lifecycle.json").write_bytes(
            state["SECURITY_DISPOSITION_LIFECYCLE_B64"])
        (review / "lifecycle.sig").write_bytes(
            state["SECURITY_DISPOSITION_LIFECYCLE_SIG_B64"])
        (review / "key-policy.json").write_bytes(key_policy)
        (review / "ledger.json").write_text(
            json.dumps(ledger, sort_keys=True, separators=(",", ":")),
            encoding="utf-8")
        output = staging / "current-verification.json"
        owner_output = staging / "owner-state.json"
        run_command([
            sys.executable, "-m", "scripts.verify_security_dispositions", "verify",
            "--context", str(context_path), "--evidence-dir", str(security),
            "--dispositions", str(review / "dispositions.json"),
            "--proofs-dir", str(review), "--signatures", str(review / "signatures.json"),
            "--lifecycle", str(review / "lifecycle.json"),
            "--lifecycle-signature", str(review / "lifecycle.sig"),
            "--trust", str(review / "trust.json"),
            "--key-policy", str(review / "key-policy.json"),
            "--ledger", str(review / "ledger.json"),
            "--owner-state-output", str(owner_output),
            "--lock", str(security / "release-lock.json"),
            "--scanner", str(security / "scanner.json"),
            "--exceptions", str(security / "vulnerability-exceptions.json"),
            "--expected-source-sha", source_sha,
            "--expected-r3-run-id", str(document["r3_run_id"]),
            "--expected-scan-run-id", str(scan_id),
            "--expected-producer-actor", document["producer_actor"],
            "--output", str(output), *residual_args,
        ])
        current = read_json(safe_file(staging, "current-verification.json"))
        prior = disposition["result"]
        result_fields = RESULT_FIELDS_RESIDUAL if residual_active else RESULT_FIELDS
        require(set(current) == result_fields and current["decision"] == "pass"
                and all(current[key] == prior[key] for key in result_fields -
                        {"lifecycle_sha256"})
                and current["lifecycle_sha256"] != "" and
                re.fullmatch(r"sha256:[0-9a-f]{64}",
                             current["lifecycle_sha256"]) is not None,
                "Current independently signed review does not reproduce R4 decision")
        owner_state = read_json(safe_file(staging, "owner-state.json"))
        require(set(owner_state) == OWNER_STATE_FIELDS
                and type(owner_state["lifecycle_sequence"]) is int
                and owner_state["lifecycle_sequence"] > 0
                and owner_state["lifecycle_sha256"] == current["lifecycle_sha256"],
                "Verified owner lifecycle state missing or inconsistent")
        if latest:
            # Reject a changed owner ledger during computation. No cached R4
            # lifecycle or potentially older environment snapshot can authorize.
            require(owner_disposition_state(latest=True) == state,
                    "Owner revoked or changed reviewer trust during R5 verification")
            require(lifecycle_ledger_snapshot() == ledger,
                    "Owner lifecycle ledger changed during R5 verification")
        if capture is not None:
            capture.update(state=dict(state), key_policy=key_policy,
                           owner_state=dict(owner_state))
        return {"lifecycle_sequence": owner_state["lifecycle_sequence"],
                "lifecycle_sha256": owner_state["lifecycle_sha256"]}


def verify_registry(lock: dict, source_sha: str) -> None:
    """Read-only registry and cryptographic attestation verification; NO rebuild."""
    for image in lock["images"]:
        reference = image["name"] + "@" + image["digest"]
        manifest = run_command(["docker", "buildx", "imagetools", "inspect", reference], output=True)
        require(image["digest"] in manifest, "Registry manifest mismatch: " + image["name"])
        if image["kind"] != "first-party":
            continue
        tag_ref = image["name"] + ":" + image["candidate_tag"]
        tagged = run_command(["docker", "buildx", "imagetools", "inspect", tag_ref], output=True)
        match = re.search(r"(?m)^\s*Digest:\s*(sha256:[0-9a-f]{64})\s*$", tagged)
        require(match is not None and match.group(1) == image["digest"],
                "Commit-identified candidate tag has drifted: " + image["name"])
        for predicate in ("https://slsa.dev/provenance/v1", "https://spdx.dev/Document/v2.3"):
            run_command([
                "gh", "attestation", "verify", "oci://" + reference,
                "--repo", REPOSITORY, "--signer-workflow", R3_WORKFLOW,
                "--source-digest", source_sha, "--source-ref", "refs/heads/main",
                "--predicate-type", predicate,
            ])


def verify_signed_release_ready(root: Path, source_sha: str, r4_id: int,
                                *, run: dict | None = None) -> None:
    """Require the exact GitHub-attested R4 file and dispatch invocation.

    A genuine attestation from a *different* R4 run on the same main source
    must not authenticate this run's release-ready artifact.
    """
    require(valid_sha(source_sha) and type(r4_id) is int and r4_id > 0,
            "Invalid signed R4 identity")
    if run is None:
        run = api("repos/" + REPOSITORY + "/actions/runs/" + str(r4_id))
    validate_authenticated_run(run, source_sha, r4_id, R4_WORKFLOW)
    verify_attested_review_file(safe_file(root, "release-ready.json"),
                                source_sha, R4_WORKFLOW, run)


def stage_assets(root: Path, target: Path) -> None:
    """Copy a verified bundle to uniquely named GitHub Release assets."""
    require(target.is_dir() and not any(target.iterdir()), "Asset directory is not empty")
    assets = {}
    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        relative = str(item.relative_to(root))
        safe_file(root, relative)
        name = relative.replace("/", "--")
        require(name not in assets and name != "assets.sha256", "Duplicate asset filename")
        dest = target / name
        shutil.copyfile(item, dest)
        assets[name] = hash_file(dest)
    require("release-lock.json" in assets and "verification.json" in assets
            and "release-notes.md" in assets, "Required release assets missing")
    (target / "assets.sha256").write_text(
        "".join(check + "  " + name + "\n" for name, check in sorted(assets.items())),
        encoding="utf-8")



def verify_published_records(tag_ref: dict, annotated_tag: dict, release: dict,
                             source_sha: str, expected_assets: dict[str, str]) -> None:
    """Pure idempotent release verification; never creates/changes remote refs."""
    require(tag_ref.get("ref") == "refs/tags/" + TAG
            and tag_ref.get("object", {}).get("type") == "tag",
            "Expected an existing annotated release tag")
    require(annotated_tag.get("tag") == TAG
            and annotated_tag.get("object", {}).get("type") == "commit"
            and annotated_tag["object"].get("sha") == source_sha,
            "Annotated tag does not point at approved main commit")
    require(release.get("tag_name") == TAG
            and release.get("draft") is False and release.get("prerelease") is False,
            "GitHub Release identity or publication state differs")
    require(source_sha in str(release.get("body", "")),
            "Release notes omit exact approved main SHA")
    assets = release.get("assets")
    require(isinstance(assets, list), "Release assets are unavailable")
    actual = {}
    for item in assets:
        require(isinstance(item, dict) and isinstance(item.get("name"), str),
                "Malformed release asset metadata")
        name = item["name"]
        require(name not in actual, "Duplicate release asset name")
        actual[name] = item.get("digest")
    require(set(actual) == set(expected_assets),
            "Release asset list differs from approved R4 evidence")
    for name, expected in expected_assets.items():
        require(actual[name] == "sha256:" + expected,
                "Published release asset digest drift: " + name)


def expected_assets(root: Path) -> dict[str, str]:
    """Exact GitHub Release asset names and SHA-256 values for an R4 bundle.

    Identical to what ``stage_assets`` writes, including the self-describing
    ``assets.sha256`` file, but computed from the verified evidence only.
    """
    expected: dict[str, str] = {}
    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        relative = str(item.relative_to(root))
        safe_file(root, relative)
        name = relative.replace("/", "--")
        require(name not in expected and name != "assets.sha256",
                "Release asset filename collision")
        expected[name] = hash_file(item)
    checksums = "".join(value + "  " + name + "\n"
                        for name, value in sorted(expected.items()))
    expected["assets.sha256"] = hashlib.sha256(checksums.encode("utf-8")).hexdigest()
    return expected


def check_published(source_sha: str, root: Path, r4_id: int) -> None:
    """Verify an already-published release safely and repeatedly."""
    summary = validate_bundle(root, source_sha, r4_id)
    tag_ref = api("repos/" + REPOSITORY + "/git/ref/tags/" + TAG)
    require(tag_ref["object"].get("type") == "tag", "Release tag is not annotated")
    tag = api("repos/" + REPOSITORY + "/git/tags/" + tag_ref["object"]["sha"])
    release = api("repos/" + REPOSITORY + "/releases/tags/" + TAG)
    verify_published_records(tag_ref, tag, release, source_sha, expected_assets(root))
    require(summary["lock_sha256"] == hash_file(root / "release-lock.json"),
            "Release lock changed since validation")


# --------------------------------------------------------------------------
# F-03: run-bound publication authorization v2 and resumable reconciliation
#
# Two canonical identities are deliberately separate:
#   * release-content identity: what will be published. It binds the source,
#     version, tag, release lock, R4 evidence, asset manifest and notes. It is
#     stable across a legitimate recovery attempt and is what the release tag
#     records.
#   * authorization identity: one grant for one run and attempt. It binds the
#     content identity to the freshly verified F-04 lifecycle, the exact R5
#     run, attempt and approval issue. It changes whenever any of those do.
# --------------------------------------------------------------------------
CONTENT_SCHEMA = "foxden.r5.release-content.v1"
AUTHORIZATION_SCHEMA = "foxden.r5.publication-authorization.v2"
RELEASE_TITLE = "Fox Den Media " + TAG
PUBLICATION_ENVIRONMENT = "release-publication"
PREFLIGHT_JOB_NAME = "Verify release readiness without mutation"
MAX_APPROVAL_LIFETIME = dt.timedelta(hours=24)
DIRECTIVE_MARKER = "FOXDEN_RELEASE_V2"
_RUN = r"([1-9][0-9]{0,18})"
APPROVE_V2 = re.compile(
    r"APPROVE_FOXDEN_RELEASE_V2 " + re.escape(TAG) + r" run=" + _RUN + r"\." + _RUN +
    r" intent=(sha256:[0-9a-f]{64}) lifecycle=([1-9][0-9]{0,9}):(sha256:[0-9a-f]{64})"
    r" expires=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\Z")
REVOKE_V2 = re.compile(r"REVOKE_FOXDEN_RELEASE_V2 run=" + _RUN + r"\." + _RUN + r"\Z")

ABSENT, TAG_ONLY, DRAFT_PARTIAL, DRAFT_COMPLETE, PUBLISHED, CONFLICT = (
    "ABSENT", "TAG_ONLY", "DRAFT_PARTIAL", "DRAFT_COMPLETE", "PUBLISHED", "CONFLICT")
STATE_RANK = {ABSENT: 0, TAG_ONLY: 1, DRAFT_PARTIAL: 2, DRAFT_COMPLETE: 3,
              PUBLISHED: 4}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def release_body(root: Path) -> str:
    """The one defined representation of the approved release notes.

    The exact UTF-8 text of ``release-notes.md`` with trailing newlines
    removed. Carriage returns and NUL are refused rather than normalized, and
    the body is compared for exact equality everywhere (identity, draft
    creation, classification, recovery and final verification). GitHub's
    handling of whitespace in a release body is not documented as normalizing,
    so any remote difference is a conflict, never silently accepted.
    """
    raw = safe_file(root, "release-notes.md").read_bytes()
    require(b"\r" not in raw and b"\x00" not in raw,
            "Release notes contain carriage returns or NUL bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReleaseBlocked("Release notes are not valid UTF-8") from exc
    body = text.rstrip("\n")
    require(bool(body.strip()), "Release notes are empty")
    return body


def content_identity(summary: dict, root: Path, source_sha: str,
                     r4_id: int) -> tuple[dict, str]:
    """Stable release-content document and canonical digest (no run data)."""
    assets = expected_assets(root)
    document = {
        "schema": CONTENT_SCHEMA, "repository": REPOSITORY, "version": VERSION,
        "tag": TAG, "source_sha": source_sha,
        "release_lock_sha256": "sha256:" + summary["lock_sha256"],
        "r4_run_id": r4_id,
        "r4_evidence_sha256": sha256_bytes(
            safe_file(root, "release-ready.json").read_bytes()),
        "asset_manifest_sha256": "sha256:" + assets["assets.sha256"],
        "release_notes_sha256": sha256_bytes(release_body(root).encode("utf-8")),
    }
    return document, canonical_hash(document)


def authorization_intent(content: dict, content_digest: str, lifecycle: dict,
                         run_id: int, attempt: int,
                         approval_issue: int) -> tuple[dict, str]:
    """Run-specific authorization document and its canonical digest."""
    require(canonical_hash(content) == content_digest,
            "Release-content digest does not match its document")
    require(type(run_id) is int and run_id > 0 and type(attempt) is int
            and attempt > 0 and type(approval_issue) is int and approval_issue > 0
            and type(lifecycle.get("lifecycle_sequence")) is int
            and lifecycle["lifecycle_sequence"] > 0
            and valid_digest(lifecycle.get("lifecycle_sha256")),
            "Invalid run-bound authorization inputs")
    document = {
        "schema": AUTHORIZATION_SCHEMA, "content": content,
        "content_sha256": content_digest,
        "lifecycle_sequence": lifecycle["lifecycle_sequence"],
        "lifecycle_sha256": lifecycle["lifecycle_sha256"],
        "r5_run_id": run_id, "r5_run_attempt": attempt,
        "approval_issue": approval_issue,
    }
    return document, canonical_hash(document)


def parse_directive(body: str) -> dict:
    text = body.strip()
    match = APPROVE_V2.fullmatch(text)
    if match:
        return {"kind": "approve", "run": int(match[1]), "attempt": int(match[2]),
                "intent": match[3], "sequence": int(match[4]),
                "lifecycle_sha256": match[5], "expires": match[6]}
    match = REVOKE_V2.fullmatch(text)
    if match:
        return {"kind": "revoke", "run": int(match[1]), "attempt": int(match[2])}
    raise ReleaseBlocked("Malformed or ambiguous owner publication directive")


def validate_authorization_v2(comments: list, *, owner: str, run_id: int,
                              attempt: int, intent_digest: str, lifecycle: dict,
                              preflight_completed_at: str,
                              now: dt.datetime,
                              observed: dict | None = None) -> dict:
    """Newest applicable owner directive must be a valid run-bound approval.

    Only owner-authored comments carrying the v2 marker take part; anything
    else is inert. An owner-authored marker comment that does not parse is
    refused rather than guessed at. Directives naming another run or attempt
    are ignored, so concurrent runs cannot authorize or revoke one another.
    """
    require(isinstance(owner, str) and owner.casefold() == REPOSITORY.split("/")[0].casefold(),
            "Unexpected owner identity")
    require(isinstance(comments, list), "Approval comments unavailable")
    applicable = []
    seen_ids = set()
    current: dict = {}
    for comment in comments:
        require(isinstance(comment, dict), "Malformed approval comment")
        body = comment.get("body")
        if not isinstance(body, str) or DIRECTIVE_MARKER not in body:
            continue
        user = comment.get("user")
        login = user.get("login") if isinstance(user, dict) else None
        if not isinstance(login, str) or login.casefold() != owner.casefold():
            continue
        directive = parse_directive(body)
        if (directive["run"], directive["attempt"]) != (run_id, attempt):
            continue
        ident = comment.get("id")
        require(type(ident) is int and ident > 0 and ident not in seen_ids,
                "Missing or duplicate approval comment identity")
        seen_ids.add(ident)
        created = utc_instant(comment.get("created_at"))
        require(comment.get("author_association") == "OWNER",
                "Publication directive author is not the repository OWNER")
        require(comment.get("updated_at") == comment.get("created_at"),
                "Publication directive was edited after creation")
        applicable.append((created, ident, directive))
        current[ident] = (comment["created_at"], sha256_bytes(body.encode("utf-8")))
    if observed is not None:
        # Anything this attempt has already seen must still be there, unchanged:
        # deleting an observed revocation can never silently restore an approval.
        for ident, signature in observed.items():
            require(current.get(ident) == signature,
                    "A previously observed owner directive was deleted or changed")
        observed.update(current)
    require(bool(applicable), "No run-bound owner publication approval for this run")
    created, _, newest = max(applicable, key=lambda item: (item[0], item[1]))
    require(newest["kind"] == "approve",
            "Run-bound publication approval was revoked")
    require(created > utc_instant(preflight_completed_at),
            "Approval predates completion of this attempt's preflight")
    expires = utc_instant(newest["expires"])
    require(created < expires <= created + MAX_APPROVAL_LIFETIME,
            "Approval lifetime is invalid or exceeds 24 hours")
    require(created <= now < expires, "Approval is expired or not yet valid")
    require(newest["intent"] == intent_digest,
            "Approval does not match the recomputed publication intent")
    require(newest["sequence"] == lifecycle["lifecycle_sequence"]
            and newest["lifecycle_sha256"] == lifecycle["lifecycle_sha256"],
            "Approval does not match the verified lifecycle identity")
    return newest


TAGGER_NAME = "github-actions[bot]"
TAGGER_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"


def annotated_tag_sha(expected: dict) -> str:
    """Git object id of the exact annotated tag this run asks GitHub to create.

    Used only as a read-only probe after a lost response; the fixed tagger
    time makes it deterministic. If GitHub serializes differently the probe
    simply finds nothing and the run stops without repeating the write.
    """
    raw = ("object " + expected["source_sha"] + "\ntype commit\ntag " + TAG +
           "\ntagger " + TAGGER_NAME + " <" + TAGGER_EMAIL + "> " +
           str(expected["tagger_epoch"]) + " +0000\n\n" +
           expected["tag_message"] + "\n").encode("utf-8")
    return hashlib.sha1(b"tag " + str(len(raw)).encode() + b"\0" + raw,
                        usedforsecurity=False).hexdigest()  # git object id


def validate_tag_object(tag: object, expected: dict, sha: object) -> None:
    """The returned annotated tag object must be exactly the approved one."""
    target = tag.get("object") if isinstance(tag, dict) else None
    require(valid_sha(sha) and isinstance(tag, dict) and isinstance(target, dict)
            and tag.get("sha") == sha and tag.get("tag") == TAG
            and target.get("type") == "commit"
            and target.get("sha") == expected["source_sha"]
            and str(tag.get("message", "")).rstrip("\n") == expected["tag_message"],
            "Annotated tag object differs from the approved publication identity")


def expected_release(content_digest: str, source_sha: str, root: Path,
                     tagger_epoch: int | None = None) -> dict:
    return {
        "source_sha": source_sha, "content_digest": content_digest,
        "tagger_epoch": int(time.time()) if tagger_epoch is None else tagger_epoch,
        "tag_message": ("Fox Den Media " + TAG +
                        " - separately approved immutable release\n\n"
                        "foxden-release-content: " + content_digest),
        "title": RELEASE_TITLE,
        "notes": release_body(root),
        "assets": expected_assets(root),
    }


def classify_remote_state(snapshot: dict, expected: dict) -> dict:
    """Deterministic, side-effect-free reconciliation of remote release state.

    Anything that is not exactly an expected prefix of the publication is
    CONFLICT. Malformed API data raises: ambiguity never becomes a state.
    """
    require(isinstance(snapshot, dict) and isinstance(snapshot.get("releases"), list),
            "Incomplete remote release snapshot")

    def result(state, reason="", release=None, missing=()):
        return {"state": state, "reason": reason,
                "release_id": release.get("id") if release else None,
                "missing": sorted(missing),
                "present": (len(expected["assets"]) - len(missing)) if release else 0}
    ref = snapshot.get("tag_ref")
    releases = snapshot["releases"]
    if ref is None:
        return result(ABSENT) if not releases else result(
            CONFLICT, "A release exists although the release tag does not")
    obj = ref.get("object") if isinstance(ref, dict) else None
    if not (isinstance(obj, dict) and ref.get("ref") == "refs/tags/" + TAG):
        return result(CONFLICT, "Malformed release tag reference")
    if obj.get("type") != "tag":
        return result(CONFLICT, "Release tag is lightweight, not annotated")
    tag = snapshot.get("tag")
    target = tag.get("object") if isinstance(tag, dict) else None
    if not (isinstance(tag, dict) and isinstance(target, dict)
            and tag.get("tag") == TAG and tag.get("sha") == obj.get("sha")):
        return result(CONFLICT, "Annotated tag object differs from its reference")
    if target.get("type") != "commit" or target.get("sha") != expected["source_sha"]:
        return result(CONFLICT, "Annotated tag does not target the approved commit")
    if str(tag.get("message", "")).rstrip("\n") != expected["tag_message"]:
        return result(CONFLICT, "Tag does not carry this release-content identity")
    if not releases:
        return result(TAG_ONLY)
    if len(releases) != 1:
        return result(CONFLICT, "Multiple releases claim the release tag")
    release = releases[0]
    if not (isinstance(release, dict) and release.get("tag_name") == TAG
            and release.get("name") == expected["title"]
            and release.get("prerelease") is False
            and release.get("body") == expected["notes"]):
        return result(CONFLICT, "Release metadata or notes differ from the approved content")
    assets = release.get("assets")
    if not isinstance(assets, list):
        return result(CONFLICT, "Release assets are unavailable")
    seen = set()
    for item in assets:
        if not (isinstance(item, dict) and isinstance(item.get("name"), str)):
            return result(CONFLICT, "Malformed release asset metadata")
        name = item["name"]
        if name in seen:
            return result(CONFLICT, "Duplicate release asset: " + name)
        seen.add(name)
        if name not in expected["assets"]:
            return result(CONFLICT, "Foreign release asset: " + name)
        if item.get("state") != "uploaded":
            return result(CONFLICT, "Asset upload is not complete: " + name)
        if item.get("digest") != "sha256:" + expected["assets"][name]:
            return result(CONFLICT, "Asset digest differs from approved content: " + name)
    missing = set(expected["assets"]) - seen
    draft = release.get("draft")
    if draft is True:
        return result(DRAFT_PARTIAL if missing else DRAFT_COMPLETE,
                      release=release, missing=missing)
    if draft is False:
        return result(CONFLICT, "Published release is incomplete: " +
                      ", ".join(sorted(missing)), release, missing) if missing \
            else result(PUBLISHED, release=release)
    return result(CONFLICT, "Release draft state is ambiguous")


def _progress(state: dict) -> tuple[int, int]:
    return STATE_RANK[state["state"]], state["present"]


def _fingerprint(snapshot: dict, release_id: object) -> str | None:
    """Identity of the exact release (and its assets) an action targets."""
    for release in snapshot.get("releases", []):
        if isinstance(release, dict) and release.get("id") == release_id:
            return canonical_hash({
                "id": release_id, "draft": release.get("draft"),
                "name": release.get("name"), "body": release.get("body"),
                "assets": sorted((str(a.get("id")), str(a.get("name")),
                                  str(a.get("digest")), str(a.get("state")))
                                 for a in release.get("assets") or []
                                 if isinstance(a, dict))})
    return None


def select_action(state: dict, snapshot: dict, tag_object: str | None,
                  tag_attempted: bool) -> dict:
    """The single next write for an observed state, and what identifies it."""
    name = state["state"]
    if name == ABSENT:
        require(not (tag_attempted and tag_object is None),
                "Annotated tag object outcome is unknown; not repeating the write")
        if tag_object is None:
            return {"step": "create annotated tag object", "key": ("tag-object",)}
        return {"step": "create annotated tag reference",
                "key": ("tag-ref", tag_object)}
    if name == TAG_ONLY:
        return {"step": "create draft release", "key": ("draft",)}
    fingerprint = _fingerprint(snapshot, state["release_id"])
    if name == DRAFT_PARTIAL:
        asset = state["missing"][0]
        return {"step": "upload asset " + asset,
                "key": ("upload", state["release_id"], asset, fingerprint)}
    return {"step": "publish draft release",
            "key": ("publish", state["release_id"], fingerprint)}


def _observe(remote, expected: dict) -> tuple[dict, dict]:
    snapshot = remote.snapshot()
    return snapshot, classify_remote_state(snapshot, expected)


def reconcile_publication(*, expected: dict, remote, authorize,
                          assets_dir: Path) -> list[str]:
    """Drive remote state forward, one independently authorized write at a time.

    Every actual GitHub write (tag object, tag reference, draft, each asset,
    publish) follows the same sequence: select from the observed state;
    ``authorize(step)`` (slow, re-verifies everything); **re-observe** and
    require the very same action and target; write; re-read and re-classify.
    A write that did not visibly advance the state is never repeated. Orphaned
    tag objects are left in place; nothing is deleted or force-moved. The
    interval between the final re-observation and the write cannot be made
    atomic over the REST API.
    """
    writes: list[str] = []
    tag_object = None
    tag_attempted = False
    snapshot, state = _observe(remote, expected)
    for _ in range(len(expected["assets"]) + 10):
        if state["state"] == PUBLISHED:
            return writes
        require(state["state"] != CONFLICT,
                "Remote release state conflict; no mutation performed: " +
                state["reason"])
        action = select_action(state, snapshot, tag_object, tag_attempted)
        step = action["step"]
        authorize(step)
        snapshot, state = _observe(remote, expected)   # freshest read before the write
        require(state["state"] != CONFLICT,
                "Remote release state conflict before '" + step + "': " +
                state["reason"])
        require(state["state"] != PUBLISHED and
                select_action(state, snapshot, tag_object, tag_attempted)["key"]
                == action["key"],
                "Remote state changed while authorizing; '" + step +
                "' is no longer applicable")
        before = _progress(state)
        failure = None
        if action["key"][0] == "tag-object":
            tag_attempted = True
            try:
                tag_object = remote.create_tag_object(expected)
            except (ReleaseBlocked, OSError) as exc:
                failure = exc
                probe = annotated_tag_sha(expected)
                if remote.read_tag_object(probe) is None:
                    raise ReleaseBlocked(
                        "'" + step + "' had no observable effect (" + str(exc) +
                        "); not repeating the write") from exc
                tag_object = probe
            writes.append(step)
            validate_tag_object(remote.read_tag_object(tag_object), expected, tag_object)
            snapshot, state = _observe(remote, expected)
            continue
        if action["key"][0] == "tag-ref":
            validate_tag_object(remote.read_tag_object(tag_object), expected, tag_object)
            action_call = lambda: remote.create_tag_ref(tag_object)
        elif action["key"][0] == "draft":
            action_call = lambda: remote.create_draft(expected)
        elif action["key"][0] == "upload":
            asset = action["key"][2]
            path = assets_dir / asset
            require(path.is_file() and not path.is_symlink()
                    and hash_file(path) == expected["assets"][asset],
                    "Local release asset differs from approved content: " + asset)
            action_call = lambda: remote.upload_asset(action["key"][1], asset, path)
        else:
            action_call = lambda: remote.publish(action["key"][1])
        try:
            action_call()
        except (ReleaseBlocked, OSError) as exc:
            failure = exc
        writes.append(step)
        if action["key"][0] == "tag-ref":
            tag_object = None
            tag_attempted = False
        snapshot, state = _observe(remote, expected)
        require(state["state"] != CONFLICT,
                "Remote release state conflict after '" + step + "': " + state["reason"])
        require(_progress(state) > before,
                "'" + step + "' had no observable effect" +
                (" (" + str(failure) + ")" if failure else "") +
                "; not repeating the write")
    raise ReleaseBlocked("Publication did not converge")


API_ROOT = "https://api.github.com/"
UPLOAD_ROOT = "https://uploads.github.com/"


def api_write(method: str, url: str, *, body: dict | None = None,
              raw: bytes | None = None, content_type: str = "application/json") -> dict:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    require(bool(token), "Missing GitHub Actions API token")
    payload = json.dumps(body).encode("utf-8") if raw is None else raw
    request = urllib.request.Request(
        url, data=payload, method=method,
        headers={"Accept": "application/vnd.github+json",
                 "Authorization": "Bearer " + token,
                 "Content-Type": content_type,
                 "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            data = json.load(response)
    except urllib.error.HTTPError as err:
        raise ReleaseBlocked("GitHub write API failed (HTTP " + str(err.code) + ")") from err
    except (TimeoutError, urllib.error.URLError, ValueError) as err:
        raise ReleaseBlocked("GitHub write API outcome unknown") from err
    require(isinstance(data, dict), "Malformed GitHub write response")
    return data


class GitHubRemote:
    """The only code that mutates GitHub release state."""
    base = "repos/" + REPOSITORY + "/"

    def snapshot(self) -> dict:
        ref = api(self.base + "git/ref/tags/" + TAG, missing_ok=True)
        tag = None
        if isinstance(ref, dict) and isinstance(ref.get("object"), dict) \
                and ref["object"].get("type") == "tag":
            require(valid_sha(ref["object"].get("sha")), "Malformed release tag object")
            tag = api(self.base + "git/tags/" + ref["object"]["sha"])
        everything = pages(self.base + "releases")  # includes drafts (push access)
        releases = []
        for item in everything:
            require(isinstance(item, dict), "Malformed release listing")
            if item.get("tag_name") == TAG:
                require(type(item.get("id")) is int, "Malformed release identity")
                item = dict(item, assets=pages(
                    self.base + "releases/" + str(item["id"]) + "/assets"))
                releases.append(item)
        return {"tag_ref": ref, "tag": tag, "releases": releases}

    def create_tag_object(self, expected: dict) -> str:
        stamp = dt.datetime.fromtimestamp(
            expected["tagger_epoch"], dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        created = api_write("POST", API_ROOT + self.base + "git/tags", body={
            "tag": TAG, "message": expected["tag_message"] + "\n",
            "object": expected["source_sha"], "type": "commit",
            "tagger": {"name": TAGGER_NAME, "email": TAGGER_EMAIL, "date": stamp}})
        require(valid_sha(created.get("sha")), "Malformed annotated tag response")
        return created["sha"]

    def read_tag_object(self, sha: str) -> dict | None:
        require(valid_sha(sha), "Malformed annotated tag object id")
        found = api(self.base + "git/tags/" + sha, missing_ok=True)
        require(found is None or isinstance(found, dict),
                "Malformed annotated tag object")
        return found

    def create_tag_ref(self, sha: str) -> None:
        require(valid_sha(sha), "Malformed annotated tag object id")
        api_write("POST", API_ROOT + self.base + "git/refs",
                  body={"ref": "refs/tags/" + TAG, "sha": sha})

    def create_draft(self, expected: dict) -> None:
        api_write("POST", API_ROOT + self.base + "releases", body={
            "tag_name": TAG, "target_commitish": expected["source_sha"],
            "name": expected["title"], "body": expected["notes"],
            "draft": True, "prerelease": False})

    def upload_asset(self, release_id: int, name: str, path: Path) -> None:
        query = urllib.parse.urlencode({"name": name})
        api_write("POST", UPLOAD_ROOT + self.base + "releases/" + str(release_id) +
                  "/assets?" + query, raw=path.read_bytes(),
                  content_type="application/octet-stream")

    def publish(self, release_id: int) -> None:
        api_write("PATCH", API_ROOT + self.base + "releases/" + str(release_id),
                  body={"draft": False, "prerelease": False})


# --- protection self-verification (before, and at, every write) -----------
#
# Mandatory (fail closed): required reviewers present; deployment restricted
# to the single branch policy ``main``; an active ``refs/tags/v*`` ruleset
# with no exclusions, no bypass actors, restricting update and deletion;
# immutable releases enabled. The owner-approved single-owner policy is also
# mandatory and fail closed (no advisory tier remains): ``prevent_self_review``
# explicitly false, ``can_admins_bypass`` explicitly false, and the repository
# owner among the required reviewers.

def validate_publication_environment(env: object, policies: object) -> None:
    """Enforce the owner-approved single-owner environment policy (D-F03-03).

    Every condition is mandatory and fail-closed: a missing, malformed or
    ambiguous field is a refusal, never a default. Environment approval and the
    owner's run-bound comment are two controls operated by the same human; this
    check does not present them as independent human authorization.
    """
    require(isinstance(env, dict) and env.get("name") == PUBLICATION_ENVIRONMENT,
            "Publication environment is unavailable")
    rules = [r for r in env.get("protection_rules") or []
             if isinstance(r, dict) and r.get("type") == "required_reviewers"]
    require(len(rules) == 1,
            "Publication environment must have exactly one required-reviewers rule")
    rule = rules[0]
    reviewers = rule.get("reviewers")
    require(isinstance(reviewers, list) and bool(reviewers) and all(
        isinstance(item, dict) and item.get("type") in ("User", "Team")
        and isinstance(item.get("reviewer"), dict)
        and type(item["reviewer"].get("id")) is int
        and isinstance(item["reviewer"].get("login", ""), str)
        for item in reviewers),
        "Publication environment has no identifiable required reviewers")
    require(rule.get("prevent_self_review") is False,
            "Publication environment must explicitly set prevent_self_review=false "
            "(approved single-owner approval model)")
    require(env.get("can_admins_bypass") is False,
            "Publication environment must explicitly disable administrator bypass")
    owner = REPOSITORY.split("/")[0].casefold()
    require(any(item.get("type") == "User" and
                str(item["reviewer"].get("login", "")).casefold() == owner
                for item in reviewers),
            "The repository owner must be a required reviewer of the "
            "publication environment")
    branch_policy = env.get("deployment_branch_policy")
    require(isinstance(branch_policy, dict)
            and branch_policy.get("custom_branch_policies") is True
            and branch_policy.get("protected_branches") is False,
            "Publication environment is not restricted to a custom branch policy")
    listed = policies.get("branch_policies") if isinstance(policies, dict) else None
    require(isinstance(listed, list) and len(listed) == 1
            and isinstance(listed[0], dict) and listed[0].get("name") == "main"
            and listed[0].get("type") == "branch"
            and policies.get("total_count") == 1,
            "Publication environment is not restricted to main only")


def validate_tag_ruleset(rulesets: object, pattern: str = "refs/tags/v*") -> None:
    require(isinstance(rulesets, list), "Release tag rulesets are unavailable")
    hidden = False
    for ruleset in rulesets:
        if not isinstance(ruleset, dict) or ruleset.get("target") != "tag" \
                or ruleset.get("enforcement") != "active":
            continue
        ref_name = (ruleset.get("conditions") or {}).get("ref_name") or {}
        types = {r.get("type") for r in ruleset.get("rules") or []
                 if isinstance(r, dict)}
        include = ref_name.get("include") or []
        covers = ((pattern in include or "~ALL" in include)
                  and ref_name.get("exclude") == []
                  and {"deletion", "update"} <= types)
        if covers and "bypass_actors" not in ruleset:
            # GitHub omits the field for a caller without write access to the
            # ruleset. Omitted is never treated as an empty list.
            hidden = True
            continue
        # Both fields must be present and explicit; neither is ever defaulted.
        if (covers and ruleset.get("bypass_actors") == []
                and ruleset.get("current_user_can_bypass") == "never"):
            return
    if hidden:
        raise ReleaseBlocked(
            "Release tag ruleset bypass actors were omitted by GitHub: the "
            "protection-check credential lacks write access to the ruleset, so "
            "an empty bypass list cannot be proven (omitted is not empty)")
    raise ReleaseBlocked("No active release tag ruleset restricts update and "
                         "deletion of " + pattern + " without exclusion or bypass "
                         "(bypass actors are visible only to tokens with write "
                         "access to the ruleset)")


NONCE_PATTERN = init_authorization.NONCE_REF_PREFIX + "*"


def validate_nonce_ruleset(rulesets: object) -> None:
    """Consumed initialization nonces must not be deletable/updatable (that would re-enable replay),
    and creation by the job token must stay allowed (the post-publication consume is a creation)."""
    validate_tag_ruleset(rulesets, NONCE_PATTERN)
    for ruleset in rulesets:  # type: ignore[union-attr]
        if not isinstance(ruleset, dict) or ruleset.get("enforcement") != "active" \
                or ruleset.get("target") != "tag":
            continue
        include = ((ruleset.get("conditions") or {}).get("ref_name") or {}).get("include") or []
        types = {r.get("type") for r in ruleset.get("rules") or [] if isinstance(r, dict)}
        if (NONCE_PATTERN in include or "~ALL" in include) and "creation" in types:
            raise ReleaseBlocked("A tag ruleset restricts creation of " + NONCE_PATTERN +
                                 ": the initialization nonce could not be consumed")


def validate_immutable_releases(doc: object) -> None:
    require(isinstance(doc, dict) and doc.get("enabled") is True,
            "Immutable releases are not enabled")


PROTECTION_TOKEN_ENV = "RELEASE_PROTECTION_CHECK_TOKEN"


def protection_check_token() -> str:
    """Environment-only credential used by the protection check and nothing else.

    It must be present, a single non-blank token, and different from the job
    token and from the Variables-read token: a missing secret never falls back
    to the job token (which cannot see ruleset bypass actors), and one secret
    is never reused across purposes. The value is never echoed.
    """
    token = os.environ.get(PROTECTION_TOKEN_ENV)
    require(isinstance(token, str) and bool(token.strip()),
            "Missing protected protection-check credential " + PROTECTION_TOKEN_ENV)
    require(token == token.strip() and not any(c.isspace() for c in token),
            PROTECTION_TOKEN_ENV + " is malformed")
    for other in ("GH_TOKEN", "GITHUB_TOKEN", "SECURITY_DISPOSITION_STATE_READ_TOKEN"):
        require(token != os.environ.get(other),
                PROTECTION_TOKEN_ENV + " must be a dedicated credential, not "
                "the job token or the Variables-read token")
    return token


def verify_environment() -> None:
    """Live protection check; never cached, repeated before every write.

    Every call here, and only these calls, use the dedicated protection-check
    credential. No path falls back to the job token.
    """
    token = protection_check_token()
    base = "repos/" + REPOSITORY + "/"
    env_path = base + "environments/" + PUBLICATION_ENVIRONMENT
    validate_publication_environment(
        api(env_path, token=token),
        api(env_path + "/deployment-branch-policies", token=token))
    detailed = []
    for item in pages(base + "rulesets?targets=tag&includes_parents=true",
                      token=token):
        require(isinstance(item, dict) and type(item.get("id")) is int
                and item.get("source_type") in ("Repository", "Organization"),
                "Release tag ruleset listing is malformed")
        if item["source_type"] == "Organization":
            require(isinstance(item.get("source"), str) and item["source"],
                    "Inherited ruleset source is unavailable")
            path = "orgs/" + item["source"] + "/rulesets/" + str(item["id"])
        else:
            path = base + "rulesets/" + str(item["id"])
        detailed.append(api(path, token=token))
    validate_tag_ruleset(detailed)
    validate_nonce_ruleset(detailed)
    validate_immutable_releases(api(base + "immutable-releases", token=token))


RATE_FLOOR = 150


def check_rate_budget() -> None:
    """Stop before a write when too little API budget remains to finish safely.

    ``/rate_limit`` does not itself consume the rate limit. A partial,
    non-conflicting publication simply resumes under a new approval later.
    """
    data = api("rate_limit")
    core = (data.get("resources") or {}).get("core") if isinstance(data, dict) else None
    require(isinstance(core, dict) and type(core.get("remaining")) is int,
            "GitHub API rate budget is unavailable")
    require(core["remaining"] >= RATE_FLOOR,
            "GitHub API budget too low to continue safely (" +
            str(core["remaining"]) + " remaining); resume in a new attempt")


# --- authorization before every mutation ------------------------------------

class AuthorizationContext:
    """Everything needed to re-authorize one run before each actual write.

    ``recheck()`` must re-verify, from live sources and for every write
    without exception (asset uploads included), the F-04 lifecycle, the
    protected-source state, every release readiness gate (source checks,
    Issue #18, release blockers, the R4 run) and the release evidence, and
    return ``{"lifecycle": {...}, "content": {...}}``. The authorization
    intent is then recomputed from those fresh values.

    Revocation is sticky within an attempt: once any authorization check
    fails, every later call fails without re-reading, and a directive that
    was observed once may never disappear or change. A new attempt always
    needs a new explicit owner approval.
    """

    def __init__(self, *, owner, run_id, attempt, approval_issue,
                 preflight_completed_at, fetch_comments, recheck, now=None,
                 rate_check=None):
        self.owner = owner
        self.run_id, self.attempt = run_id, attempt
        self.approval_issue = approval_issue
        self.preflight_completed_at = preflight_completed_at
        self.fetch_comments = fetch_comments
        self.recheck = recheck
        self.now = now or (lambda: dt.datetime.now(dt.timezone.utc))
        self.rate_check = rate_check or (lambda: None)
        self.failed: str | None = None
        self.observed: dict = {}


def authorize_mutation(ctx: AuthorizationContext, step: str,
                       verify_protections=lambda: None) -> dict:
    """Authorize exactly one GitHub write; raises to stop publication."""
    require(ctx.failed is None, "Authorization already failed in this attempt (" +
            str(ctx.failed) + "); a new attempt and a new approval are required")
    try:
        ctx.rate_check()
        verify_protections()
        fresh = ctx.recheck()
        content = fresh["content"]
        _, intent = authorization_intent(
            content, canonical_hash(content), fresh["lifecycle"], ctx.run_id,
            ctx.attempt, ctx.approval_issue)
        return validate_authorization_v2(
            ctx.fetch_comments(), owner=ctx.owner, run_id=ctx.run_id,
            attempt=ctx.attempt, intent_digest=intent, lifecycle=fresh["lifecycle"],
            preflight_completed_at=ctx.preflight_completed_at, now=ctx.now(),
            observed=ctx.observed)
    except ReleaseBlocked as exc:
        ctx.failed = str(exc)
        raise


def run_publication(*, expected: dict, remote, ctx: AuthorizationContext,
                    verify_env, assets_dir: Path) -> list[str]:
    verify_env()  # fail fast; repeated, uncached, before every single write
    return reconcile_publication(
        expected=expected, remote=remote,
        authorize=lambda step: authorize_mutation(ctx, step, verify_env),
        assets_dir=assets_dir)


# --- production wiring ------------------------------------------------------

def run_identity() -> tuple[int, int]:
    run = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    require(re.fullmatch(r"[1-9][0-9]*", run) is not None
            and re.fullmatch(r"[1-9][0-9]*", attempt) is not None,
            "Missing or malformed workflow run identity")
    return int(run), int(attempt)


def preflight_completion(run_id: int, attempt: int) -> str:
    data = api("repos/" + REPOSITORY + "/actions/runs/" + str(run_id) +
               "/attempts/" + str(attempt) + "/jobs?per_page=100")
    jobs = data.get("jobs") if isinstance(data, dict) else None
    require(isinstance(jobs, list) and data.get("total_count") == len(jobs) <= 100,
            "Workflow job list is unavailable or incomplete")
    match = [j for j in jobs if isinstance(j, dict)
             and j.get("name") == PREFLIGHT_JOB_NAME]
    require(len(match) == 1, "Preflight job for this attempt not found")
    job = match[0]
    require(job.get("status") == "completed" and job.get("conclusion") == "success"
            and job.get("run_attempt") == attempt
            and isinstance(job.get("completed_at"), str),
            "Preflight did not complete successfully in this attempt")
    utc_instant(job["completed_at"])
    return job["completed_at"]


def approval_comments(issue_number: int) -> list:
    issue = api("repos/" + REPOSITORY + "/issues/" + str(issue_number))
    require(isinstance(issue, dict) and issue.get("pull_request") is None
            and issue.get("state") == "open",
            "Release approval target is not an open issue")
    return pages("repos/" + REPOSITORY + "/issues/" + str(issue_number) + "/comments")


def tag_object_cache():
    """Git tag objects are content-addressed, so reads can be reused safely."""
    cache: dict = {}

    def cached(path: str, **kwargs):
        if re.search(r"/git/tags/[0-9a-f]{40}\Z", path):
            if path not in cache:
                cache[path] = api(path, **kwargs)
            return cache[path]
        return api(path, **kwargs)
    return cached


def make_recheck(args, material: dict, authorized: dict):
    """Complete late gate for each write: F-04, source, readiness, evidence.

    No write kind is exempt: every tag, reference, draft, asset upload and
    publish runs the identical chain. Request-budget pressure is handled by
    the rate floor (fail closed and resume under a new approval), never by
    skipping a check.
    """
    import functools
    from scripts import lifecycle_final_gate as gate
    from scripts import lifecycle_ledger as ledger_reader
    from scripts import verify_security_dispositions as verifier
    cached = tag_object_cache()
    token = os.environ.get("SECURITY_DISPOSITION_STATE_READ_TOKEN")
    require(bool(token), "Missing protected, read-only latest owner-state credential")
    delivery_api = functools.partial(api, token=token)

    def recheck() -> dict:
        state = material["state"]
        try:
            fresh_state = gate.final_gate(
                repository=REPOSITORY, source_sha=args.source_sha,
                workflow_sha=os.environ.get("GITHUB_SHA", ""),
                key_policy_bytes=material["key_policy"],
                lifecycle_bytes=state["SECURITY_DISPOSITION_LIFECYCLE_B64"],
                lifecycle_signature=state["SECURITY_DISPOSITION_LIFECYCLE_SIG_B64"].decode("ascii"),
                trust_bytes=state["SECURITY_DISPOSITION_TRUST_B64"],
                owner_state=material["owner_state"], bound_results=[],
                api=cached, delivery_api=delivery_api)
        except (gate.FinalGateError, verifier.DispositionError,
                ledger_reader.LedgerError, UnicodeError) as exc:
            raise ReleaseBlocked("Lifecycle or protected-source state no longer "
                                 "acceptable: " + str(exc)) from exc
        # The same live readiness check the preflight uses: workflow identity,
        # VERSION, adopted policy, main tip, complete source check history,
        # Issue #18, release blockers and the R4 run.
        live_check(args.source_sha, args.r4_run_id)
        summary = validate_bundle(args.evidence_dir, args.source_sha, args.r4_run_id)
        content, _ = content_identity(summary, args.evidence_dir,
                                      args.source_sha, args.r4_run_id)
        return {"lifecycle": {"lifecycle_sequence": fresh_state["lifecycle_sequence"],
                              "lifecycle_sha256": fresh_state["lifecycle_sha256"]},
                "content": content}
    return recheck


def intent_summary(args, summary: dict, lifecycle: dict) -> str:
    run_id, attempt = run_identity()
    require(args.approval_issue > 0, "Approval issue required to emit the intent")
    content, content_digest = content_identity(
        summary, args.evidence_dir, args.source_sha, args.r4_run_id)
    _, intent = authorization_intent(content, content_digest, lifecycle, run_id,
                                     attempt, args.approval_issue)
    state = classify_remote_state(
        GitHubRemote().snapshot(),
        expected_release(content_digest, args.source_sha, args.evidence_dir))
    require(state["state"] != CONFLICT,
            "Remote release state conflict: " + state["reason"])
    return "\n".join((
        "### R5 publication intent (run " + str(run_id) + ", attempt " + str(attempt) + ")",
        "", "- release-content identity: `" + content_digest + "`",
        "- authorization intent: `" + intent + "`",
        "- verified lifecycle: `" + str(lifecycle["lifecycle_sequence"]) + ":" +
        lifecycle["lifecycle_sha256"] + "`",
        "- remote release state (read-only; drafts may be hidden from this token): `" + state["state"] + "`", "",
        "Compare the lifecycle with your own record, then post on issue #" +
        str(args.approval_issue) + " (expiry at most 24 hours ahead):", "",
        "    APPROVE_FOXDEN_RELEASE_V2 " + TAG + " run=" + str(run_id) + "." +
        str(attempt) + " intent=" + intent + " lifecycle=" +
        str(lifecycle["lifecycle_sequence"]) + ":" + lifecycle["lifecycle_sha256"] +
        " expires=<UTC YYYY-MM-DDTHH:MM:SSZ>", "",
        "Revoke with: `REVOKE_FOXDEN_RELEASE_V2 run=" + str(run_id) + "." +
        str(attempt) + "`", ""))


def initialization_nonce_store() -> init_authorization.NonceStore:
    return init_authorization.GitRefNonceStore(
        REPOSITORY, lambda path: api(path, missing_ok=True),
        lambda path, body: api_write("POST", API_ROOT + path, body=body))


def verify_initialization_at_publish(root: Path, source_sha: str, lifecycle: dict,
                                     store: init_authorization.NonceStore,
                                     now: str | None = None) -> dict:
    """Final publication-time check: signature, 24 h freshness, bindings, unconsumed nonce."""
    now = now or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lock_raw = safe_file(root, "release-lock.json").read_bytes()
    try:
        lock = contracts.verify_lock_bytes(lock_raw)
        return init_authorization.verify_first_release(
            document_raw=safe_file(root, "integration/first-release-initialization.json").read_bytes(),
            signature_raw=safe_file(root, "integration/first-release-initialization-signature.json").read_bytes(),
            lock_raw=lock_raw, receipt_raw=safe_file(root, "integration/rollback-report.json").read_bytes(),
            baseline_sha256=contracts.rollback_binding(lock)[1], source_sha=source_sha, now=now,
            key_policy=json.loads(source_key_policy(source_sha)),
            lifecycle_sequence=lifecycle["lifecycle_sequence"], store=store)
    except contracts.ContractError as exc:
        raise ReleaseBlocked("First-release initialization refused: " + exc.code) from None


def consume_initialization_nonce(store, authorization: dict, source_sha: str) -> None:
    # Post-publication bookkeeping, not a release mutation: it is not part of the owner-approved F-03
    # intent, but it re-verifies the full protection environment first and fails with an explicit message.
    try:
        verify_environment()
        store.consume(authorization["nonce"], source_sha=source_sha)
    except init_authorization.NonceReplay:
        raise ReleaseBlocked("Initialization nonce was consumed concurrently") from None
    except Exception as exc:  # noqa: BLE001 - never a raw error after a successful publication
        raise ReleaseBlocked(
            "Release published but the initialization nonce was NOT consumed (" + type(exc).__name__ +
            "): do not re-run publication; the owner must reconcile the nonce ref "
            + init_authorization.NONCE_REF_PREFIX + "<nonce> manually") from None


def publish_command(args, summary: dict, store: init_authorization.NonceStore | None = None) -> None:
    run_id, attempt = run_identity()
    require(args.approval_issue > 0, "Approval issue required for publication")
    verify_environment()
    material: dict = {}
    lifecycle = revalidate_current_dispositions(
        args.evidence_dir, summary, args.source_sha, latest=True, capture=material)
    store = store or initialization_nonce_store()
    authorization = verify_initialization_at_publish(args.evidence_dir, args.source_sha, lifecycle, store)
    live_check(args.source_sha, args.r4_run_id)
    content, content_digest = content_identity(
        summary, args.evidence_dir, args.source_sha, args.r4_run_id)
    expected = expected_release(content_digest, args.source_sha, args.evidence_dir)
    staged = {p.name: hash_file(p) for p in args.assets_dir.iterdir()
              if p.is_file() and not p.is_symlink()} if args.assets_dir.is_dir() else {}
    require(staged == expected["assets"],
            "Staged release assets differ from the verified R4 bundle")
    ctx = AuthorizationContext(
        owner=REPOSITORY.split("/")[0], run_id=run_id, attempt=attempt,
        approval_issue=args.approval_issue,
        preflight_completed_at=preflight_completion(run_id, attempt),
        fetch_comments=lambda: approval_comments(args.approval_issue),
        recheck=make_recheck(args, material, lifecycle),
        rate_check=check_rate_budget)
    writes = run_publication(expected=expected, remote=GitHubRemote(), ctx=ctx,
                             verify_env=verify_environment,
                             assets_dir=args.assets_dir)
    # Single use: consumed only after the publication it authorized succeeded, so a failed attempt
    # can be retried inside the same 24 h window; the immutable 1.0.0 tag bounds any later replay.
    consume_initialization_nonce(store, authorization, args.source_sha)
    print("R5 publication reconciled; writes: " + (", ".join(writes) or "none"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("live", "bundle", "registry", "assets", "environment", "publish", "published", "dispositions", "extracted"))
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--r4-run-id", required=True, type=int)
    parser.add_argument("--evidence-dir", type=Path, default=Path("release-evidence"))
    parser.add_argument("--assets-dir", type=Path, default=Path("release-assets"))
    parser.add_argument("--approval-issue", type=int, default=0)
    parser.add_argument("--final", action="store_true", help="Require the live owner state (publication job)")
    parser.add_argument("--emit-intent", action="store_true", help="Print the run-bound publication intent (preflight)")
    args = parser.parse_args()
    try:
        require(valid_sha(args.source_sha) and args.r4_run_id > 0,
                "Invalid source commit or R4 run ID")
        if args.command == "extracted":
            validate_extracted_artifact(args.evidence_dir)
        elif args.command == "environment":
            verify_environment()
        elif args.command == "published":
            verify_signed_release_ready(args.evidence_dir, args.source_sha, args.r4_run_id)
            check_published(args.source_sha, args.evidence_dir, args.r4_run_id)
        elif args.command == "live":
            live_check(args.source_sha, args.r4_run_id)
        elif args.command in ("bundle", "registry", "assets", "dispositions", "publish"):
            verify_signed_release_ready(args.evidence_dir, args.source_sha, args.r4_run_id)
            summary = validate_bundle(args.evidence_dir, args.source_sha, args.r4_run_id)
            if args.command == "publish":
                publish_command(args, summary)
            if args.command == "dispositions":
                lifecycle = revalidate_current_dispositions(
                    args.evidence_dir, summary, args.source_sha, latest=args.final)
                print("R5 verified owner lifecycle sequence " +
                      str(lifecycle["lifecycle_sequence"]) + " " +
                      lifecycle["lifecycle_sha256"])
                if args.emit_intent:
                    text = intent_summary(args, summary, lifecycle)
                    print(text)
                    target = os.environ.get("GITHUB_STEP_SUMMARY")
                    if target:
                        with open(target, "a", encoding="utf-8") as stream:
                            stream.write(text + "\n")
            if args.command == "registry":
                verify_registry({"images": summary["images"]}, args.source_sha)
            elif args.command == "assets":
                stage_assets(args.evidence_dir, args.assets_dir)
        print("R5 " + args.command + " checks passed")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print("R5 BLOCKED: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
