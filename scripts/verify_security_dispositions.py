"""Independent, fail-closed synthetic-capable R4/R5 disposition verifier.

This verifies local evidence and independent Ed25519 signatures. Callers MUST
independently authenticate R3/scan runs, approved lock and workflow OIDC
attestations; a JSON context alone is not GitHub provenance.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REPOSITORY = "ItsFoxxin/Fox_Den_Media"
REVIEW_WORKFLOW = ".github/workflows/security-disposition-review.yml"
PRODUCER_WORKFLOW = ".github/workflows/trivy-digest-security.yml"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
COMPONENT = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")
PROOF = re.compile(r"proofs/[a-z0-9_-]+\.json\Z")
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
CONTEXT_FIELDS = {"schema_version", "repository", "source_sha", "producer_actor",
                  "release_lock_sha256", "r3_run_id", "scan_run_id",
                  "scanner_metadata_sha256", "images"}
IMAGE_FIELDS = {"image_repository", "manifest_digest", "platform_digest",
                "trivy_report_sha256", "spdx_sbom_sha256"}
DOCUMENT_FIELDS = {"schema_version", "repository", "source_sha", "producer_actor",
                   "release_lock_sha256", "r3_run_id", "scan_run_id",
                   "created_at", "reviewed_at", "expires_at", "records"}
SUBJECT_FIELDS = {"component", "result_index", "vulnerability_index",
                  "cve_id", "target", "ecosystem", "package_name",
                  "installed_version", "finding_sha256", "image_repository",
                  "manifest_digest", "platform_digest",
                  "trivy_report_sha256", "spdx_sbom_sha256"}
RECORD_FIELDS = {"status", "subject", "proof_path", "proof_sha256", "reviewer_id"}
PROOF_FIELDS = {"schema_version", "kind", "source_sha", "release_lock_sha256",
                "r3_run_id", "scan_run_id", "image_repository", "manifest_digest",
                "platform_digest", "finding_sha256", "reference_url",
                "reference_sha256", "verification_method", "binary_sha256",
                "installed_version", "technical_basis"}


class DispositionError(ValueError):
    """A missing, ambiguous or unauthenticated fact blocks acceptance."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise DispositionError(reason)


def keys(obj: object, exact: set[str], label: str) -> dict:
    require(type(obj) is dict and set(obj) == exact, "Invalid " + label + " keys")
    return obj


def nonempty(value: object, label: str) -> str:
    require(type(value) is str and bool(value.strip()) and
            "*" not in value and "?" not in value, "Invalid " + label)
    return value


def digest(value: object, label: str) -> str:
    require(type(value) is str and bool(DIGEST.fullmatch(value)), "Invalid " + label)
    return value


def integer(value: object, label: str, minimum: int = 1) -> int:
    require(type(value) is int and value >= minimum, "Invalid " + label)
    return value


def is_schema_version(value: object, expected: int) -> bool:
    """Reject booleans as schema versions; Python treats True == 1 as true."""
    return type(value) is int and value == expected


def load_json(path: Path, *, scanner_evidence: bool = False) -> dict:
    """Only original scanner evidence may contain finite JSON decimal numbers."""
    return loads_json(path.read_bytes(), scanner_evidence=scanner_evidence)


def loads_json(raw: bytes, *, scanner_evidence: bool = False) -> dict:
    """Strict JSON object from bytes: no duplicate keys, floats or NaN."""
    require(len(raw) <= 32 * 1024 * 1024, "Oversized JSON evidence")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON key")
            result[key] = value
        return result
    def reject(_):
        raise DispositionError("Unsupported floating-point or nonfinite JSON")
    def finite_decimal(value):
        number = float(value)
        require(math.isfinite(number), "Nonfinite scanner JSON number")
        return number
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                         parse_float=finite_decimal if scanner_evidence else reject,
                         parse_constant=reject)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise DispositionError("Invalid UTF-8 JSON") from exc
    require(type(obj) is dict, "JSON root must be object")
    return obj


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def canonical_digest(obj: object) -> str:
    return "sha256:" + hashlib.sha256(canonical(obj)).hexdigest()


def raw_digest(path: Path) -> str:
    require(path.is_file() and not path.is_symlink(), "Missing or symlinked evidence")
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def timestamp(value: object) -> datetime:
    require(type(value) is str and bool(re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value)), "Invalid UTC timestamp")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except ValueError as exc:
        raise DispositionError("Invalid UTC calendar timestamp") from exc


def verify_sig(public_pem: str, signature: str, domain: bytes,
               subject_hash: str) -> bytes:
    digest(subject_hash, "signature subject")
    try:
        key = serialization.load_pem_public_key(public_pem.encode("ascii"))
        require(isinstance(key, Ed25519PublicKey), "Non-Ed25519 trust key")
        value = base64.b64decode(signature, validate=True)
        require(len(value) == 64, "Wrong Ed25519 signature size")
        key.verify(value, domain + bytes.fromhex(subject_hash[7:]))
        return key.public_bytes(encoding=serialization.Encoding.Raw,
                                format=serialization.PublicFormat.Raw)
    except (ValueError, UnicodeError, binascii.Error, InvalidSignature,
            TypeError) as exc:
        raise DispositionError("Invalid or unauthorized Ed25519 signature") from exc


def validate_trust(trust: dict) -> tuple[dict, dict]:
    keys(trust, {"schema_version", "repository", "review_workflow",
                 "producer_workflow", "reviewers", "owner"}, "trust policy")
    require(is_schema_version(trust["schema_version"], 1) and trust["repository"] == REPOSITORY and
            trust["review_workflow"] == REVIEW_WORKFLOW and
            trust["producer_workflow"] == PRODUCER_WORKFLOW,
            "Unauthorized repository or signer workflow")
    reviewers = trust["reviewers"]
    require(type(reviewers) is dict, "Missing independent reviewer trust")
    seen_keys = set()
    for identity, info in reviewers.items():
        require(type(identity) is str and
                bool(re.fullmatch(r"github:[A-Za-z0-9-]{1,39}", identity)),
                "Unrecognized reviewer identity")
        keys(info, {"key_id", "public_key_pem"}, "reviewer trust")
        nonempty(info["key_id"], "reviewer key id")
        nonempty(info["public_key_pem"], "reviewer public key")
        require(info["key_id"] not in seen_keys, "Duplicate trusted key ID")
        seen_keys.add(info["key_id"])
    owner = keys(trust["owner"], {"identity", "key_id", "public_key_pem"}, "owner trust")
    require(owner["identity"] == "github:ItsFoxxin", "Unrecognized repository owner")
    nonempty(owner["key_id"], "owner key ID")
    nonempty(owner["public_key_pem"], "owner public key")
    require(owner["identity"] not in reviewers and owner["key_id"] not in seen_keys,
            "Reviewer and owner cannot share identity/key ID")
    return reviewers, owner


def validate_signatures(document: dict, signatures: dict, trust: dict,
                        needs_owner: bool) -> None:
    reviewers, owner = validate_trust(trust)
    keys(signatures, {"schema_version", "document_sha256", "signatures"}, "signatures")
    require(is_schema_version(signatures["schema_version"], 1) and
            signatures["document_sha256"] == canonical_digest(document),
            "Modified disposition document or incorrect signature subject")
    entries = signatures["signatures"]
    require(type(entries) is list, "Invalid signatures list")
    valid_reviewers = set()
    owner_valid = False
    owner_key_bytes = serialization.load_pem_public_key(
        owner["public_key_pem"].encode("ascii")).public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    seen_entries = set()
    domain = b"foxden.dispositions.v1\n"
    for entry in entries:
        keys(entry, {"role", "identity", "key_id", "signature_base64"}, "signature entry")
        role = entry["role"]
        identity = entry["identity"]
        require(type(role) is str and role in {"reviewer", "owner"} and
                type(identity) is str and (role, identity) not in seen_entries,
                "Unrecognized or duplicated signing principal")
        seen_entries.add((role, identity))
        if role == "reviewer":
            require(identity in reviewers, "Unauthorized reviewer")
            info = reviewers[identity]
            require(entry["key_id"] == info["key_id"], "Reviewer key mismatch")
            key_bytes = serialization.load_pem_public_key(
                info["public_key_pem"].encode("ascii")).public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw)
            require(key_bytes != owner_key_bytes, "Reviewer shares owner key")
            verify_sig(info["public_key_pem"], entry["signature_base64"],
                       domain, signatures["document_sha256"])
            valid_reviewers.add(identity)
        else:
            require(identity == owner["identity"] and
                    entry["key_id"] == owner["key_id"], "Unauthorized owner")
            verify_sig(owner["public_key_pem"], entry["signature_base64"],
                       domain, signatures["document_sha256"])
            owner_valid = True
    requested = {rec["reviewer_id"] for rec in document["records"]}
    require(requested == valid_reviewers, "Missing or unassigned independent reviewer")
    require(not needs_owner or owner_valid,
            "CRITICAL NOT AFFECTED requires separately signed owner concurrence")


# ---------------------------------------------------------------------------
# Owner lifecycle v2: pinned key policy, owner-bound trust and ledger chain.
#
# Authenticity is anchored in the pinned key policy read from authenticated
# protected source. Monotonic latest state is anchored in the append-only
# lifecycle tag ledger. The lifecycle/trust repository variables are only
# delivery copies and must equal the verified ledger head.
# ---------------------------------------------------------------------------

LIFECYCLE_SCHEMA = 2
LIFECYCLE_DOMAIN = b"foxden.lifecycle.v2\n"
LIFECYCLE_FIELDS = {"schema_version", "repository", "sequence",
                    "previous_lifecycle_sha256", "issued_at", "expires_at",
                    "owner_key_id", "key_policy_sha256", "trust_sha256",
                    "revoked_document_sha256", "superseded_document_sha256"}
LIFECYCLE_MAX_VALIDITY = timedelta(hours=24)
GENESIS_PREVIOUS = "sha256:" + "0" * 64
KEY_POLICY_PURPOSE = "foxden.lifecycle-signing.v1"
KEY_POLICY_FIELDS = {"schema_version", "repository", "purpose",
                     "policy_version", "keys"}
POLICY_KEY_FIELDS = {"key_id", "algorithm", "public_key_raw_hex",
                     "fingerprint_sha256", "valid_from_sequence",
                     "revoked_from_sequence"}
LEDGER_FIELDS = {"schema_version", "repository", "ref_prefix",
                 "next_sequence_absent", "entries"}
LEDGER_ENTRY_FIELDS = {"ref", "tag_object_sha", "target_type",
                       "tag_target_type", "tag_target_sha", "message"}
LEDGER_REF_PREFIX = "refs/tags/lifecycle/v2/"
LEDGER_REF = re.compile(r"refs/tags/lifecycle/v2/([0-9]{9})\Z")
LEDGER_MESSAGE_HEADER = "foxden-lifecycle-v2"
# Hard fail-closed cap. Every record costs one REST request per full read and
# B, C and R4 each read the ledger twice under the 1,000 requests/hour
# GITHUB_TOKEN budget; see docs/security/owner-lifecycle-v2.md (capacity).
MAX_LEDGER_ENTRIES = 400
LEDGER_MAINTENANCE_THRESHOLD = 200
GIT_OBJECT_SHA = re.compile(r"[0-9a-f]{40}\Z")
OWNER_STATE_FIELDS = {"schema_version", "lifecycle_sequence", "lifecycle_sha256",
                      "key_policy_sha256", "trust_sha256", "owner_key_id",
                      "revoked_document_sha256", "superseded_document_sha256",
                      "expires_at"}
KEY_ID = re.compile(r"[a-z0-9][a-z0-9._-]{2,63}\Z")


def ledger_ref(sequence: int) -> str:
    """The only ledger tag name a lifecycle sequence may occupy."""
    integer(sequence, "lifecycle sequence")
    require(sequence < 10 ** 9, "Lifecycle sequence exceeds ledger name space")
    return LEDGER_REF_PREFIX + format(sequence, "09d")


def parse_canonical_json(text: object, label: str) -> dict:
    """Strict JSON whose bytes must already be the canonical encoding."""
    require(type(text) is str, "Invalid " + label)
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON key in " + label)
            result[key] = value
        return result
    def reject(_):
        raise DispositionError("Unsupported number in " + label)
    try:
        obj = json.loads(text, object_pairs_hook=pairs, parse_float=reject,
                         parse_constant=reject)
    except json.JSONDecodeError as exc:
        raise DispositionError("Malformed " + label) from exc
    require(type(obj) is dict and canonical(obj) == text.encode("utf-8"),
            "Non-canonical " + label + " encoding")
    return obj


def validate_key_policy(policy: dict) -> dict[str, dict]:
    """Pinned lifecycle-signing keys from authenticated protected source.

    Keys are never deleted: retired or compromised keys stay listed with
    revoked_from_sequence so that historical ledger links remain verifiable.
    An empty key list is the unprovisioned state and always fails closed.
    """
    keys(policy, KEY_POLICY_FIELDS, "owner lifecycle key policy")
    require(is_schema_version(policy["schema_version"], 1) and
            policy["repository"] == REPOSITORY and
            policy["purpose"] == KEY_POLICY_PURPOSE,
            "Unsupported owner lifecycle key policy")
    integer(policy["policy_version"], "key policy version")
    entries = policy["keys"]
    require(type(entries) is list, "Invalid pinned owner key list")
    require(len(entries) > 0,
            "No owner lifecycle signing key is provisioned; lifecycle blocked")
    result: dict[str, dict] = {}
    raw_seen = set()
    for entry in entries:
        keys(entry, POLICY_KEY_FIELDS, "pinned owner key")
        key_id = entry["key_id"]
        require(type(key_id) is str and bool(KEY_ID.fullmatch(key_id)) and
                key_id not in result, "Invalid or duplicate pinned key ID")
        require(entry["algorithm"] == "ed25519", "Pinned key is not Ed25519")
        raw_hex = entry["public_key_raw_hex"]
        require(type(raw_hex) is str and
                bool(re.fullmatch(r"[0-9a-f]{64}", raw_hex)),
                "Invalid pinned Ed25519 public key")
        raw = bytes.fromhex(raw_hex)
        require(entry["fingerprint_sha256"] ==
                "sha256:" + hashlib.sha256(raw).hexdigest(),
                "Pinned key fingerprint does not match public key")
        require(raw not in raw_seen, "Duplicate pinned owner key")
        raw_seen.add(raw)
        start = integer(entry["valid_from_sequence"], "key validity start")
        end = entry["revoked_from_sequence"]
        require(end is None or (type(end) is int and end > start),
                "Invalid pinned key revocation sequence")
        try:
            public_key = Ed25519PublicKey.from_public_bytes(raw)
        except ValueError as exc:
            raise DispositionError("Invalid pinned Ed25519 public key") from exc
        result[key_id] = {"raw": raw, "key": public_key, "start": start,
                          "end": end}
    return result


def raw_public_key(public_pem: str) -> bytes:
    try:
        key = serialization.load_pem_public_key(public_pem.encode("ascii"))
    except (ValueError, UnicodeError, TypeError) as exc:
        raise DispositionError("Invalid trusted public key") from exc
    require(isinstance(key, Ed25519PublicKey), "Non-Ed25519 trust key")
    return key.public_bytes(encoding=serialization.Encoding.Raw,
                            format=serialization.PublicFormat.Raw)


def validate_lifecycle_record(lifecycle: dict) -> None:
    """Structure, canonical fields and validity period; no clock check."""
    require(type(lifecycle) is dict, "Invalid lifecycle")
    if lifecycle.get("schema_version") == 1 and type(
            lifecycle.get("schema_version")) is int:
        raise DispositionError(
            "Lifecycle v1 is no longer accepted; owner lifecycle v2 required")
    keys(lifecycle, LIFECYCLE_FIELDS, "lifecycle")
    require(is_schema_version(lifecycle["schema_version"], LIFECYCLE_SCHEMA) and
            lifecycle["repository"] == REPOSITORY,
            "Unknown lifecycle version or repository")
    sequence = integer(lifecycle["sequence"], "lifecycle sequence")
    require(sequence < 10 ** 9, "Lifecycle sequence exceeds ledger name space")
    digest(lifecycle["previous_lifecycle_sha256"], "previous lifecycle digest")
    require((sequence == 1) == (lifecycle["previous_lifecycle_sha256"] ==
                                GENESIS_PREVIOUS),
            "Genesis/predecessor lifecycle digest mismatch")
    issued = timestamp(lifecycle["issued_at"])
    expires = timestamp(lifecycle["expires_at"])
    require(timedelta(0) < expires - issued <= LIFECYCLE_MAX_VALIDITY,
            "Invalid lifecycle validity period")
    require(type(lifecycle["owner_key_id"]) is str and
            bool(KEY_ID.fullmatch(lifecycle["owner_key_id"])),
            "Invalid lifecycle owner key ID")
    digest(lifecycle["key_policy_sha256"], "lifecycle key policy digest")
    digest(lifecycle["trust_sha256"], "lifecycle trust digest")
    for field in ("revoked_document_sha256", "superseded_document_sha256"):
        records = lifecycle[field]
        require(type(records) is list and len(records) == len(set(map(str, records))),
                "Duplicate/ambiguous lifecycle hashes")
        for value in records:
            digest(value, "lifecycle disposition digest")
        require(records == sorted(records),
                "Lifecycle revocation lists must be sorted")


def verify_lifecycle_signature(lifecycle: dict, signature_text: object,
                               pinned: dict[str, dict]) -> None:
    """Historical key validity: the signing key must cover this sequence."""
    key_id = lifecycle["owner_key_id"]
    require(key_id in pinned, "Lifecycle signed by an unpinned owner key")
    entry = pinned[key_id]
    sequence = lifecycle["sequence"]
    require(entry["start"] <= sequence and
            (entry["end"] is None or sequence < entry["end"]),
            "Owner key was not valid for this lifecycle sequence")
    require(type(signature_text) is str, "Invalid lifecycle signature")
    try:
        value = base64.b64decode(signature_text.strip(), validate=True)
        require(len(value) == 64, "Wrong Ed25519 signature size")
        entry["key"].verify(value, LIFECYCLE_DOMAIN +
                            bytes.fromhex(canonical_digest(lifecycle)[7:]))
    except (ValueError, binascii.Error, InvalidSignature, TypeError) as exc:
        raise DispositionError("Invalid or unauthorized lifecycle signature") from exc


def parse_ledger_message(message: object) -> tuple[dict, str]:
    """Annotated tag message: header, canonical lifecycle JSON, signature."""
    require(type(message) is str, "Malformed lifecycle ledger record")
    body = message[:-1] if message.endswith("\n") else message
    lines = body.split("\n")
    require(len(lines) == 3 and lines[0] == LEDGER_MESSAGE_HEADER and
            bool(re.fullmatch(r"[A-Za-z0-9+/]{86}==", lines[2])),
            "Malformed lifecycle ledger record")
    return parse_canonical_json(lines[1], "lifecycle ledger record"), lines[2]


def ledger_message(lifecycle: dict, signature_text: str) -> str:
    """Exact tag message the owner signing process must record."""
    return (LEDGER_MESSAGE_HEADER + "\n" + canonical(lifecycle).decode("ascii") +
            "\n" + signature_text.strip() + "\n")


def verify_ledger_history(ledger: dict, pinned: dict[str, dict]) -> list[tuple[dict, str]]:
    """Historical signature and continuity validation (no freshness).

    Expired records remain valid historical links. Every link must be
    contiguous from genesis, predecessor-bound, signed by a key pinned for
    its sequence, monotonic in time and cumulative in revocations.
    """
    keys(ledger, LEDGER_FIELDS, "lifecycle ledger")
    require(is_schema_version(ledger["schema_version"], 1) and
            ledger["repository"] == REPOSITORY and
            ledger["ref_prefix"] == LEDGER_REF_PREFIX,
            "Unsupported lifecycle ledger snapshot")
    entries = ledger["entries"]
    require(type(entries) is list and 0 < len(entries) <= MAX_LEDGER_ENTRIES,
            "Lifecycle ledger is empty, unavailable or oversized")
    require(ledger["next_sequence_absent"] is True,
            "Lifecycle ledger completeness was not proven")
    chain: list[tuple[dict, str]] = []
    previous = None
    for position, entry in enumerate(entries, start=1):
        keys(entry, LEDGER_ENTRY_FIELDS, "lifecycle ledger entry")
        match = LEDGER_REF.fullmatch(entry["ref"]) if type(entry["ref"]) is str else None
        require(match is not None and int(match.group(1)) == position,
                "Missing, reordered or misnamed lifecycle ledger record")
        require(entry["target_type"] == "tag" and
                type(entry["tag_object_sha"]) is str and
                bool(GIT_OBJECT_SHA.fullmatch(entry["tag_object_sha"])),
                "Lifecycle ledger record is not an annotated tag")
        # Target contract: an annotated ledger tag must point at a commit
        # object. No particular commit is required, so legitimate history
        # stays valid after main advances; the record content is the message.
        require(entry["tag_target_type"] == "commit" and
                type(entry["tag_target_sha"]) is str and
                bool(GIT_OBJECT_SHA.fullmatch(entry["tag_target_sha"])),
                "Lifecycle ledger tag target is not a well-formed commit")
        lifecycle, signature_text = parse_ledger_message(entry["message"])
        validate_lifecycle_record(lifecycle)
        require(lifecycle["sequence"] == position,
                "Lifecycle ledger name and sequence disagree")
        verify_lifecycle_signature(lifecycle, signature_text, pinned)
        if previous is None:
            require(lifecycle["previous_lifecycle_sha256"] == GENESIS_PREVIOUS,
                    "Lifecycle ledger does not start at genesis")
        else:
            require(lifecycle["previous_lifecycle_sha256"] ==
                    canonical_digest(previous),
                    "Broken lifecycle predecessor continuity")
            require(timestamp(lifecycle["issued_at"]) >=
                    timestamp(previous["issued_at"]),
                    "Lifecycle issued before its predecessor")
            for field in ("revoked_document_sha256", "superseded_document_sha256"):
                require(set(previous[field]) <= set(lifecycle[field]),
                        "Lifecycle dropped an earlier revocation or supersession")
        chain.append((lifecycle, signature_text))
        previous = lifecycle
    return chain


def verify_owner_state(*, lifecycle: dict, lifecycle_signature: str,
                       trust: dict, key_policy: dict, ledger: dict,
                       now: datetime) -> dict:
    """Authenticated current owner state, or a hard failure.

    1. Pinned key policy from protected source (C2: current policy only).
    2. Complete historical ledger chain (C3).
    3. Head freshness under the active policy.
    4. Head binds the current source key policy and the presented trust.
    5. The delivered lifecycle copy must be exactly the ledger head.
    """
    pinned = validate_key_policy(key_policy)
    chain = verify_ledger_history(ledger, pinned)
    head, head_signature = chain[-1]
    issued = timestamp(head["issued_at"])
    expires = timestamp(head["expires_at"])
    require(issued <= now < expires, "Missing, stale or future lifecycle")
    require(head["key_policy_sha256"] == canonical_digest(key_policy),
            "Ledger head was issued under a different owner key policy; "
            "stale source or unprovisioned key rotation")
    require(head["trust_sha256"] == canonical_digest(trust),
            "Reviewer trust document is not the owner-bound current trust")
    validate_lifecycle_record(lifecycle)
    if lifecycle["sequence"] < head["sequence"]:
        raise DispositionError("Rolled-back lifecycle: older than ledger head")
    if lifecycle["sequence"] > head["sequence"]:
        raise DispositionError("Lifecycle is not recorded in the ledger")
    require(canonical_digest(lifecycle) == canonical_digest(head),
            "Conflicting lifecycle for the ledger head sequence")
    require(type(lifecycle_signature) is str and
            lifecycle_signature.strip() == head_signature,
            "Delivered lifecycle signature differs from ledger head")
    owner_concurrence = raw_public_key(trust["owner"]["public_key_pem"])
    reviewer_raw = {raw_public_key(info["public_key_pem"])
                    for info in trust["reviewers"].values()}
    lifecycle_raw = {entry["raw"] for entry in pinned.values()}
    require(owner_concurrence not in lifecycle_raw and
            not (reviewer_raw & lifecycle_raw),
            "Lifecycle-signing key reused as a concurrence or reviewer key")
    return {
        "schema_version": 1,
        "lifecycle_sequence": head["sequence"],
        "lifecycle_sha256": canonical_digest(head),
        "key_policy_sha256": head["key_policy_sha256"],
        "trust_sha256": head["trust_sha256"],
        "owner_key_id": head["owner_key_id"],
        "revoked_document_sha256": list(head["revoked_document_sha256"]),
        "superseded_document_sha256": list(head["superseded_document_sha256"]),
        "expires_at": head["expires_at"],
    }


def require_owner_state_unchanged(initial: dict, fresh: dict) -> None:
    """Late revalidation: the result keeps the identity it was produced with.

    A different fresh state is never substituted for the attested one; any
    difference blocks so that the whole stage is re-run against new state.
    """
    for label, state in (("recorded", initial), ("fresh", fresh)):
        require(type(state) is dict and set(state) == OWNER_STATE_FIELDS and
                is_schema_version(state["schema_version"], 1),
                "Malformed " + label + " owner lifecycle state")
    require(fresh["lifecycle_sequence"] == initial["lifecycle_sequence"],
            "Lifecycle ledger head changed after verification")
    require(fresh["lifecycle_sha256"] == initial["lifecycle_sha256"],
            "Lifecycle ledger head content changed after verification")
    require(fresh["key_policy_sha256"] == initial["key_policy_sha256"],
            "Owner key policy changed after verification")
    require(fresh["trust_sha256"] == initial["trust_sha256"],
            "Reviewer trust changed after verification")
    require(fresh == initial, "Owner lifecycle state changed after verification")


def validate_lifecycle(owner_state: dict, document_hash: str) -> str:
    for field in ("revoked_document_sha256", "superseded_document_sha256"):
        require(document_hash not in owner_state[field],
                "Revoked or superseded disposition")
    return owner_state["lifecycle_sha256"]


def validate_lock_coverage(lock: dict, context: dict) -> None:
    """Check independently authenticated R2 lock against *every* scan subject."""
    keys(lock, {"schema_version", "version", "source_sha", "compose_sha256",
                "platform", "profiles", "images", "services", "rollback",
                "publisher"}, "release lock")
    require(is_schema_version(lock["schema_version"], 1) and lock["version"] == "1.0.0" and
            lock["platform"] == "linux/amd64" and
            lock["source_sha"] == context["source_sha"],
            "R2 release lock source/version/platform mismatch")
    publisher = keys(lock["publisher"], {"workflow", "run_id", "source_sha"},
                     "R3 publisher identity")
    integer(publisher["run_id"], "R3 publisher run ID")
    require(publisher["workflow"] == "ghcr-candidates.yml" and
            publisher["run_id"] == context["r3_run_id"] and
            publisher["source_sha"] == context["source_sha"],
            "R3 publisher is not bound to review context")
    locked = lock["images"]
    require(type(locked) is dict and len(locked) > 0 and
            set(locked) == set(context["images"]),
            "Missing, extra or unscanned locked image")
    services = lock["services"]
    require(type(services) is dict and
            set(services.values()) == set(locked),
            "Locked image coverage differs from enabled services")
    for component, record in locked.items():
        keys(record, {"ref", "platform", "platform_digest", "source_sha"},
             "locked OCI image")
        image = keys(context["images"][component], IMAGE_FIELDS, "locked scan image")
        require(record["platform"] == "linux/amd64" and
                record["ref"] == image["image_repository"] + "@" +
                image["manifest_digest"] and
                "sha256:" + record["platform_digest"] == image["platform_digest"],
                "Lock/scan OCI repository, manifest or platform mismatch")
        if component in {"portal", "music", "media"}:
            require(record["source_sha"] == context["source_sha"],
                    "First-party image not built from approved source")
        else:
            require(record["source_sha"] is None,
                    "Unexpected first-party source on upstream image")


def finding_subject(component: str, index: int, ordinal: int, result: dict,
                    vuln: dict, image: dict) -> dict:
    return {
        "component": component, "result_index": index, "vulnerability_index": ordinal,
        "cve_id": vuln["VulnerabilityID"], "target": result["Target"],
        "ecosystem": result["Type"], "package_name": vuln["PkgName"],
        "installed_version": vuln["InstalledVersion"],
        "finding_sha256": canonical_digest(vuln),
        "image_repository": image["image_repository"],
        "manifest_digest": image["manifest_digest"],
        "platform_digest": image["platform_digest"],
        "trivy_report_sha256": image["trivy_report_sha256"],
        "spdx_sbom_sha256": image["spdx_sbom_sha256"],
    }


def collect_findings(context: dict, evidence_dir: Path) -> dict:
    findings = {}
    identities = set()
    for component, image in context["images"].items():
        require(bool(COMPONENT.fullmatch(component)), "Invalid component path")
        keys(image, IMAGE_FIELDS, "image")
        nonempty(image["image_repository"], "image repository")
        require("@" not in image["image_repository"] and
                "/" in image["image_repository"], "Unpinned or malformed image repository")
        for field in IMAGE_FIELDS - {"image_repository"}:
            digest(image[field], "image " + field)
        report_path = evidence_dir / "reports" / (component + ".vuln.json")
        spdx_path = evidence_dir / "reports" / (component + ".sbom.spdx.json")
        require(raw_digest(report_path) == image["trivy_report_sha256"],
                "Modified original vulnerability report")
        require(raw_digest(spdx_path) == image["spdx_sbom_sha256"],
                "Modified original SPDX SBOM")
        sbom = load_json(spdx_path)
        require(sbom.get("spdxVersion") == "SPDX-2.3" and
                sbom.get("SPDXID") == "SPDXRef-DOCUMENT" and
                type(sbom.get("packages")) is list and len(sbom["packages"]) > 0,
                "Invalid SPDX evidence")
        report = load_json(report_path, scanner_evidence=True)
        require(report.get("ArtifactName") ==
                image["image_repository"] + "@" + image["manifest_digest"] and
                report.get("ArtifactType") == "container_image" and
                type(report.get("Results")) is list and len(report["Results"]) > 0,
                "Wrong report subject or absent Trivy results")
        for i, result in enumerate(report["Results"]):
            require(type(result) is dict and
                    type(result.get("Target")) is str and bool(result["Target"]) and
                    type(result.get("Type")) is str and bool(result["Type"]),
                    "Missing Trivy target/ecosystem")
            vulns = result.get("Vulnerabilities")
            require(vulns is None or type(vulns) is list,
                    "Invalid original vulnerability list")
            for j, vulnerability in enumerate(vulns or []):
                require(type(vulnerability) is dict and
                        type(vulnerability.get("VulnerabilityID")) is str and
                        bool(CVE.fullmatch(vulnerability["VulnerabilityID"])) and
                        type(vulnerability.get("PkgName")) is str and
                        bool(vulnerability["PkgName"]) and
                        type(vulnerability.get("InstalledVersion")) is str and
                        bool(vulnerability["InstalledVersion"]) and
                        type(vulnerability.get("Severity")) is str and
                        vulnerability["Severity"] in SEVERITIES,
                        "Unidentified or unknown severity/package finding")
                # Duplicate detection uses underlying identity, not mutable scanner metadata.
                # finding_subject() still binds the full canonical vulnerability hash.
                identity = (component, result["Target"], result["Type"],
                            vulnerability["VulnerabilityID"], vulnerability["PkgName"],
                            vulnerability["InstalledVersion"])
                require(identity not in identities, "Ambiguous duplicate finding identity")
                identities.add(identity)
                severity = vulnerability["Severity"]
                require(severity != "UNKNOWN", "UNKNOWN severity blocks acceptance")
                if severity in {"HIGH", "CRITICAL"}:
                    findings[(component, i, j)] = (
                        finding_subject(component, i, j, result, vulnerability, image),
                        severity)
    return findings


def validate_proof(record: dict, proof_dir: Path, context: dict) -> None:
    rel = record["proof_path"]
    require(type(rel) is str and bool(PROOF.fullmatch(rel)),
            "Unsafe or ambiguous proof path")
    proof_path = proof_dir / rel
    require(raw_digest(proof_path) == digest(record["proof_sha256"], "proof hash"),
            "Modified or missing proof bytes")
    proof = keys(load_json(proof_path), PROOF_FIELDS, "disposition proof")
    subject = record["subject"]
    integer(proof["r3_run_id"], "proof R3 run ID")
    integer(proof["scan_run_id"], "proof scan run ID")
    for k in ("source_sha", "release_lock_sha256", "r3_run_id", "scan_run_id"):
        require(proof[k] == context[k], "Proof for wrong source/lock/run")
    for k in ("image_repository", "manifest_digest", "platform_digest",
              "finding_sha256", "installed_version"):
        require(proof[k] == subject[k], "Proof not bound to exact finding/image")
    require(is_schema_version(proof["schema_version"], 1) and proof["kind"] == record["status"],
            "Proof type mismatch")
    for k in ("binary_sha256", "reference_sha256"):
        digest(proof[k], "proof " + k)
    url = nonempty(proof["reference_url"], "technical evidence URL")
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and bool(parsed.hostname) and
            not parsed.username and not parsed.password and not parsed.fragment,
            "Non-authoritative or malformed evidence URL")
    method = nonempty(proof["verification_method"], "technical proof method")
    require(len(method) >= 20 and not re.search(
        r"non.?reproduc|failed.?exploit|passing.?test|compensating.?control|no.?observed.?call",
        method, flags=re.I), "Inconclusive technical proof")
    basis = proof["technical_basis"]
    if record["status"] == "FIXED":
        require(basis == "authoritative-remediation-and-installed-image",
                "FIXED requires authoritative remediation and installed-image proof")
    else:
        require(basis in {"vulnerable-implementation-absent",
                          "non-bypassable-exclusion"},
                "NOT AFFECTED requires conclusive technical proof")


def verify(**kwargs) -> dict:
    """Independent disposition result; signed result schema is unchanged."""
    return verify_with_owner_state(**kwargs)[0]


def verify_with_owner_state(
        *, context: dict, dispositions: dict, signatures: dict, lifecycle: dict,
        lifecycle_signature: str, trust: dict, key_policy: dict, ledger: dict,
        evidence_dir: Path, proofs_dir: Path, lock_path: Path, scanner: dict,
        scanner_path: Path, exceptions: dict, expected_source_sha: str,
        expected_r3_run_id: int, expected_scan_run_id: int,
        expected_producer_actor: str,
        now: datetime | None = None) -> tuple[dict, dict]:
    now = now or datetime.now(timezone.utc)
    require(now.tzinfo is not None, "Validation clock must have timezone")
    now = now.astimezone(timezone.utc)
    keys(context, CONTEXT_FIELDS, "signed R4 evidence context")
    require(is_schema_version(context["schema_version"], 1) and
            context["repository"] == REPOSITORY and
            context["source_sha"] == expected_source_sha and
            bool(SHA.fullmatch(expected_source_sha)) and
            context["r3_run_id"] == expected_r3_run_id and
            context["scan_run_id"] == expected_scan_run_id and
            context["producer_actor"] == expected_producer_actor and
            type(context["producer_actor"]) is str and
            bool(re.fullmatch(r"github:[A-Za-z0-9-]{1,39}", context["producer_actor"])),
            "Wrong source/R3/scan/producer identity")
    integer(context["r3_run_id"], "R3 run")
    integer(context["scan_run_id"], "scan run")
    digest(context["release_lock_sha256"], "lock digest")
    digest(context["scanner_metadata_sha256"], "scanner digest")
    require(context["release_lock_sha256"] == raw_digest(lock_path) and
            context["scanner_metadata_sha256"] == raw_digest(scanner_path),
            "Modified release lock or scanner metadata")
    require(type(context["images"]) is dict and len(context["images"]) > 0,
            "No authenticated image subjects")
    validate_lock_coverage(load_json(lock_path), context)
    keys(exceptions, {"schema_version", "exceptions"}, "security exceptions")
    require(is_schema_version(exceptions["schema_version"], 1) and exceptions["exceptions"] == [],
            "Nonempty or unsupported security exceptions")
    require(scanner.get("Version") == "0.76.2" and
            type(scanner.get("VulnerabilityDB")) is dict and
            type(scanner["VulnerabilityDB"].get("Version")) is int and
            scanner["VulnerabilityDB"]["Version"] > 0,
            "Wrong scanner version or database schema")
    db_at = timestamp(scanner["VulnerabilityDB"].get("UpdatedAt"))
    require(timedelta(0) <= now - db_at <= timedelta(days=14),
            "Stale or future scanner database")
    findings = collect_findings(context, evidence_dir)
    keys(dispositions, DOCUMENT_FIELDS, "disposition document")
    require(is_schema_version(dispositions["schema_version"], 1) and
            dispositions["repository"] == context["repository"],
            "Unsupported disposition schema or repository")
    integer(dispositions["r3_run_id"], "disposition R3 run ID")
    integer(dispositions["scan_run_id"], "disposition scan run ID")
    for field in ("source_sha", "release_lock_sha256", "r3_run_id", "scan_run_id", "producer_actor"):
        require(dispositions[field] == context[field],
                "Disposition source/lock/R3/scan mismatch")
    created = timestamp(dispositions["created_at"])
    reviewed = timestamp(dispositions["reviewed_at"])
    expires = timestamp(dispositions["expires_at"])
    require(created <= reviewed <= now < expires and
            timedelta(0) < expires - reviewed <= timedelta(days=30),
            "Missing, expired, future or overlong security review")
    records = dispositions["records"]
    require(type(records) is list, "Invalid disposition records")
    required = set(findings)
    seen = set()
    paths = set()
    needs_owner = False
    for record in records:
        keys(record, RECORD_FIELDS, "review record")
        require(record["status"] in {"FIXED", "NOT_AFFECTED"},
                "Unsupported security disposition")
        subject = keys(record["subject"], SUBJECT_FIELDS, "finding subject")
        component = subject["component"]
        require(type(component) is str and component in context["images"],
                "Cross-image or nonexistent component")
        i = integer(subject["result_index"], "result index", 0)
        j = integer(subject["vulnerability_index"], "vulnerability index", 0)
        occurrence = (component, i, j)
        require(occurrence in required and occurrence not in seen,
                "Duplicate, missing or cross-image disposition occurrence")
        seen.add(occurrence)
        expected, severity = findings[occurrence]
        require(subject == expected, "Changed CVE/package/target/version/digest finding")
        require(record["proof_path"] not in paths, "Duplicate proof path")
        paths.add(record["proof_path"])
        nonempty(record["reviewer_id"], "reviewer identity")
        require(record["reviewer_id"] != context["producer_actor"],
                "Security producer cannot approve own disposition")
        validate_proof(record, proofs_dir, context)
        needs_owner |= severity == "CRITICAL" and record["status"] == "NOT_AFFECTED"
    require(seen == required, "Unresolved HIGH or CRITICAL finding")
    doc_hash = canonical_digest(dispositions)
    validate_signatures(dispositions, signatures, trust, needs_owner)
    owner_state = verify_owner_state(
        lifecycle=lifecycle, lifecycle_signature=lifecycle_signature,
        trust=trust, key_policy=key_policy, ledger=ledger, now=now)
    lifecycle_hash = validate_lifecycle(owner_state, doc_hash)
    return {
        "schema_version": 1, "decision": "pass",
        "disposition_document_sha256": doc_hash, "lifecycle_sha256": lifecycle_hash,
        "source_sha": context["source_sha"],
        "release_lock_sha256": context["release_lock_sha256"],
        "r3_run_id": context["r3_run_id"], "scan_run_id": context["scan_run_id"],
        "reviewed_at": dispositions["reviewed_at"],
        "expires_at": dispositions["expires_at"],
        "cleared_finding_count": len(seen), "image_count": len(context["images"]),
    }, owner_state



REVIEW_BINDING_FIELDS = {"schema_version", "artifact_name", "verification_file",
                         "verification_sha256", "dispositions_sha256",
                         "review_workflow", "review_run_id", "verified_at"}


def require_r4_contract_v2(contract: dict, review_result: dict,
                           verification_raw_bytes: bytes) -> None:
    """Consumer adapter: reject all v1 fallbacks; upstream still verifies OIDC."""
    require(type(contract) is dict and
            is_schema_version(contract.get("schema_version"), 2),
            "R4 v2 required: no v1-to-v2 fallback")
    binding = keys(contract.get("disposition_review"), REVIEW_BINDING_FIELDS,
                   "R4 v2 independent review binding")
    require(is_schema_version(binding["schema_version"], 1) and
            binding["artifact_name"] == "security-disposition-review-v1" and
            binding["verification_file"] == "disposition-verification.json" and
            binding["review_workflow"] == REVIEW_WORKFLOW and
            is_schema_version(review_result.get("schema_version"), 1) and
            review_result.get("decision") == "pass",
            "Unapproved or unverified R4 disposition review")
    integer(binding["review_run_id"], "independent review run ID")
    integer(review_result.get("r3_run_id"), "review result R3 run ID")
    integer(review_result.get("scan_run_id"), "review result scan run ID")
    timestamp(binding["verified_at"])
    digest(binding["verification_sha256"], "review result hash")
    digest(binding["dispositions_sha256"], "disposition document hash")
    require(binding["verification_sha256"] ==
            "sha256:" + hashlib.sha256(verification_raw_bytes).hexdigest() and
            binding["dispositions_sha256"] ==
            review_result.get("disposition_document_sha256"),
            "Changed signed review result/disposition hash")
    # A cryptographically authentic review-run attestation is still required
    # independently, including the exact source SHA and trusted run workflow.


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("verify")
    for name in ("context", "evidence-dir", "dispositions", "proofs-dir",
                 "signatures", "lifecycle", "lifecycle-signature", "trust",
                 "key-policy", "ledger",
                 "lock", "scanner", "exceptions", "expected-source-sha",
                 "expected-r3-run-id", "expected-scan-run-id", "expected-producer-actor", "output"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--owner-state-output",
                   help="Also write the verified lifecycle sequence/digest state")
    args = parser.parse_args()
    out = Path(args.output)
    out.unlink(missing_ok=True)
    state_out = Path(args.owner_state_output) if args.owner_state_output else None
    if state_out is not None:
        state_out.unlink(missing_ok=True)
    try:
        result, owner_state = verify_with_owner_state(
            context=load_json(Path(args.context)),
            dispositions=load_json(Path(args.dispositions)),
            signatures=load_json(Path(args.signatures)),
            lifecycle=load_json(Path(args.lifecycle)),
            lifecycle_signature=Path(args.lifecycle_signature).read_text(encoding="ascii"),
            trust=load_json(Path(args.trust)),
            key_policy=load_json(Path(args.key_policy)),
            ledger=load_json(Path(args.ledger)),
            evidence_dir=Path(args.evidence_dir), proofs_dir=Path(args.proofs_dir),
            lock_path=Path(args.lock),
            scanner=load_json(Path(args.scanner)), scanner_path=Path(args.scanner),
            exceptions=load_json(Path(args.exceptions)),
            expected_source_sha=args.expected_source_sha,
            expected_r3_run_id=int(args.expected_r3_run_id),
            expected_scan_run_id=int(args.expected_scan_run_id),
            expected_producer_actor=args.expected_producer_actor,
        )
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(canonical(result) + b"\n")
        if state_out is not None:
            state_out.parent.mkdir(parents=True, exist_ok=True)
            state_out.write_bytes(canonical(owner_state) + b"\n")
        return 0
    except (DispositionError, OSError, ValueError) as exc:
        print("security disposition verification failed: " + str(exc),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
