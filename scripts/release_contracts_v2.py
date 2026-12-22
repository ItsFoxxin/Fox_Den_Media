"""FR-01 contracts: release-lock v2, operational baseline v1, rollback receipt v2
and first-release initialization approval v1.

Structural and cross-field validation only. Nothing here proves that a baseline
was independently verified, that a signature is genuine or that a release is
authorized; later work packages (FR-02..FR-07) consume these contracts.
Historical release-lock v1 verification stays in scripts/release_lock.py and is
never reached from this module; an invalid v2 document never falls back to v1.
"""
from __future__ import annotations

import functools
import hashlib
import inspect
import json
import re
import time
from pathlib import Path
from typing import Any

from scripts.release_lock import (
    FIRST_PARTY, ROOT_KEYS as V1_ROOT_KEYS, UPSTREAM, ReleaseLockError, validate_lock,
)

# ----------------------------------------------------------------- vocabulary
ERROR_CODES = frozenset({
    "FR01_INPUT_TOO_LARGE", "FR01_INPUT_ENCODING", "FR01_INPUT_SYNTAX",
    "FR01_DUPLICATE_KEY", "FR01_NON_FINITE_NUMBER", "FR01_FLOAT_NOT_ALLOWED",
    "FR01_LIMIT_EXCEEDED", "FR01_SCHEMA_UNKNOWN", "FR01_SCHEMA_SHAPE",
    "FR01_FIELD_INVALID", "FR01_ROLLBACK_TARGET", "FR01_ROLLBACK_ORDER",
    "FR01_V1_COMPAT", "FR01_BINDING_MISMATCH", "FR01_DIGEST_CONFUSION",
    "FR01_EVIDENCE_INCOMPLETE", "FR01_APPROVAL_INVALID",
    "FR01_DISPOSITION_INVALID",
})
DISPOSITIONS = ("accepted", "rejected", "suspended")
# Only an `accepted` receipt may be consumed by R4 evidence; the others are
# terminal-for-this-attempt and must stop the pipeline (fail closed).
TARGET_INITIAL = "initial-operational-baseline"
TARGET_AUTH = "authenticated-release"
INITIAL_RELEASE = "1.0.0"
REPOSITORY = "ItsFoxxin/Fox_Den_Media"

LOCK_V2_SCHEMA = 2
BASELINE_SCHEMA = "foxden.operational-baseline.v1"
RECEIPT_SCHEMA = "foxden.rollback-receipt.v2"
INIT_SCHEMA = "foxden.first-release-initialization.v1"
CANONICAL_ALGORITHM = "foxden-canonical-json-v1"

MAX_LOCK_BYTES = 64 * 1024
MAX_BASELINE_BYTES = 256 * 1024
MAX_RECEIPT_BYTES = 32 * 1024
MAX_INIT_BYTES = 16 * 1024
MAX_DEPTH = 8
MAX_ITEMS = 512      # per array or object
MAX_STRING = 1024

SHA256 = re.compile(r"[0-9a-f]{64}\Z")
SHA1 = re.compile(r"[0-9a-f]{40}\Z")
CONFIG_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
REF = re.compile(r"([a-z0-9./_-]+)@sha256:([0-9a-f]{64})\Z")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9]Z\Z")  # seconds 00-59: no leap seconds
TOKEN = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}\Z")
ACTOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}\Z")
REPOSITORY_OWNER = "ItsFoxxin"  # == REPOSITORY.split("/")[0]; owner identity is pinned, never free-form

LOCK_V2_KEYS = V1_ROOT_KEYS  # same root key set; only schema_version/rollback change
TARGET_KEYS = {TARGET_INITIAL: {"target_type", "baseline_manifest_sha256"},
               TARGET_AUTH: {"target_type", "version", "lock_sha256"}}
PROFILES = ("music", "media", "browser", "jellyfin", "managed")
EVIDENCE_LAYERS = ("b04_metadata", "b05_isolation", "effective_access", "isolated_restore_runtime")
DATA_PROTECTION = ("in-backup", "independent-reference")
SOURCE_STATES = ("known", "unknown")
BASELINE_KEYS = {"schema_version", "repository", "release_version", "canonicalization",
                 "deployment", "source", "images", "effective_configuration",
                 "datasets", "evidence", "independent_review", "owner_acceptance"}
RECEIPT_KEYS = {"schema_version", "repository", "version", "source_sha", "lock_sha256",
                "rollback_target", "baseline_manifest_sha256", "disposition",
                "authenticated_by", "issued_at"}
INIT_PURPOSE = "first-release-initialization"
MAX_APPROVAL_WINDOW_SECONDS = 24 * 3600  # freshness bound (provisional; Coordinator to confirm)
INIT_KEYS = {"schema_version", "repository", "version", "purpose", "approved_source_sha",
             "baseline_manifest_sha256", "lock_sha256", "receipt_sha256", "eligibility",
             "owner", "approval_identity", "issued_at", "expires_at", "single_use_nonce"}
OWNER_KEYS = {"login", "identity_commitment_sha256"}


class ContractError(ReleaseLockError):
    """Stable machine-readable `code` (see ERROR_CODES) plus a sanitized message."""

    def __init__(self, code: str, message: str):
        if code not in ERROR_CODES:  # explicit, survives python -O
            code = "FR01_SCHEMA_SHAPE"
        super().__init__(f"{code}: {message}")
        self.code = code


def ensure(ok: bool, code: str, message: str) -> None:
    if not ok:
        raise ContractError(code, message)


# -------------------------------------------------------------- bounded parser
def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        ensure(key not in result, "FR01_DUPLICATE_KEY", "duplicate object key")
        result[key] = value
    return result


def _constant(_name: str) -> Any:
    raise ContractError("FR01_NON_FINITE_NUMBER", "non-finite number")


def _float(_text: str) -> Any:
    raise ContractError("FR01_FLOAT_NOT_ALLOWED", "floating-point numbers are not allowed")


def _bounded(value: Any, depth: int = 1) -> None:
    ensure(depth <= MAX_DEPTH, "FR01_LIMIT_EXCEEDED", "nesting too deep")
    if isinstance(value, dict):
        ensure(len(value) <= MAX_ITEMS, "FR01_LIMIT_EXCEEDED", "object too large")
        for key, item in value.items():
            ensure(len(key) <= MAX_STRING, "FR01_LIMIT_EXCEEDED", "key too long")
            _bounded(item, depth + 1)
    elif isinstance(value, list):
        ensure(len(value) <= MAX_ITEMS, "FR01_LIMIT_EXCEEDED", "array too large")
        for item in value:
            _bounded(item, depth + 1)
    elif isinstance(value, str):
        ensure(len(value) <= MAX_STRING, "FR01_LIMIT_EXCEEDED", "string too long")
    elif isinstance(value, int) and not isinstance(value, bool):
        ensure(abs(value) < 2 ** 53, "FR01_LIMIT_EXCEEDED", "integer out of range")


def parse_document(raw: bytes, *, max_bytes: int) -> dict[str, Any]:
    """Parse untrusted JSON bytes: size cap, strict UTF-8 without BOM, no duplicate
    keys, no floats/NaN/Infinity, bounded depth/items/strings, object root."""
    ensure(type(raw) is bytes, "FR01_INPUT_ENCODING", "input must be bytes")
    ensure(len(raw) <= max_bytes, "FR01_INPUT_TOO_LARGE", "document exceeds size limit")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ContractError("FR01_INPUT_ENCODING", "not valid UTF-8") from None
    ensure(not text.startswith("﻿"), "FR01_INPUT_ENCODING", "byte-order mark not allowed")
    try:
        data = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant,
                          parse_float=_float)
    except ContractError:
        raise
    except (ValueError, RecursionError):
        raise ContractError("FR01_INPUT_SYNTAX", "not valid JSON") from None
    ensure(type(data) is dict, "FR01_SCHEMA_SHAPE", "root must be an object")
    _bounded(data)
    return data


MAX_RENDERED_BYTES = 1 << 20
MAX_RENDERED_DEPTH = 32


def _depth(value: Any, depth: int = 1) -> None:
    ensure(depth <= MAX_RENDERED_DEPTH, "FR01_LIMIT_EXCEEDED", "nesting too deep")
    if isinstance(value, dict):
        for item in value.values():
            _depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _depth(item, depth + 1)


def parse_rendered(raw: bytes) -> dict[str, Any]:
    """Bounded strict parser for the private build-free rendered Compose JSON: size cap, strict UTF-8,
    duplicate keys and NaN/Infinity rejected, deep nesting rejected with a stable code (never a
    traceback). Floats are allowed (Compose may render `cpus: 0.5`); item/string limits do not apply."""
    ensure(type(raw) is bytes and len(raw) <= MAX_RENDERED_BYTES, "FR01_INPUT_TOO_LARGE",
           "rendered Compose exceeds size limit")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ContractError("FR01_INPUT_ENCODING", "not valid UTF-8") from None
    try:
        data = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except ContractError:
        raise
    except (ValueError, RecursionError):
        raise ContractError("FR01_INPUT_SYNTAX", "not valid JSON") from None
    ensure(type(data) is dict, "FR01_SCHEMA_SHAPE", "root must be an object")
    _depth(data)
    return data


def canonical_bytes(data: Any) -> bytes:
    """foxden-canonical-json-v1: sorted keys, no whitespace, UTF-8 without escaping
    non-ASCII, integers only. Used ONLY for operational-baseline commitments.
    Release locks and signed artifacts are always hashed over their exact original bytes."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def baseline_digest(data: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(data)).hexdigest()


def exact_bytes_digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


# ------------------------------------------------------------------- helpers
def _keys(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    ensure(type(value) is dict and set(value) == keys, "FR01_SCHEMA_SHAPE",
           f"{label}: missing or unexpected fields")
    return value


def _re(value: Any, pattern: re.Pattern, label: str) -> str:
    ensure(type(value) is str and bool(pattern.fullmatch(value)), "FR01_FIELD_INVALID",
           f"invalid {label}")
    return value


def _vkey(version: str) -> tuple[int, ...]:
    return tuple(map(int, version.split(".")))


def _time(value: Any, label: str) -> str:
    _re(value, TIMESTAMP, label)
    try:  # regex-valid is not calendar-valid (2026-02-30, month 13, hour 99)
        parsed = time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        if parsed.tm_sec > 59:  # defense in depth beside the regex
            raise ValueError("leap second")
    except (ValueError, OverflowError):
        raise ContractError("FR01_FIELD_INVALID", f"invalid {label}") from None
    return value


def _owner(value: Any, label: str) -> str:
    _re(value, ACTOR, label)
    ensure(value.casefold() == REPOSITORY_OWNER.casefold(), "FR01_APPROVAL_INVALID",
           f"{label} is not the repository owner")
    return value


def _safe(function):
    """Safety net: malformed input must surface as a sanitized ContractError, never a
    bare TypeError/ValueError/KeyError (which could echo document values)."""
    signature = inspect.signature(function)

    @functools.wraps(function)
    def wrapper(*args: Any, **kwargs: Any):
        signature.bind(*args, **kwargs)  # a caller omitting a required binding is a programming error
        try:
            return function(*args, **kwargs)
        except ContractError:
            raise
        except ReleaseLockError as exc:
            raise ContractError("FR01_FIELD_INVALID", str(exc)) from None
        except (TypeError, ValueError, KeyError, AttributeError, IndexError, OverflowError):
            raise ContractError("FR01_SCHEMA_SHAPE", "malformed document") from None
    return wrapper


# --------------------------------------------------------------- rollback target
@_safe
def validate_rollback_target(target: Any, *, candidate_version: str) -> None:
    ensure(type(target) is dict and type(target.get("target_type")) is str and
           target["target_type"] in TARGET_KEYS,
           "FR01_ROLLBACK_TARGET", "unknown rollback target type")
    kind = target["target_type"]
    _keys(target, TARGET_KEYS[kind], "rollback target")
    if kind == TARGET_INITIAL:
        ensure(candidate_version == INITIAL_RELEASE, "FR01_ROLLBACK_TARGET",
               "initial operational baseline is permitted only for 1.0.0")
        _re(target["baseline_manifest_sha256"], SHA256, "baseline digest")
        return
    ensure(candidate_version != INITIAL_RELEASE, "FR01_ROLLBACK_TARGET",
           "1.0.0 has no authenticated predecessor; use the operational baseline")
    previous = _re(target["version"], VERSION, "predecessor version")
    _re(target["lock_sha256"], SHA256, "predecessor lock digest")
    ensure(_vkey(previous) < _vkey(candidate_version), "FR01_ROLLBACK_ORDER",
           "rollback must precede the candidate release")


# ------------------------------------------------------------------ release lock
@_safe
def validate_lock_v2(data: Any, *, compose: bytes | None = None, rendered: dict | None = None,
                     expected_source: str | None = None) -> None:
    """Strict v2 validation. Image/service/profile/platform/publisher rules are the
    unchanged v1 invariants (reused, not copied); only rollback differs."""
    ensure(type(data) is dict and set(data) == LOCK_V2_KEYS, "FR01_SCHEMA_SHAPE",
           "missing or unexpected lock keys")
    ensure(type(data["schema_version"]) is int and data["schema_version"] == LOCK_V2_SCHEMA,
           "FR01_SCHEMA_UNKNOWN", "not a schema v2 release lock")
    version = _re(data["version"], VERSION, "version")
    validate_rollback_target(data["rollback"], candidate_version=version)
    # v1 view: identical root/image rules; placeholder rollback is checked above instead.
    view = {**data, "schema_version": 1,
            "rollback": {"version": "0.0.0", "lock_sha256": "0" * 64}}
    try:
        validate_lock(view, compose=compose, rendered=rendered, expected_source=expected_source)
    except ContractError:
        raise
    except ReleaseLockError as exc:
        raise ContractError("FR01_FIELD_INVALID", str(exc)) from None


@_safe
def verify_lock_bytes(raw: bytes, **kwargs: Any) -> dict[str, Any]:
    """Dispatch on schema_version. v1 -> historical verifier, unchanged. v2 -> strict
    v2 only. Anything else, or any v2 failure, is rejected: there is NO fallback."""
    data = parse_document(raw, max_bytes=MAX_LOCK_BYTES)
    version = data.get("schema_version")
    if type(version) is int and version == 1:
        # 1.0.0 has no authenticated predecessor, so a v1 lock (which requires one) would
        # bypass the typed v2 rollback target. Historical v1 locks for other versions remain valid.
        ensure(data.get("version") != INITIAL_RELEASE, "FR01_ROLLBACK_TARGET",
               "1.0.0 requires a schema v2 lock")
        try:
            validate_lock(data, **kwargs)
        except ReleaseLockError as exc:
            raise ContractError("FR01_V1_COMPAT", str(exc)) from None
    elif type(version) is int and version == LOCK_V2_SCHEMA:
        validate_lock_v2(data, **kwargs)
    else:
        raise ContractError("FR01_SCHEMA_UNKNOWN", "unknown release-lock schema version")
    return data


# --------------------------------------------------------------------- baseline
@_safe
def validate_baseline(data: Any) -> None:
    root = _keys(data, BASELINE_KEYS, "baseline")
    ensure(root["schema_version"] == BASELINE_SCHEMA, "FR01_SCHEMA_UNKNOWN", "unknown baseline schema")
    ensure(root["repository"] == REPOSITORY, "FR01_BINDING_MISMATCH", "wrong repository")
    ensure(root["release_version"] == INITIAL_RELEASE, "FR01_ROLLBACK_TARGET",
           "an operational baseline exists only for 1.0.0")
    ensure(root["canonicalization"] == CANONICAL_ALGORITHM, "FR01_FIELD_INVALID",
           "unknown canonicalization")

    dep = _keys(root["deployment"], {"identity_commitment_sha256", "profiles", "platform"}, "deployment")
    _re(dep["identity_commitment_sha256"], SHA256, "deployment identity commitment")
    profiles = dep["profiles"]
    ensure(type(profiles) is list and all(type(p) is str for p in profiles) and
           profiles == sorted(set(profiles)) and set(profiles) <= set(PROFILES),
           "FR01_FIELD_INVALID", "profiles must be sorted, unique, known")
    ensure("browser" not in profiles or "music" in profiles, "FR01_FIELD_INVALID",
           "browser requires music")
    ensure(dep["platform"] == "linux/amd64", "FR01_FIELD_INVALID", "unsupported platform")

    src = root["source"]
    ensure(type(src) is dict and src.get("state") in SOURCE_STATES, "FR01_SCHEMA_SHAPE", "bad source")
    if src["state"] == "known":
        _keys(src, {"state", "source_sha", "provenance_commitment_sha256"}, "source")
        _re(src["source_sha"], SHA1, "source SHA")
        _re(src["provenance_commitment_sha256"], SHA256, "provenance commitment")
    else:
        _keys(src, {"state"}, "source")

    images = root["images"]
    ensure(type(images) is dict and images, "FR01_SCHEMA_SHAPE", "images required")
    known = {**FIRST_PARTY, **UPSTREAM}
    for name, image in images.items():
        ensure(name in known, "FR01_FIELD_INVALID", "unknown image name")
        _validate_baseline_image(image)

    cfg = _keys(root["effective_configuration"],
                {"compose_effective_sha256", "environment_shape_sha256"}, "effective configuration")
    for key, value in cfg.items():
        _re(value, SHA256, key)

    datasets = root["datasets"]
    ensure(type(datasets) is list and datasets, "FR01_EVIDENCE_INCOMPLETE", "required datasets missing")
    names = []
    for item in datasets:
        item = _keys(item, {"name", "protection", "backup_commitment_sha256"}, "dataset")
        names.append(_re(item["name"], TOKEN, "dataset name"))
        ensure(item["protection"] in DATA_PROTECTION, "FR01_FIELD_INVALID", "unknown protection class")
        _re(item["backup_commitment_sha256"], SHA256, "dataset commitment")
    ensure(names == sorted(set(names)), "FR01_FIELD_INVALID", "datasets must be sorted and unique")

    evidence = _keys(root["evidence"], set(EVIDENCE_LAYERS), "evidence")
    for layer in EVIDENCE_LAYERS:
        item = _keys(evidence[layer], {"status", "commitment_sha256"}, layer)
        ensure(item["status"] == "verified", "FR01_EVIDENCE_INCOMPLETE", f"{layer} not verified")
        _re(item["commitment_sha256"], SHA256, f"{layer} commitment")

    review = _keys(root["independent_review"], {"reviewer", "reviewed_at", "commitment_sha256"}, "review")
    _re(review["reviewer"], ACTOR, "reviewer"); _time(review["reviewed_at"], "review time")
    _re(review["commitment_sha256"], SHA256, "review commitment")
    owner = _keys(root["owner_acceptance"], {"owner", "accepted_at", "commitment_sha256"}, "owner")
    _owner(owner["owner"], "owner"); _time(owner["accepted_at"], "acceptance time")
    _re(owner["commitment_sha256"], SHA256, "owner commitment")
    ensure(review["reviewer"].lower() != owner["owner"].lower(), "FR01_EVIDENCE_INCOMPLETE",
           "review must be independent of the owner acceptance")
    ensure(review["reviewed_at"] <= owner["accepted_at"], "FR01_EVIDENCE_INCOMPLETE",
           "owner acceptance must follow independent review")

    # Commitments must be distinct: a reused digest signals copy/paste evidence.
    commitments = [dep["identity_commitment_sha256"], *cfg.values(),
                   *(d["backup_commitment_sha256"] for d in datasets),
                   *(evidence[k]["commitment_sha256"] for k in EVIDENCE_LAYERS),
                   review["commitment_sha256"], owner["commitment_sha256"]]
    ensure(len(set(commitments)) == len(commitments), "FR01_EVIDENCE_INCOMPLETE",
           "evidence commitments must be distinct")


def _validate_baseline_image(image: Any) -> None:
    ensure(type(image) is dict and "recovery" in image, "FR01_SCHEMA_SHAPE", "bad image record")
    _keys(image, {"config_id", "recovery"}, "image")
    # Docker image configuration ID (local image ID) -- NOT an OCI manifest digest.
    config_id = _re(image["config_id"], CONFIG_ID, "image configuration ID")
    rec = image["recovery"]
    ensure(type(rec) is dict and rec.get("method") in ("registry-digest", "local-archive"),
           "FR01_SCHEMA_SHAPE", "unknown recovery method")
    if rec["method"] == "registry-digest":
        _keys(rec, {"method", "manifest_ref"}, "recovery")
        match = REF.fullmatch(rec["manifest_ref"]) if type(rec["manifest_ref"]) is str else None
        ensure(match is not None, "FR01_FIELD_INVALID", "invalid registry manifest reference")
        ensure("sha256:" + match.group(2) != config_id, "FR01_DIGEST_CONFUSION",
               "configuration ID reused as manifest digest")
    else:
        _keys(rec, {"method", "archive_sha256", "load_verified"}, "recovery")
        _re(rec["archive_sha256"], SHA256, "archive digest")
        ensure(rec["load_verified"] is True, "FR01_EVIDENCE_INCOMPLETE", "archive load not verified")
        ensure("sha256:" + rec["archive_sha256"] != config_id, "FR01_DIGEST_CONFUSION",
               "configuration ID reused as archive digest")


# ---------------------------------------------------------------------- receipt
@_safe
def validate_receipt(data: Any, *, lock_raw: bytes | None = None,
                     lock: dict | None = None, baseline_sha256: str | None = None) -> None:
    root = _keys(data, RECEIPT_KEYS, "receipt")
    ensure(root["schema_version"] == RECEIPT_SCHEMA, "FR01_SCHEMA_UNKNOWN", "unknown receipt schema")
    ensure(root["repository"] == REPOSITORY, "FR01_BINDING_MISMATCH", "wrong repository")
    version = _re(root["version"], VERSION, "version")
    _re(root["source_sha"], SHA1, "source SHA")
    _re(root["lock_sha256"], SHA256, "lock digest")
    ensure(root["disposition"] in DISPOSITIONS, "FR01_DISPOSITION_INVALID", "unknown disposition")
    validate_rollback_target(root["rollback_target"], candidate_version=version)
    kind = root["rollback_target"]["target_type"]
    if kind == TARGET_INITIAL:
        ensure(root["baseline_manifest_sha256"] == root["rollback_target"]["baseline_manifest_sha256"],
               "FR01_BINDING_MISMATCH", "receipt baseline differs from rollback target")
    else:
        ensure(root["baseline_manifest_sha256"] is None, "FR01_BINDING_MISMATCH",
               "baseline digest not allowed for authenticated predecessor")
    ab = _keys(root["authenticated_by"], {"workflow", "run_id", "run_attempt"},
               "authentication")
    ensure(ab["workflow"] == ".github/workflows/release-acceptance.yml", "FR01_FIELD_INVALID",
           "untrusted authenticating workflow")
    for key in ("run_id", "run_attempt"):
        ensure(type(ab[key]) is int and ab[key] >= 1, "FR01_FIELD_INVALID", f"invalid {key}")
    _time(root["issued_at"], "issue time")
    if lock_raw is not None:
        ensure(exact_bytes_digest(lock_raw) == root["lock_sha256"], "FR01_BINDING_MISMATCH",
               "receipt does not bind the exact lock bytes")
    if lock is not None:
        for key in ("version", "source_sha", "rollback"):
            expected = lock[key]
            actual = root["rollback_target"] if key == "rollback" else root[key]
            ensure(actual == expected, "FR01_BINDING_MISMATCH", f"receipt/lock mismatch: {key}")
    if baseline_sha256 is not None and kind == TARGET_INITIAL:
        ensure(root["baseline_manifest_sha256"] == baseline_sha256, "FR01_BINDING_MISMATCH",
               "receipt does not bind the finalized baseline")


# --------------------------------------------------------- initialization authorization
def _epoch(stamp: str) -> int:
    import calendar
    import time
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))


@_safe
def validate_initialization(data: Any, *, now: str, baseline_sha256: str, source_sha: str,
                            lock_raw: bytes, receipt_raw: bytes) -> None:
    """Final, purpose-bound owner initialization GO. It sits AFTER the accepted receipt
    in the acyclic order (baseline -> lock -> lock digest -> receipt -> this -> separate
    fresh F-03 run/attempt approval). Any earlier eligibility/preflight authorization is a
    different object and is never this GO. Every binding input is REQUIRED (fail closed):
    freshness (`now`), baseline, source, exact lock bytes and exact receipt bytes."""
    root = _keys(data, INIT_KEYS, "initialization authorization")
    ensure(root["schema_version"] == INIT_SCHEMA, "FR01_SCHEMA_UNKNOWN", "unknown authorization schema")
    ensure(root["repository"] == REPOSITORY, "FR01_BINDING_MISMATCH", "wrong repository")
    ensure(root["version"] == INITIAL_RELEASE, "FR01_APPROVAL_INVALID", "authorization applies only to 1.0.0")
    ensure(root["purpose"] == INIT_PURPOSE, "FR01_APPROVAL_INVALID", "wrong authorization purpose")
    _re(root["approved_source_sha"], SHA1, "approved source SHA")
    for key in ("baseline_manifest_sha256", "lock_sha256", "receipt_sha256", "single_use_nonce"):
        _re(root[key], SHA256, key)
    elig = _keys(root["eligibility"], {"no_authenticated_release_exists", "release_inventory_commitment_sha256"},
                 "eligibility")
    ensure(elig["no_authenticated_release_exists"] is True, "FR01_APPROVAL_INVALID",
           "first-release eligibility not established")
    _re(elig["release_inventory_commitment_sha256"], SHA256, "inventory commitment")
    owner = _keys(root["owner"], OWNER_KEYS, "owner")
    _owner(owner["login"], "owner login")
    _re(owner["identity_commitment_sha256"], SHA256, "owner identity commitment")
    _re(root["approval_identity"], TOKEN, "approval identity")
    _time(root["issued_at"], "issue time"); _time(root["expires_at"], "expiry")
    window = _epoch(root["expires_at"]) - _epoch(root["issued_at"])
    ensure(0 < window <= MAX_APPROVAL_WINDOW_SECONDS, "FR01_APPROVAL_INVALID",
           "approval window must be positive and within the freshness bound")
    ensure(len({root["baseline_manifest_sha256"], root["lock_sha256"], root["receipt_sha256"],
                root["single_use_nonce"]}) == 4,
           "FR01_DIGEST_CONFUSION", "baseline, lock, receipt digests and nonce must be distinct")
    ensure(type(now) is str, "FR01_APPROVAL_INVALID", "current time is required")
    _time(now, "current time")
    ensure(root["issued_at"] <= now < root["expires_at"], "FR01_APPROVAL_INVALID",
           "authorization not currently valid")
    ensure(root["baseline_manifest_sha256"] == baseline_sha256, "FR01_BINDING_MISMATCH",
           "authorization binds a different baseline")
    ensure(root["approved_source_sha"] == source_sha, "FR01_BINDING_MISMATCH",
           "authorization binds a different source")
    ensure(exact_bytes_digest(lock_raw) == root["lock_sha256"], "FR01_BINDING_MISMATCH",
           "authorization does not bind the exact lock bytes")
    ensure(exact_bytes_digest(receipt_raw) == root["receipt_sha256"], "FR01_BINDING_MISMATCH",
           "authorization does not bind the exact receipt bytes")
    # Close the chain: authorization -> lock -> baseline, and receipt -> same lock/baseline.
    lock = parse_document(lock_raw, max_bytes=MAX_LOCK_BYTES)
    ensure(type(lock.get("schema_version")) is int and lock["schema_version"] == LOCK_V2_SCHEMA,
           "FR01_SCHEMA_UNKNOWN", "initialization requires a schema v2 lock")
    validate_lock_v2(lock)
    ensure(lock["version"] == root["version"] and lock["source_sha"] == root["approved_source_sha"],
           "FR01_BINDING_MISMATCH", "lock binds a different version or source")
    ensure(lock["rollback"]["target_type"] == TARGET_INITIAL and
           lock["rollback"]["baseline_manifest_sha256"] == root["baseline_manifest_sha256"],
           "FR01_BINDING_MISMATCH", "lock rollback target does not bind the baseline")
    receipt = parse_document(receipt_raw, max_bytes=MAX_RECEIPT_BYTES)
    validate_receipt(receipt, lock_raw=lock_raw, lock=lock, baseline_sha256=root["baseline_manifest_sha256"])
    ensure(receipt["disposition"] == "accepted", "FR01_DISPOSITION_INVALID", "receipt is not accepted")
    # Acceptance ordering: the owner GO is issued strictly AFTER the independent receipt, never before or with it.
    ensure(receipt["issued_at"] < root["issued_at"], "FR01_APPROVAL_INVALID",
           "authorization does not follow the accepted receipt")


# ------------------------------------------------------------ consumer interface (FR-03)
@_safe
def rollback_binding(lock: Any) -> tuple[str, ...]:
    """Single shared accessor for consumers (R4, R5, SEC-SUB): never index `lock["rollback"]` directly.

    Returns ("initial-operational-baseline", baseline_manifest_sha256) or
    ("authenticated-release", version, lock_sha256). The lock must already be validated."""
    ensure(type(lock) is dict and type(lock.get("rollback")) is dict, "FR01_SCHEMA_SHAPE", "no rollback target")
    target = lock["rollback"]
    validate_rollback_target(target, candidate_version=lock.get("version"))
    if target["target_type"] == TARGET_INITIAL:
        return (TARGET_INITIAL, target["baseline_manifest_sha256"])
    return (TARGET_AUTH, target["version"], target["lock_sha256"])


def _read(path: Path, limit: int) -> bytes:
    try:
        raw = path.read_bytes()
    except OSError:
        raise ContractError("FR01_INPUT_ENCODING", "cannot read input file") from None
    ensure(len(raw) <= limit, "FR01_INPUT_TOO_LARGE", "document exceeds size limit")
    return raw


def main(argv: list[str] | None = None) -> int:
    """CLI for workflow steps. `lock` mirrors scripts/release_lock.py's arguments and exit codes
    (0 valid, 1 rejected) but dispatches on schema_version; the other subcommands are for FR-04..FR-06."""
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    lock_p = sub.add_parser("lock")
    lock_p.add_argument("lock", type=Path)
    lock_p.add_argument("--compose", type=Path, required=True)
    lock_p.add_argument("--rendered", type=Path, required=True)
    lock_p.add_argument("--source-sha", required=True)
    base_p = sub.add_parser("baseline")
    base_p.add_argument("baseline", type=Path)
    rec_p = sub.add_parser("receipt")
    rec_p.add_argument("receipt", type=Path)
    rec_p.add_argument("--lock", type=Path, required=True)
    rec_p.add_argument("--baseline-sha256")
    init_p = sub.add_parser("init")
    init_p.add_argument("init", type=Path)
    init_p.add_argument("--lock", type=Path, required=True)
    init_p.add_argument("--receipt", type=Path, required=True)
    init_p.add_argument("--baseline-sha256", required=True)
    init_p.add_argument("--source-sha", required=True)
    init_p.add_argument("--now", required=True, help="UTC time supplied by the caller (never read from a document)")
    args = parser.parse_args(argv)
    try:
        if args.command == "lock":
            lock_raw = _read(args.lock, MAX_LOCK_BYTES)
            rendered = parse_rendered(_read(args.rendered, MAX_RENDERED_BYTES))
            data = verify_lock_bytes(lock_raw, compose=_read(args.compose, 1 << 20),
                                     rendered=rendered, expected_source=args.source_sha)
            print(f"R2 lock structurally valid: schema {data['schema_version']} {data['version']} {data['source_sha']}")
        elif args.command == "baseline":
            data = parse_document(_read(args.baseline, MAX_BASELINE_BYTES), max_bytes=MAX_BASELINE_BYTES)
            validate_baseline(data)
            print(baseline_digest(data))
        elif args.command == "receipt":
            raw = _read(args.lock, MAX_LOCK_BYTES)
            lock = verify_lock_bytes(raw)
            receipt = parse_document(_read(args.receipt, MAX_RECEIPT_BYTES), max_bytes=MAX_RECEIPT_BYTES)
            validate_receipt(receipt, lock_raw=raw, lock=lock, baseline_sha256=args.baseline_sha256)
            print(f"receipt valid: {receipt['disposition']}")
        else:
            init = parse_document(_read(args.init, MAX_INIT_BYTES), max_bytes=MAX_INIT_BYTES)
            validate_initialization(init, now=args.now, baseline_sha256=args.baseline_sha256,
                                    source_sha=args.source_sha, lock_raw=_read(args.lock, MAX_LOCK_BYTES),
                                    receipt_raw=_read(args.receipt, MAX_RECEIPT_BYTES))
            print("initialization authorization valid")
    except (ReleaseLockError, ValueError, UnicodeDecodeError, RecursionError) as exc:  # sanitized codes only
        code = exc.code if isinstance(exc, ContractError) else "FR01_INPUT_SYNTAX"
        parser.exit(1, f"FR-01 rejected: {code}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
