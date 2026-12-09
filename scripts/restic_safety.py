"""Strict validation helpers for the Restic recovery utility (no Restic invocation here).

Everything that arrives from a repository (the embedded manifest and the snapshot's node
inventory) is *untrusted data*. It is validated against trusted operator declarations and strict
schemas before it can influence a filesystem path, a command line or an evidence disposition.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any

import recovery_metadata as rmeta
from foxden import ConfigError
from migration import COMMIT_RE, VERSION_RE, UNKNOWN, coverage_classification, large_data_roles_for

MANIFEST_SCHEMA = "foxden-restic-manifest/1"          # legacy: no metadata record (fidelity "not-recorded")
MANIFEST_SCHEMA_V2 = "foxden-restic-manifest/2"       # adds the canonical per-dataset metadata record
SUPPORTED_MANIFEST_SCHEMAS = (MANIFEST_SCHEMA, MANIFEST_SCHEMA_V2)
MANIFEST_NAME = "foxden-recovery-manifest.json"
MAX_MANIFEST_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 2_000_000
MAX_PATH = 4096
GLOB_CHARS = set("*?[]\\")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,200}@sha256:[0-9a-f]{64}$")
IMAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
REFERENCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]{2,127}$")
SOURCE_ORIGINS = {"git"}
# Names whose contents are pending or database state: an approved exclusion may never remove them,
# nor any directory that contains them.
PROTECTED_SUFFIXES = (".fastresume", ".torrent", ".db", ".sqlite", ".sqlite3", "-wal", "-shm", "-journal")
PROTECTED_COMPONENTS = {"BT_backup"}


def _bad(label: str, why: str) -> ConfigError:
    return ConfigError(f"{label}: {why}.")


# ------------------------------------------------------------------ canonical paths
def canonical_abs(raw: Any, label: str) -> str:
    """A canonical absolute path usable in a Restic pattern: nothing needs normalizing."""
    if not isinstance(raw, str) or not raw or len(raw) > MAX_PATH:
        raise _bad(label, "must be a bounded path string")
    if CONTROL.search(raw) or GLOB_CHARS & set(raw):
        raise _bad(label, "contains control, backslash or pattern characters")
    if not raw.startswith("/") or raw == "/":
        raise _bad(label, "must be an absolute, non-root path")
    for part in raw.split("/")[1:]:
        if part in ("", ".", "..") or part != part.strip():
            raise _bad(label, "is not canonical (empty, dot, traversal or padded component)")
    return raw


def canonical_rel(raw: Any, label: str, *, allow_empty: bool = False, patterns: bool = False) -> str:
    """A canonical relative path inside a dataset. ``patterns`` also rejects pattern characters."""
    if raw == "" and allow_empty:
        return raw
    if not isinstance(raw, str) or not raw or len(raw) > MAX_PATH or raw.startswith("/"):
        raise _bad(label, "must be a bounded relative path")
    if CONTROL.search(raw) or (patterns and GLOB_CHARS & set(raw)):
        raise _bad(label, "contains control or pattern characters")
    for part in raw.split("/"):
        if part in ("", ".", "..") or (patterns and part != part.strip()):
            raise _bad(label, "is not canonical (empty, dot or traversal component)")
    return raw


def node_path(raw: Any) -> str:
    """A path reported by Restic for a snapshot node (pattern characters are legitimate there)."""
    if raw == "/":
        return raw
    if not isinstance(raw, str) or not raw.startswith("/") or len(raw) > MAX_PATH:
        raise _bad("Snapshot node", "has a malformed path")
    canonical_rel(raw[1:], "Snapshot node")
    return raw


def overlaps(first: str, second: str) -> bool:
    return first == second or first.startswith(second + "/") or second.startswith(first + "/")


def ancestors(path: str) -> set[str]:
    return {str(parent) for parent in PurePosixPath(path).parents}


# ------------------------------------------------------------------ filesystem identity
def file_identity(details: os.stat_result) -> tuple:
    regular = stat.S_ISREG(details.st_mode)
    return (details.st_dev, details.st_ino, stat.S_IFMT(details.st_mode), details.st_uid,
            stat.S_IMODE(details.st_mode), details.st_size if regular else None,
            details.st_mtime_ns if regular else None)


def trusted_parent(path: Path, label: str) -> None:
    """The directory holding a sensitive object must not let other users replace it."""
    details = os.lstat(path.parent)
    if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
        raise _bad(label, "has an untrusted parent directory")
    trusted = (os.geteuid(), 0) if hasattr(os, "geteuid") else None
    if details.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        # A sticky shared directory (such as /tmp) only lets an object's owner replace it.
        owner = os.lstat(path).st_uid
        if not details.st_mode & stat.S_ISVTX or (trusted and owner not in trusted):
            raise _bad(label, "lives in a group- or world-writable directory")
    elif trusted and details.st_uid not in trusted:
        raise _bad(label, "lives in a directory owned by another user")


# ------------------------------------------------------------------ strict JSON
def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError("The manifest contains a duplicate key.")
        result[key] = value
    return result


def _reject_constant(_name: str) -> Any:
    raise ConfigError("The manifest contains a non-finite number.")


def is_int(value: Any, low: int = 0, high: int = 2 ** 63) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _exact(record: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(record, dict) or set(record) != keys:
        raise _bad(label, "has missing, unknown or malformed fields")
    return record


def _hash(value: Any, label: str) -> str:
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise _bad(label, "has an invalid digest")
    return value


def _timestamp(value: Any, label: str) -> str:
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise _bad(label, "is not a timestamp") from exc
    if moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise _bad(label, "is not an explicit UTC timestamp")
    return value


def validate_exclusion_record(item: Any, required: set[str]) -> dict[str, str]:
    record = _exact(item, {"role", "path", "reason", "approved_by"}, "Exclusion")
    if not all(isinstance(value, str) and value.strip() and len(value) < 512 for value in record.values()):
        raise _bad("Exclusion", "needs a role, path, reason and approved_by")
    if record["role"] not in required:
        raise _bad("Exclusion", "names a dataset that is not required")
    canonical_rel(record["path"], "Exclusion path", patterns=True)
    return dict(record)


def parse_manifest(raw: bytes, *, mode: str, with_jellyfin: bool, with_browser: bool,
                   repository_id: str, group_names: set[str]) -> dict[str, Any]:
    """Strictly validate repository-supplied manifest bytes; return only fully validated data."""
    if not isinstance(raw, bytes) or len(raw) > MAX_MANIFEST_BYTES:
        raise _bad("Manifest", "is missing or too large")
    try:
        manifest = json.loads(raw, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, ConfigError):
            raise
        raise _bad("Manifest", "is not valid JSON") from exc
    if (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode() != raw:
        raise _bad("Manifest", "is not in canonical form")
    top = {"schema", "operation_id", "repository_id", "created_at", "source", "deployment", "coverage",
           "roles", "deployment_files", "exclusions", "large_data_references", "images",
           "writer_quiescence_sha256"}
    schema = manifest.get("schema") if isinstance(manifest, dict) else None
    if schema not in SUPPORTED_MANIFEST_SCHEMAS:
        raise _bad("Manifest", "has an unsupported schema")
    manifest = _exact(manifest, top | ({"metadata"} if schema == MANIFEST_SCHEMA_V2 else set()), "Manifest")
    if not isinstance(manifest["operation_id"], str) or not HEX32.fullmatch(manifest["operation_id"]):
        raise _bad("Manifest", "has an invalid operation identity")
    if manifest["repository_id"] != repository_id:
        raise _bad("Manifest", "is associated with a different repository")
    _timestamp(manifest["created_at"], "Manifest created_at")
    _hash(manifest["writer_quiescence_sha256"], "Manifest writer-quiescence record")
    source = _exact(manifest["source"], {"version", "commit", "commit_verified", "origin"}, "Manifest source")
    if not (isinstance(source["version"], str) and VERSION_RE.fullmatch(source["version"])) or \
            not (isinstance(source["commit"], str) and COMMIT_RE.fullmatch(source["commit"])) or \
            source["commit"] == UNKNOWN or source["commit_verified"] is not True or \
            source["origin"] not in SOURCE_ORIGINS:
        raise _bad("Manifest source", "does not carry an exact verified source identity")
    deployment = _exact(manifest["deployment"], {"mode", "with_jellyfin", "with_browser"}, "Manifest deployment")
    if (deployment["mode"], deployment["with_jellyfin"], deployment["with_browser"]) != \
            (mode, with_jellyfin, with_browser) or not isinstance(deployment["with_jellyfin"], bool) \
            or not isinstance(deployment["with_browser"], bool):
        raise _bad("Manifest", "was taken for a different deployment declaration")
    expected = coverage_classification(mode, with_jellyfin, with_browser)
    if manifest["coverage"] != expected:
        raise _bad("Manifest", "coverage does not match the declared deployment")
    required = set(expected["required_roles"])
    roles = manifest["roles"]
    if not isinstance(roles, dict) or set(roles) != required:
        raise _bad("Manifest", "does not contain exactly the required recovery datasets")
    entries = 0
    role_paths: dict[str, str] = {}
    for name, role in roles.items():
        record = _exact(role, {"path", "directories", "files"}, f"Dataset {name}")
        role_paths[name] = canonical_abs(record["path"], f"Dataset {name} path")
        directories, files = record["directories"], record["files"]
        if not isinstance(directories, list) or not isinstance(files, dict):
            raise _bad(f"Dataset {name}", "has malformed file or directory records")
        entries += len(directories) + len(files)
        if entries > MAX_ENTRIES:
            raise _bad("Manifest", "has too many entries")
        for rel in directories:
            canonical_rel(rel, f"Dataset {name} directory", allow_empty=True)
        if directories != sorted(set(directories)) or "" not in directories:
            raise _bad(f"Dataset {name}", "has duplicate, unsorted or incomplete directory records")
        known = set(directories)
        for rel, entry in files.items():
            canonical_rel(rel, f"Dataset {name} file")
            meta = _exact(entry, {"size", "mode", "sha256"}, f"Dataset {name} file record")
            if not is_int(meta["size"]) or not is_int(meta["mode"], 0, 0o7777):
                raise _bad(f"Dataset {name}", "has an invalid size or mode")
            _hash(meta["sha256"], f"Dataset {name} file record")
            if rel in known:
                raise _bad(f"Dataset {name}", "has a path recorded as both file and directory")
        for rel in [*directories, *files]:
            parent = str(PurePosixPath(rel).parent) if rel else ""
            parent = "" if parent == "." else parent
            if rel and parent not in known:
                raise _bad(f"Dataset {name}", "has an entry whose parent directory is not recorded")
    paths = sorted(role_paths.values())
    for index, first in enumerate(paths):
        for second in paths[index + 1:]:
            if overlaps(first, second):
                raise _bad("Manifest", "dataset paths overlap")
    deployment_files = manifest["deployment_files"]
    if not isinstance(deployment_files, list) or not deployment_files or len(deployment_files) > 256:
        raise _bad("Manifest", "needs bounded deployment definition records")
    seen: list[str] = []
    for item in deployment_files:
        record = _exact(item, {"path", "size", "mode", "sha256"}, "Deployment definition record")
        path = canonical_abs(record["path"], "Deployment definition path")
        if not is_int(record["size"]) or not is_int(record["mode"], 0, 0o7777):
            raise _bad("Deployment definition record", "has an invalid size or mode")
        _hash(record["sha256"], "Deployment definition record")
        if path.rsplit("/", 1)[1] == MANIFEST_NAME:
            raise _bad("Deployment definition record", "collides with the manifest name")
        if any(overlaps(path, other) for other in [*paths, *seen]):
            raise _bad("Deployment definition record", "overlaps a dataset or another record")
        seen.append(path)
    if [item["path"] for item in deployment_files] != sorted(seen):
        raise _bad("Manifest", "deployment definition records are not canonical")
    exclusions = manifest["exclusions"]
    if not isinstance(exclusions, list) or len(exclusions) > 4096:
        raise _bad("Manifest", "has malformed exclusions")
    seen_exclusions: list[tuple[str, str]] = []
    for item in exclusions:
        record = validate_exclusion_record(item, required)
        key = (record["role"], record["path"])
        if key in seen_exclusions:
            raise _bad("Manifest", "has duplicate exclusions")
        seen_exclusions.append(key)
    images = manifest["images"]
    if not isinstance(images, dict) or not images or len(images) > 64 or not all(
            isinstance(k, str) and IMAGE_NAME_RE.fullmatch(k) and isinstance(v, str) and IMAGE_RE.fullmatch(v)
            for k, v in images.items()) or not group_names <= set(images):
        raise _bad("Manifest", "has invalid or incomplete image identities")
    references = manifest["large_data_references"]
    expected_large = large_data_roles_for(mode, with_jellyfin)
    if not isinstance(references, dict) or set(references) != expected_large or not all(
            isinstance(v, str) and REFERENCE_RE.fullmatch(v) for v in references.values()):
        raise _bad("Manifest", "has invalid large-data recovery references")
    # Agreement between the metadata record and the file records (validate_metadata) is checked by the
    # caller after the inventory comparison, so inventory disagreements keep their specific refusals.
    return manifest


def validate_metadata(manifest: dict[str, Any]) -> None:
    """The /2 metadata record is untrusted data: strict schema, and exact agreement with the file records.

    Required for every /2 manifest before it is used (restore calls it right after the inventory
    comparison; backup calls it on the manifest it just built).
    """
    metadata = manifest["metadata"]
    if not isinstance(metadata, dict) or set(metadata) != set(manifest["roles"]):
        raise _bad("Manifest metadata", "does not cover exactly the recorded datasets")
    for name, record in metadata.items():
        label = f"Dataset {name} metadata"
        try:
            rmeta.validate_record(record)
        except rmeta.MetadataError as exc:
            raise _bad(label, f"is invalid ({exc})") from None
        if len(record["unsupported"]) > 16 or any(len(item) > 200 for item in record["unsupported"]):
            raise _bad(label, "has an unbounded limitation list")
        role = manifest["roles"][name]
        entries = record["entries"]
        if set(entries) != {"", *role["directories"], *role["files"]}:
            raise _bad(label, "does not match the recorded files and directories")
        for rel, item in entries.items():
            file_record = role["files"].get(rel)
            if file_record is None:
                if item["type"] != "dir":
                    raise _bad(label, "records a file where a directory is expected")
            elif item["type"] != "file" or item["size"] != file_record["size"] or item["mode"] != file_record["mode"]:
                raise _bad(label, "disagrees with the file record (type, size or mode)")


def bind_roles(manifest: dict[str, Any], trusted: dict[str, str],
               trusted_deployment: list[str] | None) -> None:
    """Repository-supplied paths never become authority: they must equal the trusted mapping."""
    if set(trusted) != set(manifest["roles"]):
        raise _bad("Recovery mapping", "does not match the recorded datasets")
    for role, path in trusted.items():
        if manifest["roles"][role]["path"] != path:
            raise _bad("Recovery mapping", f"does not match the recorded path of dataset {role} "
                       "(role remapping is refused; supply a validated --recovery-mapping)")
    if trusted_deployment is not None and \
            trusted_deployment != [item["path"] for item in manifest["deployment_files"]]:
        raise _bad("Recovery mapping", "does not match the recorded deployment definition files")


# ------------------------------------------------------------------ snapshot inventory
def parse_inventory(output: bytes) -> tuple[dict[str, int], set[str]]:
    """Validate Restic's ``ls --json`` records into files and directories; reject anything else."""
    files: dict[str, int] = {}
    directories: set[str] = set()
    count = 0
    for line in output.splitlines():
        try:
            node = json.loads(line)
        except ValueError as exc:
            raise _bad("Snapshot inventory", "contains an unreadable record") from exc
        if not isinstance(node, dict):
            raise _bad("Snapshot inventory", "contains a malformed record")
        if node.get("struct_type") == "snapshot" or node.get("message_type") == "snapshot":
            continue
        if node.get("struct_type") != "node" and node.get("message_type") != "node":
            raise _bad("Snapshot inventory", "contains an unrecognized record")
        count += 1
        if count > MAX_ENTRIES + 1024:
            raise _bad("Snapshot inventory", "is too large")
        path = node_path(node.get("path"))
        kind = node.get("type")
        if path in files or path in directories:
            raise _bad("Snapshot inventory", "contains a duplicate entry")
        if kind == "file":
            if not is_int(node.get("size")):
                raise _bad("Snapshot inventory", "contains a file with an invalid size")
            files[path] = node["size"]
        elif kind == "dir":
            directories.add(path)
        else:
            raise _bad("Snapshot inventory", "contains an unsupported node type")
    return files, directories


def validate_inventory(files: dict[str, int], directories: set[str], manifest: dict[str, Any],
                       manifest_path: str, manifest_size: int) -> None:
    """The snapshot must contain exactly what the manifest records, plus Restic's ancestor entries.

    This establishes manifest/inventory agreement only; it is not independent proof that the
    original application data was complete.
    """
    expected_files: dict[str, int] = {manifest_path: manifest_size}
    expected_dirs: set[str] = set()
    for role in manifest["roles"].values():
        root = role["path"]
        expected_dirs.add(root)
        expected_dirs.update(f"{root}/{rel}" for rel in role["directories"] if rel)
        expected_files.update({f"{root}/{rel}": meta["size"] for rel, meta in role["files"].items()})
    for item in manifest["deployment_files"]:
        expected_files[item["path"]] = item["size"]
    legitimate = {"/"}
    for path in [*expected_files, *expected_dirs]:
        legitimate |= ancestors(path)
    if set(files) != set(expected_files):
        raise _bad("Snapshot inventory", "does not match the manifest (missing or unexpected files)")
    for path, size in expected_files.items():
        if files[path] != size:
            raise _bad("Snapshot inventory", "has a file whose size differs from the manifest")
    if not expected_dirs <= directories:
        raise _bad("Snapshot inventory", "is missing recorded directories")
    if directories - expected_dirs - legitimate:
        raise _bad("Snapshot inventory", "contains unexpected directories")


# ------------------------------------------------------------------ snapshot metadata (layer 1 helpers)
_TIME_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$")


def snapshot_mtimes(output: bytes) -> dict[str, int]:
    """Exact nanosecond UTC modification times from ``restic ls --json --long``.

    Restic stores times in the backup host's local zone, so an explicit offset (``Z`` or ``+HH:MM`` /
    ``-HH:MM``) is required and converted exactly; a time without one is refused.
    """
    import calendar
    result: dict[str, int] = {}
    for line in output.splitlines():
        try:
            node = json.loads(line)
        except ValueError as exc:
            raise _bad("Snapshot inventory", "contains an unreadable record") from exc
        if not isinstance(node, dict) or node.get("struct_type") != "node" and node.get("message_type") != "node":
            continue
        match = _TIME_RE.fullmatch(node.get("mtime")) if isinstance(node.get("mtime"), str) else None
        if match is None:
            raise _bad("Snapshot inventory", "contains a node without an exact modification time and time zone offset")
        year, month, day, hour, minute, second = (int(x) for x in match.groups()[:6])
        fraction = (match.group(7) or "").ljust(9, "0")
        zone = match.group(8)
        offset = 0
        if zone != "Z":
            hours, minutes = int(zone[1:3]), int(zone[4:6])
            if hours > 23 or minutes > 59:
                raise _bad("Snapshot inventory", "contains an invalid time zone offset")
            offset = (hours * 3600 + minutes * 60) * (1 if zone[0] == "+" else -1)
        seconds = calendar.timegm((year, month, day, hour, minute, second)) - offset
        result[node_path(node.get("path"))] = seconds * 1_000_000_000 + int(fraction)
    return result


_ACL_TAGS = {"user": 0x02, "group": 0x08}
_ACL_OBJ = {"user": 0x01, "group": 0x04, "mask": 0x10, "other": 0x20}


def acl_text_to_xattr(text: str) -> str:
    """Restic's tar ACL text (numeric ids) as canonical hex of the raw ``system.posix_acl_*`` value.

    Names instead of numeric ids, repeated or unknown tags, and malformed lines are refused rather
    than guessed (fail closed).
    """
    entries: list[tuple[int, int, int]] = []
    for line in text.split("\n"):
        if not line:
            continue
        parts = line.split(":")
        if len(parts) != 3 or not re.fullmatch(r"[r-][w-][x-]", parts[2]):
            raise _bad("Snapshot ACL", "has a malformed entry")
        kind, qualifier, perms = parts
        bits = (4 if perms[0] == "r" else 0) | (2 if perms[1] == "w" else 0) | (1 if perms[2] == "x" else 0)
        if qualifier == "":
            if kind not in _ACL_OBJ:
                raise _bad("Snapshot ACL", "has an unknown tag")
            entries.append((_ACL_OBJ[kind], bits, 0xFFFFFFFF))
        elif kind in _ACL_TAGS and re.fullmatch(r"[0-9]{1,10}", qualifier) and int(qualifier) < 2 ** 32 - 1:
            entries.append((_ACL_TAGS[kind], bits, int(qualifier)))
        else:
            raise _bad("Snapshot ACL", "has a non-numeric or unsupported qualifier")
    return rmeta._acl(entries).hex()


# ------------------------------------------------------------------ exclusion protection
def protected_by_name(rel: str) -> bool:
    """Case- and normalization-insensitive: case-folding targets treat BT_BACKUP and BT_backup as one name."""
    return rmeta.is_protected(rel, PROTECTED_COMPONENTS, PROTECTED_SUFFIXES)


def check_exclusion(role: str, rel: str, source: Path, no_exclusion_roles: set[str]) -> None:
    """Refuse an exclusion that removes, or contains, pending or database state."""
    if role in no_exclusion_roles:
        raise _bad("Exclusion", f"pending or staged work in {role} cannot be excluded")
    if protected_by_name(rel):
        raise _bad("Exclusion", "would remove protected resume, torrent or database state")
    target = source / rel
    if not os.path.lexists(target) or os.path.islink(target):
        raise _bad("Exclusion", "names a path that does not exist (ambiguous)")
    if target.is_dir():
        for current, directories, names in os.walk(target, followlinks=False):
            for name in [*directories, *names]:
                inner = os.path.relpath(os.path.join(current, name), source).replace(os.sep, "/")
                if protected_by_name(inner):
                    raise _bad("Exclusion", "is a parent of protected resume, torrent or database state")


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()
