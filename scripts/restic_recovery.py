#!/usr/bin/env python3
"""Host-side Restic recovery utility (B-06).

An independently invoked, fail-closed wrapper around a *supported, operator-installed* Restic
executable. It never installs or downloads software, never initializes a repository, never
stops or starts services, never prunes or applies retention, and never writes to a production
dataset. It reuses the migration tooling's deployment declaration, required-dataset coverage and
exact source identity (B-01/B-02/B-03) instead of defining another selection system.

Trust model: operator declarations (environment file or recovery mapping, writer quiescence,
image identities, large-data references) are recorded as declarations; nothing here observes
container, database or writer state. Everything read back from a repository (manifest and node
inventory) is untrusted data, validated by ``restic_safety`` before it can influence a path.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

import foxden as _foxden_module
import host_permissions as _host_permissions_module
import migration as _migration_module
import recovery_access_probe as _access_probe
import recovery_metadata as rmeta
import restic_safety as _safety_module
from foxden import ConfigError, load_env
from migration import (BACKUP_ROLES, LARGE_DATA_ROLES, MODE_INVENTORY_ROLES, PATH_ROLES,
                       backup_coverage_plan, coverage_classification, large_data_roles_for,
                       resolve_source_identity)
from restic_safety import (GLOB_CHARS, IMAGE_RE, MANIFEST_NAME, MANIFEST_SCHEMA_V2, MAX_MANIFEST_BYTES,
                           REFERENCE_RE, acl_text_to_xattr, bind_roles, canonical_abs, canonical_rel,
                           check_exclusion, file_identity, overlaps, parse_inventory, parse_manifest,
                           sha256_of, snapshot_mtimes, trusted_parent, validate_exclusion_record,
                           validate_inventory, validate_metadata)

SUPPORTED_MIN = (0, 16, 0)          # repository format 2 + compression, `restore --verify`, `dump -a tar`
SUPPORTED_MAX_EXCLUSIVE = (1, 0, 0)  # an unreviewed major version is refused
REQUIRED_REPOSITORY_FORMAT = 2
EVIDENCE_SCHEMA = "foxden-restic-evidence/1"
DEPLOYMENT_ROLE = "deployment-definitions"
SNAPSHOT_TAG = "foxden-recovery"
SNAPSHOT_HOST = "foxden-recovery"
REPOSITORY_ID_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_RESERVE = 2 * 1024 ** 3
PHASES = ("preflight", "snapshot_created", "snapshot_identity_verified", "snapshot_content_verified",
          "integrity_verified", "restoration_verified", "operational_acceptance")
ROLE_GROUP = {
    "foxden-secrets": "operator-config", "portal-config": "portal", "music-config": "music",
    "music-staging": "music", "music-downloads": "music", "media-config": "media",
    "qbittorrent-config": "qbittorrent", "gluetun-config": "gluetun",
    "jellyfin-config": "jellyfin", "jellyfin-cache": "jellyfin", "browser-config": "browser",
}
EXTERNAL_WRITER_GROUPS = ("external-writers", "scheduled-writers")
# Pending or staged work must never be excluded, even with an approval.
NO_EXCLUSION_ROLES = {"music-staging", "music-downloads"}
METADATA_LIMITATIONS = (
    "Manifest /2 snapshots record and verify mode (including setuid/setgid/sticky), numeric ownership, "
    "POSIX ACLs, user extended attributes, hard links, empty directories and nanosecond timestamps; "
    "ownership and trusted.*/security.* attributes need a privileged backup and restore.",
    "Not verified by this tool: NAS share-level ACL layers, Samba/NFS mappings, SELinux, file "
    "capabilities, chattr attributes and sparse files (UNVERIFIED until owner-run NAS tests).",
    "Effective service access (per-UID/GID behaviour through the real mounts) is verified only by a privileged "
    "restore with --verify-service-access, and then for leaf-inode permission on synthetic or restored copies "
    "only (no ancestors as a gate, no supplementary groups, no NAS share layers); otherwise it is not verified here.",
    "Manifest /1 snapshots carry no metadata record: metadata fidelity is reported as not-recorded.",
)
METADATA_FIDELITIES = ("verified", "verified-with-declared-limits", "mismatch", "not-run", "not-recorded")


class AccessMismatch(ConfigError):
    """The restored copy's effective service access differs from the contract."""


class MetadataMismatch(ConfigError):
    """Restored metadata differs from the recorded metadata (content may still match)."""


def _fields(result: Any, limit: int = 8) -> str:
    """Named fields only (never ACL/xattr values, never full paths of every entry)."""
    names = sorted({item.field.split(":", 1)[0] if item.sensitive else item.field for item in result.mismatches})
    return "differing fields: " + ", ".join(names[:limit]) + (" ..." if len(names) > limit else "") + \
        f"; {len(result.mismatches)} difference(s)"


def _checkpoint(name: str) -> None:
    """Named points between validation and use. A no-op; tests replace it to inject races."""


def _has_pattern_chars(text: str) -> bool:
    return bool((GLOB_CHARS | {"\x00"}) & set(text))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(moment: datetime | None = None) -> str:
    return (moment or _now()).isoformat()


def _overlap(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def _clean_abs(raw: Any, label: str, *, allow_missing: bool = True) -> Path:
    """An absolute, non-root path none of whose existing components is a symlink."""
    if not isinstance(raw, (str, os.PathLike)) or not str(raw) or "\x00" in str(raw):
        raise ConfigError(f"{label} must be a path.")
    path = Path(os.path.normpath(str(raw)))
    if not path.is_absolute():
        raise ConfigError(f"{label} must be an absolute path.")
    if path == Path(path.anchor):
        raise ConfigError(f"{label} must not be the filesystem root.")
    prefix = Path(path.anchor)
    for part in path.parts[1:]:
        prefix = prefix / part
        try:
            details = os.lstat(prefix)
        except (FileNotFoundError, NotADirectoryError):
            if not allow_missing:
                raise ConfigError(f"{label} does not exist.")
            return path
        if stat.S_ISLNK(details.st_mode):
            raise ConfigError(f"{label} or one of its parent components is a symlink.")
    return path


def _redact(text: str, secrets: list[str], limit: int = 400) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    text = re.sub(r"(?i)(password|secret|token|key)\S*[=:]\s*\S+", r"\1=[REDACTED]", text)
    return text.strip()[:limit]


def _parse_time(raw: Any, label: str) -> datetime:
    if not isinstance(raw, str):
        raise ConfigError(f"{label} must be a UTC timestamp.")
    try:
        moment = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ConfigError(f"{label} is not a valid timestamp.") from exc
    if moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise ConfigError(f"{label} must be an explicit UTC timestamp.")
    return moment


def _load_json(path: Path, label: str) -> Any:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ConfigError(f"{label} must be a regular file.")
            data = os.read(fd, 1024 * 1024 + 1)
        finally:
            os.close(fd)
        if len(data) > 1024 * 1024:
            raise ConfigError(f"{label} is too large.")
        return json.loads(data.decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{label} is missing or is not valid JSON.") from exc


# ---------------------------------------------------------------- evidence
class Evidence:
    """One private JSON record per operation, written through a held directory descriptor."""

    def __init__(self, directory: Path, operation: str, secrets: list[str]) -> None:
        self.secrets = secrets
        self.directory = directory
        self.fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        details = os.fstat(self.fd)
        if details.st_mode & 0o077 or (hasattr(os, "geteuid") and details.st_uid != os.geteuid()):
            os.close(self.fd)
            raise ConfigError("Evidence destination must be owned by the current user and not accessible "
                              "to group or others (mode 0700).")
        self.identity = (details.st_dev, details.st_ino)
        self.operation_id = uuid.uuid4().hex
        self.name = f"restic-{operation}-{self.operation_id}.json"
        self.path = directory / self.name
        self.data: dict[str, Any] = {
            "schema": EVIDENCE_SCHEMA, "operation": operation, "operation_id": self.operation_id,
            "started_at": _stamp(), "outcome": "in-progress",
            "dispositions": {phase: {"status": "pending", "at": None} for phase in PHASES},
            "metadata_limitations": list(METADATA_LIMITATIONS),
            "metadata_fidelity": "not-run",
            "notes": ["Operator declarations are recorded as declarations, not as observed facts.",
                      "Operational acceptance is owner-controlled and is never granted by this tool."],
        }
        self.data["dispositions"]["operational_acceptance"] = {"status": "not-granted", "at": None}

    def check_directory(self) -> None:
        try:
            details = os.lstat(self.directory)
        except OSError as exc:
            raise ConfigError("The evidence directory disappeared; evidence was not written.") from exc
        if (details.st_dev, details.st_ino) != self.identity or stat.S_ISLNK(details.st_mode):
            raise ConfigError("The evidence directory was replaced after validation; evidence was not written.")

    def close(self) -> None:
        with contextlib.suppress(OSError):
            os.close(self.fd)

    def mark(self, phase: str, status: str) -> None:
        self.data["dispositions"][phase] = {"status": status, "at": _stamp()}
        self.save()

    def update(self, **fields: Any) -> None:
        self.data.update(fields)

    def fail(self, error: Exception, phase: str | None = None) -> None:
        current = phase or next((name for name in PHASES
                                 if self.data["dispositions"][name]["status"] == "pending"), "unknown")
        if current in self.data["dispositions"] and current != "operational_acceptance":
            self.data["dispositions"][current] = {"status": "failed", "at": _stamp()}
        self.data["outcome"] = "failed"
        self.data["failure"] = {"phase": current, "message": _redact(str(error), self.secrets, 1500),
                                "accepted": False}
        self.data["finished_at"] = _stamp()
        with contextlib.suppress(ConfigError, OSError):
            self.save()

    def save(self) -> None:
        text = json.dumps(self.data, indent=2, sort_keys=True) + "\n"
        if any(secret and secret in text for secret in self.secrets):
            raise ConfigError("Refusing to write evidence that contains credential material.")
        self.check_directory()
        temporary = f".{self.name}.{uuid.uuid4().hex}.tmp"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=self.fd)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(text)
            os.replace(temporary, self.name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary, dir_fd=self.fd)
            raise


def _private_directory(raw: Any, label: str) -> Path:
    path = _clean_abs(raw, label)
    if path.exists():
        details = os.lstat(path)
        if not stat.S_ISDIR(details.st_mode):
            raise ConfigError(f"{label} must be a directory.")
        if details.st_mode & 0o077 or (hasattr(os, "geteuid") and details.st_uid != os.geteuid()):
            raise ConfigError(f"{label} must be owned by the current user and not accessible to "
                              "group or others (mode 0700).")
    else:
        if not path.parent.is_dir():
            raise ConfigError(f"The parent of {label} must exist.")
        os.mkdir(path, 0o700)
    return path


def _declared_paths(values: dict[str, str]) -> list[Path]:
    result = []
    for key in PATH_ROLES.values():
        raw = values.get(key)
        if isinstance(raw, str) and raw.strip() and not raw.startswith("CHANGE_ME") and os.path.isabs(raw.strip()):
            result.append(Path(os.path.normpath(raw.strip())))
    return result


def _early_evidence_safety(evidence_dir: Any, protected: list[tuple[Path, str]]) -> None:
    """Refuse an unsafe evidence destination before anything persistent is created there."""
    path = _clean_abs(evidence_dir, "Evidence destination")
    for other, label in protected:
        if _overlap(path, other):
            raise ConfigError(f"Unsafe overlap between the evidence destination and {label}.")


# ---------------------------------------------------------------- restic runner
def _version_tuple(text: str) -> tuple[int, int, int]:
    match = re.match(r"^restic (\d+)\.(\d+)\.(\d+)\b", text.strip())
    if not match:
        raise ConfigError("The executable did not identify itself as Restic.")
    return int(match[1]), int(match[2]), int(match[3])


class Credential:
    """The credential *reference*: validated through a descriptor and re-validated before each use."""

    def __init__(self, raw: Any) -> None:
        self.path = _clean_abs(raw, "Credential file", allow_missing=False)
        trusted_parent(self.path, "Credential file")
        data, details = self._read()
        if not stat.S_ISREG(details.st_mode):
            raise ConfigError("Credential file must be a regular file.")
        if details.st_mode & 0o077 or (hasattr(os, "geteuid") and details.st_uid != os.geteuid()):
            raise ConfigError("Credential file must be owned by the current user with mode 0600 or stricter.")
        if details.st_size == 0 or details.st_size > 4096:
            raise ConfigError("Credential file is empty or implausibly large.")
        self.secret = data.decode("utf-8", errors="replace").strip()
        if not self.secret:
            raise ConfigError("Credential file contains no credential.")
        self.identity = file_identity(details)
        self.digest = hashlib.sha256(data).hexdigest()

    def _read(self) -> tuple[bytes, os.stat_result]:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            raise ConfigError("Credential file cannot be opened (missing, replaced or a symlink).") from exc
        try:
            return os.read(fd, 4097), os.fstat(fd)
        finally:
            os.close(fd)

    def revalidate(self) -> None:
        data, details = self._read()
        if file_identity(details) != self.identity or hashlib.sha256(data).hexdigest() != self.digest:
            raise ConfigError("The credential file was replaced or modified after validation.")


class Restic:
    """Controlled invocations: no shell, empty inherited environment, credential by file reference.

    Every invocation re-validates the executable, credential and repository identities. Restic
    itself consumes paths, so a replacement between this check and Restic's own open cannot be
    excluded; see the residual-risk notes in the documentation.
    """

    def __init__(self, binary: Path, repository: Path, credential: Credential, workdir: Path) -> None:
        self.binary, self.repository, self.credential, self.workdir = binary, repository, credential, workdir
        self.secrets = [credential.secret]
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(workdir), "TMPDIR": str(workdir),
                    "LANG": "C.UTF-8", "RESTIC_PASSWORD_FILE": str(credential.path)}
        self.binary_identity = file_identity(os.stat(binary))
        self.repository_identity = self._repository_state()

    def _repository_state(self) -> tuple:
        try:
            directory = file_identity(os.lstat(self.repository))
        except OSError as exc:
            raise ConfigError("The repository directory disappeared.") from exc
        try:
            config = file_identity(os.lstat(self.repository / "config"))
        except OSError:
            config = None
        return directory, config

    def guard(self) -> None:
        self.credential.revalidate()
        try:
            if file_identity(os.stat(self.binary)) != self.binary_identity:
                raise ConfigError("The Restic executable was replaced or modified after validation.")
        except OSError as exc:
            raise ConfigError("The Restic executable disappeared after validation.") from exc
        if self._repository_state() != self.repository_identity:
            raise ConfigError("The repository was replaced or its identity changed after validation.")

    def _command(self, args: list[str], repo: bool, lock: bool) -> list[str]:
        command = [str(self.binary)]
        if repo:
            command += ["-r", str(self.repository), "--no-cache"]
            if not lock:
                command.append("--no-lock")
        return command + args

    def run(self, args: list[str], *, repo: bool = True, lock: bool = True) -> subprocess.CompletedProcess:
        self.guard()
        try:
            return subprocess.run(self._command(args, repo, lock), env=self.env, cwd=self.workdir,
                                  stdin=subprocess.DEVNULL, capture_output=True, shell=False, check=False)
        except OSError as exc:
            raise ConfigError(f"The Restic executable could not be run: {type(exc).__name__}.") from exc

    @contextlib.contextmanager
    def stream(self, args: list[str], lock: bool) -> Iterator[subprocess.Popen]:
        """Stream a command's stdout (for hashing without a disk copy); stderr goes to a private file."""
        self.guard()
        errors = tempfile.TemporaryFile(dir=self.workdir)
        try:
            proc = subprocess.Popen(self._command(args, True, lock), env=self.env, cwd=self.workdir,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors, shell=False)
        except OSError as exc:
            errors.close()
            raise ConfigError(f"The Restic executable could not be run: {type(exc).__name__}.") from exc
        proc.stderr_file = errors  # type: ignore[attr-defined]
        try:
            yield proc
        finally:
            with contextlib.suppress(OSError, ValueError):
                if proc.stdout:
                    while proc.stdout.read(1024 * 1024):
                        pass
            proc.wait()
            if proc.stdout:
                proc.stdout.close()

    def fail(self, proc: subprocess.CompletedProcess, what: str) -> ConfigError:
        names = {10: "repository-missing", 11: "repository-locked", 12: "credential-invalid", 130: "interrupted"}
        code = names.get(proc.returncode, "restic-error")
        text = proc.stderr.decode("utf-8", "replace")
        if code == "restic-error":  # Restic < 0.17 reports these conditions with a generic exit code
            lowered = text.lower()
            if "wrong password" in lowered:
                code = "credential-invalid"
            elif "is there a repository" in lowered or "unable to open config file" in lowered:
                code = "repository-missing"
        return ConfigError(f"Restic {what} failed ({code}, exit {proc.returncode}). "
                           + _redact(text, self.secrets))

    def stream_error(self, proc: subprocess.Popen, what: str) -> ConfigError:
        errors = proc.stderr_file  # type: ignore[attr-defined]
        errors.seek(0)
        text = errors.read(2000).decode("utf-8", "replace")
        return ConfigError(f"Restic {what} failed (exit {proc.returncode}). " + _redact(text, self.secrets))


def validate_binary(raw: Any) -> Path:
    if not isinstance(raw, (str, os.PathLike)) or not os.path.isabs(str(raw)):
        raise ConfigError("The Restic executable must be an explicit absolute path "
                          "(it is never searched for, installed or downloaded).")
    path = Path(os.path.realpath(str(raw)))
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ConfigError("The Restic executable is unavailable or not executable.")
    if path.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConfigError("The Restic executable must not be group- or world-writable.")
    trusted_parent(path, "The Restic executable")
    if os.geteuid() == 0:  # before the binary is ever executed as root (version check, repository open)
        _require_protected_path(path, "The Restic executable")
    return path


def check_version(binary: Path, workdir: Path) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(workdir), "LANG": "C.UTF-8"}
    try:
        proc = subprocess.run([str(binary), "version"], env=env, cwd=workdir, stdin=subprocess.DEVNULL,
                              capture_output=True, shell=False, check=False, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConfigError("The Restic executable could not report its version.") from exc
    if proc.returncode != 0:
        raise ConfigError("The Restic executable could not report its version.")
    version = _version_tuple(proc.stdout.decode("utf-8", "replace"))
    if not SUPPORTED_MIN <= version < SUPPORTED_MAX_EXCLUSIVE:
        raise ConfigError("Unsupported Restic version %d.%d.%d; supported: >= %s and < %s."
                          % (*version, ".".join(map(str, SUPPORTED_MIN)),
                             ".".join(map(str, SUPPORTED_MAX_EXCLUSIVE))))
    return ".".join(map(str, version))


def _json(output: bytes, what: str) -> Any:
    try:
        return json.loads(output or b"null")
    except (ValueError, RecursionError) as exc:
        raise ConfigError(f"Restic returned an unreadable {what}.") from exc


def open_repository(restic: Restic, expected_id: str, *, lock: bool) -> dict[str, Any]:
    proc = restic.run(["cat", "config", "-q"], lock=lock)
    if proc.returncode != 0:
        raise restic.fail(proc, "repository access")
    config = _json(proc.stdout, "repository configuration")
    if not isinstance(config, dict):
        raise ConfigError("Restic returned an unreadable repository configuration.")
    if config.get("version") != REQUIRED_REPOSITORY_FORMAT or isinstance(config.get("version"), bool):
        raise ConfigError("Unsupported repository format version; format 2 is required "
                          "(format 1 has no defined compression behaviour). The repository is not "
                          "upgraded or modified by this tool.")
    if config.get("id") != expected_id:
        raise ConfigError("Repository identity does not match the expected identity.")
    return {"id": config["id"], "format_version": config["version"]}


def _snapshot_record(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not REPOSITORY_ID_RE.fullmatch(raw["id"]) \
            or not isinstance(raw.get("short_id", ""), str) or not isinstance(raw.get("hostname"), str) \
            or not isinstance(raw.get("time"), str) or not isinstance(raw.get("tags", []), list) \
            or not all(isinstance(tag, str) for tag in raw.get("tags", [])) \
            or not isinstance(raw.get("paths"), list) or not all(isinstance(p, str) for p in raw["paths"]):
        raise ConfigError("Restic returned a malformed snapshot record.")
    return raw


# ---------------------------------------------------------------- datasets and trees
def _walk(root: Path, excluded: set[str]) -> tuple[dict[str, dict[str, Any]], set[str]]:
    files: dict[str, dict[str, Any]] = {}
    directories: set[str] = {""}
    for current, dirs, names in os.walk(root, followlinks=False):
        base = Path(current)
        relative_base = base.relative_to(root).as_posix()
        for name in sorted(dirs):
            relative = ("" if relative_base == "." else relative_base + "/") + name
            canonical_rel(relative, "A dataset entry")
            if relative in excluded:
                dirs.remove(name)
            else:
                directories.add(relative)
        for name in names:
            relative = ("" if relative_base == "." else relative_base + "/") + name
            canonical_rel(relative, "A dataset entry")
            if relative in excluded:
                continue
            details = os.lstat(base / name)
            if not stat.S_ISREG(details.st_mode):
                raise ConfigError("Recovery datasets may contain only regular files and directories.")
            files[relative] = {"size": details.st_size, "mode": stat.S_IMODE(details.st_mode)}
    return files, directories


def _tree_matches(root: Path, record: dict[str, Any], excluded: set[str], label: str) -> None:
    """Byte-level comparison of a directory tree with a manifest dataset record."""
    if not root.is_dir() or root.is_symlink():
        raise ConfigError(f"Dataset {label} is missing or not a plain directory.")
    files, directories = _walk(root, excluded)
    if set(files) != set(record["files"]) or directories != set(record["directories"]):
        raise ConfigError(f"Dataset {label} does not match the manifest (missing, extra or changed entries).")
    for rel, entry in record["files"].items():
        actual = files[rel]
        if actual["size"] != entry["size"] or actual["mode"] != entry["mode"] or \
                sha256_of(root / rel) != entry["sha256"]:
            raise ConfigError(f"Dataset {label} failed byte-level content or mode verification.")


def _file_matches(path: Path, record: dict[str, Any], label: str) -> None:
    try:
        details = os.lstat(path)
    except OSError as exc:
        raise ConfigError(f"{label} is missing.") from exc
    if not stat.S_ISREG(details.st_mode) or details.st_size != record["size"] or \
            stat.S_IMODE(details.st_mode) != record["mode"] or sha256_of(path) != record["sha256"]:
        raise ConfigError(f"{label} failed byte-level content or mode verification.")


def service_groups(required: set[str]) -> set[str]:
    return {ROLE_GROUP[role] for role in required} - {"operator-config"}


def load_exclusions(path: Path | None, required: set[str], sources: dict[str, Path]) -> list[dict[str, str]]:
    if path is None:
        return []
    document = _load_json(path, "Exclusions file")
    items = document.get("exclusions") if isinstance(document, dict) and set(document) == {"schema", "exclusions"} \
        and document.get("schema") == 1 else None
    if not isinstance(items, list):
        raise ConfigError("Exclusions file must be {schema: 1, exclusions: [...]}.")
    result: list[dict[str, str]] = []
    for item in items:
        record = validate_exclusion_record(item, required)
        check_exclusion(record["role"], record["path"], sources[record["role"]], NO_EXCLUSION_ROLES)
        result.append(record)
    keys = [(r["role"], r["path"]) for r in result]
    if len(set(keys)) != len(keys):
        raise ConfigError("Duplicate exclusion.")
    for role, rel in keys:
        if any(other_role == role and other != rel and (rel.startswith(other + "/") or other.startswith(rel + "/"))
               for other_role, other in keys):
            raise ConfigError("Nested exclusions are ambiguous; list only the outermost path.")
    return sorted(result, key=lambda r: (r["role"], r["path"]))


def load_quiescence(path: Path, required_groups: set[str], mode: str, with_jellyfin: bool,
                    with_browser: bool, max_age: timedelta) -> dict[str, Any]:
    document = _load_json(path, "Writer-quiescence evidence")
    if not isinstance(document, dict) or document.get("schema") != 1:
        raise ConfigError("Writer-quiescence evidence must be schema 1.")
    if not isinstance(document.get("declared_by"), str) or not document["declared_by"].strip():
        raise ConfigError("Writer-quiescence evidence needs a declared_by.")
    declared_at = _parse_time(document.get("declared_at"), "Writer-quiescence declared_at")
    now = _now()
    if declared_at > now + timedelta(minutes=5):
        raise ConfigError("Writer-quiescence evidence is dated in the future.")
    if now - declared_at > max_age:
        raise ConfigError("Writer-quiescence evidence is stale.")
    if (document.get("mode"), document.get("with_jellyfin"), document.get("with_browser")) != \
            (mode, with_jellyfin, with_browser):
        raise ConfigError("Writer-quiescence evidence was declared for a different deployment.")
    quiescent = document.get("quiescent")
    if not isinstance(quiescent, list) or not all(isinstance(name, str) for name in quiescent):
        raise ConfigError("Writer-quiescence evidence needs a quiescent list.")
    missing = (required_groups | set(EXTERNAL_WRITER_GROUPS)) - set(quiescent)
    if missing:
        raise ConfigError("Writer-quiescence evidence does not cover: " + ", ".join(sorted(missing)) + ".")
    return {"kind": "operator-declared", "independently_observed": False,
            "sha256": sha256_of(path), "declared_by": document["declared_by"],
            "declared_at": declared_at.isoformat(), "covers": sorted(set(quiescent))}


def load_images(path: Path, required_groups: set[str]) -> dict[str, Any]:
    document = _load_json(path, "Image identities file")
    images = document.get("images") if isinstance(document, dict) and document.get("schema") == 1 else None
    if not isinstance(images, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                               and IMAGE_RE.fullmatch(v) for k, v in images.items()):
        raise ConfigError("Image identities must be {schema: 1, images: {name: repo@sha256:<digest>}}.")
    missing = required_groups - set(images)
    if missing:
        raise ConfigError("Image identities missing for: " + ", ".join(sorted(missing)) + ".")
    return {"kind": "operator-declared", "independently_observed": False, "images": dict(sorted(images.items()))}


def parse_large_data(references: list[str], expected: set[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in references:
        role, _, ref = item.partition("=")
        if role not in LARGE_DATA_ROLES or role in parsed or not REFERENCE_RE.fullmatch(ref):
            raise ConfigError("Invalid, duplicate or malformed --large-data-reference (ROLE=REFERENCE).")
        parsed[role] = ref
    if set(parsed) != expected:
        raise ConfigError("Large-data recovery references must be supplied for exactly: "
                          + (", ".join(sorted(expected)) or "(none for this deployment)") + ".")
    return parsed


def _large_data_paths(values: dict[str, str]) -> list[Path]:
    paths = []
    for role in sorted(LARGE_DATA_ROLES):
        raw = values.get(PATH_ROLES[role])
        if isinstance(raw, str) and raw.strip() and not raw.startswith("CHANGE_ME") and os.path.isabs(raw):
            paths.append(Path(os.path.normpath(raw)))
    return paths


def _local_repository(raw: Any) -> Path:
    if not isinstance(raw, (str, os.PathLike)) or not os.path.isabs(str(raw)):
        raise ConfigError("The repository must be an absolute local directory (remote backends are "
                          "outside the approved scope).")
    path = _clean_abs(raw, "Repository", allow_missing=False)
    if not path.is_dir():
        raise ConfigError("The repository directory does not exist; it is never initialized by this tool.")
    return path


# ---------------------------------------------------------------- trusted role mapping
def declared_roles(values: dict[str, str], mode: str, with_jellyfin: bool, with_browser: bool) -> dict[str, str]:
    """Trusted role paths from the operator's environment file; production data need not exist."""
    required = set(coverage_classification(mode, with_jellyfin, with_browser)["required_roles"])
    result: dict[str, str] = {}
    for role in sorted(required):
        raw = values.get(PATH_ROLES[role])
        if not isinstance(raw, str) or not raw.strip() or raw.strip().startswith("CHANGE_ME"):
            raise ConfigError(f"Dataset {role} ({PATH_ROLES[role]}) is not declared in the environment file.")
        result[role] = canonical_abs(raw.strip(), f"Declared path of dataset {role}")
    for role in sorted(BACKUP_ROLES - required):
        raw = values.get(PATH_ROLES[role])
        if isinstance(raw, str) and raw.strip():
            raise ConfigError(f"Dataset {role} is configured but not part of the declared deployment "
                              "(ambiguous); declare it or unset the variable.")
    paths = sorted(result.values())
    for index, first in enumerate(paths):
        if any(overlaps(first, second) for second in paths[index + 1:]):
            raise ConfigError("Declared dataset paths overlap.")
    return result


def load_mapping(path: Path, mode: str, with_jellyfin: bool,
                 with_browser: bool) -> tuple[dict[str, str], list[str] | None]:
    """An explicit recovery mapping: the original absolute paths, for a relocated or lost deployment."""
    required = set(coverage_classification(mode, with_jellyfin, with_browser)["required_roles"])
    document = _load_json(path, "Recovery mapping")
    if not isinstance(document, dict) or document.get("schema") != 1 or \
            not set(document) <= {"schema", "roles", "deployment_files"} or \
            not isinstance(document.get("roles"), dict) or set(document["roles"]) != required:
        raise ConfigError("Recovery mapping must be {schema: 1, roles: {<every required dataset>: path}}.")
    roles = {role: canonical_abs(value, f"Mapped path of dataset {role}") for role, value in document["roles"].items()}
    paths = sorted(roles.values())
    for index, first in enumerate(paths):
        if any(overlaps(first, second) for second in paths[index + 1:]):
            raise ConfigError("Mapped dataset paths overlap.")
    files = document.get("deployment_files")
    if files is not None:
        if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
            raise ConfigError("Recovery mapping deployment_files must be a list of paths.")
        files = sorted(canonical_abs(f, "Mapped deployment file") for f in files)
    return roles, files


# ---------------------------------------------------------------- common preflight
class Context:
    pass


def _common(*, values: dict[str, str], env_file: Path | None, mode: str, with_jellyfin: bool,
            with_browser: bool, restic_binary: Any, repository: Any, expected_repository_id: str,
            password_file: Any, evidence_dir: Path, backup_mode: bool, lock: bool,
            mapping_file: Path | None = None) -> Context:
    if not isinstance(expected_repository_id, str) or not REPOSITORY_ID_RE.fullmatch(expected_repository_id):
        raise ConfigError("The expected repository identity must be 64 lowercase hexadecimal characters.")
    ctx = Context()
    ctx.evidence_dir = _clean_abs(evidence_dir, "Evidence destination")
    ctx.values = values
    ctx.env_file = _clean_abs(env_file.resolve(), "Environment file", allow_missing=False) if env_file else None
    classification = coverage_classification(mode, with_jellyfin, with_browser)  # validates deployment
    ctx.mode, ctx.with_jellyfin, ctx.with_browser = mode, with_jellyfin, with_browser
    ctx.classification = classification
    ctx.required = set(classification["required_roles"])
    ctx.groups = service_groups(ctx.required)
    ctx.deployment_mapping = None
    if backup_mode:
        ctx.plan = backup_coverage_plan(values, mode, with_jellyfin=with_jellyfin, with_browser=with_browser)
        ctx.sources = ctx.plan["sources"]
        ctx.trusted = declared_roles(values, mode, with_jellyfin, with_browser)
        if {role: str(path) for role, path in ctx.sources.items()} != ctx.trusted:
            raise ConfigError("Declared dataset paths are not canonical real directories; configure the "
                              "canonical path of each dataset.")
        guarded = ctx.sources
    else:
        if mapping_file is not None:
            ctx.trusted, ctx.deployment_mapping = load_mapping(mapping_file, mode, with_jellyfin, with_browser)
        else:
            ctx.trusted = declared_roles(values, mode, with_jellyfin, with_browser)
        guarded = {role: Path(path) for role, path in ctx.trusted.items()}
        ctx.sources = guarded
    ctx.repository = _local_repository(repository)
    ctx.credential = Credential(password_file)
    ctx.password_file = ctx.credential.path
    ctx.secrets = [ctx.credential.secret]
    for name, path in (("repository", ctx.repository), ("credential file", ctx.password_file),
                       ("evidence destination", ctx.evidence_dir)):
        if _has_pattern_chars(str(path)):
            raise ConfigError(f"The {name} path contains characters that Restic would interpret as a pattern.")
        for role, source in guarded.items():
            if _overlap(path, source):
                raise ConfigError(f"Unsafe overlap between the {name} and the {role} dataset.")
    labelled = ((ctx.repository, "repository"), (ctx.evidence_dir, "evidence destination"),
                (ctx.password_file, "credential file"))
    for first, label in labelled:
        for second, other in labelled:
            if label != other and _overlap(first, second):
                raise ConfigError(f"Unsafe overlap between the {label} and the {other}.")
    ctx.binary = validate_binary(restic_binary)
    ctx.workdir = Path(tempfile.mkdtemp(prefix="foxden-restic-"))
    os.chmod(ctx.workdir, 0o700)
    for source in guarded.values():
        if _overlap(ctx.workdir, source):
            raise ConfigError("The temporary working directory overlaps a dataset.")
    ctx.version = check_version(ctx.binary, ctx.workdir)
    ctx.restic = Restic(ctx.binary, ctx.repository, ctx.credential, ctx.workdir)
    ctx.repo_info = open_repository(ctx.restic, expected_repository_id, lock=lock)
    return ctx


def _cleanup(ctx: Context | None) -> None:
    if ctx is not None and getattr(ctx, "workdir", None):
        shutil.rmtree(ctx.workdir, ignore_errors=True)


# ---------------------------------------------------------------- snapshot access
def _list_snapshot(restic: Restic, snapshot_id: str, lock: bool) -> tuple[dict[str, int], set[str]]:
    proc = restic.run(["ls", "--json", "--long", snapshot_id], lock=lock)
    if proc.returncode != 0:
        raise restic.fail(proc, "snapshot listing")
    return parse_inventory(proc.stdout)


def _dump_bytes(restic: Restic, snapshot_id: str, path: str, lock: bool) -> bytes:
    proc = restic.run(["dump", snapshot_id, path], lock=lock)
    if proc.returncode != 0:
        raise restic.fail(proc, "manifest retrieval")
    if len(proc.stdout) > MAX_MANIFEST_BYTES:
        raise ConfigError("The snapshot manifest is too large.")
    return proc.stdout


def _find_snapshot(restic: Restic, tag: str, short: Any) -> dict[str, Any]:
    proc = restic.run(["snapshots", "--json", "--tag", tag])
    if proc.returncode != 0:
        raise restic.fail(proc, "snapshot lookup")
    snapshots = _json(proc.stdout, "snapshot list")
    if not isinstance(snapshots, list) or len(snapshots) != 1:
        raise ConfigError("The new snapshot could not be identified uniquely.")
    record = _snapshot_record(snapshots[0])
    if isinstance(short, str) and not record["id"].startswith(short):
        raise ConfigError("The reported snapshot identity does not match the repository record.")
    return record


def _expected_pax(item: dict[str, Any], privileged_record: bool) -> dict[str, bytes]:
    """The PAX records Restic must have stored for a manifest entry (names mapped to raw bytes)."""
    expected: dict[str, bytes] = {}
    for name, value in item["xattrs"].items():
        expected["SCHILY.xattr." + name] = bytes.fromhex(value)
    if privileged_record:
        for name, value in item["priv_xattrs"].items():
            expected["SCHILY.xattr." + name] = bytes.fromhex(value)
    return expected


def _check_member_metadata(member: tarfile.TarInfo, item: dict[str, Any], privileged_record: bool,
                           times: dict[str, int], full: str) -> list[str]:
    """Layer 1: stored tar header vs manifest metadata. Returns the differing field names only."""
    wrong: list[str] = []
    if (member.mode & 0o7777) != item["mode"]:
        wrong.append("mode")
    if (member.uid, member.gid) != (item["uid"], item["gid"]):
        wrong.append("uid/gid")
    if times.get(full) != item["mtime_ns"]:
        wrong.append("mtime_ns")
    pax = member.pax_headers
    for key, want in (("SCHILY.acl.access", item["acl_access"]), ("SCHILY.acl.default", item["acl_default"])):
        have = pax.get(key)
        try:
            actual = acl_text_to_xattr(have) if have is not None else None
        except ConfigError:
            actual = "unparseable"
        if actual != want:
            wrong.append("acl_" + key.rsplit(".", 1)[1])
    stored = {k: v.encode("utf-8", "surrogateescape") for k, v in pax.items() if k.startswith("SCHILY.xattr.")}
    expected = _expected_pax(item, privileged_record)
    relevant = {k: v for k, v in stored.items()
                if k[len("SCHILY.xattr."):].startswith("user.") or
                (privileged_record and k[len("SCHILY.xattr."):].startswith(("trusted.", "security.")))}
    if relevant != expected:
        wrong.append("xattrs")
    return wrong


def verify_snapshot_content(restic: Restic, snapshot_id: str, manifest: dict[str, Any], lock: bool, *,
                            roles: set[str] | None = None, content: bool = True) -> dict[str, Any]:
    """Hash the bytes Restic actually stored (streamed tar dumps) and compare with the manifest.

    For a /2 manifest the same pass also compares the stored metadata (layer 1: numeric ownership,
    full mode, exact nanosecond mtime from ``ls --json --long``, ACLs, xattrs) with the recorded
    record. ``content=False`` checks structure and metadata only (used before a restore).
    Returns a summary; any difference raises (fail closed).
    """
    recorded = "metadata" in manifest
    times: dict[str, int] = {}
    if recorded:
        proc = restic.run(["ls", "--json", "--long", snapshot_id], lock=lock)
        if proc.returncode != 0:
            raise restic.fail(proc, "snapshot listing")
        times = snapshot_mtimes(proc.stdout)
    checked = 0
    for name, role in sorted(manifest["roles"].items()):
        if roles is not None and name not in roles:
            continue
        root = role["path"]
        records = manifest["metadata"][name] if recorded else None
        seen_files: set[str] = set()
        seen_dirs: set[str] = {""}
        differing: set[str] = set()
        with restic.stream(["dump", "-a", "tar", snapshot_id, root], lock) as proc:
            try:
                with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
                    for member in tar:
                        full = "/" + member.name.strip("/")
                        if full != root and not full.startswith(root + "/"):
                            raise ConfigError(f"Snapshot content for {name} contains an entry outside the dataset.")
                        rel = full[len(root) + 1:]
                        if member.isdir():
                            if rel in seen_dirs and rel:
                                raise ConfigError(f"Snapshot content for {name} has a duplicate directory.")
                            seen_dirs.add(rel)
                            if recorded and rel in role["directories"]:
                                differing.update(_check_member_metadata(
                                    member, records["entries"][rel], records["privileged"], times, full))
                                checked += 1
                            continue
                        entry = role["files"].get(rel)
                        if not member.isreg() or entry is None or rel in seen_files:
                            raise ConfigError(f"Snapshot content for {name} contains an unexpected entry.")
                        stream = tar.extractfile(member)
                        digest, size = hashlib.sha256(), 0
                        for block in iter(lambda: stream.read(1024 * 1024), b""):  # type: ignore[union-attr]
                            digest.update(block)
                            size += len(block)
                        if content and (size != entry["size"] or digest.hexdigest() != entry["sha256"] or
                                        (member.mode & 0o7777) != entry["mode"]):
                            raise ConfigError(f"Snapshot bytes for dataset {name} differ from the manifest.")
                        if not content and size != entry["size"]:
                            raise ConfigError(f"Snapshot bytes for dataset {name} differ from the manifest.")
                        if recorded:
                            differing.update(_check_member_metadata(
                                member, records["entries"][rel], records["privileged"], times, full))
                            checked += 1
                        seen_files.add(rel)
            except tarfile.TarError as exc:
                with contextlib.suppress(OSError, ValueError):
                    while proc.stdout.read(1024 * 1024):  # type: ignore[union-attr]
                        pass
                if proc.wait() != 0:  # Restic itself failed (for example on corrupted repository data)
                    raise restic.stream_error(proc, "content retrieval") from None
                raise ConfigError(f"Snapshot content for {name} could not be read as an archive.") from exc
            while proc.stdout.read(1024 * 1024):  # type: ignore[union-attr]
                pass
            if proc.wait() != 0:
                raise restic.stream_error(proc, "content retrieval")
        if seen_files != set(role["files"]) or seen_dirs != set(role["directories"]):
            raise ConfigError(f"Snapshot content for dataset {name} does not match the manifest.")
        if differing:
            raise ConfigError(f"Snapshot metadata for dataset {name} differs from the manifest "
                              f"(differing fields: {', '.join(sorted(differing))}).")
    if content and roles is None:
        for item in manifest["deployment_files"]:
            digest, size = hashlib.sha256(), 0
            with restic.stream(["dump", snapshot_id, item["path"]], lock) as proc:
                for block in iter(lambda: proc.stdout.read(1024 * 1024), b""):  # type: ignore[union-attr]
                    digest.update(block)
                    size += len(block)
                if proc.wait() != 0:
                    raise restic.stream_error(proc, "content retrieval")
            if size != item["size"] or digest.hexdigest() != item["sha256"]:
                raise ConfigError("Snapshot bytes of a deployment definition file differ from the manifest.")
    return {"layer1_entries_checked": checked, "recorded": recorded}


# ---------------------------------------------------------------- backup
def backup(*, env_file: Path, mode: str, with_jellyfin: bool = False, with_browser: bool = False,
           restic_binary: Any, repository: Any, expected_repository_id: str, password_file: Any,
           evidence_dir: Path, source_commit: str, images_file: Path, quiescence_file: Path,
           large_data_references: list[str], exclusions_file: Path | None = None,
           deployment_files: list[Path] | None = None, capacity_reserve: int = DEFAULT_RESERVE,
           compression: str = "auto", read_data: bool = False, execute: bool = False,
           quiescence_max_age: timedelta = timedelta(hours=2),
           source_root: Path | None = None) -> Path:
    if os.geteuid() == 0:  # a root backup records privileged metadata: the code that runs must be protected
        _require_code_trust()
    if compression not in ("auto", "off", "max"):
        raise ConfigError("Compression must be auto, off or max.")
    if not isinstance(capacity_reserve, int) or isinstance(capacity_reserve, bool) or capacity_reserve < 0:
        raise ConfigError("The capacity reserve must be a non-negative integer.")
    evidence = None
    ctx = None
    try:
        values = load_env(env_file.resolve())
        protected = [(path, "a configured dataset path") for path in _declared_paths(values)]
        for raw, label in ((repository, "the repository"), (password_file, "the credential file")):
            if isinstance(raw, (str, os.PathLike)) and os.path.isabs(str(raw)):
                protected.append((Path(os.path.normpath(str(raw))), label))
        _early_evidence_safety(evidence_dir, protected)  # before anything persistent is created
        directory = _private_directory(evidence_dir, "Evidence destination")
        evidence = Evidence(directory, "backup", [])
        evidence.save()
        ctx = _common(values=values, env_file=env_file, mode=mode, with_jellyfin=with_jellyfin,
                      with_browser=with_browser, restic_binary=restic_binary, repository=repository,
                      expected_repository_id=expected_repository_id, password_file=password_file,
                      evidence_dir=evidence_dir, backup_mode=True, lock=execute)
        evidence.secrets.extend(ctx.secrets)
        _backup_preflight(ctx, evidence, source_commit=source_commit, images_file=images_file,
                          quiescence_file=quiescence_file, large_data_references=large_data_references,
                          exclusions_file=exclusions_file, deployment_files=deployment_files or [],
                          capacity_reserve=capacity_reserve, compression=compression,
                          quiescence_max_age=quiescence_max_age, source_root=source_root)
        evidence.mark("preflight", "completed")
        _checkpoint("after-preflight")
        evidence.check_directory()
        print("Preflight completed (operator declarations recorded, not independently verified).")
        print("  datasets covered: " + ", ".join(sorted(ctx.required)))
        print("  separately protected large-data roles: "
              + (", ".join(sorted(ctx.large_data)) or "none for this deployment"))
        if not execute:
            evidence.update(outcome="preflight-completed", finished_at=_stamp())
            evidence.data["dispositions"]["snapshot_created"]["status"] = "not-run"
            evidence.save()
            print("Dry run only: no snapshot was created and the repository was not modified.")
            print(f"Evidence: {evidence.path}")
            return evidence.path
        _backup_execute(ctx, evidence, read_data=read_data, compression=compression)
        print(f"Snapshot {evidence.data['snapshot']['id']} created; source stability, snapshot/manifest "
              "agreement and byte content, and integrity were verified.")
        print("This is NOT operational acceptance: restore verification and owner acceptance remain.")
        print(f"Evidence: {evidence.path}")
        return evidence.path
    except KeyboardInterrupt as exc:
        if evidence:
            evidence.fail(ConfigError("Interrupted; the operation is not accepted."))
        raise ConfigError("Interrupted; the operation is not accepted. Existing snapshots were not changed.") from exc
    except (ConfigError, OSError) as exc:
        if evidence:
            evidence.fail(exc)
        raise
    except Exception as exc:  # malformed input must fail closed, never as a traceback
        error = ConfigError(f"Unexpected {type(exc).__name__} while processing input; the operation is not accepted.")
        if evidence:
            evidence.fail(error)
        raise error from None
    finally:
        _cleanup(ctx)
        if evidence:
            evidence.close()


def _backup_preflight(ctx: Context, evidence: Evidence, *, source_commit: str, images_file: Path,
                      quiescence_file: Path, large_data_references: list[str],
                      exclusions_file: Path | None, deployment_files: list[Path], capacity_reserve: int,
                      compression: str, quiescence_max_age: timedelta, source_root: Path | None) -> None:
    kwargs = {"supplied_commit": source_commit, "require_exact": True}
    identity = resolve_source_identity(source_root, **kwargs) if source_root else resolve_source_identity(**kwargs)
    for role, source in ctx.sources.items():
        canonical_abs(str(source), f"{role} dataset path")
    ctx.large_data = large_data_roles_for(ctx.mode, ctx.with_jellyfin)
    references = parse_large_data(large_data_references, ctx.large_data)
    for large in _large_data_paths(ctx.values):
        for role, source in ctx.sources.items():
            if _overlap(large, source):
                raise ConfigError(f"A large-data path overlaps the {role} dataset; the application recovery "
                                  "repository must not absorb the media library.")
    exclusions = load_exclusions(exclusions_file, ctx.required, ctx.sources)
    excluded: dict[str, set[str]] = {}
    for item in exclusions:
        excluded.setdefault(item["role"], set()).add(item["path"])
    ctx.excluded = excluded
    quiescence = load_quiescence(quiescence_file, ctx.groups, ctx.mode, ctx.with_jellyfin,
                                 ctx.with_browser, quiescence_max_age)
    images = load_images(images_file, ctx.groups)
    ctx.deployment_files = []
    for raw in [ctx.env_file, *deployment_files]:
        path = _clean_abs(raw, "Deployment definition file", allow_missing=False)
        canonical_abs(str(path), "Deployment definition file")
        if not path.is_file() or path in ctx.deployment_files:
            raise ConfigError("Deployment definition files must be distinct regular files.")
        if path.name == MANIFEST_NAME:
            raise ConfigError("A deployment definition file collides with the manifest name.")
        for role, source in ctx.sources.items():
            if _overlap(path, source):
                raise ConfigError(f"A deployment definition file lies inside the {role} dataset (ambiguous coverage).")
        for other in (ctx.repository, ctx.evidence_dir):
            if _overlap(path, other):
                raise ConfigError("A deployment definition file overlaps the repository or evidence destination.")
        ctx.deployment_files.append(path)
    ctx.deployment_files.sort(key=str)
    walks = {role: _walk(source, excluded.get(role, set())) for role, source in ctx.sources.items()}
    total = sum(entry["size"] for files, _ in walks.values() for entry in files.values())
    total += sum(path.stat().st_size for path in ctx.deployment_files)
    free = shutil.disk_usage(ctx.repository).free
    # No deduplication or compression benefit is assumed: the whole source size is the worst case.
    if free - total < capacity_reserve:
        raise ConfigError(f"Insufficient repository capacity: worst-case {total} bytes plus a reserve of "
                          f"{capacity_reserve} bytes exceeds the {free} bytes available.")
    ctx.identity, ctx.quiescence, ctx.images, ctx.references, ctx.exclusions = (
        identity, quiescence, images, references, exclusions)
    evidence.update(
        source={"version": identity["version"], "commit": identity["commit"],
                "commit_verified": identity["commit_verified"], "origin": identity["origin"]},
        deployment={"mode": ctx.mode, "with_jellyfin": ctx.with_jellyfin, "with_browser": ctx.with_browser},
        datasets={"required": sorted(ctx.required), "covered": sorted(ctx.required),
                  "inapplicable": ctx.classification["inapplicable_roles"],
                  "large_data_separately_protected": sorted(ctx.large_data),
                  "deployment_definition_files": len(ctx.deployment_files),
                  "bytes_worst_case": total},
        exclusions=exclusions, large_data_references={"declared": references, "verified": False},
        images=images, writer_consistency=quiescence,
        repository={"id": ctx.repo_info["id"], "format_version": ctx.repo_info["format_version"],
                    "location_sha256": hashlib.sha256(str(ctx.repository).encode()).hexdigest(),
                    "restic_version": ctx.version, "compression": compression},
        credential_reference={"kind": "password-file", "mode_checked": True,
                              "ref_sha256": hashlib.sha256(str(ctx.password_file).encode()).hexdigest()[:16]},
        capacity={"free_bytes": free, "required_worst_case_bytes": total, "reserve_bytes": capacity_reserve,
                  "assumed_compression_or_dedup": False})


def _build_manifest(ctx: Context, evidence: Evidence) -> dict[str, Any]:
    roles: dict[str, Any] = {}
    metadata: dict[str, Any] = {}
    privileged = os.geteuid() == 0
    for role, source in sorted(ctx.sources.items()):
        files, directories = _walk(source, ctx.excluded.get(role, set()))
        roles[role] = {
            "path": str(source), "directories": sorted(directories),
            "files": {rel: {"size": meta["size"], "mode": meta["mode"], "sha256": sha256_of(source / rel)}
                      for rel, meta in sorted(files.items())}}
        try:
            metadata[role] = rmeta.capture(source, excluded=ctx.excluded.get(role, set()), privileged=privileged)
        except rmeta.MetadataError as exc:
            raise ConfigError(f"Dataset {role} cannot be recorded with its metadata ({exc}); "
                              "nothing was written.") from None
    evidence.update(metadata_capture={
        "schema": MANIFEST_SCHEMA_V2, "privileged_capture": privileged,
        "unsupported_at_backup": sorted({item for record in metadata.values() for item in record["unsupported"]})})
    deployment = []
    for path in ctx.deployment_files:
        details = path.stat()
        deployment.append({"path": str(path), "size": details.st_size, "mode": stat.S_IMODE(details.st_mode),
                           "sha256": sha256_of(path)})
    return {"schema": MANIFEST_SCHEMA_V2, "operation_id": evidence.operation_id, "metadata": metadata,
            "repository_id": ctx.repo_info["id"], "created_at": _stamp(),
            "source": evidence.data["source"], "deployment": evidence.data["deployment"],
            "coverage": ctx.classification, "roles": roles, "deployment_files": deployment,
            "exclusions": ctx.exclusions, "large_data_references": ctx.references,
            "images": ctx.images["images"], "writer_quiescence_sha256": ctx.quiescence["sha256"]}


def _verify_sources_unchanged(ctx: Context, manifest: dict[str, Any]) -> None:
    """Rehash the live sources after the snapshot: bytes must equal the manifest recorded before it.

    Matching before/after digests do not prove the snapshot was atomic or that writers were
    quiescent (a change that is reverted in between is invisible); the content check that follows
    ties the snapshot itself to the same digests.
    """
    for role, record in manifest["roles"].items():
        _tree_matches(ctx.sources[role], record, ctx.excluded.get(role, set()), role)
        if "metadata" in manifest:
            privileged = manifest["metadata"][role]["privileged"]
            try:
                after = rmeta.capture(ctx.sources[role], excluded=ctx.excluded.get(role, set()),
                                      privileged=privileged)
                result = rmeta.compare(manifest["metadata"][role], after, rmeta.Policy(
                    privileged=privileged, accept_unprivileged=True,
                    declared_limits=frozenset(manifest["metadata"][role]["unsupported"])))
            except rmeta.MetadataError as exc:
                raise ConfigError(f"Dataset {role} metadata could not be re-read ({exc}).") from None
            if result.mismatches:
                raise ConfigError(f"Dataset {role} metadata changed around snapshot creation "
                                  f"({_fields(result)}).")
    for item in manifest["deployment_files"]:
        _file_matches(Path(item["path"]), item, "A deployment definition file")


def _check_manifest_limits(ctx: Context, manifest: dict[str, Any], raw: bytes) -> None:
    """Refuse, before any snapshot exists, a manifest that restore would later refuse to read.

    Required metadata is never truncated: the manifest is run through the same strict parser that
    restore uses, so a snapshot that could not be restored is never created.
    """
    counts = {name: len(record.get("entries", ())) if isinstance(record, dict) else 0
              for name, record in manifest.get("roles", {}).items()}
    detail = (f"manifest {len(raw)} bytes (cap {MAX_MANIFEST_BYTES}), entries per dataset "
              + ", ".join(f"{name}={count}" for name, count in sorted(counts.items())))
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ConfigError("The recovery manifest with metadata exceeds the size cap; refusing instead of "
                          f"truncating (nothing was written to the repository). {detail}. Split the "
                          "dataset, exclude regenerable trees, or back up fewer files per snapshot.")
    try:
        parse_manifest(raw, mode=ctx.mode, with_jellyfin=ctx.with_jellyfin, with_browser=ctx.with_browser,
                       repository_id=ctx.repo_info["id"], group_names=ctx.groups)
    except ConfigError as exc:
        raise ConfigError(f"The recovery manifest would not be accepted by restore ({exc}); refusing before "
                          f"any snapshot is created. {detail}.") from None


def _backup_execute(ctx: Context, evidence: Evidence, *, read_data: bool, compression: str) -> None:
    restic = ctx.restic
    manifest = _build_manifest(ctx, evidence)
    if "metadata" in manifest:
        validate_metadata(manifest)  # the walk and the metadata capture must describe the same entries
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    _check_manifest_limits(ctx, manifest, manifest_bytes)
    manifest_dir = ctx.workdir / "manifest"
    manifest_dir.mkdir(mode=0o700)
    manifest_path = manifest_dir / MANIFEST_NAME
    manifest_path.write_bytes(manifest_bytes)
    os.chmod(manifest_path, 0o600)
    manifest_str = canonical_abs(str(manifest_path), "Manifest location")
    exclude_file = ctx.workdir / "excludes.txt"
    lines = [f"{ctx.sources[item['role']]}/{item['path']}" for item in ctx.exclusions]
    for line in lines:
        canonical_abs(line, "Exclusion pattern")
    exclude_file.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    paths = sorted({str(path) for path in ctx.sources.values()} | {str(p) for p in ctx.deployment_files}
                   | {manifest_str})
    tags = [SNAPSHOT_TAG, f"foxden-op:{evidence.operation_id}", f"foxden-manifest:{manifest_str}",
            f"foxden-mode:{ctx.mode}", f"foxden-version:{ctx.identity['version']}",
            f"foxden-commit:{ctx.identity['commit']}"]
    command = ["backup", "--json", "--host", SNAPSHOT_HOST, "--compression", compression,
               "--exclude-file", str(exclude_file)]
    for tag in tags:
        command += ["--tag", tag]
    _checkpoint("before-backup")
    proc = restic.run(command + paths)
    summary = None
    for line in proc.stdout.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("message_type") == "summary":
            summary = item
    reported = summary.get("snapshot_id") if isinstance(summary, dict) else None
    if proc.returncode != 0:
        # Exit 3 means Restic stored a snapshot of an INCOMPLETE source read: never accepted.
        evidence.update(snapshot_unaccepted_id=reported if isinstance(reported, str) else None)
        raise restic.fail(proc, "backup (the result is not an accepted recovery point; "
                                "existing snapshots were not changed)")
    if not isinstance(summary, dict):
        raise ConfigError("Restic reported success without a snapshot summary; not accepted.")
    evidence.update(backup_statistics={k: summary.get(k) for k in (
        "files_new", "files_changed", "files_unmodified", "data_added", "data_added_packed",
        "total_bytes_processed")})
    try:
        _verify_sources_unchanged(ctx, manifest)
    except ConfigError as exc:
        evidence.update(snapshot_unaccepted_id=reported if isinstance(reported, str) else None)
        raise ConfigError("A dataset or deployment definition changed (byte-level) around snapshot creation; "
                          f"the snapshot is not accepted. {exc}") from None
    evidence.update(source_stability={"method": "sha256 before and after the snapshot",
                                      "result": "unchanged", "atomicity_proven": False,
                                      "quiescence_independently_proven": False})
    snapshot = _find_snapshot(restic, f"foxden-op:{evidence.operation_id}", reported)
    evidence.update(snapshot={"id": snapshot["id"], "short_id": snapshot.get("short_id"), "time": snapshot["time"],
                              "tags": sorted(snapshot.get("tags", [])), "host": snapshot["hostname"]})
    evidence.mark("snapshot_created", "completed")
    if (set(snapshot["paths"]) != set(paths) or snapshot["hostname"] != SNAPSHOT_HOST
            or set(tags) - set(snapshot.get("tags", []))):
        raise ConfigError("The snapshot identity does not match the requested operation.")
    stored = _dump_bytes(restic, snapshot["id"], manifest_str, True)
    if hashlib.sha256(stored).digest() != hashlib.sha256(manifest_bytes).digest():
        raise ConfigError("The manifest stored in the snapshot does not match the one written.")
    files, directories = _list_snapshot(restic, snapshot["id"], True)
    validate_inventory(files, directories, manifest, manifest_str, len(manifest_bytes))
    evidence.update(inventory={"manifest_agreement": "verified",
                               "note": "agreement between snapshot and manifest only, not proof that the "
                                       "original application data was complete"})
    evidence.mark("snapshot_identity_verified", "completed")
    summary = verify_snapshot_content(restic, snapshot["id"], manifest, True)
    evidence.update(content_verification={"method": "sha256 of Restic-stored bytes (tar dump) vs manifest",
                                          "result": "matched"},
                    metadata_verification={"layer1": "snapshot headers, ACLs, xattrs and exact mtimes matched the "
                                                     "manifest", "entries_checked": summary["layer1_entries_checked"]})
    evidence.mark("snapshot_content_verified", "completed")
    result = restic.run(["check"] + (["--read-data"] if read_data else []))
    evidence.update(integrity={"level": "read-data" if read_data else "structure",
                               "result": "passed" if result.returncode == 0 else "failed"})
    if result.returncode != 0:
        raise restic.fail(result, "integrity verification")
    evidence.mark("integrity_verified", "completed")
    evidence.data["dispositions"]["restoration_verified"]["status"] = "not-run"
    evidence.update(outcome="snapshot-verified-pending-restore-and-owner-acceptance",
                    restore_status="not-run", finished_at=_stamp())
    evidence.save()


# ---------------------------------------------------------------- restore
def _destination_identity(path: Path) -> tuple:
    details = os.lstat(path)
    return (*file_identity(details), details.st_ctime_ns)  # ctime also catches an inode-reusing replacement


def _check_destination(raw: Any, protected: list[tuple[Path, str]]) -> Path:
    path = _clean_abs(raw, "Restore destination")
    if _has_pattern_chars(str(path)):
        raise ConfigError("The restore destination contains characters that Restic would interpret as a pattern.")
    resolved = path.resolve()
    for other, label in protected:
        if _overlap(resolved, other):
            raise ConfigError(f"The restore destination overlaps {label}.")
    if path.exists():
        if not path.is_dir() or any(path.iterdir()):
            raise ConfigError("The restore destination must be an empty directory.")
    elif not path.parent.is_dir():
        raise ConfigError("The parent of the restore destination must exist.")
    return path


def _check_privilege_mode(privileged: bool, accepted: bool) -> bool:
    """O-1/O-2: privileged restoration is explicit; unprivileged restoration must be declared."""
    root = os.geteuid() == 0
    if privileged and accepted:
        raise ConfigError("--privileged-restore and --accept-unprivileged-restore contradict each other.")
    if root and not privileged:
        raise ConfigError("Running as root requires an explicit --privileged-restore (the restore applies "
                          "ownership and privileged attributes and trusts only root-owned code). Refusing.")
    if privileged and not root:
        raise ConfigError("--privileged-restore requires the effective uid 0. Refusing.")
    if not root and not accepted:
        raise ConfigError("An unprivileged restore silently drops ownership and trusted.*/security.* "
                          "attributes and cannot satisfy full metadata fidelity. Re-run as root with "
                          "--privileged-restore, or declare the limitation with --accept-unprivileged-restore.")
    return root


def _require_protected_path(path: Path, label: str) -> None:
    """Root-owned and not group/world-writable, along the whole resolved chain.

    A sticky shared directory (such as /tmp) is acceptable only because every entry below it must
    itself be root-owned, which the next iteration enforces.
    """
    resolved = Path(os.path.realpath(path))
    for candidate in [resolved, *resolved.parents]:
        details = os.lstat(candidate)
        writable = details.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        if details.st_uid != 0 or (writable and (candidate == resolved or not details.st_mode & stat.S_ISVTX)):
            raise ConfigError(f"{label} is not protected from other users (a path component is not "
                              "root-owned or is group/world-writable); refusing to run privileged.")


def _require_code_trust() -> None:
    """Under root, the recovery code on disk must be protected from other users before anything runs.

    This checks the files the interpreter loaded; it cannot undo code already loaded, and it does not
    cover the Python interpreter or site-packages (documented residual risk). The Restic binary is
    checked in ``validate_binary``, before its first execution.
    """
    for module in (sys.modules[__name__], _safety_module, rmeta, _migration_module, _foxden_module,
                   _access_probe, _host_permissions_module):
        _require_protected_path(Path(module.__file__), f"The recovery code ({Path(module.__file__).name})")


def _check_privileged_destination(dest: Path) -> None:
    details = os.lstat(dest)
    if details.st_uid != 0 or stat.S_IMODE(details.st_mode) != 0o700 or stat.S_ISLNK(details.st_mode):
        raise ConfigError("A privileged restore destination must be a root-owned directory with mode 0700.")


def _metadata_acceptance(fidelity: str, privileged: bool) -> str:
    """Only a privileged, fully verified restore is full metadata acceptance; limits never qualify."""
    if fidelity == "verified" and privileged:
        return "full-metadata-verification"
    if fidelity == "verified-with-declared-limits":
        return "limited-not-full-acceptance"
    if fidelity == "mismatch":
        return "failed"
    return "not-established"


def _verify_restored_metadata(dest: Path, selected: list[tuple[str, dict[str, Any]]], manifest: dict[str, Any],
                              privileged: bool, accepted: bool) -> dict[str, Any]:
    """Layer 2: capture the restored tree and compare with the recorded metadata, dataset by dataset."""
    results: dict[str, Any] = {}
    disposition = "verified"
    problems: list[str] = []
    skipped: set[str] = set()
    declared: set[str] = set()
    for name, role in selected:
        expected = manifest["metadata"][name]
        policy = rmeta.Policy(privileged=privileged, accept_unprivileged=accepted,
                              declared_limits=frozenset(expected["unsupported"]))
        try:
            actual = rmeta.capture(dest / role["path"].lstrip("/"), privileged=privileged)
            result = rmeta.compare(expected, actual, policy)
        except rmeta.MetadataError as exc:
            problems.append(f"{name}: restored tree could not be captured ({exc})")
            disposition = "mismatch"
            continue
        results[name] = result.to_evidence(policy)
        skipped |= set(result.skipped)
        declared |= set(result.declared)
        if result.disposition == "mismatch":
            disposition = "mismatch"
            problems.append(f"{name}: {_fields(result)}")
        elif result.disposition != "verified" and disposition == "verified":
            disposition = result.disposition
    return {"metadata_fidelity": disposition, "datasets": results, "problems": problems,
            "unsupported_metadata": sorted(skipped | declared)}


def _access_location(raw: Any, selected_paths: list[Path], dest: Path) -> str | None:
    """A declared production path as a location below the restored destination, or None if not restored."""
    if not isinstance(raw, str) or not raw.strip() or not os.path.isabs(raw.strip()):
        return None
    path = Path(os.path.normpath(raw.strip()))
    if not any(path == base or base in path.parents for base in selected_paths):
        return None
    return str(path.relative_to("/"))


def _verify_service_access(dest: Path, selected: list[tuple[str, dict[str, Any]]],
                           values: dict[str, str]) -> dict[str, Any]:
    """Read-only effective-access probe of the restored copy (WP-B04-3). Never repairs or writes anything."""
    selected_paths = [Path(role["path"]) for _, role in selected]
    identities, reasons = _access_probe.build_identities(values)
    locations: dict[str, str] = {}
    for key in _host_permissions_module.DIRECTORY_ROLES:
        found = _access_location(values.get(key), selected_paths, dest)
        if found:
            locations[key] = found
    secrets_dir = values.get("FOXDEN_SECRETS_DIR", "").strip()
    for name in (*_host_permissions_module.SECRET_ROLES, *_host_permissions_module.PUBLIC_FILES):
        found = _access_location(f"{secrets_dir.rstrip('/')}/{name}" if secrets_dir else None, selected_paths, dest)
        if found:
            locations[name] = found
    result = _access_probe.probe(dest, _access_probe.build_contract(locations), identities=identities,
                                 unverified=reasons)
    blocked = [row for row in result["results"] if row.get("ancestors_traversable") is False]
    return {"schema": result["schema"], "disposition": result["disposition"], "privileged": result["privileged"],
            "ancestor_traversal": {
                "informational": True, "gates_disposition": False,
                "positive_rows_recorded": sum(1 for row in result["results"] if "ancestors_traversable" in row),
                "rows_with_untraversable_ancestors": len(blocked),
                "first_rows": [{"identity": row["identity"], "name": row["name"]} for row in blocked[:10]]},
            "counts": result["counts"], "collisions": result["collisions"],
            "unverified_identities": result["unverified_identities"], "limits": result["limits"],
            "rows": [row for row in result["results"] if row["status"] != "match"],
            "matched_rows": result["counts"]["match"],
            "acceptance": "not-established: effective-access evidence on the restored copy never grants NAS "
                          "or operational acceptance"}


def restore(*, env_file: Path | None, mode: str, with_jellyfin: bool = False, with_browser: bool = False,
            restic_binary: Any, repository: Any, expected_repository_id: str, password_file: Any,
            evidence_dir: Path, snapshot_id: str, destination: Any, roles: list[str] | None = None,
            read_data: bool = False, execute: bool = False, recovery_mapping: Path | None = None,
            privileged_restore: bool = False, accept_unprivileged_restore: bool = False,
            verify_service_access: bool = False) -> Path:
    evidence = None
    ctx = None
    previous_umask = None
    try:
        privileged = _check_privilege_mode(privileged_restore, accept_unprivileged_restore)
        if privileged:
            _require_code_trust()
        if env_file is None and recovery_mapping is None:
            raise ConfigError("Provide --env (trusted deployment declaration) or --recovery-mapping.")
        values = load_env(env_file.resolve()) if env_file else {}
        if verify_service_access and not privileged:
            raise ConfigError("--verify-service-access needs --privileged-restore (it drops privilege per "
                              "declared service identity, which an unprivileged process cannot do). Refusing.")
        if verify_service_access and env_file is None:
            raise ConfigError("--verify-service-access needs --env: service identities are taken only from the "
                              "trusted deployment declaration, never from defaults. Refusing.")
        protected = [(path, "a configured dataset path") for path in _declared_paths(values)]
        for raw, label in ((repository, "the repository"), (password_file, "the credential file")):
            if isinstance(raw, (str, os.PathLike)) and os.path.isabs(str(raw)):
                protected.append((Path(os.path.normpath(str(raw))), label))
        _early_evidence_safety(evidence_dir, protected)
        directory = _private_directory(evidence_dir, "Evidence destination")
        evidence = Evidence(directory, "restore", [])
        evidence.save()
        if not isinstance(snapshot_id, str) or not REPOSITORY_ID_RE.fullmatch(snapshot_id):
            raise ConfigError("The snapshot must be identified by its full 64-character identity.")
        ctx = _common(values=values, env_file=env_file, mode=mode, with_jellyfin=with_jellyfin,
                      with_browser=with_browser, restic_binary=restic_binary, repository=repository,
                      expected_repository_id=expected_repository_id, password_file=password_file,
                      evidence_dir=evidence_dir, backup_mode=False, lock=execute, mapping_file=recovery_mapping)
        evidence.secrets.extend(ctx.secrets)
        evidence.update(privileged=privileged, ownership_applied=privileged,
                        restore_privilege={"mode": "privileged" if privileged else "declared-unprivileged"})
        restic = ctx.restic
        lock = execute
        proc = restic.run(["snapshots", "--json", snapshot_id], lock=lock)
        found = _json(proc.stdout, "snapshot list") if proc.returncode == 0 else []
        if not isinstance(found, list) or len(found) != 1:
            raise ConfigError("The snapshot is incorrect or unavailable, or is not a Fox Den recovery snapshot.")
        snapshot = _snapshot_record(found[0])
        if snapshot["id"] != snapshot_id or SNAPSHOT_TAG not in snapshot.get("tags", []) \
                or snapshot["hostname"] != SNAPSHOT_HOST:
            raise ConfigError("The snapshot is incorrect or unavailable, or is not a Fox Den recovery snapshot.")
        tags = [t for t in snapshot["tags"] if t.startswith("foxden-manifest:")]
        if len(tags) != 1:
            raise ConfigError("The snapshot carries no unique recovery manifest location.")
        manifest_path = canonical_abs(tags[0].split(":", 1)[1], "Manifest location")
        if manifest_path.rsplit("/", 1)[1] != MANIFEST_NAME:
            raise ConfigError("The manifest location is not a recovery manifest.")
        files, directories = _list_snapshot(restic, snapshot_id, lock)
        if manifest_path not in files or files[manifest_path] > MAX_MANIFEST_BYTES:
            raise ConfigError("The snapshot does not contain a valid recovery manifest.")
        raw_manifest = _dump_bytes(restic, snapshot_id, manifest_path, lock)
        if len(raw_manifest) != files[manifest_path]:
            raise ConfigError("The recovery manifest size differs from the snapshot inventory.")
        manifest = parse_manifest(raw_manifest, mode=mode, with_jellyfin=with_jellyfin, with_browser=with_browser,
                                  repository_id=ctx.repo_info["id"], group_names=ctx.groups)
        if f"foxden-op:{manifest['operation_id']}" not in snapshot["tags"]:
            raise ConfigError("The snapshot manifest does not belong to this snapshot.")
        bind_roles(manifest, ctx.trusted, ctx.deployment_mapping)
        expected_paths = {item["path"] for item in manifest["deployment_files"]}
        expected_paths |= {role["path"] for role in manifest["roles"].values()} | {manifest_path}
        if set(snapshot["paths"]) != expected_paths:
            raise ConfigError("The snapshot's recorded paths do not match its manifest.")
        # Complete inventory validation applies to every restore, whatever scope is requested.
        validate_inventory(files, directories, manifest, manifest_path, len(raw_manifest))
        if "metadata" in manifest:
            validate_metadata(manifest)
        chosen = sorted(manifest["roles"]) + [DEPLOYMENT_ROLE]
        if roles:
            if not all(isinstance(r, str) for r in roles) or set(roles) - set(chosen) or len(set(roles)) != len(roles):
                raise ConfigError("Requested restore scope names unknown or duplicate datasets.")
            chosen = sorted(roles)
        protected = [(ctx.repository, "the repository"), (ctx.evidence_dir, "the evidence destination"),
                     (ctx.password_file, "the credential file"), (ctx.workdir, "the working directory")]
        protected += [(path, "a configured production path") for path in _declared_paths(values)]
        protected += [(Path(path), "a trusted production dataset") for path in ctx.trusted.values()]
        protected += [(Path(item["path"]), "a recorded deployment definition file")
                      for item in manifest["deployment_files"]]
        dest = _check_destination(destination, protected)
        recorded = "metadata" in manifest
        if not recorded:
            evidence.update(metadata_fidelity="not-recorded")
            print("METADATA FIDELITY NOT RECORDED: this snapshot predates manifest /2 and carries no metadata "
                  "record; ownership, ACLs, xattrs and timestamps cannot be verified.")
        dest_identity = _destination_identity(dest) if dest.exists() else None
        evidence.update(
            deployment=manifest["deployment"], source=manifest["source"],
            repository={"id": ctx.repo_info["id"], "format_version": ctx.repo_info["format_version"],
                        "restic_version": ctx.version},
            snapshot={"id": snapshot_id, "time": snapshot["time"], "tags": sorted(snapshot["tags"])},
            datasets={"required": sorted(manifest["roles"]), "restoring": chosen},
            credential_reference={"kind": "password-file", "mode_checked": True,
                                  "ref_sha256": hashlib.sha256(str(ctx.password_file).encode()).hexdigest()[:16]},
            large_data_references={"declared": manifest["large_data_references"], "verified": False},
            exclusions=manifest["exclusions"],
            images={"kind": "operator-declared", "images": manifest["images"], "independently_observed": False},
            recovery_mapping={"source": "recovery-mapping-file" if recovery_mapping else "environment-file",
                              "roles_bound_to_trusted_declaration": True},
            inventory={"manifest_agreement": "verified",
                       "note": "agreement between snapshot and manifest only, not proof that the original "
                               "application data was complete"})
        evidence.data["dispositions"]["snapshot_identity_verified"] = {"status": "completed", "at": _stamp()}
        evidence.data["dispositions"]["snapshot_created"] = {"status": "not-run", "at": None}
        evidence.data["dispositions"]["snapshot_content_verified"] = {"status": "not-run", "at": None}
        check = restic.run(["check"] + (["--read-data"] if read_data else []), lock=lock)
        evidence.update(integrity={"level": "read-data" if read_data else "structure",
                                   "result": "passed" if check.returncode == 0 else "failed"})
        if check.returncode != 0:
            evidence.mark("integrity_verified", "failed")
            raise restic.fail(check, "integrity prerequisite")
        evidence.mark("integrity_verified", "completed")
        evidence.mark("preflight", "completed")
        _checkpoint("after-preflight")
        evidence.check_directory()
        print("Restore preflight completed.")
        if not execute:
            evidence.data["dispositions"]["restoration_verified"]["status"] = "not-run"
            evidence.update(outcome="preflight-completed", restore_status="not-run", finished_at=_stamp())
            evidence.save()
            print("Plan only: nothing was restored. Re-run with --execute to restore into the empty destination.")
            print(f"Evidence: {evidence.path}")
            return evidence.path
        if privileged:
            previous_umask = os.umask(0o077)
        if dest_identity is None:
            os.mkdir(dest, 0o700)
        selected = [(name, manifest["roles"][name]) for name in chosen if name != DEPLOYMENT_ROLE]
        deployment = manifest["deployment_files"] if DEPLOYMENT_ROLE in chosen else []
        if recorded and selected:
            # Layer 1 (stored metadata vs manifest) and the destination capability probe both run before
            # Restic writes anything into the destination.
            names = {name for name, _ in selected}
            layer1 = verify_snapshot_content(restic, snapshot_id, manifest, lock, roles=names, content=False)
            evidence.update(metadata_verification={"layer1": "snapshot headers, ACLs, xattrs and exact mtimes "
                                                             "matched the manifest",
                                                   "entries_checked": layer1["layer1_entries_checked"]})
            try:
                probe = rmeta.probe_capabilities(dest, privileged=privileged)
                requirements = {}
                for name, _ in selected:
                    record = manifest["metadata"][name]
                    policy = rmeta.Policy(privileged=privileged, accept_unprivileged=accept_unprivileged_restore,
                                          declared_limits=frozenset(record["unsupported"]))
                    requirements[name] = rmeta.require_capabilities(record, probe, policy)
            except rmeta.MetadataError as exc:
                raise ConfigError(f"The destination cannot hold the recorded metadata ({exc}); nothing was "
                                  "restored.") from None
            evidence.update(destination_capabilities={
                "probe": probe["capabilities"], "mtime_granularity_ns": probe["mtime_granularity_ns"],
                "requirements": requirements})
        dest_identity = _destination_identity(dest)
        include = [canonical_abs(role["path"], "Include path") for _, role in selected]
        include += [canonical_abs(item["path"], "Include path") for item in deployment]
        _checkpoint("before-restore")
        # Revalidate identity, emptiness and isolation immediately before Restic consumes the path.
        if _destination_identity(_clean_abs(dest, "Restore destination", allow_missing=False)) != dest_identity:
            raise ConfigError("The restore destination was replaced after validation.")
        _check_destination(dest, protected)
        if privileged:
            _check_privileged_destination(dest)  # root-owned 0700, immediately before Restic writes
        command = ["restore", snapshot_id, "--target", str(dest), "--verify"]
        for path in include:
            command += ["--include", path]
        proc = restic.run(command)
        if proc.returncode != 0:
            raise restic.fail(proc, "restore (the destination is isolated and may be partial; discard it)")
        _checkpoint("after-restore")
        _verify_restored(dest, selected, deployment)
        if privileged:
            _check_privileged_destination(dest)
        fidelity = "not-recorded"
        evidence.update(metadata_acceptance=_metadata_acceptance(fidelity, privileged))
        if recorded:
            layer2 = _verify_restored_metadata(dest, selected, manifest, privileged, accept_unprivileged_restore)
            fidelity = layer2["metadata_fidelity"]
            if fidelity == "verified" and not privileged:
                fidelity = "verified-with-declared-limits"  # unprivileged can never be a full verification
            evidence.update(metadata_acceptance=_metadata_acceptance(fidelity, privileged),
                            metadata_fidelity=fidelity, unsupported_metadata=layer2["unsupported_metadata"],
                            metadata_verification={**evidence.data.get("metadata_verification", {}),
                                                   "layer2": layer2["datasets"]})
            if fidelity == "mismatch":
                evidence.update(restore_content="matched", restore_status="metadata-mismatch",
                                outcome="restore-metadata-mismatch")
                evidence.mark("restoration_verified", "failed")
                raise MetadataMismatch("Restored metadata differs from the recorded metadata ("
                                       + "; ".join(layer2["problems"]) + "). The restore is not accepted; "
                                       "the evidence and the destination are preserved.")
        if verify_service_access:
            access = _verify_service_access(dest, selected, values)
            evidence.update(effective_access=access)
            _check_privileged_destination(dest)  # the probe left the destination as it found it
            if access["disposition"] in ("mismatch", "over-permissive"):
                evidence.update(restore_content="matched", restore_status="access-mismatch")
                evidence.mark("restoration_verified", "failed")
                raise AccessMismatch(f"Effective service access on the restored copy is {access['disposition']} "
                                     f"({access['counts']['mismatch']} mismatching, "
                                     f"{access['counts']['over-permissive']} over-permissive rows). The restore is "
                                     "not accepted; the evidence and the destination are preserved.")
            print(f"Effective service access: {access['disposition']} ({access['matched_rows']} rows matched; "
                  "not operational acceptance)")
        evidence.mark("restoration_verified", "completed")
        evidence.update(outcome="restore-verified-application-acceptance-not-established",
                        restore_status="files-verified",
                        application_acceptance="not-established", compose_started=False,
                        finished_at=_stamp())
        evidence.save()
        print("Files restored and verified against the snapshot manifest in the isolated destination.")
        print(f"Metadata fidelity: {fidelity}" + ("" if privileged else " (unprivileged restore: ownership and "
                                                  "trusted.*/security.* attributes were not applied or verified)"))
        print("This does not prove application acceptance; no Compose stack was started.")
        print(f"Evidence: {evidence.path}")
        return evidence.path
    except KeyboardInterrupt as exc:
        if evidence:
            evidence.fail(ConfigError("Interrupted; the restore is not accepted."))
        raise ConfigError("Interrupted; the restore is not accepted.") from exc
    except (ConfigError, OSError) as exc:
        if evidence:
            evidence.fail(exc)
        raise
    except Exception as exc:  # malformed input must fail closed, never as a traceback
        error = ConfigError(f"Unexpected {type(exc).__name__} while processing input; the restore is not accepted.")
        if evidence:
            evidence.fail(error)
        raise error from None
    finally:
        _cleanup(ctx)
        if evidence:
            evidence.close()
        if previous_umask is not None:
            os.umask(previous_umask)


def _verify_restored(dest: Path, selected: list[tuple[str, dict[str, Any]]],
                     deployment: list[dict[str, Any]]) -> None:
    allowed: set[str] = {"/"}
    for name, role in selected:
        _tree_matches(dest / role["path"].lstrip("/"), role, set(), name)
        allowed |= {role["path"]} | {str(p) for p in Path(role["path"]).parents}
    for item in deployment:
        _file_matches(dest / item["path"].lstrip("/"), item, "A restored deployment definition file")
        allowed |= {item["path"]} | {str(p) for p in Path(item["path"]).parents}
    roots = [role["path"] for _, role in selected]
    # Nothing may exist in the destination beyond the approved datasets and their ancestors.
    for current, dirs, names in os.walk(dest, followlinks=False):
        for name in [*dirs, *names]:
            full = "/" + os.path.relpath(os.path.join(current, name), dest).replace(os.sep, "/")
            if os.path.islink(os.path.join(current, name)):
                raise ConfigError("The restore destination contains a symlink.")
            if full not in allowed and not any(full.startswith(root + "/") for root in roots):
                raise ConfigError("The restore destination contains an unexpected entry.")


# ---------------------------------------------------------------- CLI
def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Fox Den Media host-side Restic recovery utility")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("backup", "restore"):
        command = sub.add_parser(name)
        command.add_argument("--env", type=Path, required=(name == "backup"))
        command.add_argument("--mode", choices=tuple(sorted(MODE_INVENTORY_ROLES)), required=True)
        command.add_argument("--with-jellyfin", action="store_true")
        command.add_argument("--with-browser", action="store_true")
        command.add_argument("--restic-binary", required=True, help="absolute path of the installed Restic")
        command.add_argument("--repository", required=True, help="existing local repository directory")
        command.add_argument("--expected-repository-id", required=True)
        command.add_argument("--password-file", required=True, help="credential reference (mode 0600)")
        command.add_argument("--evidence-dir", type=Path, required=True)
        command.add_argument("--read-data", action="store_true", help="also read every pack during check")
        command.add_argument("--execute", action="store_true")
    backup_parser = sub.choices["backup"]
    backup_parser.add_argument("--source-commit", required=True)
    backup_parser.add_argument("--images-file", type=Path, required=True)
    backup_parser.add_argument("--quiescence-file", type=Path, required=True)
    backup_parser.add_argument("--exclusions-file", type=Path)
    backup_parser.add_argument("--large-data-reference", action="append", default=[], metavar="ROLE=REF")
    backup_parser.add_argument("--deployment-file", type=Path, action="append", default=[])
    backup_parser.add_argument("--capacity-reserve-bytes", type=int, default=DEFAULT_RESERVE)
    backup_parser.add_argument("--compression", choices=("auto", "off", "max"), default="auto")
    backup_parser.add_argument("--quiescence-max-age-minutes", type=int, default=120)
    restore_parser = sub.choices["restore"]
    restore_parser.add_argument("--snapshot-id", required=True)
    restore_parser.add_argument("--destination", required=True)
    restore_parser.add_argument("--roles", action="append", default=None)
    restore_parser.add_argument("--privileged-restore", action="store_true",
                                help="run as root (euid 0): apply and verify ownership and privileged attributes")
    restore_parser.add_argument("--accept-unprivileged-restore", action="store_true",
                                help="declare an unprivileged restore: ownership and trusted.*/security.* "
                                     "attributes are not applied or verified (never satisfies NAS acceptance)")
    restore_parser.add_argument("--verify-service-access", action="store_true",
                                help="with --privileged-restore and --env: read-only probe of per-service UID/GID "
                                     "access on the restored copy (evidence only, never operational acceptance)")
    restore_parser.add_argument("--recovery-mapping", type=Path,
                                help="validated JSON of the original dataset paths (relocated or lost deployment)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    common = dict(env_file=args.env, mode=args.mode, with_jellyfin=args.with_jellyfin,
                  with_browser=args.with_browser, restic_binary=args.restic_binary,
                  repository=args.repository, expected_repository_id=args.expected_repository_id,
                  password_file=args.password_file, evidence_dir=args.evidence_dir,
                  read_data=args.read_data, execute=args.execute)
    try:
        if args.command == "backup":
            backup(**common, source_commit=args.source_commit, images_file=args.images_file,
                   quiescence_file=args.quiescence_file, exclusions_file=args.exclusions_file,
                   large_data_references=args.large_data_reference, deployment_files=args.deployment_file,
                   capacity_reserve=args.capacity_reserve_bytes, compression=args.compression,
                   quiescence_max_age=timedelta(minutes=args.quiescence_max_age_minutes))
        else:
            restore(**common, snapshot_id=args.snapshot_id, destination=args.destination, roles=args.roles,
                    recovery_mapping=args.recovery_mapping, privileged_restore=args.privileged_restore,
                    verify_service_access=args.verify_service_access,
                    accept_unprivileged_restore=args.accept_unprivileged_restore)
        return 0
    except (ConfigError, OSError) as exc:
        print(f"Restic recovery error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
