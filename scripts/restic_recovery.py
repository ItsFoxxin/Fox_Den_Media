#!/usr/bin/env python3
"""Host-side Restic recovery utility (B-06).

An independently invoked, fail-closed wrapper around a *supported, operator-installed* Restic
executable. It never installs or downloads software, never initializes a repository, never
stops or starts services, never prunes or applies retention, and never writes to a production
dataset. It reuses the migration tooling's deployment declaration, required-dataset coverage and
exact source identity (B-01/B-02/B-03) instead of defining another selection system.

Operator declarations (writer quiescence, image identities, large-data references) are recorded
as declarations. Nothing here independently observes container, database or writer state.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from foxden import ConfigError, load_env
from migration import (BACKUP_ROLES, LARGE_DATA_ROLES, MODE_INVENTORY_ROLES, PATH_ROLES,
                       backup_coverage_plan, coverage_classification, large_data_roles_for,
                       resolve_source_identity)

SUPPORTED_MIN = (0, 16, 0)          # repository format 2 + compression, `restore --verify`
SUPPORTED_MAX_EXCLUSIVE = (1, 0, 0)  # an unreviewed major version is refused
REQUIRED_REPOSITORY_FORMAT = 2
EVIDENCE_SCHEMA = "foxden-restic-evidence/1"
MANIFEST_SCHEMA = "foxden-restic-manifest/1"
MANIFEST_NAME = "foxden-recovery-manifest.json"
DEPLOYMENT_ROLE = "deployment-definitions"
SNAPSHOT_TAG = "foxden-recovery"
SNAPSHOT_HOST = "foxden-recovery"
REPOSITORY_ID_RE = re.compile(r"^[0-9a-f]{64}$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,200}@sha256:[0-9a-f]{64}$")
REFERENCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]{2,127}$")
GLOB_CHARS = set("*?[]\\\x00")
DEFAULT_RESERVE = 2 * 1024 ** 3
PHASES = ("preflight", "snapshot_created", "snapshot_identity_verified", "integrity_verified",
          "restoration_verified", "operational_acceptance")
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
    "Restic preserves mode, timestamps and, where permitted, ownership and extended attributes; "
    "restoring ownership needs root and was not verified.",
    "NAS-specific ACLs, extended attributes and effective access behaviour are not verified "
    "(comprehensive metadata fidelity remains B-04).",
    "Restoration verification covers content, size, mode and directory structure only.",
)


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
    if not path.is_absolute() or str(raw).startswith("//") and False:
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
        if path.is_symlink() or not path.is_file():
            raise ConfigError(f"{label} must be a regular file.")
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{label} is missing or is not valid JSON.") from exc


# ---------------------------------------------------------------- evidence
class Evidence:
    """One private JSON record per operation, rewritten atomically as dispositions advance."""

    def __init__(self, directory: Path, operation: str, secrets: list[str]) -> None:
        self.secrets = secrets
        self.operation_id = uuid.uuid4().hex
        self.path = directory / f"restic-{operation}-{self.operation_id}.json"
        self.data: dict[str, Any] = {
            "schema": EVIDENCE_SCHEMA, "operation": operation, "operation_id": self.operation_id,
            "started_at": _stamp(), "outcome": "in-progress",
            "dispositions": {phase: {"status": "pending", "at": None} for phase in PHASES},
            "metadata_limitations": list(METADATA_LIMITATIONS),
            "notes": ["Operator declarations are recorded as declarations, not as observed facts.",
                      "Operational acceptance is owner-controlled and is never granted by this tool."],
        }
        self.data["dispositions"]["operational_acceptance"] = {"status": "not-granted", "at": None}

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
        self.save()

    def save(self) -> None:
        text = json.dumps(self.data, indent=2, sort_keys=True) + "\n"
        if any(secret and secret in text for secret in self.secrets):
            raise ConfigError("Refusing to write evidence that contains credential material.")
        temporary = self.path.with_suffix(".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(temporary, self.path)


def _private_directory(raw: Path, label: str) -> Path:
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


# ---------------------------------------------------------------- restic runner
def _version_tuple(text: str) -> tuple[int, int, int]:
    match = re.match(r"^restic (\d+)\.(\d+)\.(\d+)\b", text.strip())
    if not match:
        raise ConfigError("The executable did not identify itself as Restic.")
    return int(match[1]), int(match[2]), int(match[3])


class Restic:
    """Controlled invocations: no shell, empty inherited environment, credential by file reference."""

    def __init__(self, binary: Path, repository: Path, password_file: Path, workdir: Path,
                 secrets: list[str]) -> None:
        self.binary, self.repository, self.secrets = binary, repository, secrets
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(workdir), "TMPDIR": str(workdir),
                    "LANG": "C.UTF-8", "RESTIC_PASSWORD_FILE": str(password_file)}
        self.workdir = workdir

    def run(self, args: list[str], *, repo: bool = True, lock: bool = True) -> subprocess.CompletedProcess:
        command = [str(self.binary)]
        if repo:
            command += ["-r", str(self.repository), "--no-cache"]
            if not lock:
                command.append("--no-lock")
        command += args
        try:
            return subprocess.run(command, env=self.env, cwd=self.workdir, stdin=subprocess.DEVNULL,
                                  capture_output=True, shell=False, check=False)
        except OSError as exc:
            raise ConfigError(f"The Restic executable could not be run: {type(exc).__name__}.") from exc

    def fail(self, proc: subprocess.CompletedProcess, what: str) -> ConfigError:
        names = {10: "repository-missing", 11: "repository-locked", 12: "credential-invalid",
                 130: "interrupted"}
        code = names.get(proc.returncode, "restic-error")
        text = proc.stderr.decode("utf-8", "replace")
        if code == "restic-error":  # Restic < 0.17 reports these conditions with a generic exit code
            lowered = text.lower()
            if "wrong password" in lowered:
                code = "credential-invalid"
            elif "is there a repository" in lowered or "unable to open config file" in lowered:
                code = "repository-missing"
        detail = _redact(text, self.secrets)
        return ConfigError(f"Restic {what} failed ({code}, exit {proc.returncode}). {detail}")


def validate_binary(raw: Any) -> tuple[Path, str]:
    if not isinstance(raw, (str, os.PathLike)) or not os.path.isabs(str(raw)):
        raise ConfigError("The Restic executable must be an explicit absolute path "
                          "(it is never searched for, installed or downloaded).")
    path = Path(os.path.realpath(str(raw)))
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ConfigError("The Restic executable is unavailable or not executable.")
    if path.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConfigError("The Restic executable must not be group- or world-writable.")
    return path, ""


def check_version(binary: Path, workdir: Path) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(workdir), "LANG": "C.UTF-8"}
    try:
        proc = subprocess.run([str(binary), "version"], env=env, cwd=workdir, stdin=subprocess.DEVNULL,
                              capture_output=True, shell=False, check=False, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConfigError("The Restic executable could not report its version.") from exc
    if proc.returncode != 0:
        raise ConfigError("The Restic executable could not report its version.")
    text = proc.stdout.decode("utf-8", "replace")
    version = _version_tuple(text)
    if not SUPPORTED_MIN <= version < SUPPORTED_MAX_EXCLUSIVE:
        raise ConfigError("Unsupported Restic version %d.%d.%d; supported: >= %s and < %s."
                          % (*version, ".".join(map(str, SUPPORTED_MIN)),
                             ".".join(map(str, SUPPORTED_MAX_EXCLUSIVE))))
    return ".".join(map(str, version))


def check_credential(raw: Any) -> tuple[Path, str]:
    """Validate the credential *reference* and return the secret only for redaction."""
    path = _clean_abs(raw, "Credential file", allow_missing=False)
    details = os.lstat(path)
    if not stat.S_ISREG(details.st_mode):
        raise ConfigError("Credential file must be a regular file.")
    if details.st_mode & 0o077 or (hasattr(os, "geteuid") and details.st_uid != os.geteuid()):
        raise ConfigError("Credential file must be owned by the current user with mode 0600 or stricter.")
    if details.st_size == 0 or details.st_size > 4096:
        raise ConfigError("Credential file is empty or implausibly large.")
    secret = path.read_text(encoding="utf-8", errors="replace").strip()
    if not secret:
        raise ConfigError("Credential file contains no credential.")
    return path, secret


def open_repository(restic: Restic, expected_id: str, *, lock: bool) -> dict[str, Any]:
    proc = restic.run(["cat", "config", "-q"], lock=lock)
    if proc.returncode != 0:
        raise restic.fail(proc, "repository access")
    try:
        config = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ConfigError("Restic returned an unreadable repository configuration.") from exc
    if config.get("version") != REQUIRED_REPOSITORY_FORMAT:
        raise ConfigError("Unsupported repository format version; format 2 is required "
                          "(format 1 has no defined compression behaviour). The repository is not "
                          "upgraded or modified by this tool.")
    if config.get("id") != expected_id:
        raise ConfigError("Repository identity does not match the expected identity.")
    return {"id": config["id"], "format_version": config["version"]}


# ---------------------------------------------------------------- datasets and manifests
def _walk(root: Path, excluded: set[str]) -> tuple[dict[str, dict[str, Any]], set[str]]:
    files: dict[str, dict[str, Any]] = {}
    directories: set[str] = {""}
    for current, dirs, names in os.walk(root, followlinks=False):
        base = Path(current)
        relative_base = base.relative_to(root).as_posix()
        for name in list(dirs):
            relative = ("" if relative_base == "." else relative_base + "/") + name
            if relative in excluded:
                dirs.remove(name)
            else:
                directories.add(relative)
        for name in names:
            relative = ("" if relative_base == "." else relative_base + "/") + name
            if relative in excluded:
                continue
            details = os.lstat(base / name)
            if not stat.S_ISREG(details.st_mode):
                raise ConfigError("Recovery datasets may contain only regular files and directories.")
            files[relative] = {"size": details.st_size, "mode": stat.S_IMODE(details.st_mode),
                               "mtime_ns": details.st_mtime_ns}
    return files, directories


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _glob_free(path: Path, label: str) -> None:
    if GLOB_CHARS & set(str(path)):
        raise ConfigError(f"{label} contains characters that Restic would interpret as a pattern.")


def service_groups(required: set[str]) -> set[str]:
    return {ROLE_GROUP[role] for role in required} - {"operator-config"}


def load_exclusions(path: Path | None, required: set[str], sources: dict[str, Path]) -> list[dict[str, str]]:
    if path is None:
        return []
    document = _load_json(path, "Exclusions file")
    items = document.get("exclusions") if isinstance(document, dict) and document.get("schema") == 1 else None
    if not isinstance(items, list):
        raise ConfigError("Exclusions file must be {schema: 1, exclusions: [...]}.")
    result, seen = [], set()
    for item in items:
        if not isinstance(item, dict) or set(item) != {"role", "path", "reason", "approved_by"} or \
                not all(isinstance(value, str) and value.strip() for value in item.values()):
            raise ConfigError("Every exclusion needs a role, path, reason and approved_by.")
        role, rel = item["role"], item["path"]
        if role not in required:
            raise ConfigError(f"Exclusion for a dataset that is not a required dataset: {role}.")
        if role in NO_EXCLUSION_ROLES:
            raise ConfigError(f"Pending or staged work in {role} cannot be excluded.")
        parts = Path(rel).parts
        if (not parts or rel.startswith("/") or ".." in parts or "." in parts or GLOB_CHARS & set(rel)
                or os.path.normpath(rel) != rel):
            raise ConfigError("Exclusion paths must be exact normalized relative paths without patterns.")
        if role == "qbittorrent-config" and parts[0] == "BT_backup":
            raise ConfigError("qBittorrent torrent and resume state cannot be excluded.")
        if not os.path.lexists(sources[role] / rel):
            raise ConfigError("An exclusion names a path that does not exist (ambiguous).")
        if (role, rel) in seen:
            raise ConfigError("Duplicate exclusion.")
        seen.add((role, rel))
        result.append({key: item[key] for key in ("role", "path", "reason", "approved_by")})
    return result


def load_quiescence(path: Path, required_groups: set[str], mode: str, with_jellyfin: bool,
                    with_browser: bool, max_age: timedelta) -> dict[str, Any]:
    document = _load_json(path, "Writer-quiescence evidence")
    if not isinstance(document, dict) or document.get("schema") != 1:
        raise ConfigError("Writer-quiescence evidence must be schema 1.")
    for key in ("declared_by",):
        if not isinstance(document.get(key), str) or not document[key].strip():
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
            "sha256": _file_sha256(path), "declared_by": document["declared_by"],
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


# ---------------------------------------------------------------- common preflight
class Context:
    pass


def _common(*, env_file: Path, mode: str, with_jellyfin: bool, with_browser: bool, restic_binary: Any,
            repository: Any, expected_repository_id: str, password_file: Any, evidence_dir: Path,
            need_sources: bool, lock: bool) -> Context:
    if not isinstance(expected_repository_id, str) or not REPOSITORY_ID_RE.fullmatch(expected_repository_id):
        raise ConfigError("The expected repository identity must be 64 lowercase hexadecimal characters.")
    ctx = Context()
    ctx.evidence_dir = _private_directory(evidence_dir, "Evidence destination")
    ctx.values = load_env(env_file.resolve())
    ctx.env_file = _clean_abs(env_file.resolve(), "Environment file", allow_missing=False)
    classification = coverage_classification(mode, with_jellyfin, with_browser)  # validates deployment
    ctx.mode, ctx.with_jellyfin, ctx.with_browser = mode, with_jellyfin, with_browser
    ctx.classification = classification
    ctx.required = set(classification["required_roles"])
    ctx.groups = service_groups(ctx.required)
    ctx.plan = backup_coverage_plan(ctx.values, mode, with_jellyfin=with_jellyfin, with_browser=with_browser)
    ctx.sources = ctx.plan["sources"]
    ctx.repository = _local_repository(repository)
    ctx.password_file, ctx.secret = check_credential(password_file)
    ctx.secrets = [ctx.secret]
    for name, path in (("repository", ctx.repository), ("credential file", ctx.password_file),
                       ("evidence destination", ctx.evidence_dir)):
        _glob_free(path, name)
        for role, source in ctx.sources.items():
            if _overlap(path, source):
                raise ConfigError(f"Unsafe overlap between the {name} and the {role} dataset.")
    for first, label in ((ctx.repository, "repository"), (ctx.evidence_dir, "evidence destination"),
                         (ctx.password_file, "credential file")):
        for second, other in ((ctx.repository, "repository"), (ctx.evidence_dir, "evidence destination"),
                              (ctx.password_file, "credential file")):
            if label != other and _overlap(first, second):
                raise ConfigError(f"Unsafe overlap between the {label} and the {other}.")
    ctx.binary, _ = validate_binary(restic_binary)
    ctx.workdir = Path(tempfile.mkdtemp(prefix="foxden-restic-"))
    os.chmod(ctx.workdir, 0o700)
    ctx.version = check_version(ctx.binary, ctx.workdir)
    ctx.restic = Restic(ctx.binary, ctx.repository, ctx.password_file, ctx.workdir, ctx.secrets)
    ctx.repo_info = open_repository(ctx.restic, expected_repository_id, lock=lock)
    return ctx


def _cleanup(ctx: Context | None) -> None:
    if ctx is not None and getattr(ctx, "workdir", None):
        shutil.rmtree(ctx.workdir, ignore_errors=True)


# ---------------------------------------------------------------- backup
def _fingerprint(sources: dict[str, Path], excluded: dict[str, set[str]]) -> dict[str, Any]:
    result = {}
    for role, source in sources.items():
        files, directories = _walk(source, excluded.get(role, set()))
        result[role] = ({k: (v["size"], v["mtime_ns"], v["mode"]) for k, v in files.items()}, directories)
    return result


def _expected_nodes(manifest: dict[str, Any]) -> tuple[dict[str, int], set[str]]:
    files: dict[str, int] = {}
    directories: set[str] = set()
    for role in manifest["roles"].values():
        root = role["path"]
        directories.add(root)
        directories.update(f"{root}/{d}" for d in role["directories"] if d)
        files.update({f"{root}/{rel}": entry["size"] for rel, entry in role["files"].items()})
    for entry in manifest["deployment_files"]:
        files[entry["path"]] = entry["size"]
    return files, directories


def _scoped(path: str, roots: list[str]) -> bool:
    return any(path == root or path.startswith(root + "/") for root in roots)


def _list_snapshot(restic: Restic, snapshot_id: str) -> tuple[dict[str, int], set[str]]:
    proc = restic.run(["ls", "--json", "--long", snapshot_id])
    if proc.returncode != 0:
        raise restic.fail(proc, "snapshot listing")
    files: dict[str, int] = {}
    directories: set[str] = set()
    for line in proc.stdout.splitlines():
        node = json.loads(line)
        if node.get("struct_type") != "node" and node.get("message_type") != "node":
            continue
        if node["type"] == "file":
            files[node["path"]] = node.get("size", 0)
        elif node["type"] == "dir":
            directories.add(node["path"])
        else:
            files[node["path"]] = -1  # a symlink or special node can never match a manifest
    return files, directories


def _dump_manifest(restic: Restic, snapshot_id: str, path: str) -> bytes:
    proc = restic.run(["dump", snapshot_id, path])
    if proc.returncode != 0:
        raise restic.fail(proc, "manifest retrieval")
    return proc.stdout


def backup(*, env_file: Path, mode: str, with_jellyfin: bool = False, with_browser: bool = False,
           restic_binary: Any, repository: Any, expected_repository_id: str, password_file: Any,
           evidence_dir: Path, source_commit: str, images_file: Path, quiescence_file: Path,
           large_data_references: list[str], exclusions_file: Path | None = None,
           deployment_files: list[Path] | None = None, capacity_reserve: int = DEFAULT_RESERVE,
           compression: str = "auto", read_data: bool = False, execute: bool = False,
           quiescence_max_age: timedelta = timedelta(hours=2),
           source_root: Path | None = None) -> Path:
    if compression not in ("auto", "off", "max"):
        raise ConfigError("Compression must be auto, off or max.")
    if not isinstance(capacity_reserve, int) or isinstance(capacity_reserve, bool) or capacity_reserve < 0:
        raise ConfigError("The capacity reserve must be a non-negative integer.")
    evidence = None
    ctx = None
    try:
        # Evidence needs a safe destination first; it is created before anything else can fail.
        directory = _private_directory(evidence_dir, "Evidence destination")
        evidence = Evidence(directory, "backup", [])
        evidence.save()
        ctx = _common(env_file=env_file, mode=mode, with_jellyfin=with_jellyfin, with_browser=with_browser,
                      restic_binary=restic_binary, repository=repository,
                      expected_repository_id=expected_repository_id, password_file=password_file,
                      evidence_dir=evidence_dir, need_sources=True, lock=execute)
        evidence.secrets.extend(ctx.secrets)
        _backup_preflight(ctx, evidence, source_commit=source_commit, images_file=images_file,
                          quiescence_file=quiescence_file, large_data_references=large_data_references,
                          exclusions_file=exclusions_file, deployment_files=deployment_files or [],
                          capacity_reserve=capacity_reserve, compression=compression,
                          quiescence_max_age=quiescence_max_age, source_root=source_root)
        evidence.mark("preflight", "completed")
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
        print(f"Snapshot {evidence.data['snapshot']['id']} created, identity verified and integrity checked.")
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
    finally:
        _cleanup(ctx)


def _backup_preflight(ctx: Context, evidence: Evidence, *, source_commit: str, images_file: Path,
                      quiescence_file: Path, large_data_references: list[str],
                      exclusions_file: Path | None, deployment_files: list[Path], capacity_reserve: int,
                      compression: str, quiescence_max_age: timedelta, source_root: Path | None) -> None:
    kwargs = {"supplied_commit": source_commit, "require_exact": True}
    identity = resolve_source_identity(source_root, **kwargs) if source_root else resolve_source_identity(**kwargs)
    for role, source in ctx.sources.items():
        _glob_free(source, f"{role} dataset path")
        if _overlap(ctx.workdir, source):
            raise ConfigError("The temporary working directory overlaps a dataset.")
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
        if not path.is_file() or path in ctx.deployment_files:
            raise ConfigError("Deployment definition files must be distinct regular files.")
        _glob_free(path, "Deployment definition file")
        for role, source in ctx.sources.items():
            if _overlap(path, source):
                raise ConfigError(f"A deployment definition file lies inside the {role} dataset (ambiguous coverage).")
        for other in (ctx.repository, ctx.evidence_dir):
            if _overlap(path, other):
                raise ConfigError("A deployment definition file overlaps the repository or evidence destination.")
        ctx.deployment_files.append(path)
    ctx.walks = {role: _walk(source, excluded.get(role, set())) for role, source in ctx.sources.items()}
    total = sum(entry["size"] for files, _ in ctx.walks.values() for entry in files.values())
    total += sum(path.stat().st_size for path in ctx.deployment_files)
    anchor = ctx.repository
    free = shutil.disk_usage(anchor).free
    # No deduplication or compression benefit is assumed: the whole source size is the worst case.
    if free - total < capacity_reserve:
        raise ConfigError(f"Insufficient repository capacity: worst-case {total} bytes plus a reserve of "
                          f"{capacity_reserve} bytes exceeds the {free} bytes available.")
    ctx.total_bytes = total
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
    for role, source in sorted(ctx.sources.items()):
        files, directories = ctx.walks[role]
        roles[role] = {
            "path": str(source), "directories": sorted(directories),
            "files": {rel: {"size": meta["size"], "mode": meta["mode"],
                            "sha256": _file_sha256(source / rel)} for rel, meta in sorted(files.items())}}
    return {"schema": MANIFEST_SCHEMA, "operation_id": evidence.operation_id, "created_at": _stamp(),
            "source": evidence.data["source"], "deployment": evidence.data["deployment"],
            "coverage": ctx.classification, "roles": roles,
            "deployment_files": [{"path": str(path), "size": path.stat().st_size,
                                  "mode": stat.S_IMODE(path.stat().st_mode), "sha256": _file_sha256(path)}
                                 for path in ctx.deployment_files],
            "exclusions": ctx.exclusions, "large_data_references": ctx.references,
            "images": ctx.images["images"], "writer_quiescence_sha256": ctx.quiescence["sha256"]}


def _backup_execute(ctx: Context, evidence: Evidence, *, read_data: bool, compression: str) -> None:
    restic = ctx.restic
    before = _fingerprint(ctx.sources, ctx.excluded)
    manifest = _build_manifest(ctx, evidence)
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    manifest_dir = ctx.workdir / "manifest"
    manifest_dir.mkdir(mode=0o700)
    manifest_path = manifest_dir / MANIFEST_NAME
    manifest_path.write_bytes(manifest_bytes)
    os.chmod(manifest_path, 0o600)
    exclude_file = ctx.workdir / "excludes.txt"
    lines = [f"{ctx.sources[item['role']]}/{item['path']}" for item in ctx.exclusions]
    exclude_file.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    paths = sorted({str(path) for path in ctx.sources.values()} | {str(p) for p in ctx.deployment_files}
                   | {str(manifest_path)})
    tags = [SNAPSHOT_TAG, f"foxden-op:{evidence.operation_id}", f"foxden-manifest:{manifest_path}",
            f"foxden-mode:{ctx.mode}", f"foxden-version:{ctx.identity['version']}",
            f"foxden-commit:{ctx.identity['commit']}"]
    command = ["backup", "--json", "--host", SNAPSHOT_HOST, "--compression", compression,
               "--exclude-file", str(exclude_file)]
    for tag in tags:
        command += ["--tag", tag]
    proc = restic.run(command + paths)
    summary = None
    for line in proc.stdout.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if item.get("message_type") == "summary":
            summary = item
    if proc.returncode != 0:
        # Exit 3 means Restic stored a snapshot of an INCOMPLETE source read: never accepted.
        evidence.update(snapshot_unaccepted_id=(summary or {}).get("snapshot_id"))
        raise restic.fail(proc, "backup (the result is not an accepted recovery point; "
                                "existing snapshots were not changed)")
    if summary is None:
        raise ConfigError("Restic reported success without a snapshot summary; not accepted.")
    evidence.update(backup_statistics={k: summary.get(k) for k in (
        "files_new", "files_changed", "files_unmodified", "data_added", "data_added_packed",
        "total_bytes_processed")})
    after = _fingerprint(ctx.sources, ctx.excluded)
    if after != before:
        evidence.update(snapshot_unaccepted_id=summary.get("snapshot_id"))
        raise ConfigError("A dataset changed while the snapshot was being taken; the snapshot is not accepted.")
    snapshot = _find_snapshot(restic, f"foxden-op:{evidence.operation_id}", summary.get("snapshot_id"))
    evidence.update(snapshot={"id": snapshot["id"], "short_id": snapshot["short_id"], "time": snapshot["time"],
                              "tags": sorted(snapshot.get("tags", [])), "host": snapshot["hostname"]})
    evidence.mark("snapshot_created", "completed")
    if (set(snapshot["paths"]) != set(paths) or snapshot["hostname"] != SNAPSHOT_HOST
            or set(tags) - set(snapshot.get("tags", []))):
        raise ConfigError("The snapshot identity does not match the requested operation.")
    stored = _dump_manifest(restic, snapshot["id"], str(manifest_path))
    if hashlib.sha256(stored).digest() != hashlib.sha256(manifest_bytes).digest():
        raise ConfigError("The manifest stored in the snapshot does not match the one written.")
    files, directories = _list_snapshot(restic, snapshot["id"])
    expected_files, expected_dirs = _expected_nodes(manifest)
    roots = [role["path"] for role in manifest["roles"].values()] + [d["path"] for d in manifest["deployment_files"]]
    actual_files = {p: s for p, s in files.items() if _scoped(p, roots)}
    actual_dirs = {p for p in directories if _scoped(p, roots)}
    if actual_files != expected_files or actual_dirs != expected_dirs:
        raise ConfigError("The snapshot content does not match the dataset manifest (missing, extra or "
                          "resized entries).")
    evidence.mark("snapshot_identity_verified", "completed")
    check = ["check"] + (["--read-data"] if read_data else [])
    result = restic.run(check)
    evidence.update(integrity={"level": "read-data" if read_data else "structure",
                               "result": "passed" if result.returncode == 0 else "failed"})
    if result.returncode != 0:
        raise restic.fail(result, "integrity verification")
    evidence.mark("integrity_verified", "completed")
    evidence.data["dispositions"]["restoration_verified"]["status"] = "not-run"
    evidence.update(outcome="snapshot-verified-pending-restore-and-owner-acceptance",
                    restore_status="not-run", finished_at=_stamp())
    evidence.save()


def _find_snapshot(restic: Restic, tag: str, short: Any) -> dict[str, Any]:
    proc = restic.run(["snapshots", "--json", "--tag", tag])
    if proc.returncode != 0:
        raise restic.fail(proc, "snapshot lookup")
    snapshots = json.loads(proc.stdout or "[]")
    if len(snapshots) != 1 or not REPOSITORY_ID_RE.fullmatch(snapshots[0].get("id", "")):
        raise ConfigError("The new snapshot could not be identified uniquely.")
    if isinstance(short, str) and not snapshots[0]["id"].startswith(short):
        raise ConfigError("The reported snapshot identity does not match the repository record.")
    return snapshots[0]


# ---------------------------------------------------------------- restore
def _validate_manifest(raw: bytes, snapshot: dict[str, Any], mode: str, with_jellyfin: bool,
                       with_browser: bool) -> dict[str, Any]:
    try:
        manifest = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError("The snapshot manifest is unreadable.") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        raise ConfigError("The snapshot manifest schema is unsupported.")
    if f"foxden-op:{manifest.get('operation_id')}" not in snapshot.get("tags", []):
        raise ConfigError("The snapshot manifest does not belong to this snapshot.")
    deployment = manifest.get("deployment") or {}
    if (deployment.get("mode"), deployment.get("with_jellyfin"), deployment.get("with_browser")) != \
            (mode, with_jellyfin, with_browser):
        raise ConfigError("The snapshot was taken for a different deployment declaration.")
    expected = coverage_classification(mode, with_jellyfin, with_browser)
    roles = manifest.get("roles")
    if not isinstance(roles, dict) or set(roles) != set(expected["required_roles"]) or \
            manifest.get("coverage") != expected:
        raise ConfigError("The snapshot does not contain every required recovery dataset.")
    for name, role in roles.items():
        if not isinstance(role, dict) or not isinstance(role.get("path"), str) or \
                not os.path.isabs(role["path"]) or not isinstance(role.get("files"), dict) or \
                not isinstance(role.get("directories"), list):
            raise ConfigError("The snapshot manifest is malformed.")
        _glob_free(Path(role["path"]), "A recorded dataset path")
        for rel, entry in role["files"].items():
            if rel.startswith("/") or ".." in Path(rel).parts or not isinstance(entry, dict) or \
                    not isinstance(entry.get("size"), int) or not isinstance(entry.get("mode"), int) or \
                    not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", ""))):
                raise ConfigError("The snapshot manifest is malformed.")
        for rel in role["directories"]:
            if not isinstance(rel, str) or rel.startswith("/") or ".." in Path(rel).parts:
                raise ConfigError("The snapshot manifest is malformed.")
    return manifest


def _empty_destination(raw: Any, protected: list[tuple[Path, str]]) -> Path:
    path = _clean_abs(raw, "Restore destination")
    _glob_free(path, "Restore destination")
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


def restore(*, env_file: Path, mode: str, with_jellyfin: bool = False, with_browser: bool = False,
            restic_binary: Any, repository: Any, expected_repository_id: str, password_file: Any,
            evidence_dir: Path, snapshot_id: str, destination: Any, roles: list[str] | None = None,
            read_data: bool = False, execute: bool = False) -> Path:
    evidence = None
    ctx = None
    try:
        directory = _private_directory(evidence_dir, "Evidence destination")
        evidence = Evidence(directory, "restore", [])
        evidence.save()
        if not isinstance(snapshot_id, str) or not REPOSITORY_ID_RE.fullmatch(snapshot_id):
            raise ConfigError("The snapshot must be identified by its full 64-character identity.")
        ctx = _common(env_file=env_file, mode=mode, with_jellyfin=with_jellyfin, with_browser=with_browser,
                      restic_binary=restic_binary, repository=repository,
                      expected_repository_id=expected_repository_id, password_file=password_file,
                      evidence_dir=evidence_dir, need_sources=False, lock=execute)
        evidence.secrets.extend(ctx.secrets)
        restic = ctx.restic
        proc = restic.run(["snapshots", "--json", snapshot_id])
        if proc.returncode != 0:
            raise ConfigError("The snapshot is incorrect or unavailable, or is not a Fox Den recovery snapshot.")
        found = json.loads(proc.stdout or "[]")
        if len(found) != 1 or found[0].get("id") != snapshot_id or SNAPSHOT_TAG not in found[0].get("tags", []) \
                or found[0].get("hostname") != SNAPSHOT_HOST:
            raise ConfigError("The snapshot is incorrect or unavailable, or is not a Fox Den recovery snapshot.")
        snapshot = found[0]
        tag = next((t for t in snapshot["tags"] if t.startswith("foxden-manifest:")), None)
        if tag is None:
            raise ConfigError("The snapshot carries no recovery manifest.")
        manifest = _validate_manifest(_dump_manifest(restic, snapshot_id, tag.split(":", 1)[1]), snapshot,
                                      mode, with_jellyfin, with_browser)
        chosen = sorted(manifest["roles"]) + ([DEPLOYMENT_ROLE] if manifest["deployment_files"] else [])
        if roles:
            if set(roles) - set(chosen) or len(set(roles)) != len(roles):
                raise ConfigError("Requested restore scope names unknown or duplicate datasets.")
            chosen = sorted(roles)
        protected = [(ctx.repository, "the repository"), (ctx.evidence_dir, "the evidence destination"),
                     (ctx.password_file, "the credential file"), (ctx.workdir, "the working directory")]
        protected += [(Path(os.path.normpath(v)), "a configured production path")
                      for k, v in ctx.values.items() if k in PATH_ROLES.values() and isinstance(v, str)
                      and os.path.isabs(v) and v.strip()]
        protected += [(Path(role["path"]), "a recorded production dataset") for role in manifest["roles"].values()]
        dest = _empty_destination(destination, protected)
        evidence.update(
            deployment=manifest["deployment"], source=manifest["source"],
            repository={"id": ctx.repo_info["id"], "format_version": ctx.repo_info["format_version"],
                        "restic_version": ctx.version},
            snapshot={"id": snapshot_id, "time": snapshot["time"], "tags": sorted(snapshot["tags"])},
            datasets={"required": sorted(manifest["roles"]), "restoring": chosen},
            credential_reference={"kind": "password-file", "mode_checked": True,
                                  "ref_sha256": hashlib.sha256(str(ctx.password_file).encode()).hexdigest()[:16]},
            large_data_references={"declared": manifest["large_data_references"], "verified": False},
            exclusions=manifest["exclusions"], images={"kind": "operator-declared", "images": manifest["images"],
                                                       "independently_observed": False})
        evidence.data["dispositions"]["snapshot_identity_verified"] = {"status": "completed", "at": _stamp()}
        evidence.data["dispositions"]["snapshot_created"] = {"status": "not-run", "at": None}
        check = restic.run(["check"] + (["--read-data"] if read_data else []))
        evidence.update(integrity={"level": "read-data" if read_data else "structure",
                                   "result": "passed" if check.returncode == 0 else "failed"})
        if check.returncode != 0:
            evidence.mark("integrity_verified", "failed")
            raise restic.fail(check, "integrity prerequisite")
        evidence.mark("integrity_verified", "completed")
        evidence.mark("preflight", "completed")
        print("Restore preflight completed.")
        if not execute:
            evidence.data["dispositions"]["restoration_verified"]["status"] = "not-run"
            evidence.update(outcome="preflight-completed", restore_status="not-run", finished_at=_stamp())
            evidence.save()
            print("Plan only: nothing was restored. Re-run with --execute to restore into the empty destination.")
            print(f"Evidence: {evidence.path}")
            return evidence.path
        dest.mkdir(mode=0o700, exist_ok=True)
        selected = [(name, manifest["roles"][name]) for name in chosen if name != DEPLOYMENT_ROLE]
        include = [role["path"] for _, role in selected]
        if DEPLOYMENT_ROLE in chosen:
            include += [entry["path"] for entry in manifest["deployment_files"]]
        command = ["restore", snapshot_id, "--target", str(dest), "--verify"]
        for path in include:
            command += ["--include", path]
        proc = restic.run(command)
        if proc.returncode != 0:
            raise restic.fail(proc, "restore (the destination is isolated and may be partial; discard it)")
        _verify_restored(dest, selected, manifest["deployment_files"] if DEPLOYMENT_ROLE in chosen else [])
        evidence.mark("restoration_verified", "completed")
        evidence.update(outcome="restore-verified-application-acceptance-not-established",
                        restore_status="files-verified",
                        application_acceptance="not-established", compose_started=False,
                        finished_at=_stamp())
        evidence.save()
        print("Files restored and verified against the snapshot manifest in the isolated destination.")
        print("This does not prove application acceptance; no Compose stack was started.")
        print(f"Evidence: {evidence.path}")
        return evidence.path
    except KeyboardInterrupt as exc:
        if evidence:
            evidence.fail(ConfigError("Interrupted; the restore is not accepted."))
        raise ConfigError("Interrupted; the restore is not accepted.") from exc
    except (ConfigError, OSError, json.JSONDecodeError) as exc:
        if evidence:
            evidence.fail(exc)
        if isinstance(exc, json.JSONDecodeError):
            raise ConfigError("Restic returned unreadable output.") from exc
        raise
    finally:
        _cleanup(ctx)


def _verify_restored(dest: Path, selected: list[tuple[str, dict[str, Any]]],
                     deployment: list[dict[str, Any]]) -> None:
    for name, role in selected:
        root = dest / role["path"].lstrip("/")
        if not root.is_dir() or root.is_symlink():
            raise ConfigError(f"Restored dataset {name} is missing.")
        files, directories = _walk(root, set())
        if set(files) != set(role["files"]) or directories != set(role["directories"]) | {""}:
            raise ConfigError(f"Restored dataset {name} does not match the manifest (missing or extra entries).")
        for rel, entry in role["files"].items():
            actual = files[rel]
            if actual["size"] != entry["size"] or actual["mode"] != entry["mode"] or \
                    _file_sha256(root / rel) != entry["sha256"]:
                raise ConfigError(f"Restored dataset {name} failed content or mode verification.")
    for entry in deployment:
        path = dest / entry["path"].lstrip("/")
        if not path.is_file() or path.is_symlink() or _file_sha256(path) != entry["sha256"] \
                or stat.S_IMODE(path.stat().st_mode) != entry["mode"]:
            raise ConfigError("A restored deployment definition file failed verification.")


# ---------------------------------------------------------------- CLI
def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Fox Den Media host-side Restic recovery utility")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("backup", "restore"):
        command = sub.add_parser(name)
        command.add_argument("--env", type=Path, required=True)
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
            restore(**common, snapshot_id=args.snapshot_id, destination=args.destination, roles=args.roles)
        return 0
    except (ConfigError, OSError) as exc:
        print(f"Restic recovery error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
