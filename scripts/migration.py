#!/usr/bin/env python3
"""Fail-closed inventory, backup, restore, and migration-rehearsal tooling."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable

import rehearsal_isolation as isolation
from foxden import MODES, ConfigError, load_env, validate

REPO_ROOT = Path(__file__).resolve().parents[1]
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
UNKNOWN = "unknown"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID_ENV = {"PUID", "PGID", "UID", "GID", "TZ", "UMASK", "UMASK_SET"}

PATH_ROLES = {
    "foxden-secrets": "FOXDEN_SECRETS_DIR",
    "portal-config": "PORTAL_CONFIG_PATH",
    "music-config": "MUSIC_CONFIG_PATH",
    "music-staging": "MUSIC_STAGING_PATH",
    "music-downloads": "MUSIC_DOWNLOAD_PATH",
    "music-library": "MUSIC_LIBRARY_PATH",
    "media-config": "MEDIA_CONFIG_PATH",
    "media-library": "MEDIA_LIBRARY_PATH",
    "torrent-data": "TORRENT_DATA_PATH",
    "qbittorrent-config": "QBIT_CONFIG_PATH",
    "gluetun-config": "GLUETUN_CONFIG_PATH",
    "jellyfin-config": "JELLYFIN_CONFIG_PATH",
    "jellyfin-cache": "JELLYFIN_CACHE_PATH",
    "jellyfin-media": "JELLYFIN_MEDIA_PATH",
    "browser-config": "BROWSER_CONFIG_PATH",
}
# The browser profile's persistent Firefox state (/config). It is an optional, explicitly declared
# role: no deployment mode includes it implicitly (see _declared_roles).
BROWSER_ROLE = "browser-config"
# Backup roles as defined by coverage schema 1 (0.9.12). Historical archives are validated against
# this frozen set so that adding a role never changes what an older record means.
BACKUP_ROLES_V1 = frozenset({
    "foxden-secrets", "portal-config", "music-config", "music-staging",
    "music-downloads", "media-config", "qbittorrent-config",
    "gluetun-config", "jellyfin-config", "jellyfin-cache",
})
BACKUP_ROLES = BACKUP_ROLES_V1 | {BROWSER_ROLE}
LARGE_DATA_ROLES = {"music-library", "media-library", "torrent-data", "jellyfin-media"}

MODE_INVENTORY_ROLES = {
    "music": {"foxden-secrets", "portal-config", "music-config", "music-staging",
              "music-downloads", "music-library"},
    "media": {"foxden-secrets", "portal-config", "media-config", "media-library",
              "torrent-data"},
    "jellyfin": {"foxden-secrets", "portal-config", "jellyfin-config", "jellyfin-cache",
                 "jellyfin-media"},
    "full-external": {"foxden-secrets", "portal-config", "music-config", "music-staging",
                      "music-downloads", "music-library", "media-config", "media-library",
                      "torrent-data"},
    "full-managed": set(PATH_ROLES) - {"jellyfin-config", "jellyfin-cache", "jellyfin-media", BROWSER_ROLE},
}

GATE_DEFINITIONS = {
    "hosted_ci_passed": ("hosted CI passed for the exact release commit", {"ci"}),
    "inventory_reviewed": ("read-only production inventory reviewed", {"nas"}),
    "writers_stopped": ("production writers stopped", {"nas"}),
    "final_backup_verified": ("final consistent backup verified", {"nas"}),
    "restore_rehearsal_passed": ("isolated restore rehearsal passed", {"isolated-staging", "nas"}),
    "portal_rehearsal_passed": ("Portal identity and database rehearsal passed", {"isolated-staging", "nas"}),
    "music_rehearsal_passed": ("Music database, worker, imports, and tagging rehearsal passed", {"isolated-staging", "nas"}),
    "media_rehearsal_passed": ("Movies/TV state, paths, and duplicate controls passed", {"isolated-staging", "nas"}),
    "torrent_vpn_rehearsal_passed": ("qBittorrent resume and VPN fail-closed rehearsal passed", {"isolated-staging", "nas"}),
    "jellyfin_rehearsal_passed": ("Jellyfin users, libraries, history, and playback rehearsal passed", {"isolated-staging", "nas"}),
    "client_validation_passed": ("browser and native-client validation passed", {"nas"}),
    "rollback_confirmed": ("rollback rehearsal passed", {"isolated-staging", "nas"}),
    "cutover_approved": ("operator approved the reviewed cutover", {"nas"}),
}
EVIDENCE_GATES = {key: value[0] for key, value in GATE_DEFINITIONS.items()}


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


RESTORE_INCOMPLETE_MARKER = ".foxden-restore-incomplete"


def _write_json(path: Path, data: Any, *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if private:
        os.chmod(path, 0o600)


def _path_entry(role: str, variable: str, path: Path) -> dict[str, Any]:
    entry: dict[str, Any] = {"role": role, "variable": variable, "path": str(path), "exists": path.exists()}
    if not path.exists():
        return entry
    details = path.stat()
    usage = shutil.disk_usage(path)
    entry.update({
        "mode": stat.filemode(details.st_mode), "uid": getattr(details, "st_uid", None),
        "gid": getattr(details, "st_gid", None), "device": details.st_dev,
        "capacity_bytes": usage.total, "free_bytes": usage.free,
    })
    if path.is_dir() and role not in LARGE_DATA_ROLES:
        files, bytes_total = 0, 0
        for root, dirs, names in os.walk(path, followlinks=False):
            dirs[:] = [name for name in dirs if not (Path(root) / name).is_symlink()]
            for name in names:
                candidate = Path(root) / name
                try:
                    if candidate.is_file() and not candidate.is_symlink():
                        files += 1
                        bytes_total += candidate.stat().st_size
                except OSError:
                    entry["scan_warning"] = "One or more entries could not be inspected."
        entry.update(files=files, bytes=bytes_total)
    elif path.is_dir():
        entry["content_scan"] = "skipped-large-data-root"
    return entry


def inventory(values: dict[str, str], required_roles: set[str] | None = None) -> dict[str, Any]:
    entries = []
    for role, key in PATH_ROLES.items():
        raw = values.get(key, "")
        if not isinstance(raw, str):  # a non-text value is a configured-but-invalid role, never skipped
            entries.append({"role": role, "variable": key, "path": None, "exists": False, "invalid_value": True})
            continue
        raw = raw.strip()
        if raw:
            entries.append(_path_entry(role, key, Path(raw).expanduser()))
    configured = {item["role"] for item in entries}
    required = required_roles or set()
    missing_required = sorted(required - configured)
    warnings = []
    if not entries:
        warnings.append("No application storage paths were configured; Docker metadata alone is not migration inventory.")
    if missing_required:
        warnings.append("Required storage roles are absent: " + ", ".join(missing_required))
    return {
        "schema": 2, "generated_at": _utc(), "read_only": True, "entries": entries,
        "configured_roles": sorted(configured), "missing_required_roles": missing_required,
        "complete": bool(entries) and not missing_required, "warnings": warnings,
        "complete_scope": "role-presence",
        "notes": [
            "Secret contents, authentication databases, tokens, and VPN keys were not inspected.",
            "Container state and SQLite consistency require the sanitized host inventory and quiesce gate.",
        ],
    }


def _browser_overlaps(values: dict[str, Any], mode: str, browser: Path) -> bool:
    """True when the browser directory equals, contains or sits inside another declared role's directory."""
    for role in _declared_roles(mode, False) - {BROWSER_ROLE}:
        raw = values.get(PATH_ROLES[role])
        if not isinstance(raw, str) or not raw.strip() or raw.startswith("CHANGE_ME"):
            continue
        try:
            other = Path(raw.strip()).expanduser().resolve()
        except (OSError, RuntimeError):
            continue
        if other == browser or other.is_relative_to(browser) or browser.is_relative_to(other):
            return True
    return False


def add_browser_recoverability(report: dict[str, Any], values: dict[str, str], args_mode: str) -> None:
    """Add the validated-recoverability state of a declared browser role to an inventory report.

    ``complete`` alone means every required role is configured (role presence). A declared browser
    role must additionally pass the backup path rules; a failure makes the report incomplete so it
    fails unless --allow-partial, and it is named by role, variable and reason code (never a path).
    Read-only: it only inspects the directory.
    """
    resolved, code = _check_required_root(values.get(PATH_ROLES[BROWSER_ROLE]))
    if resolved is not None and _browser_overlaps(values, args_mode, resolved):
        code = "overlapping-role"
    report["browser"] = {"declared": True, "recoverable": code is None,
                         "failure": code, "variable": PATH_ROLES[BROWSER_ROLE]}
    if code is not None:
        report["complete"] = False
        report["warnings"].append(f"browser-config ({PATH_ROLES[BROWSER_ROLE]}) is not a recoverable "
                                  f"dataset: {code}. {_COVERAGE_HINTS[code]}")
    report["notes"].append("Inventory completeness is role presence; recoverability is validated by the "
                           "backup dry run, and for a declared browser role by the check above.")


def require_complete_inventory(report: dict[str, Any]) -> None:
    if not report.get("complete"):
        details = "; ".join(report.get("warnings") or ["inventory is incomplete"])
        raise ConfigError(f"Refusing incomplete production inventory: {details}")


class _BencodeReader:
    """Small bounded decoder for offline qBittorrent recovery inspection."""

    def __init__(self, data: bytes):
        if len(data) > 64 * 1024 * 1024:
            raise ConfigError("Bencoded recovery file exceeds the 64 MiB inspection limit.")
        self.data = data
        self.position = 0

    def parse(self, depth: int = 0) -> Any:
        if depth > 64 or self.position >= len(self.data):
            raise ConfigError("Bencoded recovery data is malformed or too deeply nested.")
        marker = self.data[self.position:self.position + 1]
        if marker == b"i":
            self.position += 1
            end = self.data.find(b"e", self.position)
            if end < 0:
                raise ConfigError("Bencoded integer is unterminated.")
            raw = self.data[self.position:end]
            if not re.fullmatch(rb"-?(?:0|[1-9][0-9]*)", raw):
                raise ConfigError("Bencoded integer is invalid.")
            self.position = end + 1
            return int(raw)
        if marker in {b"l", b"d"}:
            self.position += 1
            if marker == b"l":
                output = []
                while self.data[self.position:self.position + 1] != b"e":
                    output.append(self.parse(depth + 1))
                self.position += 1
                return output
            output = {}
            while self.data[self.position:self.position + 1] != b"e":
                key = self.parse(depth + 1)
                if not isinstance(key, bytes):
                    raise ConfigError("Bencoded dictionary key is not bytes.")
                if key in output:
                    raise ConfigError("Bencoded dictionary contains a duplicate key.")
                output[key] = self.parse(depth + 1)
            self.position += 1
            return output
        if marker.isdigit():
            colon = self.data.find(b":", self.position)
            if colon < 0:
                raise ConfigError("Bencoded byte string length is missing.")
            raw_length = self.data[self.position:colon]
            if not raw_length.isdigit() or (len(raw_length) > 1 and raw_length.startswith(b"0")):
                raise ConfigError("Bencoded byte string length is invalid.")
            length = int(raw_length)
            start, end = colon + 1, colon + 1 + length
            if end > len(self.data):
                raise ConfigError("Bencoded byte string is truncated.")
            self.position = end
            return self.data[start:end]
        raise ConfigError("Bencoded recovery data contains an unsupported marker.")

    def complete(self) -> Any:
        value = self.parse()
        if self.position != len(self.data):
            raise ConfigError("Bencoded recovery data contains trailing bytes.")
        return value


def _decode_recovery_value(value: Any) -> str | None:
    if not isinstance(value, bytes) or len(value) > 4096:
        return None
    return value.decode("utf-8", errors="replace")


def _encode_bencode(value: Any) -> bytes:
    if isinstance(value, int):
        return b"i" + str(value).encode("ascii") + b"e"
    if isinstance(value, bytes):
        return str(len(value)).encode("ascii") + b":" + value
    if isinstance(value, list):
        return b"l" + b"".join(_encode_bencode(item) for item in value) + b"e"
    if isinstance(value, dict):
        return b"d" + b"".join(_encode_bencode(key) + _encode_bencode(value[key])
                                for key in sorted(value)) + b"e"
    raise ConfigError("Decoded recovery data cannot be canonically re-encoded.")


def _resume_metadata(value: Any) -> dict[str, Any]:
    wanted = {b"save_path", b"qBt-savePath", b"qBt-tempPath", b"qBt-contentPath",
              b"qBt-category", b"qBt-tags"}
    found: dict[str, Any] = {}

    def visit(item: Any) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                if key in wanted:
                    decoded = _decode_recovery_value(child)
                    if decoded is not None:
                        found[key.decode("ascii")] = decoded
                visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)

    visit(value)
    return found


def _read_bencoded(path: Path) -> Any:
    if path.stat().st_size > 64 * 1024 * 1024:
        raise ConfigError("Bencoded recovery file exceeds the 64 MiB inspection limit.")
    return _BencodeReader(path.read_bytes()).complete()


def discover_qbittorrent_state(config_root: Path) -> dict[str, Any]:
    """Inspect copied qBittorrent state without starting qBittorrent or using the network."""
    config_root = config_root.expanduser().resolve()
    candidates = [config_root / "qBittorrent" / "BT_backup", config_root / "BT_backup"]
    backup_root = next((path for path in candidates if path.is_dir()), None)
    if backup_root is None:
        raise ConfigError("qBittorrent BT_backup was not found under the supplied copied config root.")
    torrents = {path.stem: path for path in backup_root.glob("*.torrent") if path.is_file()}
    resumes = {path.stem: path for path in backup_root.glob("*.fastresume") if path.is_file()}
    records = []
    for torrent_hash in sorted(set(torrents) | set(resumes)):
        torrent, resume = torrents.get(torrent_hash), resumes.get(torrent_hash)
        record: dict[str, Any] = {
            "torrent_hash": torrent_hash, "torrent_present": torrent is not None,
            "fastresume_present": resume is not None, "paired": torrent is not None and resume is not None,
        }
        if torrent:
            record["torrent_sha256"] = _sha256(torrent)
            try:
                decoded_torrent = _read_bencoded(torrent)
                record["torrent_bencode_valid"] = isinstance(decoded_torrent, dict) and b"info" in decoded_torrent
                if record["torrent_bencode_valid"]:
                    encoded_info = _encode_bencode(decoded_torrent[b"info"])
                    algorithm = "sha1" if len(torrent_hash) == 40 else "sha256" if len(torrent_hash) == 64 else None
                    if algorithm:
                        computed = hashlib.new(algorithm, encoded_info).hexdigest()
                        record["computed_info_hash"] = computed
                        record["hash_matches_filename"] = computed.lower() == torrent_hash.lower()
                    else:
                        record["hash_matches_filename"] = False
            except ConfigError as exc:
                record["torrent_bencode_valid"] = False
                record["torrent_error"] = str(exc)
        if resume:
            record["fastresume_sha256"] = _sha256(resume)
            try:
                decoded_resume = _read_bencoded(resume)
                record["fastresume_bencode_valid"] = isinstance(decoded_resume, dict)
                record["resume_metadata"] = _resume_metadata(decoded_resume)
                record["absolute_paths"] = sorted({value for key, value in record["resume_metadata"].items()
                                                   if "path" in key.lower() and
                                                   (PurePosixPath(value).is_absolute() or
                                                    re.match(r"^[A-Za-z]:[\\/]", value))})
            except ConfigError as exc:
                record["fastresume_bencode_valid"] = False
                record["fastresume_error"] = str(exc)
        records.append(record)
    complete = bool(records) and all(item.get("paired") and item.get("torrent_bencode_valid")
                                     and item.get("hash_matches_filename")
                                     and item.get("fastresume_bencode_valid") for item in records)
    return {
        "schema": 1, "generated_at": _utc(), "read_only": True, "offline": True,
        "config_root": str(config_root), "bt_backup": str(backup_root),
        "torrent_files": len(torrents), "fastresume_files": len(resumes),
        "pair_count": sum(1 for item in records if item["paired"]), "complete_pairs": complete,
        "records": records,
        "warning": "This proves structural readability only; payload presence, client-version compatibility, trackers, peers and seeding are not tested.",
    }


def discover_sqlite_state(state_root: Path) -> dict[str, Any]:
    """Inspect SQLite files in a copied state tree using immutable read-only connections."""
    state_root = state_root.expanduser().resolve()
    if not state_root.is_dir():
        raise ConfigError("Copied application state root does not exist.")
    records = []
    for path in sorted(state_root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
            continue
        record: dict[str, Any] = {"path": path.relative_to(state_root).as_posix(),
                                  "size": path.stat().st_size, "sha256": _sha256(path)}
        try:
            uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
            with sqlite3.connect(uri, uri=True) as connection:
                record["quick_check"] = connection.execute("PRAGMA quick_check").fetchone()[0]
                record["user_version"] = connection.execute("PRAGMA user_version").fetchone()[0]
                record["tables"] = sorted(row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"))
        except sqlite3.Error as exc:
            record["quick_check"] = "error"
            record["error"] = str(exc)[:300]
        records.append(record)
    return {"schema": 1, "generated_at": _utc(), "read_only": True, "immutable": True,
            "state_root": str(state_root), "databases": records,
            "structurally_readable": bool(records) and all(item.get("quick_check") == "ok" for item in records),
            "warning": "Structural SQLite readability is not application-schema compatibility; run the matching application against a disposable restored copy."}


def _docker_json(command: list[str], runner: Callable[..., Any]) -> Any:
    try:
        result = runner(command, capture_output=True, text=True, check=True, timeout=30)
        return json.loads(result.stdout or "[]")
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        raise ConfigError(f"Read-only Docker inventory failed for {' '.join(command[:3])}.") from exc


def _safe_container(container: dict[str, Any], image: dict[str, Any] | None) -> dict[str, Any]:
    config, host, state = container.get("Config") or {}, container.get("HostConfig") or {}, container.get("State") or {}
    labels = config.get("Labels") or {}
    safe_env = {}
    for item in config.get("Env") or []:
        key, _, value = item.partition("=")
        if key in SAFE_ID_ENV:
            safe_env[key] = value
    health = config.get("Healthcheck") or {}
    return {
        "name": str(container.get("Name", "")).lstrip("/"), "id": str(container.get("Id", ""))[:12],
        "image_reference": config.get("Image"), "image_id": container.get("Image"),
        "image_digests": sorted((image or {}).get("RepoDigests") or []),
        "compose": {key.removeprefix("com.docker.compose."): labels[key]
                    for key in ("com.docker.compose.project", "com.docker.compose.service") if key in labels},
        "state": {"status": state.get("Status"), "health": (state.get("Health") or {}).get("Status")},
        "user": config.get("User") or None, "identity_environment": safe_env,
        "restart_policy": (host.get("RestartPolicy") or {}).get("Name") or "no",
        "published_ports": container.get("NetworkSettings", {}).get("Ports") or {},
        "networks": sorted((container.get("NetworkSettings", {}).get("Networks") or {}).keys()),
        "mounts": [{"type": item.get("Type"), "source": item.get("Source"),
                    "destination": item.get("Destination"), "read_write": bool(item.get("RW")),
                    "name": item.get("Name")} for item in container.get("Mounts") or []],
        "healthcheck": {"configured": bool(health), "interval": health.get("Interval"),
                        "timeout": health.get("Timeout"), "retries": health.get("Retries"),
                        "start_period": health.get("StartPeriod")},
        "devices": [{"host": item.get("PathOnHost"), "container": item.get("PathInContainer"),
                     "permissions": item.get("CgroupPermissions")} for item in host.get("Devices") or []],
        "reverse_proxy_label_keys": sorted(
            key for key in labels if key.lower().startswith(("traefik.", "caddy", "nginx."))),
    }


def docker_inventory(runner: Callable[..., Any] = subprocess.run) -> dict[str, Any]:
    version = _docker_json(["docker", "version", "--format", "{{json .Server}}"], runner)
    try:
        listed = runner(["docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}"],
                        capture_output=True, text=True, check=True, timeout=30)
        ids = [value for value in listed.stdout.splitlines() if value.strip()]
        containers = _docker_json(["docker", "inspect", *ids], runner) if ids else []
        image_ids = sorted({item.get("Image") for item in containers if item.get("Image")})
        images = _docker_json(["docker", "image", "inspect", *image_ids], runner) if image_ids else []
        by_id = {item.get("Id"): item for item in images}
        volume_names = runner(["docker", "volume", "ls", "-q"], capture_output=True, text=True,
                              check=True, timeout=30).stdout.split()
        volumes = _docker_json(["docker", "volume", "inspect", *volume_names], runner) if volume_names else []
        network_ids = runner(["docker", "network", "ls", "-q"], capture_output=True, text=True,
                             check=True, timeout=30).stdout.split()
        networks = _docker_json(["docker", "network", "inspect", *network_ids], runner) if network_ids else []
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise ConfigError("Read-only Docker inventory failed.") from exc
    return {
        "schema": 1, "generated_at": _utc(), "read_only": True,
        "docker_server": {"version": version.get("Version"), "api_version": version.get("ApiVersion"),
                          "os": version.get("Os"), "architecture": version.get("Arch")},
        "containers": [_safe_container(item, by_id.get(item.get("Image"))) for item in containers],
        "volumes": [{"name": item.get("Name"), "driver": item.get("Driver"),
                     "mountpoint": item.get("Mountpoint"),
                     "compose_project": (item.get("Labels") or {}).get("com.docker.compose.project")}
                    for item in volumes],
        "networks": [{"name": item.get("Name"), "id": str(item.get("Id", ""))[:12],
                      "driver": item.get("Driver"), "scope": item.get("Scope"),
                      "internal": bool(item.get("Internal")), "attachable": bool(item.get("Attachable"))}
                     for item in networks],
        "redaction": "Non-identity environment values, health commands, label values, credentials, and tokens were omitted.",
    }


JELLYFIN_ROLES = frozenset({"jellyfin-config", "jellyfin-cache", "jellyfin-media"})
# Coverage record schemas. 1 = B-02 (0.9.12): no browser role. 2 = B-03 (0.9.13): adds the explicit
# browser declaration. New archives are written as COVERAGE_SCHEMA; every supported schema is
# validated against its own historical role definitions, never the current ones.
COVERAGE_SCHEMA = 2
SUPPORTED_COVERAGE_SCHEMAS = (1, 2)
_COVERAGE_HINTS = {
    "missing-key": "Set the variable in the environment file.",
    "blank": "Set the variable to an absolute host directory.",
    "placeholder": "Replace the CHANGE_ME placeholder with the real absolute host directory.",
    "not-absolute": "Use an absolute host directory.",
    "nonexistent": "Restore or create the directory before backing up; it is never treated as disabled.",
    "not-directory": "The path must be a directory, not another kind of filesystem object.",
    "inaccessible": "Grant the backup user read and traverse access; coverage is never reduced.",
    "unreadable-entry": "Grant the backup user read access to every entry in the role.",
    "filesystem-root": "A backup role can never be the filesystem root; configure the real dataset directory.",
    "invalid-value": "The configured value is not text; set it to an absolute host directory.",
    "symlinked-path": ("The configured path or one of its parent components is a symlink; configure the "
                       "real directory path. Symlinks are never followed to decide coverage."),
    "contains-symlink": "Backup source contains a symlink; review it explicitly and remove or replace it.",
    "overlapping-role": ("The browser configuration directory must be distinct from every other "
                         "required dataset directory (it is not part of Music downloads or staging)."),
    "inapplicable-configured": ("The role is configured but is not part of the declared deployment. "
                                "Declare it (--with-jellyfin for Jellyfin roles, --with-browser for the "
                                "browser profile, or the --mode matching the deployed Compose profiles) "
                                "or unset the variable."),
    "ambiguous-service-configuration": ("PORTAL_MODULES_JSON disagrees with --mode. Declare the mode "
                                        "that matches the deployed services, or correct the variable."),
}


def _deployment(mode: Any, with_jellyfin: Any, with_browser: Any = False) -> tuple[str, bool, bool]:
    """Validate the declared deployment's types and value before any membership test."""
    if not isinstance(mode, str) or mode not in MODE_INVENTORY_ROLES:
        raise ConfigError("Unknown deployment mode; choose one of: " + ", ".join(sorted(MODE_INVENTORY_ROLES)) + ".")
    if not isinstance(with_jellyfin, bool):
        raise ConfigError("The Jellyfin declaration must be a boolean.")
    if not isinstance(with_browser, bool):
        raise ConfigError("The browser declaration must be a boolean.")
    if with_browser and "music" not in MODES[mode]["modules"]:
        # Mirrors foxden.validate: the contained browser needs a Music deployment mode.
        raise ConfigError("The contained browser requires a Music deployment mode "
                          "(music, full-external or full-managed).")
    return mode, with_jellyfin, with_browser


def _declared_roles(mode: Any, with_jellyfin: Any, with_browser: Any = False) -> set[str]:
    mode, with_jellyfin, with_browser = _deployment(mode, with_jellyfin, with_browser)
    return (set(MODE_INVENTORY_ROLES[mode]) | (set(JELLYFIN_ROLES) if with_jellyfin else set())
            | ({BROWSER_ROLE} if with_browser else set()))


def required_backup_roles(mode: str, with_jellyfin: bool = False, with_browser: bool = False) -> set[str]:
    """Application recovery datasets a backup of this declared deployment must contain.

    Derived only from the supported deployment modes (the same table host-inventory uses, which
    mirrors the Compose profiles in foxden.MODES) intersected with BACKUP_ROLES. Whether a
    service is enabled comes from the declared mode and declared optional profiles, never from
    whether its path exists.
    """
    return _declared_roles(mode, with_jellyfin, with_browser) & BACKUP_ROLES


def large_data_roles_for(mode: str, with_jellyfin: bool = False) -> set[str]:
    """Large-data roles of the declared deployment: protected separately, never in the archive."""
    return _declared_roles(mode, with_jellyfin) & LARGE_DATA_ROLES


def coverage_classification(mode: str, with_jellyfin: bool = False, with_browser: bool = False,
                            *, schema: int = COVERAGE_SCHEMA) -> dict[str, Any]:
    """The single canonical classification of every role for a declared deployment.

    ``schema`` selects the role definitions in force when a record was written. Schema 1 predates
    the browser role: it has no browser declaration and its role lists exclude browser-config.
    """
    if type(schema) is not int or schema not in SUPPORTED_COVERAGE_SCHEMAS:
        raise ConfigError("Unsupported backup coverage schema.")
    if schema == 1:
        if with_browser:
            raise ConfigError("Coverage schema 1 cannot represent a browser declaration.")
        backup_roles = set(BACKUP_ROLES_V1)
    else:
        backup_roles = set(BACKUP_ROLES)
    required = sorted(_declared_roles(mode, with_jellyfin, with_browser) & backup_roles)
    result: dict[str, Any] = {
        "required_roles": required, "covered_roles": list(required),
        "inapplicable_roles": sorted(backup_roles - set(required)),
        "large_data_roles_excluded": sorted(large_data_roles_for(mode, with_jellyfin))}
    if schema >= 2:
        result["browser"] = "required" if with_browser else "inapplicable"
    return result


def _check_required_root(raw: Any) -> tuple[Path | None, str | None]:
    """Return (resolved directory, failure code) for one required role's configured value."""
    if raw is None:
        return None, "missing-key"
    if not isinstance(raw, str):
        return None, "invalid-value"
    raw = raw.strip()
    if not raw:
        return None, "blank"
    if raw.startswith("CHANGE_ME"):
        return None, "placeholder"
    try:
        path = Path(raw).expanduser()
    except RuntimeError:  # "~user" for an unknown user, or no home directory: never an absolute path
        return None, "not-absolute"
    if not path.is_absolute():
        return None, "not-absolute"
    # Refuse the filesystem root in every spelling ("/", "//", "/.", "/..", "/a/.."), before any
    # filesystem access; a backup role is never the whole filesystem.
    if os.path.normpath(str(path)).strip("/") == "":
        return None, "filesystem-root"
    details = None
    prefix = Path(path.anchor)
    for part in path.parts[1:]:
        prefix = prefix / part
        try:
            details = os.lstat(prefix)
        except (FileNotFoundError, NotADirectoryError):
            return None, "nonexistent"
        except OSError:
            return None, "inaccessible"
        if stat.S_ISLNK(details.st_mode):  # root or any ancestor, including a broken link
            return None, "symlinked-path"
    if details is None:
        return None, "filesystem-root"
    if not stat.S_ISDIR(details.st_mode):
        return None, "not-directory"
    resolved = path.resolve()
    if not os.access(resolved, os.R_OK | os.X_OK):
        return None, "inaccessible"
    problems: list[OSError] = []
    for root, dirs, names in os.walk(resolved, onerror=problems.append, followlinks=False):
        for name in (*dirs, *names):
            if os.path.islink(os.path.join(root, name)):
                return None, "contains-symlink"
        if any(not os.access(os.path.join(root, name), os.R_OK | os.X_OK) for name in dirs) or \
                any(not os.access(os.path.join(root, name), os.R_OK) for name in names):
            return None, "unreadable-entry"
    if problems:
        return None, "unreadable-entry"
    return resolved, None


def _module_ids(raw: Any) -> set[str] | None:
    """Strictly parse PORTAL_MODULES_JSON into module ids; None means malformed."""
    if not isinstance(raw, str):
        return None
    try:
        decoded = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(decoded, list):
        return None
    ids: list[str] = []
    for item in decoded:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            return None
        ids.append(item["id"])
    return set(ids) if len(ids) == len(set(ids)) else None


def backup_coverage_plan(values: dict[str, str], mode: str, *, with_jellyfin: bool = False,
                         with_browser: bool = False) -> dict[str, Any]:
    """Decide backup coverage for the declared deployment or raise before anything is written.

    Every required role must be configured, a real accessible directory and fully readable. An
    empty directory is valid. A missing path is a failure, never evidence that a service is
    disabled. Roles outside the declared deployment must be unconfigured (a configured one is
    ambiguous). Diagnostics name roles and variables only, never paths or file names.
    """
    classification = coverage_classification(mode, with_jellyfin, with_browser)
    required = set(classification["required_roles"])
    failures: list[tuple[str, str, str]] = []
    sources: dict[str, Path] = {}
    empty: list[str] = []
    for role, key in PATH_ROLES.items():
        if role not in BACKUP_ROLES:
            continue
        if role in required:
            resolved, code = _check_required_root(values.get(key))
            if code:
                failures.append((role, key, code))
            else:
                assert resolved is not None
                sources[role] = resolved
                if not any(resolved.iterdir()):
                    empty.append(role)
        else:
            configured = values.get(key)
            if configured is not None and (not isinstance(configured, str) or configured.strip()):
                failures.append((role, key, "inapplicable-configured"))
    if BROWSER_ROLE in sources:
        # Browser state is its own dataset: never the same directory as, or inside or around,
        # another required dataset (for example Music downloads or staging).
        browser_source = sources[BROWSER_ROLE]
        for role, other in sorted(sources.items()):
            if role != BROWSER_ROLE and (other == browser_source or other.is_relative_to(browser_source)
                                         or browser_source.is_relative_to(other)):
                failures.append((BROWSER_ROLE, PATH_ROLES[BROWSER_ROLE], "overlapping-role"))
                break
    raw_modules = values.get("PORTAL_MODULES_JSON")
    if raw_modules is not None and (not isinstance(raw_modules, str) or raw_modules.strip()):
        if _module_ids(raw_modules) != set(MODES[mode]["modules"]):
            failures.append(("deployment", "PORTAL_MODULES_JSON", "ambiguous-service-configuration"))
    if failures:
        lines = [f"Refusing incomplete or ambiguous backup coverage for mode '{mode}'"
                 f"{' with Jellyfin' if with_jellyfin else ''}{' with browser' if with_browser else ''}"
                 "; no archive was created or accepted:"]
        lines += [f"  - {role} ({key}): {code}. {_COVERAGE_HINTS[code]}" for role, key, code in failures]
        lines.append("Fix every item above and re-run; there is no option to skip required coverage.")
        raise ConfigError("\n".join(lines))
    return {
        "mode": mode, "with_jellyfin": with_jellyfin, "with_browser": with_browser,
        "sources": sources, "empty_roles": sorted(empty),
        "coverage": {"schema": COVERAGE_SCHEMA, "status": "complete", "mode": mode,
                     "with_jellyfin": with_jellyfin, "with_browser": with_browser, **classification},
    }


def backup_sources(values: dict[str, str], mode: str, *, with_jellyfin: bool = False,
                   with_browser: bool = False) -> dict[str, Path]:
    return backup_coverage_plan(values, mode, with_jellyfin=with_jellyfin,
                                with_browser=with_browser)["sources"]


COVERAGE_KEYS_V1 = {"schema", "status", "mode", "with_jellyfin", "required_roles", "covered_roles",
                    "inapplicable_roles", "large_data_roles_excluded"}
COVERAGE_KEYS_V2 = COVERAGE_KEYS_V1 | {"with_browser", "browser"}
COVERAGE_KEYS = {1: COVERAGE_KEYS_V1, 2: COVERAGE_KEYS_V2}


def archive_coverage(manifest: dict[str, Any]) -> dict[str, Any]:
    """Coverage recorded in a manifest. Archives made before B-02 record none and stay unproven.

    A recorded decision must match the canonical classification of its declared deployment exactly
    (all four role lists, no duplicates, nothing extra) and the archived role and file records.
    """
    if "coverage" not in manifest:
        return {"status": "not-recorded",
                "note": "Archive predates required-coverage enforcement; completeness was never established."}
    invalid = ConfigError("Backup coverage record is invalid or inconsistent with the archived roles.")
    record = manifest["coverage"]
    if not isinstance(record, dict):
        raise invalid
    schema = record.get("schema")
    # Dispatch on the record's own schema. bool is an int subclass, so require the exact type.
    if type(schema) is not int or schema not in SUPPORTED_COVERAGE_SCHEMAS:
        raise invalid
    if set(record) != COVERAGE_KEYS[schema]:
        raise invalid
    mode, with_jellyfin = record["mode"], record["with_jellyfin"]
    with_browser = record["with_browser"] if schema >= 2 else False
    if (record["status"] != "complete" or not isinstance(mode, str)
            or mode not in MODE_INVENTORY_ROLES or not isinstance(with_jellyfin, bool)
            or not isinstance(with_browser, bool)):
        raise invalid
    try:
        expected = coverage_classification(mode, with_jellyfin, with_browser, schema=schema)
    except ConfigError as exc:  # e.g. a browser declaration for a mode without Music
        raise invalid from exc
    if any(record[key] != value for key, value in expected.items()):
        raise invalid
    records = manifest.get("roles")
    if not isinstance(records, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("role"), str) for item in records):
        raise invalid
    if sorted(item["role"] for item in records) != expected["required_roles"]:
        raise invalid
    if any(not isinstance(item, dict) or item.get("role") not in expected["required_roles"]
           for item in manifest.get("files", [])):
        raise invalid
    return {"status": "recorded-complete", "schema": schema, "mode": mode,
            "with_jellyfin": with_jellyfin,
            "browser": expected.get("browser", "not-recorded"),
            "required_roles": expected["required_roles"],
            "large_data_roles_excluded": expected["large_data_roles_excluded"]}


def _git(root: Path, *args: str) -> str | None:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    try:
        result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                                env=env, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


# Untracked or ignored files that cannot change what the migration tool executes may be present
# during acceptance-grade runs, but only at these exact locations and only if they pass the
# content-independent gate in _is_inert_operational_file. Everything else is ambiguous source.
OPERATIONAL_DIRECTORIES = ("reports/", "private-reports/", ".pytest_cache/")
OPERATIONAL_ROOT_FILES = re.compile(r"^(\.env(\.[^/]+)?|rehearsal\.env|migration-evidence\.json)$")
EXECUTABLE_SUFFIXES = {".py", ".pyc", ".pyo", ".pyd", ".pyw", ".pyz", ".pth", ".so", ".dll", ".dylib",
                       ".sh", ".bash", ".js", ".mjs", ".cjs", ".pl", ".rb", ".exe", ".bat", ".cmd"}
EXECUTABLE_MAGIC = (b"#!", b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def _is_inert_operational_file(root: Path, relative: str) -> bool:
    """Path allowlist plus a content-independent executable gate (reads at most 4 bytes)."""
    if relative.endswith("/") or "__pycache__" in relative.split("/"):
        return False
    if not (relative.startswith(OPERATIONAL_DIRECTORIES) or OPERATIONAL_ROOT_FILES.fullmatch(relative)):
        return False
    path = root / relative
    try:
        details = path.lstat()
        if not stat.S_ISREG(details.st_mode) or details.st_mode & 0o111:
            return False
        if any(suffix.lower() in EXECUTABLE_SUFFIXES for suffix in PurePosixPath(relative).suffixes):
            return False
        with path.open("rb") as handle:
            return not handle.read(4).startswith(EXECUTABLE_MAGIC)
    except OSError:
        return False


def inspect_checkout_cleanliness(root: Path) -> list[str]:
    """Return ambiguity reason codes for a Git checkout; empty means the tree is exactly HEAD.

    Fail closed: any inspection failure is itself an ambiguity. Reasons never include file names
    or contents.
    """
    reasons: list[str] = []
    tracked = _git(root, "status", "--porcelain", "--untracked-files=no", "--ignore-submodules=none")
    if tracked is None:
        return ["git-inspection-failed"]
    if tracked.strip():
        reasons.append("tracked-modified")
    flags = _git(root, "ls-files", "-v", "-z")
    if flags is None:
        return [*reasons, "git-inspection-failed"]
    if any(entry[:1] != "H" for entry in flags.split("\0") if entry):
        reasons.append("tracked-state-hidden")  # assume-unchanged, skip-worktree, unmerged, etc.
    for code, args in (("untracked-source", ("--others", "--exclude-standard")),
                       ("ignored-source", ("--others", "--ignored", "--exclude-standard"))):
        listing = _git(root, "ls-files", "-z", *args)
        if listing is None:
            return [*reasons, "git-inspection-failed"]
        if any(not _is_inert_operational_file(root, name) for name in listing.split("\0") if name):
            reasons.append(code)
    return reasons


def resolve_source_identity(root: Path = REPO_ROOT, *, supplied_commit: str | None = None,
                            supplied_version: str | None = None,
                            require_exact: bool = False) -> dict[str, Any]:
    """Bind recovery metadata to the source actually executing, never to a typed-in value.

    The version always comes from the source tree's root VERSION file. A commit is *verified*
    only when it is HEAD of a Git checkout whose top level is exactly ``root`` and the working
    tree is unambiguous: no tracked modification and no untracked or ignored file outside the
    narrow inert-operational policy. An exported or packaged tree, a dirty or ambiguous checkout
    or a failed Git inspection yields ``commit_verified: false``, and a supplied SHA is then only
    recorded as unverified. ``require_exact`` (acceptance-grade) rejects every such case.
    This is a local inspection, not upstream attestation or a measurement of the running process.
    """
    root = root.resolve()
    if supplied_commit is not None and not COMMIT_RE.fullmatch(supplied_commit) \
            and supplied_commit != UNKNOWN:
        raise ConfigError("Source commit must be a full 40-character lowercase hexadecimal SHA.")
    if supplied_commit == UNKNOWN and require_exact:
        raise ConfigError("Acceptance-grade records require an exact source commit; 'unknown' is rejected.")
    version_file = root / "VERSION"
    version = version_file.read_text(encoding="utf-8").strip() if version_file.is_file() else None
    if version is not None and not VERSION_RE.fullmatch(version):
        raise ConfigError("Source VERSION file is not a valid MAJOR.MINOR.PATCH version.")
    if supplied_version is not None and not VERSION_RE.fullmatch(supplied_version):
        raise ConfigError("Source version must be MAJOR.MINOR.PATCH.")
    toplevel = (_git(root, "rev-parse", "--show-toplevel") or "").strip()
    head = (_git(root, "rev-parse", "HEAD") or "").strip() if toplevel and Path(toplevel).resolve() == root else ""
    ambiguity: list[str] = []
    if COMMIT_RE.fullmatch(head):
        ambiguity = inspect_checkout_cleanliness(root)
        if supplied_commit not in (None, UNKNOWN) and supplied_commit != head:
            raise ConfigError(f"Supplied source commit {supplied_commit} does not match checkout HEAD {head}.")
        if version is not None and supplied_version not in (None, version) and not ambiguity:
            raise ConfigError(f"Supplied source version {supplied_version} does not match the source tree VERSION {version}.")
        if not ambiguity:
            origin, commit, verified = "git", head, True
        else:
            if require_exact:
                raise ConfigError("Source checkout is ambiguous (" + ", ".join(ambiguity) + "); acceptance-grade "
                                  "execution needs a clean dedicated checkout (run with python -B).")
            origin, commit, verified = "git-ambiguous", supplied_commit or UNKNOWN, False
    else:
        origin, verified = ("export" if version is not None else "packaged"), False
        commit = supplied_commit or UNKNOWN
        ambiguity = ["not-a-git-checkout"]
        if require_exact:
            raise ConfigError("Exact source commit cannot be verified outside a clean Git checkout of this source tree.")
    if require_exact:
        if version is None:
            raise ConfigError("Source VERSION file is missing; exact source version cannot be established.")
        if supplied_version not in (None, version):
            raise ConfigError(f"Supplied source version {supplied_version} does not match the source tree VERSION {version}.")
        if root == REPO_ROOT:
            loaded = sys.modules.get("foxden")
            if loaded is not None and not Path(loaded.__file__).resolve().is_relative_to(root):
                raise ConfigError("The foxden module was imported from outside the verified source tree.")
    return {"version": version or supplied_version or UNKNOWN, "commit": commit,
            "commit_verified": verified, "origin": origin, "ambiguity": ambiguity}


def _source_manifest(sources: dict[str, Path], identity: dict[str, Any],
                     coverage: dict[str, Any] | None = None) -> dict[str, Any]:
    files, roles = [], []
    linked: dict[tuple[int, int], list[str]] = {}
    for role, source in sorted(sources.items()):
        count, size = 0, 0
        for candidate in sorted(source.rglob("*")):
            if candidate.is_symlink():
                raise ConfigError(f"Backup source contains a symlink; review it explicitly: {role}/{candidate.relative_to(source)}")
            if not candidate.is_file():
                continue
            details = candidate.stat()
            if details.st_nlink > 1:
                linked.setdefault((details.st_dev, details.st_ino), []).append(
                    f"{role}/{candidate.relative_to(source).as_posix()}")
            files.append({"role": role, "path": candidate.relative_to(source).as_posix(),
                          "size": details.st_size, "sha256": _sha256(candidate),
                          "mode": stat.S_IMODE(details.st_mode), "uid": getattr(details, "st_uid", None),
                          "gid": getattr(details, "st_gid", None), "mtime_ns": details.st_mtime_ns})
            count, size = count + 1, size + details.st_size
        source_details = source.stat()
        roles.append({"role": role, "files": count, "bytes": size,
                      "mode": stat.S_IMODE(source_details.st_mode),
                      "uid": getattr(source_details, "st_uid", None),
                      "gid": getattr(source_details, "st_gid", None),
                      "mtime_ns": source_details.st_mtime_ns})
    if linked:
        # The legacy archive format records no link relationships, so a hard link could only be restored as an
        # independent copy that silently breaks the relationship. Refuse before any archive is written.
        sample = "; ".join(" = ".join(names[:3]) for names in list(linked.values())[:3])
        raise ConfigError(f"Backup source contains {len(linked)} hard-linked file group(s) "
                          f"({sample}). The legacy archive format cannot preserve hard-link relationships, "
                          "so no archive was created. Resolve the links explicitly (for example replace each "
                          "extra link with an independent copy after review) and repeat.")
    return {"schema": 2, "platform_version": identity["version"], "source_commit": identity["commit"],
            "source_identity": {"origin": identity["origin"], "commit_verified": identity["commit_verified"],
                                "ambiguity": identity["ambiguity"]},
            "created_at": _utc(), "consistency": "writers-stopped", "roles": roles, "files": files,
            **({"coverage": coverage} if coverage is not None else {})}


def create_backup(values: dict[str, str], destination: Path, *, mode: str, execute: bool,
                  writers_stopped: bool, with_jellyfin: bool = False, with_browser: bool = False,
                  source_commit: str | None = None,
                  require_exact_source: bool = False, source_root: Path = REPO_ROOT) -> Path | None:
    identity = resolve_source_identity(source_root, supplied_commit=source_commit,
                                       require_exact=require_exact_source) if (
        execute or require_exact_source or source_commit is not None) else None
    plan = backup_coverage_plan(values, mode, with_jellyfin=with_jellyfin, with_browser=with_browser)
    sources = plan["sources"]
    destination = destination.expanduser().resolve()
    for source in sources.values():
        if destination == source or destination.is_relative_to(source) or source.is_relative_to(destination):
            raise ConfigError("Backup destination must not overlap a source directory.")
    print("Backup source plan (contents are not printed):")
    if identity:
        print(f"  source identity: version={identity['version']} commit={identity['commit']} "
              f"verified={identity['commit_verified']} origin={identity['origin']}")
    for role, source in sources.items():
        print(f"  {role}: {source}")
    coverage = plan["coverage"]
    print(f"Required coverage complete for mode={mode} with_jellyfin={with_jellyfin} "
          f"with_browser={with_browser}: "
          + ", ".join(coverage["required_roles"]))
    if plan["empty_roles"]:
        print("  note: required directories that are empty but valid: " + ", ".join(plan["empty_roles"]))
    if coverage["large_data_roles_excluded"]:
        print("  large-data roles are NOT in this archive and need separate protection: "
              + ", ".join(coverage["large_data_roles_excluded"]))
    if not execute:
        print("Dry run only. Quiesce all writers and repeat with --writers-stopped --execute.")
        return None
    if not writers_stopped:
        raise ConfigError("Refusing backup without --writers-stopped confirmation; live SQLite copying is unsafe.")
    assert identity is not None
    manifest = _source_manifest(sources, identity, coverage)
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    destination.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive = destination / f"foxden-state-{stamp}.tar.gz"
    checksum_path = archive.with_suffix(archive.suffix + ".sha256")
    manifest_path = archive.with_suffix(archive.suffix + ".manifest.json")
    partial = archive.with_name(archive.name + ".partial")
    for existing in (archive, checksum_path, manifest_path, partial):
        if existing.exists() or existing.is_symlink():
            raise ConfigError(f"Backup output {existing.name} already exists; refusing to overwrite or "
                              "clean it up. Review it (docs/interrupted-operations.md) and retry.")
    # The archive is built under a ``.partial`` name and renamed only when complete, so an interrupted
    # run can never leave a file that looks like a finished archive. Everything this run created is
    # removed on any failure (including Ctrl-C); a pre-existing file is never touched.
    created: list[Path] = []
    try:
        with tarfile.open(partial, "x:gz", format=tarfile.PAX_FORMAT) as bundle:
            created.append(partial)
            info = tarfile.TarInfo("backup-manifest.json")
            info.size, info.mode, info.mtime = len(manifest_bytes), 0o600, int(datetime.now().timestamp())
            bundle.addfile(info, io.BytesIO(manifest_bytes))
            for role, source in sorted(sources.items()):
                directory = tarfile.TarInfo(role)
                directory.type, directory.mode, directory.mtime = tarfile.DIRTYPE, 0o700, int(source.stat().st_mtime)
                bundle.addfile(directory)
                for item in (value for value in manifest["files"] if value["role"] == role):
                    bundle.add(source / item["path"], arcname=f"{role}/{item['path']}", recursive=False)
        os.replace(partial, archive)
        created.remove(partial)
        created.append(archive)
        created.extend([checksum_path, manifest_path])
        checksum_path.write_text(f"{_sha256(archive)}  {archive.name}\n", encoding="ascii")
        _write_json(manifest_path, manifest, private=True)
        verify_backup(archive)
    except BaseException:
        for leftover in created:
            try:
                leftover.unlink()
            except FileNotFoundError:
                pass
        raise
    print(f"Created and verified consistent backup archive {archive}")
    return archive


def _manifest_from_archive(bundle: tarfile.TarFile) -> tuple[dict[str, Any], bytes]:
    try:
        stream = bundle.extractfile("backup-manifest.json")
        raw = stream.read() if stream else b""
        manifest = json.loads(raw)
    except (KeyError, json.JSONDecodeError) as exc:
        raise ConfigError("Backup manifest is missing or invalid.") from exc
    if manifest.get("schema") != 2 or not isinstance(manifest.get("files"), list):
        raise ConfigError("Backup manifest schema is unsupported.")
    return manifest, raw


def verify_backup(archive: Path) -> bool:
    archive = archive.resolve()
    checksum = archive.with_suffix(archive.suffix + ".sha256")
    external_manifest = archive.with_suffix(archive.suffix + ".manifest.json")
    if not archive.is_file() or not checksum.is_file() or not external_manifest.is_file():
        raise ConfigError("Archive, checksum, or external manifest is missing.")
    expected = checksum.read_text(encoding="ascii").split()[0]
    if not SHA256_RE.fullmatch(expected) or _sha256(archive) != expected:
        raise ConfigError("Backup checksum does not match.")
    with tarfile.open(archive, "r:gz") as bundle:
        manifest, raw_manifest = _manifest_from_archive(bundle)
        if json.loads(external_manifest.read_text(encoding="utf-8")) != manifest:
            raise ConfigError("External and embedded backup manifests do not match.")
        canonical = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        if hashlib.sha256(raw_manifest).digest() != hashlib.sha256(canonical).digest():
            raise ConfigError("Embedded backup manifest is not canonical.")
        expected_members = {"backup-manifest.json"}
        for item in manifest["files"]:
            if not SHA256_RE.fullmatch(str(item.get("sha256", ""))):
                raise ConfigError("Backup manifest contains an invalid file record.")
            name = f"{item['role']}/{item['path']}"
            path = Path(name)
            if path.is_absolute() or ".." in path.parts:
                raise ConfigError("Backup contains an unsafe path.")
            expected_members.add(name)
            try:
                member = bundle.getmember(name)
            except KeyError as exc:
                raise ConfigError(f"Backup is incomplete: {name}") from exc
            if member.islnk():
                raise ConfigError(f"Backup contains a hard-link member that the legacy restore cannot "
                                  f"reproduce faithfully: {name}")
            if not member.isfile() or member.issym():
                raise ConfigError(f"Backup contains an unsupported member: {name}")
            stream = bundle.extractfile(member)
            digest, size = hashlib.sha256(), 0
            for block in iter(lambda: stream.read(1024 * 1024), b"") if stream else ():
                digest.update(block)
                size += len(block)
            if digest.hexdigest() != item["sha256"] or size != item["size"]:
                raise ConfigError(f"Backup file verification failed: {name}")
        for member in bundle.getmembers():
            path = Path(member.name)
            if member.islnk():
                raise ConfigError(f"Backup contains a hard-link member that the legacy restore cannot "
                                  f"reproduce faithfully: {member.name}")
            if path.is_absolute() or ".." in path.parts or member.issym():
                raise ConfigError("Backup contains an unsafe member.")
            if member.isfile() and member.name not in expected_members:
                raise ConfigError(f"Backup contains an unmanifested file: {member.name}")
        recorded = archive_coverage(manifest)
    print(f"Backup verified: {archive.name} ({len(manifest['files'])} files)")
    if recorded["status"] == "recorded-complete":
        print("  coverage recorded complete at creation for mode " + recorded["mode"]
              + f" (coverage schema {recorded['schema']}; browser: {recorded['browser']})"
              + " (integrity checks do not re-establish coverage against a live deployment)")
        if recorded["browser"] == "not-recorded":
            print("  browser configuration coverage was NOT recorded (schema 1 predates the browser role); "
                  "do not assume this archive contains browser state")
    else:
        print("  coverage NOT recorded: this archive predates required-coverage enforcement; "
              "integrity is verified but completeness is not established")
    return True


def _require_special_bits(path: Path, recorded: int, apply_ownership: bool) -> None:
    """Fail closed if a recorded setuid/setgid/sticky bit is not present after ownership and mode were applied."""
    if not apply_ownership or not recorded & 0o7000:
        return
    actual = stat.S_IMODE(os.stat(path).st_mode)
    if (actual ^ recorded) & 0o7000:
        raise ConfigError("Restore could not preserve the recorded special permission bits "
                          f"(recorded {recorded & 0o7777:04o}, restored {actual:04o}) on a restored path.")


METADATA_NOT_RECORDED = ("acl", "xattr", "file-capabilities", "subdirectories-and-empty-directories",
                         "hard-link-identity", "atime-ctime", "special-files")


def _metadata_fidelity(manifest: dict[str, Any], destination: Path, apply_ownership: bool,
                       content_failures: list[str]) -> dict[str, Any]:
    """Report which metadata classes were verified for a legacy restore. Content (size/SHA-256) verification is
    kept separate: it never implies metadata fidelity, and classes the legacy format does not record stay
    ``not-recorded`` (never inferred). Dispositions: verified (re-read and compared, at least one item checked),
    mismatch, recorded-not-applied, not-recorded (nothing recorded to compare) and not-applicable (nothing to check)."""
    tally: dict[str, list[int]] = {}  # name -> [checked, mismatches]

    def check(name: str, ok: bool | None) -> None:
        counts = tally.setdefault(name, [0, 0])
        if ok is not None:
            counts[0] += 1
            counts[1] += not ok

    def compare(prefix: str, record: dict[str, Any], target: Path, *, mtime: bool) -> None:
        try:
            details = target.lstat()
        except OSError:
            check(prefix + "mode", False)
            check(prefix + "ownership", False if apply_ownership and record.get("uid") is not None else None)
            if mtime:
                check(prefix + "mtime", False)
            return
        check(prefix + "mode", stat.S_IMODE(details.st_mode) == int(record["mode"]))
        if mtime:
            check(prefix + "mtime", details.st_mtime_ns == int(record["mtime_ns"]))
        has_ids = record.get("uid") is not None and record.get("gid") is not None
        check(prefix + "ownership", ((details.st_uid, details.st_gid) == (int(record["uid"]), int(record["gid"]))
                                     if apply_ownership and has_ids else None))
        if has_ids:
            tally.setdefault("recorded-ids", [0, 0])[0] += 1

    for item in manifest["files"]:
        compare("file-", item, destination / item["role"] / item["path"], mtime=True)
    for role in manifest["roles"]:
        compare("role-root-", role, destination / role["role"], mtime=False)

    def entry(name: str, *, applied: bool = True, empty: str = "not-applicable") -> dict[str, Any]:
        checked, mismatches = tally.get(name, [0, 0])
        if not applied:
            disposition = "recorded-not-applied" if tally.get("recorded-ids", [0])[0] else "not-recorded"
        elif checked == 0:
            disposition = empty  # never `verified` when nothing was actually compared
        else:
            disposition = "mismatch" if mismatches else "verified"
        return {"disposition": disposition, "checked": checked, "mismatches": mismatches}

    ownership_empty = "not-recorded"  # ownership requested but the manifest recorded no uid/gid to compare
    classes = {"content": {"disposition": "mismatch" if content_failures else (
                               "verified" if manifest["files"] else "not-applicable"),
                           "checked": len(manifest["files"]), "mismatches": len(content_failures)},
               "file-mode": entry("file-mode"), "file-mtime": entry("file-mtime"),
               "file-ownership": entry("file-ownership", applied=apply_ownership, empty=ownership_empty),
               "role-root-directory-mode": entry("role-root-mode"),
               "role-root-directory-ownership": entry("role-root-ownership", applied=apply_ownership,
                                                      empty=ownership_empty),
               "role-root-directory-mtime": {"disposition": "recorded-not-applied", "checked": 0, "mismatches": 0}}
    classes.update({name: {"disposition": "not-recorded", "checked": 0, "mismatches": 0}
                    for name in METADATA_NOT_RECORDED})
    return {"schema": 1, "content_verified": not content_failures, "complete": False, "classes": classes,
            "statement": "Content (size and SHA-256) verification does not establish metadata fidelity. The legacy "
                         "archive does not record ACLs, extended attributes, file capabilities, empty or nested "
                         "directory metadata, hard-link identity or special files; those are NOT verified."}


def _restore(archive: Path, destination: Path, *, apply_ownership: bool = False) -> dict[str, Any]:
    if apply_ownership and (not hasattr(os, "geteuid") or os.geteuid() != 0):
        raise ConfigError("Applying recorded numeric ownership requires root on a POSIX rehearsal host.")
    destination.mkdir(parents=True, exist_ok=True)
    # Marker present = this destination holds a restore that has not been verified. It is removed only
    # after every file passed verification; a crash, Ctrl-C or failed check leaves it in place.
    marker = destination / RESTORE_INCOMPLETE_MARKER
    marker.write_text("restore in progress or failed verification; discard this destination\n", encoding="ascii")
    with tarfile.open(archive, "r:gz") as bundle:
        manifest, _ = _manifest_from_archive(bundle)
        for role in manifest["roles"]:
            role_path = destination / role["role"]
            role_path.mkdir(mode=int(role["mode"]), parents=True, exist_ok=True)
            # Ownership first: chown(2) clears setuid/setgid, so the recorded mode is applied afterwards.
            if apply_ownership and role.get("uid") is not None and role.get("gid") is not None:
                os.chown(role_path, int(role["uid"]), int(role["gid"]))
            os.chmod(role_path, int(role["mode"]))
            _require_special_bits(role_path, int(role["mode"]), apply_ownership)
        for item in manifest["files"]:
            target = destination / item["role"] / item["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            stream = bundle.extractfile(f"{item['role']}/{item['path']}")
            if stream is None:
                raise ConfigError("Backup file disappeared during restore.")
            with target.open("xb") as output:
                shutil.copyfileobj(stream, output)
            if apply_ownership and item.get("uid") is not None and item.get("gid") is not None:
                os.chown(target, int(item["uid"]), int(item["gid"]))
            os.chmod(target, int(item["mode"]))
            _require_special_bits(target, int(item["mode"]), apply_ownership)
            os.utime(target, ns=(int(item["mtime_ns"]), int(item["mtime_ns"])))
    failures = []
    for item in manifest["files"]:
        target = destination / item["role"] / item["path"]
        if not target.is_file() or target.stat().st_size != item["size"] or _sha256(target) != item["sha256"]:
            failures.append(f"{item['role']}/{item['path']}")
    if not failures:
        marker.unlink()
    return {"schema": 1, "generated_at": _utc(), "archive": archive.name,
            "archive_sha256": _sha256(archive), "destination": str(destination),
            "files_verified": len(manifest["files"]) - len(failures), "failures": failures,
            "result": "pass" if not failures else "fail",
            "ownership_applied": apply_ownership,
            "metadata_fidelity": _metadata_fidelity(manifest, destination, apply_ownership, failures),
            "backup_coverage": archive_coverage(manifest),
            "backup_source": {"platform_version": manifest.get("platform_version", UNKNOWN),
                              "source_commit": manifest.get("source_commit", UNKNOWN),
                              "identity": manifest.get("source_identity")},
            "restore_utility_version": resolve_source_identity(REPO_ROOT)["version"],
            "ownership_note": "Numeric ownership is recorded in the manifest; apply it only during operator-reviewed production restore."}


def _check_restore_isolation(archive: Path, destination: Path, production_env: dict[str, str] | None,
                             report_path: Path | None, *, execute: bool) -> dict[str, Any]:
    """Refuse a restore/rollback destination that overlaps production, the backup or the report path.

    Runs before anything is written, in dry run and execute. ``production_env`` is the production
    environment whose role paths must be protected; ``None`` means no declaration was supplied and
    isolation can never be reported as verified.
    """
    declaration = _rehearsal_production_paths(production_env) if production_env is not None else None
    state = isolation.declaration_state(declaration)
    if execute and production_env is not None and state != isolation.DECLARED:
        raise ConfigError("Refusing to restore: the supplied production environment declares no role paths, "
                          "so the destination cannot be checked against production.")
    try:
        isolation.refuse_symlink_components(Path(os.path.abspath(destination.expanduser())))
        exclusive = {"archive-directory": archive.resolve().parent}
        if report_path:
            exclusive["report"] = report_path.expanduser().resolve()
        overlap = isolation.compute_overlaps({"destination": destination.expanduser().resolve()},
                                             declaration, exclusive)
        isolation.require_no_overlap(overlap)
    except isolation.IsolationError as exc:
        raise ConfigError(f"Rehearsal isolation refused: {exc}") from exc
    return {"production_declaration": state, "overlap_checked": True,
            "production_paths_reused": overlap.production_paths_reused,
            "isolation_verified": False,  # restore alone never verifies the Compose model
            "operational_acceptance": "not-granted"}


def restore_rehearsal(archive: Path, destination: Path, *, execute: bool,
                      report_path: Path | None = None,
                      apply_ownership: bool = False,
                      production_env: dict[str, str] | None = None,
                      _isolation: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """Restore copied state into an empty isolated destination.

    ``production_env`` (the production environment) lets the destination be checked against the
    production role paths, the backup directory and the report path before any write. Without it
    the restore still runs for legacy callers but its report says the declaration is missing; the
    CLI refuses ``--execute`` without ``--production-env``.
    """
    verify_backup(archive)
    isolation_record = _isolation or _check_restore_isolation(
        archive, destination, production_env, report_path, execute=execute)
    destination = destination.expanduser().resolve()
    if destination.exists() and any(destination.iterdir()):
        if (destination / RESTORE_INCOMPLETE_MARKER).exists():
            raise ConfigError(f"Restore destination holds an interrupted or unverified restore "
                              f"({RESTORE_INCOMPLETE_MARKER} present). Do not reuse it: review, then "
                              "discard it by hand and restore into a new empty directory "
                              "(docs/interrupted-operations.md).")
        raise ConfigError("Restore destination must be empty.")
    print(f"Restore target: {destination}")
    if isolation_record["production_declaration"] != isolation.DECLARED:
        print("WARNING: no production-path declaration was supplied (--production-env); overlap with "
              "production cannot be checked and isolation is not verified.", file=sys.stderr)
    if not execute:
        print("Dry run only. Repeat with --execute to restore into this isolated destination.")
        return None
    report = _restore(archive.resolve(), destination, apply_ownership=apply_ownership)
    report["isolation"] = isolation_record
    if report_path:
        _write_json(report_path, report)
    if report["result"] != "pass":
        raise ConfigError("Restore verification failed.")
    print("Restore rehearsal completed and verified. This does not authorize a production cutover.")
    print("  verified: file content, and the recorded mode and mtime (metadata_fidelity in the report); "
          "ACLs, extended attributes, directory metadata and hard-link identity are NOT recorded or verified.")
    return report


def rollback_rehearsal(archive: Path, destination: Path, *, execute: bool,
                       report_path: Path | None = None,
                       apply_ownership: bool = False,
                       production_env: dict[str, str] | None = None) -> dict[str, Any] | None:
    verify_backup(archive)
    record = _check_restore_isolation(archive, destination, production_env, report_path, execute=execute)
    report = restore_rehearsal(archive, destination, execute=execute,
                               apply_ownership=apply_ownership, production_env=production_env,
                               _isolation=record)
    if report is None:
        return None
    report.update(kind="rollback-rehearsal", recovery_source="immutable-pre-migration-backup",
                  old_binary_database_rule="never-use-a-database-modified-by-a-newer-incompatible-version")
    if report_path:
        _write_json(report_path, report)
    print("Rollback state restored into an isolated target; application startup remains a separate gate.")
    return report


def _require_browser_recovery(archive: Path) -> None:
    """Refuse unless the archive recorded browser configuration as a required, covered dataset."""
    with tarfile.open(archive.resolve(), "r:gz") as bundle:
        manifest, _ = _manifest_from_archive(bundle)
    coverage = archive_coverage(manifest)
    if coverage["status"] != "recorded-complete" or coverage["browser"] != "required":
        raise ConfigError("Refusing browser recovery rehearsal: this archive did not record browser "
                          "configuration as a required covered dataset (browser coverage: "
                          f"{coverage.get('browser', coverage['status'])}).")


def _rehearsal_production_paths(values: dict[str, str]) -> dict[str, str]:
    """Production role paths declared by the supplied production environment (labels = variables)."""
    return {variable: values[variable] for variable in PATH_ROLES.values() if values.get(variable)}


def _replace_external_credentials(destination: Path, plan: Any) -> list[str]:
    """Overwrite restored external-network credentials inside the rehearsal root with synthetic values."""
    replaced: list[str] = []
    secrets_dir = destination / "foxden-secrets"
    for name in plan.external:
        target = secrets_dir / name
        if not target.is_symlink() and not target.exists():
            continue
        flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags)
        except OSError as exc:
            raise ConfigError(f"Cannot replace external credential {name} safely: refusing.") from exc
        with os.fdopen(fd, "wb") as handle:
            handle.write(isolation.synthetic_secret(name))
        replaced.append(name)
    return replaced


def prepare_rehearsal(archive: Path, destination: Path, values: dict[str, str], output_env: Path,
                      *, execute: bool, require_browser: bool = False,
                      project_name: str | None = None, operation_id: str | None = None,
                      report_path: Path | None = None) -> dict[str, Any] | None:
    """Restore copied state and write a deliberately non-production environment.

    ``values`` is the *production* environment. The rehearsal environment is built from an explicit
    allow-list (``rehearsal_isolation``), never by inheriting production values; external-network
    credentials are replaced by synthetic values; the project identity is unique per run.

    With ``require_browser`` the archive must have recorded browser configuration as required
    coverage (dry run included); the rehearsal then uses the restored, isolated copy of it.
    """
    verify_backup(archive)
    if not isinstance(require_browser, bool):
        raise ConfigError("The browser recovery requirement must be a boolean.")
    if require_browser:
        _require_browser_recovery(archive)
    requested_destination = Path(os.path.abspath(destination.expanduser()))
    destination = destination.expanduser().resolve()
    try:
        if project_name is None:
            project_name, operation_id = isolation.generate_project_name(operation_id)
        else:
            if operation_id is None:
                operation_id = isolation.generate_project_name()[1]
            isolation.validate_project_name(project_name, [values.get("COMPOSE_PROJECT_NAME", "")])
            isolation.generate_project_name(operation_id)  # validates the operation id format
        declaration = _rehearsal_production_paths(values)
        if declaration:
            # Everything that could be written is checked BEFORE the first write, in dry run too.
            isolation.refuse_symlink_components(requested_destination)
            isolation.require_no_overlap(isolation.compute_overlaps(
                {"destination": destination}, declaration,
                {"archive-directory": archive.resolve().parent,
                 "environment-output": output_env.expanduser().resolve(),
                 **({"report": report_path.expanduser().resolve()} if report_path else {})}))
    except isolation.IsolationError as exc:
        raise ConfigError(f"Rehearsal isolation refused: {exc}") from exc
    if destination.exists() and any(destination.iterdir()):
        raise ConfigError("Rehearsal destination must be empty.")
    if not execute:
        print(f"Dry run only. Rehearsal state would be restored under {destination} "
              f"as Compose project {project_name}.")
        if not declaration:
            print("WARNING: the production environment declares no role paths; isolation cannot be "
                  "verified and --execute will be refused.", file=sys.stderr)
        elif not values.get("FOXDEN_SECRETS_DIR") or not Path(values["FOXDEN_SECRETS_DIR"]).is_dir():
            print("WARNING: the production secrets directory (FOXDEN_SECRETS_DIR) is not declared or not "
                  "available; the credential leak check cannot run and --execute will be refused.", file=sys.stderr)
        return None
    if not declaration:
        raise ConfigError("Refusing to prepare a rehearsal: the production environment declares no role "
                          "paths, so isolation from production cannot be established.")
    production_secrets = values.get("FOXDEN_SECRETS_DIR")
    if not production_secrets or not Path(production_secrets).is_dir():
        # The credential leak check cannot run, and a check that did not run is never a pass.
        raise ConfigError("Refusing to prepare a rehearsal: the production secrets directory (FOXDEN_SECRETS_DIR) "
                          "is not declared or not available, so the production-credential leak check cannot run.")
    restore_report = _restore(archive.resolve(), destination)
    if restore_report["result"] != "pass":
        raise ConfigError("Rehearsal restore verification failed.")
    restored_roles = [role for role in PATH_ROLES if (destination / role).is_dir() and role not in LARGE_DATA_ROLES]
    try:
        plan_env = isolation.build_rehearsal_env(values, destination, project_name=project_name,
                                                 restored_roles=restored_roles)
    except isolation.IsolationError as exc:
        raise ConfigError(f"Rehearsal isolation refused: {exc}") from exc
    rehearsal = dict(plan_env.values)
    synthetic_media = destination / "synthetic-media"
    # Browser state: use the restored isolated copy when the archive carries it; otherwise a fresh
    # empty isolated directory. The production BROWSER_CONFIG_PATH is never inherited.
    browser_restored = (destination / BROWSER_ROLE).is_dir()
    browser_path = destination / (BROWSER_ROLE if browser_restored else "browser")
    for path in (destination / "runtime", browser_path, destination / "synthetic-torrents",
                 synthetic_media / "music", synthetic_media / "video"):
        path.mkdir(parents=True, exist_ok=True)
    rehearsal.update({
        "MUSIC_LIBRARY_PATH": str(synthetic_media / "music"),
        "MEDIA_LIBRARY_PATH": str(synthetic_media / "video"),
        "JELLYFIN_MEDIA_PATH": str(synthetic_media),
        "TORRENT_DATA_PATH": str(destination / "synthetic-torrents"),
        "BROWSER_CONFIG_PATH": str(browser_path),
    })
    role_paths = {variable: rehearsal[variable] for variable in plan_env.role_paths}
    env = dataclasses.replace(plan_env, values=dict(sorted(rehearsal.items())), role_paths=role_paths)
    secrets_dir = destination / "foxden-secrets"
    names = sorted(entry.name for entry in secrets_dir.iterdir()) if secrets_dir.is_dir() else []
    try:
        credentials = isolation.classify_credentials(names)
        # Replace external credentials FIRST so that even a refusal below never leaves a restored
        # production external credential in the preserved rehearsal root.
        replaced = _replace_external_credentials(destination, credentials)
        isolation.require_classified(credentials)
        isolation.require_no_leaked_credentials(production_secrets, destination)
        leak_check = "passed"
        exclusive = {"environment-output": output_env.expanduser().resolve()}
        if report_path:
            exclusive["report"] = report_path.expanduser().resolve()
        overlap = isolation.compute_overlaps(role_paths, declaration, exclusive)
        isolation.write_rehearsal_env(output_env.expanduser().resolve(), env, overlap, credentials)
        isolation.write_marker(destination, isolation.build_marker(
            project_name, operation_id, [str(destination)], _sha256(archive), _utc()))
    except isolation.IsolationError as exc:
        raise ConfigError(f"Rehearsal isolation refused (restored state preserved for inspection): {exc}") from exc
    evidence = isolation.build_evidence(env, overlap, credentials, None, operation_id=operation_id)
    report = {
        "schema": 1, "generated_at": _utc(), "result": "pass",
        "archive_sha256": _sha256(archive), "destination": str(destination),
        "environment_file": str(output_env), "compose_project": project_name,
        "operation_id": operation_id,
        "production_paths_reused": overlap.production_paths_reused, "network_ready": False,
        "browser_config": "restored-isolated" if browser_restored else "fresh-empty-isolated",
        "dropped_production_keys": list(env.dropped_keys),
        "external_credentials_replaced": replaced, "credential_leak_check": leak_check,
        "credential_classification": credentials.inventory(),
        "isolation_evidence": evidence,
        "blocking_placeholders": ["WIREGUARD_ADDRESSES", "WIREGUARD_PUBLIC_KEY", "WIREGUARD_ENDPOINT_IP"],
        "note": "Add only separately approved staging network credentials; never production VPN credentials in CI.",
    }
    print(f"Prepared isolated rehearsal state and private environment file at {output_env}.")
    return report


def load_evidence(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "schema" not in data:
        if set(data) - set(GATE_DEFINITIONS) or any(not isinstance(value, bool) for value in data.values()):
            raise ConfigError("Legacy evidence contains an unknown gate or non-boolean value.")
        return [{"test_name": key, "timestamp": _utc(), "environment": "legacy",
                 "source_version": "unknown", "source_commit": "unknown", "artifact_id": "legacy-boolean",
                 "result": "pass" if value else "fail", "checksums": {},
                 "operator_approval_required": True, "operator_approved": False,
                 "failure_details": None if value else "Legacy gate recorded false.", "critical": True}
                for key, value in data.items()]
    if not isinstance(data, dict) or data.get("schema") != 2 or not isinstance(data.get("records"), list):
        raise ConfigError("Evidence must use schema 2 with a records array.")
    required = {"test_name", "timestamp", "environment", "source_version", "source_commit", "artifact_id",
                "result", "checksums", "operator_approval_required", "operator_approved", "failure_details", "critical"}
    for record in data["records"]:
        if not isinstance(record, dict) or not required <= set(record):
            raise ConfigError("Every evidence record must contain the documented provenance fields.")
        if record["test_name"] not in GATE_DEFINITIONS or record["result"] not in {"pass", "fail", "pending"}:
            raise ConfigError("Evidence contains an unknown test or result.")
        if record["environment"] not in {"ci", "isolated-staging", "nas"}:
            raise ConfigError("Evidence environment must be ci, isolated-staging, or nas.")
        try:
            datetime.fromisoformat(str(record["timestamp"]).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ConfigError("Evidence timestamp must be ISO-8601.") from exc
        if not isinstance(record["checksums"], dict) or any(
                not SHA256_RE.fullmatch(str(value)) for value in record["checksums"].values()):
            raise ConfigError("Evidence checksums must be SHA-256 values.")
        if any(not isinstance(record[key], bool) for key in
               ("operator_approval_required", "operator_approved", "critical")):
            raise ConfigError("Evidence approval and critical fields must be booleans.")
    return data["records"]


def readiness(values: dict[str, str], mode: str, evidence: list[dict[str, Any]] | None = None,
              *, source_version: str | None = None, source_commit: str | None = None,
              require_exact_source: bool = False, source_root: Path = REPO_ROOT,
              with_browser: bool = False) -> dict[str, Any]:
    """Evaluate gates. CUTOVER_READY is possible only with a verified exact source binding.

    Without one (exported/packaged tree, ambiguous or dirty checkout, unknown identity) the report
    is ``grade: diagnostic`` and the decision is always BLOCKED. With one, evidence must carry the
    verified checkout's exact version and commit; an omitted --source-commit never relaxes that.
    """
    identity = resolve_source_identity(source_root, supplied_commit=source_commit,
                                       supplied_version=source_version, require_exact=require_exact_source)
    verified = bool(identity["commit_verified"])
    source_version = identity["version"] if verified else (source_version or identity["version"])
    if source_version == UNKNOWN:
        raise ConfigError("Source version is unknown; supply --source-version or run from a tree with a VERSION file.")
    source_commit = identity["commit"] if verified else source_commit
    checks: list[dict[str, Any]] = []
    declared_browser = with_browser is True
    try:
        if not isinstance(with_browser, bool):
            raise ConfigError("The browser declaration must be a boolean.")
        # The declaration reaches the deployment validator: the browser path must then be set, an
        # existing writable directory, and distinct from every other storage role.
        validate(mode, values, browser=with_browser)
        checks.append({"name": "configuration", "status": "pass"})
    except (ConfigError, OSError, ValueError, TypeError, RuntimeError, KeyError, AttributeError) as exc:
        checks.append({"name": "configuration", "status": "fail", "detail": str(exc)})
    path_report = inventory(values)
    # The optional browser dataset is only judged when the deployment declares it.
    missing = [str(item["role"]) for item in path_report["entries"] if not item["exists"]
               and (item["role"] != BROWSER_ROLE or declared_browser)]
    checks.append({"name": "configured-paths", "status": "pass" if not missing else "fail",
                   "detail": "all configured paths exist" if not missing else "missing: " + ", ".join(missing)})
    if with_browser is not False:
        # Declared browser state must be a recoverable dataset (backup rules), never merely present.
        try:
            _declared_roles(mode, False, with_browser)
            resolved, code = _check_required_root(values.get(PATH_ROLES[BROWSER_ROLE]))
            if resolved is not None and _browser_overlaps(values, mode, resolved):
                code = "overlapping-role"
            ok = code is None
            detail = ("browser-config (BROWSER_CONFIG_PATH) is a recoverable dataset" if ok
                      else f"browser-config (BROWSER_CONFIG_PATH): {code}. {_COVERAGE_HINTS[code]}")
        except ConfigError as exc:
            ok, detail = False, str(exc)
        checks.append({"name": "browser-recovery", "status": "pass" if ok else "fail", "detail": detail})
    records = evidence or []
    for key, (label, allowed_environments) in GATE_DEFINITIONS.items():
        candidates = [item for item in records if item["test_name"] == key]
        passing = [item for item in candidates if item["result"] == "pass"
                   and item["environment"] in allowed_environments
                   and item["source_version"] == source_version
                   and (item["source_commit"] == source_commit if verified
                        else (not source_commit or item["source_commit"] == source_commit))]
        if not candidates:
            status, detail = "missing", "No evidence record was supplied."
        elif not passing:
            status, detail = "fail", "No passing record matches the required environment and exact release source."
        else:
            newest = passing[-1]
            if newest["operator_approval_required"] and not newest["operator_approved"]:
                status, detail = "manual-approval-required", "Evidence passed but operator approval is absent."
            else:
                status, detail = "pass", f"artifact={newest['artifact_id']} environment={newest['environment']}"
        checks.append({"name": label, "evidence_key": key, "status": status, "detail": detail})
    checks.append({"name": "source-identity", "evidence_key": None,
                   "status": "pass" if verified else "fail",
                   "detail": ("verified clean Git checkout " + identity["commit"]) if verified else
                   "diagnostic only; source identity is not verified (" + ", ".join(identity["ambiguity"]) + ")"})
    ready = verified and all(item["status"] == "pass" for item in checks)
    return {"schema": 2, "generated_at": _utc(), "mode": mode, "source_version": source_version,
            "source_commit": source_commit, "grade": "acceptance" if verified else "diagnostic",
            "source_identity": {key: identity[key] for key in ("origin", "commit_verified", "ambiguity")}, "decision": "CUTOVER_READY" if ready else "BLOCKED",
            "ready_for_cutover": ready, "checks": checks, "inventory": path_report,
            "warning": "CI or fixture evidence alone never authorizes a production cutover."}


def human_readiness(report: dict[str, Any]) -> str:
    lines = [f"# Fox Den Media {report['source_version']} migration readiness", "",
             f"Decision: **{report['decision']}**", "", "| Gate | Status | Detail |", "|---|---|---|"]
    for item in report["checks"]:
        lines.append(f"| {item['name']} | {item['status']} | {item.get('detail', '')} |")
    return "\n".join(lines + ["", "> CI success alone does not grant production approval.", ""])


def hardware_inventory(device_root: Path = Path("/dev/dri"),
                       runner: Callable[..., Any] = subprocess.run) -> dict[str, Any]:
    devices = []
    if device_root.is_dir():
        for device in sorted(device_root.iterdir()):
            details = device.stat()
            devices.append({"path": str(device), "mode": stat.filemode(details.st_mode),
                            "uid": getattr(details, "st_uid", None), "gid": getattr(details, "st_gid", None),
                            "character_device": stat.S_ISCHR(details.st_mode)})
    probes: dict[str, Any] = {}
    for name, command in {"ffmpeg_hwaccels": ["ffmpeg", "-hide_banner", "-hwaccels"],
                          "vainfo": ["vainfo", "--display", "drm"]}.items():
        try:
            result = runner(command, capture_output=True, text=True, timeout=20, check=False)
            safe_lines = [line[:300] for line in (result.stdout + result.stderr).splitlines()
                          if any(word in line.lower() for word in ("vaapi", "qsv", "intel", "driver", "render"))]
            probes[name] = {"available": True, "exit_code": result.returncode, "summary": safe_lines[:50]}
        except (FileNotFoundError, subprocess.TimeoutExpired):
            probes[name] = {"available": False}
    return {"schema": 1, "generated_at": _utc(), "read_only": True, "device_root": str(device_root),
            "devices": devices, "probes": probes, "transcode_proven": False,
            "note": "Device discovery is not proof of hardware transcoding; run the isolated synthetic transcode gate."}


def main() -> int:
    parser = argparse.ArgumentParser(description="Fox Den Media migration rehearsal tooling")
    sub = parser.add_subparsers(dest="command", required=True)
    inv = sub.add_parser("inventory")
    inv.add_argument("--env", type=Path, required=True)
    inv.add_argument("--output", type=Path, required=True)
    host = sub.add_parser("host-inventory")
    host.add_argument("--env", type=Path, required=True)
    host.add_argument("--output", type=Path, required=True)
    host.add_argument("--expected-mode", choices=tuple(sorted(MODE_INVENTORY_ROLES)), required=True)
    host.add_argument("--with-browser", action="store_true",
                      help="the deployment also runs the optional browser Compose profile")
    host.add_argument("--allow-partial", action="store_true",
                      help="write an explicitly incomplete report instead of failing on missing storage roles")
    hardware = sub.add_parser("hardware-inventory")
    hardware.add_argument("--output", type=Path, required=True)
    qbit = sub.add_parser("qbit-discovery")
    qbit.add_argument("--config-root", type=Path, required=True,
                      help="copied qBittorrent appdata root; never point CI at live production state")
    qbit.add_argument("--output", type=Path, required=True)
    sqlite = sub.add_parser("sqlite-discovery")
    sqlite.add_argument("--state-root", type=Path, required=True,
                        help="copied Music or Jellyfin state root")
    sqlite.add_argument("--output", type=Path, required=True)
    ready = sub.add_parser("readiness")
    ready.add_argument("--env", type=Path, required=True)
    ready.add_argument("--mode", choices=("music", "media", "jellyfin", "full-external", "full-managed"), required=True)
    ready.add_argument("--output", type=Path, required=True)
    ready.add_argument("--human-output", type=Path)
    ready.add_argument("--evidence", type=Path)
    ready.add_argument("--source-version")
    ready.add_argument("--source-commit")
    ready.add_argument("--with-browser", action="store_true",
                       help="the deployment also runs the optional browser profile; its path must then exist")
    ready.add_argument("--require-exact-source", action="store_true",
                       help="acceptance-grade: require a clean Git checkout and match supplied identity to it")
    backup = sub.add_parser("backup")
    backup.add_argument("--env", type=Path, required=True)
    backup.add_argument("--destination", type=Path, required=True)
    backup.add_argument("--mode", choices=tuple(sorted(MODE_INVENTORY_ROLES)), required=True,
                        help="declared deployment mode; selects the required recovery datasets")
    backup.add_argument("--with-jellyfin", action="store_true",
                        help="the deployment also runs the optional Jellyfin profile")
    backup.add_argument("--with-browser", action="store_true",
                        help="the deployment also runs the optional browser Compose profile "
                             "(requires a Music mode); BROWSER_CONFIG_PATH becomes a required dataset")
    backup.add_argument("--source-commit")
    backup.add_argument("--require-exact-source", action="store_true",
                        help="acceptance-grade: require a clean Git checkout and reject unknown identity")
    backup.add_argument("--writers-stopped", action="store_true")
    backup.add_argument("--execute", action="store_true")
    verify = sub.add_parser("verify")
    verify.add_argument("archive", type=Path)
    prepare = sub.add_parser("prepare-rehearsal")
    prepare.add_argument("archive", type=Path)
    prepare.add_argument("--env", type=Path, required=True,
                         help="the PRODUCTION environment file: its role paths, project name and ports are what the "
                              "rehearsal must stay isolated from; values are never inherited")
    prepare.add_argument("--destination", type=Path, required=True)
    prepare.add_argument("--output-env", type=Path, required=True)
    prepare.add_argument("--report", type=Path)
    prepare.add_argument("--project-name", help="unique rehearsal Compose project name "
                                                "(foxden-rehearsal-<suffix>); generated when omitted")
    prepare.add_argument("--operation-id", help="lowercase hex operation id (8-64 characters); generated when omitted")
    prepare.add_argument("--require-browser", action="store_true",
                         help="refuse unless the archive recorded browser configuration as required coverage")
    prepare.add_argument("--execute", action="store_true")
    for name in ("restore-rehearsal", "rollback-rehearsal"):
        restore = sub.add_parser(name)
        restore.add_argument("archive", type=Path)
        restore.add_argument("--destination", type=Path, required=True)
        restore.add_argument("--report", type=Path)
        restore.add_argument("--production-env", type=Path,
                             help="the PRODUCTION environment file whose role paths the destination must not "
                                  "overlap; required with --execute (a dry run only warns)")
        restore.add_argument("--apply-ownership", action="store_true",
                             help="apply recorded numeric UID/GID; requires root and explicit review")
        restore.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "inventory":
            _write_json(args.output, inventory(load_env(args.env.resolve())))
        elif args.command == "host-inventory":
            values = load_env(args.env.resolve())
            report = inventory(values, _declared_roles(args.expected_mode, False, args.with_browser))
            if args.with_browser:
                add_browser_recoverability(report, values, args.expected_mode)
            report["docker"] = docker_inventory()
            _write_json(args.output, report, private=True)
            if not args.allow_partial:
                require_complete_inventory(report)
        elif args.command == "hardware-inventory":
            _write_json(args.output, hardware_inventory())
        elif args.command == "qbit-discovery":
            _write_json(args.output, discover_qbittorrent_state(args.config_root), private=True)
        elif args.command == "sqlite-discovery":
            _write_json(args.output, discover_sqlite_state(args.state_root), private=True)
        elif args.command == "readiness":
            report = readiness(load_env(args.env.resolve()), args.mode, load_evidence(args.evidence),
                               source_version=args.source_version, source_commit=args.source_commit,
                               require_exact_source=args.require_exact_source,
                               with_browser=args.with_browser)
            _write_json(args.output, report)
            if args.human_output:
                args.human_output.parent.mkdir(parents=True, exist_ok=True)
                args.human_output.write_text(human_readiness(report), encoding="utf-8")
        elif args.command == "backup":
            create_backup(load_env(args.env.resolve()), args.destination, mode=args.mode,
                          with_jellyfin=args.with_jellyfin, with_browser=args.with_browser,
                          execute=args.execute,
                          writers_stopped=args.writers_stopped, source_commit=args.source_commit,
                          require_exact_source=args.require_exact_source)
        elif args.command == "verify":
            verify_backup(args.archive)
        elif args.command == "prepare-rehearsal":
            report = prepare_rehearsal(args.archive, args.destination, load_env(args.env.resolve()),
                                       args.output_env, execute=args.execute,
                                       require_browser=args.require_browser,
                                       project_name=args.project_name, operation_id=args.operation_id,
                                       report_path=args.report)
            if report and args.report:
                _write_json(args.report, report)
        else:
            production_env = load_env(args.production_env.resolve()) if args.production_env else None
            if args.execute and production_env is None:
                raise ConfigError(f"Refusing {args.command} --execute without --production-env: the destination "
                                  "cannot be checked against production paths.")
            run = restore_rehearsal if args.command == "restore-rehearsal" else rollback_rehearsal
            run(args.archive, args.destination, execute=args.execute, report_path=args.report,
                apply_ownership=args.apply_ownership, production_env=production_env)
        return 0
    except (ConfigError, OSError, tarfile.TarError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Migration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
