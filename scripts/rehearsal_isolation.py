"""Reusable, fail-closed isolation checks for copied-state rehearsals (B-05, WP-B05-1).

Pure functions that decide, *before* anything is written, whether a rehearsal environment is
isolated from production. Nothing here touches Docker, a NAS, real credentials or the network.
Secrets are only ever handled by *name*; values are never logged, returned or stored (the one
exception, byte-identity checks, compares SHA-256 digests in memory and reports names only).

Design (see the B-04/B-05 architecture report):

* ``build_rehearsal_env`` builds the environment from an explicit allow-list. Unknown
  production keys are dropped (and listed by name), never inherited.
* ``compute_overlaps`` refuses equal/ancestor/descendant relations (symlinks resolved, case and
  Unicode-normalisation folded) between rehearsal paths and production or each other.
* ``classify_credentials`` sorts secret names into external (replaced by synthetic values or their
  consumer disabled), internal (retained, inventoried by name) and public; unknown fails closed.
* ``verify_compose_model`` checks the machine-resolved ``docker compose config --format json``
  model; the project name comes from the model, not from the environment file.
* ``teardown_plan`` only *plans* scoped teardown; it never deletes anything.

Stdlib only. Imported by the legacy rehearsal commands in a later work package.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import stat
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping, Sequence

SCHEMA = "foxden-rehearsal-isolation/1"
MARKER_SCHEMA = "foxden-rehearsal-marker/1"
MARKER_NAME = ".foxden-rehearsal"
PRODUCTION_PROJECT_NAME = "foxden-media"
PROJECT_NAME_RE = re.compile(r"^foxden-rehearsal-[a-z0-9][a-z0-9-]{3,40}$")
OPERATION_ID_RE = re.compile(r"^[a-f0-9]{8,64}$")
PLACEHOLDER_PREFIX = "CHANGE_ME_"
LOOPBACK_V4 = "127.0.0.1"

# Names mirror ``migration.PATH_ROLES`` (role -> environment variable); a test guards drift.
ROLE_VARIABLES: dict[str, str] = {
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
# Large shared data is never restored into a rehearsal; it always maps to synthetic directories.
LARGE_DATA_ROLES = frozenset({"music-library", "media-library", "torrent-data", "jellyfin-media"})
DEFAULT_PORTS = {"FOXDEN_PORT": 18080, "QBIT_WEB_PORT": 18081, "JELLYFIN_HOST_PORT": 18096}
DEFAULT_PRODUCTION_PORTS = frozenset({8080, 8081, 8096})

EXTERNAL, INTERNAL, PUBLIC = "external", "internal", "public"
# Credential classes by file name. Anything absent here is UNKNOWN and fails closed.
CREDENTIAL_CLASSES: dict[str, str] = {
    "wireguard-private-key": EXTERNAL,
    "oidc-client-secret": EXTERNAL,
    "portal-secret": INTERNAL,
    "portal-bootstrap": INTERNAL,
    "ingress-auth": INTERNAL,
    "identity-private.pem": INTERNAL,
    "music-csrf": INTERNAL,
    "jellyfin-api-key": INTERNAL,
    "media-app-token": INTERNAL,
    "qbit-password": INTERNAL,
    "identity-public.json": PUBLIC,
}
EXTERNAL_CONSUMERS: dict[str, tuple[str, ...]] = {
    "wireguard-private-key": ("gluetun", "qbittorrent"),
    "oidc-client-secret": ("portal",),
}

_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,300}$")
_NUM_RE = re.compile(r"^[0-9]{1,10}$")
_PASS_THROUGH: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...] = (
    (re.compile(r"^[A-Z][A-Z0-9]*_IMAGE$"), _IMAGE_RE),
    (re.compile(r"^(FOXDEN|MUSIC|MEDIA|QBIT|JELLYFIN)_(PUID|PGID)$"), _NUM_RE),
    (re.compile(r"^JELLYFIN_(VIDEO|RENDER)_GID$"), _NUM_RE),
    (re.compile(r"^TZ$"), re.compile(r"^[A-Za-z][A-Za-z0-9_+-]{0,31}(/[A-Za-z0-9_+-]{1,32}){0,2}$")),
    (re.compile(r"^LOG_LEVEL$"), re.compile(r"^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")),
    (re.compile(r"^[A-Z]+(_[A-Z]+)*_MEMORY_LIMIT$"), re.compile(r"^[0-9]+(\.[0-9]+)?[kKmMgG]?$")),
    (re.compile(r"^[A-Z]+(_[A-Z]+)*_CPUS$"), re.compile(r"^[0-9]+(\.[0-9]+)?$")),
)
_SAFE_NAMESPACE_MODES = frozenset({"none", "bridge", "private", "shareable", "default"})
_PATH_KEY_RE = re.compile(r"(_FILE|_PATH|_DIR|_DIRS|_SECRETFILE|_URL|_URI)$")


class IsolationError(Exception):
    """An isolation requirement is not met. Always means: stop, write nothing."""


# --------------------------------------------------------------------------- project identity

def generate_project_name(operation_id: str | None = None) -> tuple[str, str]:
    """Return ``(project_name, operation_id)``; a new random operation id unless supplied."""
    operation_id = operation_id or secrets.token_hex(4)
    if not OPERATION_ID_RE.fullmatch(operation_id):
        raise IsolationError("Operation id must be 8-64 lowercase hex characters.")
    return validate_project_name(f"foxden-rehearsal-{operation_id[:8]}"), operation_id


def _norm_name(value: str) -> str:
    return unicodedata.normalize("NFKC", value).strip().casefold()


def validate_project_name(name: str, production_names: Iterable[str] = ()) -> str:
    """Accept only ``foxden-rehearsal-<suffix>`` that is not (any form of) a production name."""
    if not isinstance(name, str) or not PROJECT_NAME_RE.fullmatch(name):
        raise IsolationError("Rehearsal project name must match foxden-rehearsal-<suffix> "
                             "(lowercase letters, digits, hyphens; 4-41 character suffix).")
    forbidden = {_norm_name(PRODUCTION_PROJECT_NAME)} | {_norm_name(n) for n in production_names if n}
    if _norm_name(name) in forbidden:
        raise IsolationError("Rehearsal project name equals a production project name.")
    return name


# --------------------------------------------------------------------------- path overlap

@dataclass(frozen=True)
class Overlap:
    first: str
    second: str
    relation: str  # equal | ancestor | descendant (first relative to second)

    def as_dict(self) -> dict[str, str]:
        return {"first": self.first, "second": self.second, "relation": self.relation}


MISSING, EMPTY, DECLARED = "missing", "empty", "declared"


def declaration_state(production: Mapping[str, Any] | None) -> str:
    """Interface contract for production-path declarations.

    ``missing`` (None / not supplied) and ``empty`` (supplied but declares nothing) both mean the
    caller has not told us what to protect; neither can establish verified isolation. Only a
    non-empty mapping is ``declared``. Anything that is not a mapping is refused.
    """
    if production is None:
        return MISSING
    if not isinstance(production, Mapping):
        raise IsolationError("Production declarations must be a mapping of label to path.")
    return DECLARED if production else EMPTY


@dataclass(frozen=True)
class OverlapResult:
    overlaps: tuple[Overlap, ...]
    production_paths_reused: bool
    subjects: frozenset[tuple[str, ...]] = frozenset()  # folded paths this result actually checked
    production_declaration: str = MISSING

    @property
    def production_input_supplied(self) -> bool:
        return self.production_declaration == DECLARED

    @property
    def ok(self) -> bool:
        """No overlap found. NOT a statement that isolation was verified; see production_input_supplied."""
        return not self.overlaps


def _fold_parts(path: str | os.PathLike[str]) -> tuple[str, ...]:
    if not isinstance(path, (str, os.PathLike)):
        raise IsolationError("Path values must be strings.")
    text = os.fspath(path)
    if not isinstance(text, str) or not text or "\x00" in text or not os.path.isabs(text):
        raise IsolationError("Paths used for isolation checks must be absolute and non-empty.")
    resolved = os.path.realpath(text)  # follows symlinks for existing components
    folded = unicodedata.normalize("NFC", resolved).casefold()
    return tuple(p for p in PurePosixPath(folded).parts if p != "/")


def _relation(a: tuple[str, ...], b: tuple[str, ...]) -> str | None:
    if a == b:
        return "equal"
    if len(a) < len(b) and b[:len(a)] == a:
        return "ancestor"
    if len(b) < len(a) and a[:len(b)] == b:
        return "descendant"
    return None


def _identity_forms(path: str | os.PathLike[str]) -> frozenset[tuple[int, int, tuple[str, ...]]]:
    """Kernel identity forms ``(st_dev, st_ino, suffix)`` of a path, one per existing ancestor-or-self.

    A bind mount (or any other alias) makes two different path strings reach the same directory
    inode, which ``realpath`` cannot see. Two paths are the same place when some existing component
    of each has the same ``(st_dev, st_ino)`` and the remaining suffixes are related. Components that
    do not exist yet are carried as the suffix. Anything that exists but cannot be identified
    (permission error, zero inode) is refused: unknown fails closed.
    """
    text = os.path.realpath(os.fspath(path))
    parts = tuple(p for p in PurePosixPath(text).parts if p != "/")
    forms: set[tuple[int, int, tuple[str, ...]]] = set()
    for cut in range(len(parts), -1, -1):
        probe = "/" + "/".join(parts[:cut])
        try:
            st = os.stat(probe)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise IsolationError("Cannot establish path identity; refusing (fail closed).") from exc
        if st.st_ino == 0:
            raise IsolationError("Filesystem reports no stable inode; path identity cannot be established.")
        suffix = tuple(unicodedata.normalize("NFC", p).casefold() for p in parts[cut:])
        forms.add((st.st_dev, st.st_ino, suffix))
    return frozenset(forms)


def _alias_relation(a: frozenset[tuple[int, int, tuple[str, ...]]],
                    b: frozenset[tuple[int, int, tuple[str, ...]]]) -> str | None:
    for dev_a, ino_a, suf_a in a:
        for dev_b, ino_b, suf_b in b:
            if (dev_a, ino_a) == (dev_b, ino_b):
                rel = _relation(suf_a, suf_b)
                if rel:
                    return rel
    return None


def compute_overlaps(rehearsal: Mapping[str, str | os.PathLike[str]],
                     production: Mapping[str, str | os.PathLike[str]] | None,
                     exclusive: Mapping[str, str | os.PathLike[str]] | None = None) -> OverlapResult:
    """Cross-check every rehearsal path against every production path.

    ``exclusive`` paths (restore root, rollback root, stack root, archive dir, report, env output)
    must additionally not overlap one another or any rehearsal path unless they are the *same
    label*. The filesystem root counts as an ancestor of everything and is therefore refused.
    """
    declaration = declaration_state(production)
    reh = {k: _fold_parts(v) for k, v in rehearsal.items()}
    prod = {k: _fold_parts(v) for k, v in (production or {}).items()}
    excl = {k: _fold_parts(v) for k, v in (exclusive or {}).items()}
    found: list[Overlap] = []
    reused = False
    ident = {("r", k): _identity_forms(v) for k, v in rehearsal.items()}
    ident.update({("p", k): _identity_forms(v) for k, v in (production or {}).items()})
    ident.update({("x", k): _identity_forms(v) for k, v in (exclusive or {}).items()})
    for name, parts in reh.items():
        for pname, pparts in prod.items():
            rel = _relation(parts, pparts)
            if rel:
                found.append(Overlap(f"rehearsal:{name}", f"production:{pname}", rel))
                reused = True
        if not parts:
            found.append(Overlap(f"rehearsal:{name}", "filesystem-root", "equal"))
    for name, parts in excl.items():
        for pname, pparts in prod.items():
            rel = _relation(parts, pparts)
            if rel:
                found.append(Overlap(f"path:{name}", f"production:{pname}", rel))
                reused = True
    labels = list(excl)
    for i, first in enumerate(labels):
        for second in labels[i + 1:]:
            rel = _relation(excl[first], excl[second])
            if rel:
                found.append(Overlap(f"path:{first}", f"path:{second}", rel))
    for name, parts in excl.items():
        for rname, rparts in reh.items():
            rel = _relation(parts, rparts)
            # An exclusive path may live *inside* the rehearsal root (e.g. the env file), but not
            # equal a rehearsal role path or contain one.
            if rel in {"equal", "ancestor"}:
                found.append(Overlap(f"path:{name}", f"rehearsal:{rname}", rel))
    # Alias pass (bind mounts and other same-inode aliases invisible to realpath). Only pairs the
    # path pass did not already flag, with the same pairing rules as above.
    seen = {(o.first, o.second) for o in found}

    def alias(kind_a: str, na: str, kind_b: str, nb: str, label_a: str, label_b: str, allowed: set[str]) -> bool:
        if (label_a, label_b) in seen or (label_b, label_a) in seen:
            return False
        rel = _alias_relation(ident[(kind_a, na)], ident[(kind_b, nb)])
        if rel and rel in allowed:
            found.append(Overlap(label_a, label_b, rel))
            seen.add((label_a, label_b))
            return True
        return False

    both = {"equal", "ancestor", "descendant"}
    for name in reh:
        for pname in prod:
            reused |= alias("r", name, "p", pname, f"rehearsal:{name}", f"production:{pname}", both)
    for name in excl:
        for pname in prod:
            reused |= alias("x", name, "p", pname, f"path:{name}", f"production:{pname}", both)
    for i, first in enumerate(labels):
        for second in labels[i + 1:]:
            alias("x", first, "x", second, f"path:{first}", f"path:{second}", both)
    for name in excl:
        for rname in reh:
            alias("x", name, "r", rname, f"path:{name}", f"rehearsal:{rname}", {"equal", "ancestor"})
    return OverlapResult(tuple(found), reused, frozenset(reh.values()) | frozenset(excl.values()), declaration)


def require_no_overlap(result: OverlapResult) -> None:
    if result.overlaps:
        raise IsolationError("Path overlap refused: " + "; ".join(
            f"{o.first} is {o.relation} of {o.second}" for o in result.overlaps))


def refuse_symlink_components(path: str | os.PathLike[str]) -> None:
    """Refuse a destination that is, or is reached through, a symlink."""
    current = Path(os.path.abspath(os.fspath(path)))
    for candidate in (current, *current.parents):
        try:
            if candidate.is_symlink():
                raise IsolationError(f"Path component is a symbolic link: {candidate.name or '/'}")
        except OSError as exc:  # pragma: no cover - defensive
            raise IsolationError("Cannot inspect path components.") from exc


# --------------------------------------------------------------------------- environment

@dataclass(frozen=True)
class RehearsalEnv:
    values: dict[str, str]
    project_name: str
    passed_through: tuple[str, ...]
    dropped_keys: tuple[str, ...]          # names only
    rejected_values: tuple[str, ...]       # allow-listed names whose value failed validation
    ports: dict[str, int]
    role_paths: dict[str, str]
    production_env_supplied: bool


def production_ports(production_env: Mapping[str, str] | None) -> frozenset[int]:
    ports = set(DEFAULT_PRODUCTION_PORTS)
    for key, value in (production_env or {}).items():
        if key.endswith("_PORT") and isinstance(value, str) and value.strip().isdigit():
            ports.add(int(value.strip()))
    return frozenset(ports)


def plan_ports(production_env: Mapping[str, str] | None,
               requested: Mapping[str, int] | None = None) -> dict[str, int]:
    ports = dict(DEFAULT_PORTS)
    ports.update(requested or {})
    unknown = set(ports) - set(DEFAULT_PORTS)
    if unknown:
        raise IsolationError("Unknown rehearsal port name: " + ", ".join(sorted(unknown)))
    forbidden = production_ports(production_env)
    for name, port in ports.items():
        if not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port <= 65535:
            raise IsolationError(f"{name} must be an unprivileged TCP port.")
        if port in forbidden:
            raise IsolationError(f"{name} collides with a production port.")
    if len(set(ports.values())) != len(ports):
        raise IsolationError("Rehearsal ports must be distinct from each other.")
    return ports


def build_rehearsal_env(production_env: Mapping[str, str] | None, destination: str | os.PathLike[str],
                        *, project_name: str, restored_roles: Iterable[str] = (),
                        requested_ports: Mapping[str, int] | None = None) -> RehearsalEnv:
    """Build the rehearsal environment from an explicit allow-list (never from production values).

    Path-valued, URL-valued and ``*_FILE`` keys are never passed through. Roles not restored from
    the archive map to a fresh directory under ``destination``; production paths are never kept.
    """
    dest = Path(os.fspath(destination))
    if not dest.is_absolute() or any(ch in str(dest) for ch in "$`\n\r\x00"):
        raise IsolationError("Rehearsal destination must be absolute and free of '$', backtick and control characters.")
    prod = dict(production_env or {})
    validate_project_name(project_name, [prod.get("COMPOSE_PROJECT_NAME", "")])
    ports = plan_ports(prod, requested_ports)
    restored = set(restored_roles)
    unknown_roles = restored - set(ROLE_VARIABLES)
    if unknown_roles:
        raise IsolationError("Unknown restored role(s): " + ", ".join(sorted(unknown_roles)))

    values: dict[str, str] = {}
    passed: list[str] = []
    rejected: list[str] = []
    for key in sorted(prod):
        if _PATH_KEY_RE.search(key) or key in ROLE_VARIABLES.values():
            continue
        for name_re, value_re in _PASS_THROUGH:
            if name_re.fullmatch(key):
                value = prod[key]
                if isinstance(value, str) and value_re.fullmatch(value) and not value.startswith(PLACEHOLDER_PREFIX):
                    values[key] = value
                    passed.append(key)
                else:
                    rejected.append(key)
                break

    role_paths: dict[str, str] = {}
    for role, variable in ROLE_VARIABLES.items():
        if role in LARGE_DATA_ROLES:
            target = dest / "synthetic" / role
        elif role in restored:
            target = dest / role
        else:
            target = dest / "fresh" / role
        role_paths[variable] = str(target)
    values.update(role_paths)
    portal, qbit, jelly = ports["FOXDEN_PORT"], ports["QBIT_WEB_PORT"], ports["JELLYFIN_HOST_PORT"]
    values.update({
        "COMPOSE_PROJECT_NAME": project_name, "FOXDEN_REHEARSAL": "true",
        "FOXDEN_BIND_IP": LOOPBACK_V4, "QBIT_BIND_IP": LOOPBACK_V4,
        "FOXDEN_PORT": str(portal), "QBIT_WEB_PORT": str(qbit),
        "FOXDEN_PUBLIC_ORIGIN": f"http://127.0.0.1:{portal}",
        "FOXDEN_RUNTIME_DIR": str(dest / "runtime"),
        "PORTAL_AUTH_MODE": "local", "PORTAL_COOKIE_SECURE": "false",
        "PORTAL_OIDC_ISSUER": "", "PORTAL_OIDC_CLIENT_ID": "",
        "QBIT_URL": "http://127.0.0.1:1",
        "JELLYFIN_PUBLIC_URL": f"http://127.0.0.1:{jelly}",
        "JELLYFIN_INTERNAL_URL": "http://jellyfin:8096",
        "WIREGUARD_ADDRESSES": PLACEHOLDER_PREFIX + "REHEARSAL_WIREGUARD_ADDRESSES",
        "WIREGUARD_PUBLIC_KEY": PLACEHOLDER_PREFIX + "REHEARSAL_WIREGUARD_PUBLIC_KEY",
        "WIREGUARD_ENDPOINT_IP": PLACEHOLDER_PREFIX + "REHEARSAL_WIREGUARD_ENDPOINT",
    })
    # Every production key not explicitly passed through is dropped, even when a forced value
    # of the same name replaces it; only names are recorded.
    dropped = sorted(k for k in prod if k not in passed)
    return RehearsalEnv(values=dict(sorted(values.items())), project_name=project_name,
                        passed_through=tuple(passed), dropped_keys=tuple(dropped),
                        rejected_values=tuple(rejected), ports=ports, role_paths=role_paths,
                        production_env_supplied=production_env is not None)


# --------------------------------------------------------------------------- credentials

@dataclass(frozen=True)
class CredentialPlan:
    """Secret classification by NAME only."""
    external: tuple[str, ...]
    internal: tuple[str, ...]
    public: tuple[str, ...]
    unknown: tuple[str, ...]
    external_action: str  # replace-synthetic | disable-consumers

    @property
    def ok(self) -> bool:
        return not self.unknown

    def inventory(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for name in self.external:
            action = ("replace-with-synthetic-unusable-value" if self.external_action == "replace-synthetic"
                      else "disable-consumers")
            rows.append({"name": name, "class": EXTERNAL, "action": action,
                         "consumers": list(EXTERNAL_CONSUMERS.get(name, ()))})
        rows += [{"name": n, "class": INTERNAL, "action": "retain-copied-state-isolated-environment-only"}
                 for n in self.internal]
        rows += [{"name": n, "class": PUBLIC, "action": "retain"} for n in self.public]
        rows += [{"name": n, "class": "unknown", "action": "refuse"} for n in self.unknown]
        return rows


def classify_credentials(names: Iterable[str], *, external_action: str = "replace-synthetic") -> CredentialPlan:
    if external_action not in {"replace-synthetic", "disable-consumers"}:
        raise IsolationError("external_action must be replace-synthetic or disable-consumers.")
    buckets: dict[str, list[str]] = {EXTERNAL: [], INTERNAL: [], PUBLIC: [], "unknown": []}
    for name in sorted(set(names)):
        buckets[CREDENTIAL_CLASSES.get(name, "unknown")].append(name)
    return CredentialPlan(tuple(buckets[EXTERNAL]), tuple(buckets[INTERNAL]), tuple(buckets[PUBLIC]),
                          tuple(buckets["unknown"]), external_action)


def require_classified(plan: CredentialPlan) -> None:
    if plan.unknown:
        raise IsolationError("Unclassified credential name(s) refused: " + ", ".join(plan.unknown))


def synthetic_secret(name: str) -> bytes:
    """A clearly synthetic, unusable replacement for an external credential."""
    if CREDENTIAL_CLASSES.get(name) != EXTERNAL:
        raise IsolationError("Synthetic replacements exist only for external credentials.")
    return f"REHEARSAL-SYNTHETIC-UNUSABLE-{name}\n".encode("ascii")


_MAX_SCAN_BYTES = 1 << 20


def _read_small(path: Path) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_SCAN_BYTES:
            return None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(_MAX_SCAN_BYTES + 1)
    finally:
        os.close(fd)


_MIN_SECRET_BYTES = 8


def find_leaked_credentials(production_secrets_dir: str | os.PathLike[str],
                            rehearsal_root: str | os.PathLike[str],
                            names: Iterable[str] | None = None) -> list[str]:
    """Names of external production credentials found in any file under the rehearsal root.

    BEST EFFORT detective control: it flags a file that equals the credential, differs only by
    surrounding whitespace, or contains the whitespace-stripped credential verbatim (files up to
    1 MiB). Encoded or split copies are NOT detected; the primary control is structural (external
    credentials are never copied). Symlinks are not followed. Reports names only.
    """
    wanted = [n for n in (names if names is not None else EXTERNAL_CONSUMERS) if CREDENTIAL_CLASSES.get(n) == EXTERNAL]
    needles: dict[str, bytes] = {}
    for name in wanted:
        data = _read_small(Path(production_secrets_dir) / name)
        if data is not None and len(data.strip()) >= _MIN_SECRET_BYTES:
            needles[name] = data.strip()
    leaked: set[str] = set()
    if not needles:
        return []
    for current, dirs, files in os.walk(rehearsal_root, followlinks=False):
        dirs[:] = [d for d in dirs if not (Path(current) / d).is_symlink()]
        for filename in files:
            data = _read_small(Path(current) / filename)
            if data is None:
                continue
            for name, needle in needles.items():
                if needle in data:
                    leaked.add(name)
    return sorted(leaked)


def require_no_leaked_credentials(production_secrets_dir: str | os.PathLike[str],
                                  rehearsal_root: str | os.PathLike[str]) -> None:
    leaked = find_leaked_credentials(production_secrets_dir, rehearsal_root)
    if leaked:
        raise IsolationError("Production external credential(s) present under the rehearsal root: "
                             + ", ".join(leaked))


# --------------------------------------------------------------------------- atomic env output

def write_rehearsal_env(path: str | os.PathLike[str], env: RehearsalEnv, overlap: OverlapResult,
                        credentials: CredentialPlan) -> None:
    """Write the env file atomically, mode 0600, only when every prior check passed."""
    require_no_overlap(overlap)
    require_classified(credentials)
    target = Path(os.fspath(path))
    if not target.is_absolute() or target.is_symlink() or target.exists():
        raise IsolationError("Environment output must be a new absolute path that is not a symlink.")
    if not overlap.production_input_supplied:
        raise IsolationError("Overlap result was computed without production paths.")
    unchecked = [p for p in (*env.role_paths.values(), str(target)) if _fold_parts(p) not in overlap.subjects]
    if unchecked:
        raise IsolationError("Overlap result does not cover the environment's paths and output file.")
    for key, value in env.values.items():
        if any(ch in value for ch in "$`\n\r\x00"):
            raise IsolationError(f"Value for {key} contains characters unsafe for Compose interpolation.")
    target.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join(f"{k}={json.dumps(v)}" for k, v in sorted(env.values.items())) + "\n"
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
    old_umask = os.umask(0o177)
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    finally:
        os.umask(old_umask)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise


# --------------------------------------------------------------------------- compose model

@dataclass(frozen=True)
class Violation:
    code: str
    service: str
    detail: str

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "service": self.service, "detail": self.detail}


@dataclass
class ModelReport:
    violations: list[Violation] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """No violations found. Use ``verified`` to decide whether isolation evidence is complete."""
        return not self.violations

    @property
    def declaration(self) -> str:
        return self.summary.get("production_declaration", MISSING)

    @property
    def verified(self) -> bool:
        return self.ok and self.declaration == DECLARED

    @property
    def exit_status(self) -> int:
        """0 verified, 1 violations found, 3 no violations but required evidence incomplete."""
        return 1 if not self.ok else (0 if self.verified else 3)

    def diagnostics(self) -> list[dict[str, str]]:
        if self.declaration == DECLARED:
            return []
        return [{"code": f"production-declaration-{self.declaration}",
                 "detail": "Production path declarations are required to verify isolation; "
                           "supply a non-empty 'paths' mapping via --production-json."}]

    def as_dict(self) -> dict[str, Any]:
        result = "fail" if not self.ok else ("pass" if self.verified else "incomplete")
        return {"schema": SCHEMA, "result": result, "exit_status": self.exit_status,
                "production_declaration": self.declaration,
                "production_input_supplied": self.declaration == DECLARED,
                "diagnostics": self.diagnostics(),
                "violations": [v.as_dict() for v in self.violations], "summary": self.summary}


def _is_loopback(host_ip: Any) -> bool:
    if not isinstance(host_ip, str) or not host_ip:
        return False  # unset means all interfaces
    try:
        return ipaddress.ip_address(host_ip).is_loopback
    except ValueError:
        return False


def _port_entries(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in raw or []:
        if isinstance(item, dict):
            out.append({"host_ip": item.get("host_ip", ""), "published": item.get("published"),
                        "target": item.get("target")})
        elif isinstance(item, (str, int)):
            parts = str(item).split("/")[0].split(":")
            if len(parts) == 1:
                out.append({"host_ip": "", "published": None, "target": parts[0]})
            elif len(parts) == 2:
                out.append({"host_ip": "", "published": parts[0], "target": parts[1]})
            else:
                out.append({"host_ip": ":".join(parts[:-2]).strip("[]"), "published": parts[-2], "target": parts[-1]})
    return out


def _volume_entries(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in raw or []:
        if isinstance(item, dict):
            out.append({"type": item.get("type"), "source": item.get("source"), "target": item.get("target")})
        elif isinstance(item, str):
            parts = item.split(":")
            source = parts[0] if len(parts) > 1 else None
            kind = "bind" if source and (source.startswith(("/", ".", "~"))) else "volume"
            out.append({"type": kind if source else "volume", "source": source, "target": parts[1] if len(parts) > 1 else parts[0]})
    return out


def verify_compose_model(model: Mapping[str, Any], *, expected_project: str,
                         rehearsal_root: str | os.PathLike[str],
                         production_paths: Mapping[str, str | os.PathLike[str]] | None = None,
                         production_port_set: Iterable[int] = DEFAULT_PRODUCTION_PORTS,
                         production_project_names: Iterable[str] = (),
                         allowed_cap_add: Iterable[str] = ("NET_ADMIN",),
                         allowed_devices: Iterable[str] = ("/dev/net/tun",),
                         approved_wireguard: Mapping[str, str] | None = None) -> ModelReport:
    """Verify a ``docker compose config --format json`` model. Never raises for model content."""
    report = ModelReport()
    add = lambda code, service, detail: report.violations.append(Violation(code, service, detail))  # noqa: E731
    try:
        validate_project_name(expected_project, production_project_names)
    except IsolationError as exc:
        add("expected-name-invalid", "-", str(exc))
    root_parts = _fold_parts(rehearsal_root)
    if not root_parts:
        raise IsolationError("Rehearsal root must not be the filesystem root.")
    declaration = declaration_state(production_paths)
    prod_parts = {k: _fold_parts(v) for k, v in (production_paths or {}).items()}
    prod_ports = {int(p) for p in production_port_set}
    prod_names = {_norm_name(n) for n in production_project_names if n} | {PRODUCTION_PROJECT_NAME}

    name = model.get("name")
    if not isinstance(name, str) or not name:
        add("project-name-missing", "-", "Resolved model has no project name.")
    else:
        if name != expected_project:
            add("project-name-mismatch", "-", f"Resolved name {name!r} != expected {expected_project!r}.")
        if _norm_name(name) in prod_names:
            add("project-name-production", "-", "Resolved project name equals a production name.")

    def under_root(source: str) -> bool:
        try:
            parts = _fold_parts(source)
        except IsolationError:
            return False
        return parts[:len(root_parts)] == root_parts and len(parts) >= len(root_parts)

    def check_source(service: str, source: Any, what: str) -> None:
        if not isinstance(source, str) or not source:
            add("source-unresolved", service, f"{what} has no resolved host source.")
            return
        if source.rstrip("/") in {"/var/run/docker.sock", "/run/docker.sock"} or source.endswith("docker.sock"):
            add("docker-socket", service, f"{what} exposes the container runtime socket.")
            return
        if not os.path.isabs(source):
            add("source-relative", service, f"{what} source is not absolute.")
            return
        if not under_root(source):
            add("source-outside-rehearsal-root", service, f"{what} source is outside the rehearsal root.")
        sp = _fold_parts(source)
        for pname, pp in prod_parts.items():
            if _relation(sp, pp):
                add("source-overlaps-production", service, f"{what} source overlaps production path {pname}.")

    services = model.get("services")
    if not isinstance(services, Mapping) or not services:
        add("services-missing", "-", "Resolved model has no services.")
        services = {}
    summary_services: dict[str, Any] = {}
    allowed_caps = {c.upper() for c in allowed_cap_add}
    allowed_devs = set(allowed_devices)
    for sname, svc in sorted(services.items()):
        if not isinstance(svc, Mapping):
            add("service-malformed", sname, "Service definition is not an object.")
            continue
        for key in ("network_mode", "pid", "ipc", "uts", "userns_mode", "cgroup"):
            value = svc.get(key)
            if value in (None, "") or value in _SAFE_NAMESPACE_MODES:
                continue
            if isinstance(value, str) and value.startswith("service:") and value[8:] in services and value[8:] != sname:
                continue
            code = "network-mode-host" if key == "network_mode" and value == "host" else (
                f"{key}-host" if value == "host" else f"{key}-foreign-namespace")
            add(code, sname, f"{key} {value!r} is not allowed (only same-model service: references).")
        if svc.get("volumes_from"):
            add("volumes-from", sname, "volumes_from is forbidden.")
        for opt in svc.get("security_opt") or []:
            if "unconfined" in str(opt).lower():
                add("security-opt-unconfined", sname, "Unconfined security profiles are forbidden.")
        if svc.get("privileged") in (True, "true"):
            add("privileged", sname, "Privileged containers are forbidden.")
        extra = {str(c).upper().removeprefix("CAP_") for c in svc.get("cap_add") or []} - {c.removeprefix("CAP_") for c in allowed_caps}
        if extra:
            add("cap-add", sname, "Unapproved capabilities: " + ", ".join(sorted(extra)))
        if svc.get("container_name"):
            add("fixed-container-name", sname, "Fixed container_name can collide with production.")
        for dev in svc.get("devices") or []:
            src = dev.get("source") if isinstance(dev, Mapping) else str(dev).split(":")[0]
            if src not in allowed_devs:
                add("device", sname, f"Device {src} is not allow-listed.")
        ports = _port_entries(svc.get("ports"))
        for port in ports:
            if not _is_loopback(port["host_ip"]):
                add("non-loopback-port", sname, f"Published port {port['published']} is not bound to loopback.")
            try:
                published = int(port["published"]) if port["published"] not in (None, "") else None
            except (TypeError, ValueError):
                published = None
            if published is None:
                add("port-unpinned", sname, "Published host port is not fixed.")
            elif published in prod_ports:
                add("port-production", sname, f"Host port {published} is a production port.")
        mounts = _volume_entries(svc.get("volumes"))
        for mount in mounts:
            if mount["type"] == "bind":
                check_source(sname, mount["source"], "bind mount")
            elif mount["type"] == "volume":
                if mount["source"] and mount["source"] not in (model.get("volumes") or {}):
                    add("volume-undefined", sname, "Named volume mount is not defined in the model.")
            elif mount["type"] not in ("tmpfs",):
                add("mount-type", sname, f"Mount type {mount['type']!r} is not allowed.")
        for secret in svc.get("secrets") or []:
            sname_ref = secret.get("source") if isinstance(secret, Mapping) else secret
            if sname_ref not in (model.get("secrets") or {}):
                add("secret-undefined", sname, "Service references an undefined secret.")
        env = svc.get("environment")
        if env is not None and not isinstance(env, Mapping):
            add("environment-not-mapping", sname, "Environment must be a mapping in the resolved model.")
            env = {}
        env = env or {}
        if isinstance(env, Mapping):
            for key, value in env.items():
                if key.startswith("WIREGUARD_") and key != "WIREGUARD_PRIVATE_KEY_SECRETFILE" and key != "WIREGUARD_ENDPOINT_PORT" \
                        and key != "WIREGUARD_ALLOWED_IPS" and value not in (None, ""):
                    approved = (approved_wireguard or {}).get(key)
                    if not (str(value).startswith(PLACEHOLDER_PREFIX) or (approved is not None and value == approved)):
                        add("wireguard-not-placeholder", sname, f"{key} is neither a placeholder nor an approved staging value.")
        summary_services[sname] = {
            "image": svc.get("image"),
            "ports": [{"host_ip": p["host_ip"], "published": p["published"], "target": p["target"]} for p in ports],
            "bind_sources": sorted(_rel(m["source"], rehearsal_root) for m in mounts if m["type"] == "bind" and isinstance(m["source"], str)),
        }

    for kind in ("networks", "volumes"):
        for key, definition in sorted((model.get(kind) or {}).items()):
            if not isinstance(definition, Mapping):
                continue
            if definition.get("external"):
                add(f"external-{kind[:-1]}", "-", f"{kind[:-1].capitalize()} {key} is external.")
                continue
            if kind == "volumes":
                opts = definition.get("driver_opts") or {}
                if definition.get("driver") not in (None, "", "local"):
                    add("volume-driver", "-", f"Volume {key} uses a non-local driver.")
                if opts:
                    device = opts.get("device") if isinstance(opts, Mapping) else None
                    if isinstance(device, str) and device:
                        check_source("-", device, f"volume {key} device")
                    else:
                        add("volume-driver-opts", "-", f"Volume {key} has driver options without a checkable device.")
            resolved = definition.get("name")
            if isinstance(resolved, str) and name and not resolved.startswith(f"{expected_project}_"):
                add(f"unprefixed-{kind[:-1]}", "-", f"{kind[:-1].capitalize()} {key} is not prefixed by the project name.")
    for key, definition in sorted((model.get("secrets") or {}).items()):
        if isinstance(definition, Mapping):
            if definition.get("external"):
                add("external-secret", "-", f"Secret {key} is external.")
            elif definition.get("file"):
                check_source("-", definition["file"], f"secret {key}")
    report.summary = {"project": name, "production_declaration": declaration, "services": summary_services,
                      "networks": sorted((model.get("networks") or {}).keys()),
                      "volumes": sorted((model.get("volumes") or {}).keys())}
    return report


def _rel(source: str, root: str | os.PathLike[str]) -> str:
    try:
        return os.path.relpath(source, root) if _fold_parts(source)[:len(_fold_parts(root))] == _fold_parts(root) else "<outside-rehearsal-root>"
    except IsolationError:
        return "<invalid>"


# --------------------------------------------------------------------------- marker & teardown

def build_marker(project_name: str, operation_id: str, roots: Sequence[str], archive_sha256: str,
                 created_at: str) -> dict[str, Any]:
    validate_project_name(project_name)
    if not OPERATION_ID_RE.fullmatch(operation_id):
        raise IsolationError("Invalid operation id.")
    if not re.fullmatch(r"[0-9a-f]{64}", archive_sha256):
        raise IsolationError("archive_sha256 must be a SHA-256 hex digest.")
    return {"schema": MARKER_SCHEMA, "project": project_name, "operation_id": operation_id,
            "roots": sorted(str(r) for r in roots), "archive_sha256": archive_sha256, "created_at": created_at}


def write_marker(root: str | os.PathLike[str], marker: Mapping[str, Any]) -> Path:
    path = Path(os.fspath(root)) / MARKER_NAME
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(dict(marker), handle, sort_keys=True)
        handle.write("\n")
    return path


def read_marker(root: str | os.PathLike[str]) -> dict[str, Any]:
    path = Path(os.fspath(root)) / MARKER_NAME
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise IsolationError("Rehearsal marker is missing or unreadable.") from exc
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise IsolationError("Rehearsal marker is not a small regular file.")
        try:
            data = json.loads(handle.read().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IsolationError("Rehearsal marker is malformed.") from exc
    if not isinstance(data, dict) or data.get("schema") != MARKER_SCHEMA:
        raise IsolationError("Rehearsal marker has an unknown schema.")
    return data


@dataclass(frozen=True)
class TeardownPlan:
    project_name: str
    operation_id: str
    directories: tuple[str, ...]
    compose_down_command: tuple[str, ...]
    resource_label_filter: str
    refusals: tuple[str, ...]
    production_declaration: str = MISSING

    @property
    def production_input_supplied(self) -> bool:
        return self.production_declaration == DECLARED

    @property
    def ok(self) -> bool:
        return not self.refusals

    def as_dict(self) -> dict[str, Any]:
        return {"schema": SCHEMA, "plan_only": True, "result": "ready" if self.ok else "refused",
                "project": self.project_name, "operation_id": self.operation_id,
                "directories": list(self.directories), "compose_down_command": list(self.compose_down_command),
                "resource_label_filter": self.resource_label_filter, "refusals": list(self.refusals),
                "production_declaration": self.production_declaration,
                "production_input_supplied": self.production_input_supplied}


def teardown_plan(root: str | os.PathLike[str], project_name: str, operation_id: str,
                  production_paths: Mapping[str, str | os.PathLike[str]] | None = None) -> TeardownPlan:
    """Plan (never perform) teardown. Refuses symlinks, mount points, foreign or absent markers.

    The compose command never includes volume removal or prune; resources are scoped by the
    ``com.docker.compose.project`` label of this project only.
    """
    validate_project_name(project_name)
    if not OPERATION_ID_RE.fullmatch(operation_id):
        raise IsolationError("Invalid operation id.")
    declaration = declaration_state(production_paths)
    refusals: list[str] = []
    root_path = Path(os.fspath(root))
    directories: list[str] = []
    if not root_path.is_absolute():
        refusals.append("root-not-absolute")
    elif root_path.is_symlink():
        refusals.append("root-is-symlink")
    elif not root_path.is_dir():
        refusals.append("root-not-a-directory")
    elif os.path.ismount(root_path):
        refusals.append("root-is-mount-point")
    else:
        try:
            marker = read_marker(root_path)
        except IsolationError as exc:
            refusals.append(f"marker: {exc}")
        else:
            if marker.get("project") != project_name or marker.get("operation_id") != operation_id:
                refusals.append("marker-belongs-to-another-rehearsal")
            elif str(root_path.resolve()) not in {str(Path(r).resolve()) for r in marker.get("roots", [])}:
                refusals.append("root-not-listed-in-marker")
            else:
                root_dev = root_path.stat().st_dev
                for current, dirs, files in os.walk(root_path, followlinks=False):
                    for entry in list(dirs) + files:
                        full = Path(current) / entry
                        if full.is_symlink():
                            refusals.append(f"symlink-inside-root: {os.path.relpath(full, root_path)}")
                        elif full.is_dir() and (os.path.ismount(full) or full.stat().st_dev != root_dev):
                            refusals.append(f"mount-point-inside-root: {os.path.relpath(full, root_path)}")
                    if len(refusals) > 50:
                        refusals.append("too-many-refusals")
                        break
                if production_paths:
                    if compute_overlaps({"root": root_path}, production_paths).overlaps:
                        refusals.append("root-overlaps-production")
                if not refusals:
                    directories.append(str(root_path.resolve()))
    return TeardownPlan(project_name, operation_id, tuple(directories),
                        ("docker", "compose", "-p", project_name, "down"),
                        f"label=com.docker.compose.project={project_name}", tuple(refusals),
                        declaration)


# --------------------------------------------------------------------------- evidence

def build_evidence(env: RehearsalEnv, overlap: OverlapResult, credentials: CredentialPlan,
                   model_report: ModelReport | None, *, operation_id: str) -> dict[str, Any]:
    """Uniform, secret-free isolation record. ``production_paths_reused`` is computed, never constant."""
    # Verified isolation requires production declarations to be actually *declared* (non-empty) in
    # both the overlap check and the Compose verification, not merely "no overlap found".
    model_declaration = model_report.summary.get("production_declaration", MISSING) if model_report else MISSING
    verified = bool(env.production_env_supplied and overlap.ok and credentials.ok
                    and overlap.production_declaration == DECLARED
                    and model_report is not None and model_report.ok and model_declaration == DECLARED)
    return {
        "schema": SCHEMA, "operation_id": operation_id, "project": env.project_name,
        "ports": dict(env.ports), "bind_ips": {k: env.values[k] for k in ("FOXDEN_BIND_IP", "QBIT_BIND_IP")},
        "roots": sorted(env.role_paths.values()),
        "passed_through_keys": list(env.passed_through), "dropped_keys": list(env.dropped_keys),
        "rejected_value_keys": list(env.rejected_values),
        "credential_classification": credentials.inventory(),
        "overlaps": [o.as_dict() for o in overlap.overlaps],
        "production_paths_reused": overlap.production_paths_reused,
        "production_env_supplied": env.production_env_supplied,
        "production_declaration": {"overlap": overlap.production_declaration, "compose_model": model_declaration},
        "compose_model": None if model_report is None else model_report.as_dict(),
        "isolation_verified": verified, "operational_acceptance": "not-granted",
    }


# --------------------------------------------------------------------------- CLI

def _load_json(path: str, label: str) -> Any:
    """Load JSON input; errors never echo file paths or content."""
    try:
        data = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
        return json.loads(data)
    except (OSError, UnicodeDecodeError):
        raise IsolationError(f"Cannot read the {label} input.") from None
    except ValueError:
        raise IsolationError(f"The {label} input is not valid JSON.") from None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a rehearsal's effective Compose model (no Docker needed).")
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify-model", help="Check `docker compose config --format json` output.")
    verify.add_argument("--model", required=True, help="JSON file, or - for stdin")
    verify.add_argument("--project-name", required=True)
    verify.add_argument("--rehearsal-root", required=True)
    verify.add_argument("--production-json", help="JSON: {paths:{}, ports:[], project_names:[]}")
    args = parser.parse_args(argv)
    try:
        model = _load_json(args.model, "model")
        prod = _load_json(args.production_json, "production declaration") if args.production_json else {}
        if not isinstance(model, dict) or not isinstance(prod, dict):
            raise IsolationError("Inputs must be JSON objects.")
        unknown = set(prod) - {"paths", "ports", "project_names"}
        if unknown:
            raise IsolationError("Unknown production declaration key(s): " + ", ".join(sorted(map(str, unknown))))
        ports = prod.get("ports", sorted(DEFAULT_PRODUCTION_PORTS))
        names = prod.get("project_names", [])
        if (not isinstance(ports, list) or not ports or not all(isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in ports)
                or not isinstance(names, list) or not all(isinstance(n, str) for n in names)):
            raise IsolationError("'ports' must be a non-empty list of integers from 1 to 65535 and 'project_names' a list of strings.")
        report = verify_compose_model(
            model, expected_project=args.project_name, rehearsal_root=args.rehearsal_root,
            production_paths=prod.get("paths"), production_port_set=ports, production_project_names=names)
    except (IsolationError, ValueError) as exc:
        return _cli_error(str(exc))
    print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    if report.diagnostics():
        print("rehearsal-isolation: " + report.diagnostics()[0]["detail"], file=sys.stderr)
    return report.exit_status


def _cli_error(message: str) -> int:
    print(json.dumps({"schema": SCHEMA, "result": "error", "exit_status": 2, "error": message}, sort_keys=True))
    print("rehearsal-isolation: " + message, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
