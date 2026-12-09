"""Standalone recovery metadata capture, canonical serialization and comparison.

Standard library only. This module never restores, repairs or modifies a dataset
tree: ``capture`` and ``compare`` are read-only, and ``probe_capabilities`` writes
only inside a temporary subdirectory that it removes again.

Contract (B-04, Issue #113, work package WP-B04-1):

* ``capture(root)`` records, for every directory and regular file: type, full mode
  (including setuid/setgid/sticky), numeric uid/gid, nanosecond mtime, size,
  hard-link group, raw POSIX ACL bytes and ``user.*`` xattrs, plus
  ``trusted.*``/``security.*`` xattrs when readable (privileged capture).
  Symlinks and special files are refused. Names must be valid UTF-8 without
  control characters.
* ``compare(expected, actual, policy)`` returns named-field mismatches. Exact
  nanosecond timestamps are the default; a tolerance exists only after a
  capability probe proves coarse timestamps *and* an owner exception is recorded.
* ``probe_capabilities(directory)`` measures what a destination filesystem can
  hold. ``require_capabilities`` refuses, before any restore, when a needed
  capability is missing or was not exercised, unless the limitation is declared
  by name (declarations are copied into the evidence).
* Casefold/NFC helpers detect name collisions and protected names that differ
  only in case or Unicode normalization form.

Nothing here grants operational acceptance. Values of ACLs and xattrs are never
placed into evidence output.
"""
from __future__ import annotations

import errno
import json
import os
import shutil
import stat
import tempfile
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

RECORD_SCHEMA = "foxden-recovery-metadata/1"
PROBE_SCHEMA = "foxden-recovery-capabilities/1"
MAX_ENTRIES = 2_000_000
MAX_RECORD_BYTES = 64 * 1024 * 1024

# Mirrors scripts/restic_safety.py (a drift guard test keeps them equal). The
# caller may pass the authoritative values instead.
DEFAULT_PROTECTED_COMPONENTS = frozenset({"BT_backup"})
DEFAULT_PROTECTED_SUFFIXES = (".fastresume", ".torrent", ".db", ".sqlite", ".sqlite3", "-wal", "-shm", "-journal")

ACL_ACCESS = "system.posix_acl_access"
ACL_DEFAULT = "system.posix_acl_default"
UNSUPPORTED_PRIVILEGED_XATTRS = "trusted.*/security.*: not readable without privilege"

SUPPORTED, UNSUPPORTED, NOT_EXERCISED = "supported", "unsupported", "not-exercised"
CAPABILITY_KEYS = (
    "chown", "user_xattr", "user_xattr_empty", "posix_acl_access", "posix_acl_default",
    "trusted_xattr", "hardlink", "special_bits", "case_sensitive", "normalization_preserving",
)


class MetadataError(Exception):
    """Refusal or invalid input. Always fail closed; never retry silently."""


class CapabilityError(MetadataError):
    """The destination cannot hold required metadata."""


class PolicyError(MetadataError):
    """The comparison policy is incomplete, undeclared or inconsistent."""


# ------------------------------------------------------------------ names
def fold_name(name: str) -> str:
    """Comparison key: NFC, case-folded, NFC again (casefold can denormalize)."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def check_name(name: str, where: str = "") -> None:
    """Refuse names that cannot be represented deterministically."""
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise MetadataError(f"Name is not valid UTF-8{where}.") from None
    if not name or name in {".", ".."} or "/" in name or any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise MetadataError(f"Name is empty, reserved or contains control characters{where}.")


def is_protected(rel: str, components: Iterable[str] = DEFAULT_PROTECTED_COMPONENTS,
                 suffixes: Sequence[str] = DEFAULT_PROTECTED_SUFFIXES) -> bool:
    """Protected-name test that ignores case and Unicode normalization form."""
    folded_components = {fold_name(c) for c in components}
    folded_suffixes = tuple(fold_name(s) for s in suffixes)
    folded = fold_name(rel)
    return bool(folded_components & set(folded.split("/"))) or folded.endswith(folded_suffixes)


def check_exclusion_name(rel: str, components: Iterable[str] = DEFAULT_PROTECTED_COMPONENTS,
                         suffixes: Sequence[str] = DEFAULT_PROTECTED_SUFFIXES) -> None:
    if is_protected(rel, components, suffixes):
        raise MetadataError("Exclusion would remove protected resume, torrent or database state.")


def find_name_collisions(paths: Iterable[str]) -> list[list[str]]:
    """Groups of distinct relative paths that are equal under casefold/NFC."""
    groups: dict[str, set[str]] = {}
    for path in paths:
        groups.setdefault("/".join(fold_name(p) for p in path.split("/")), set()).add(path)
    return sorted(sorted(group) for group in groups.values() if len(group) > 1)


def refuse_collisions(paths: Iterable[str], probe: Mapping[str, Any]) -> list[list[str]]:
    """Refuse a manifest whose names collide unless the destination provably keeps them apart."""
    collisions = find_name_collisions(paths)
    if collisions:
        caps = probe.get("capabilities", {})
        if caps.get("case_sensitive") != SUPPORTED or caps.get("normalization_preserving") != SUPPORTED:
            raise CapabilityError(
                f"{len(collisions)} name group(s) collide under casefold/NFC and the destination is not "
                "proven case-sensitive and normalization-preserving.")
    return collisions


# ------------------------------------------------------------------ capture
def _hex(value: bytes) -> str:
    return value.hex()


def _xattrs(path: str, privileged: bool) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    user: dict[str, str] = {}
    priv: dict[str, str] = {}
    acl: dict[str, str] = {}
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
            return user, priv, acl
        raise MetadataError(f"Cannot list extended attributes ({errno.errorcode.get(exc.errno, exc.errno)}).") from exc
    for name in sorted(names):
        try:
            value = os.getxattr(path, name, follow_symlinks=False)
        except OSError as exc:
            raise MetadataError(f"Cannot read extended attribute {name!r} ({errno.errorcode.get(exc.errno, exc.errno)}).") from exc
        if name in (ACL_ACCESS, ACL_DEFAULT):
            acl[name] = _hex(value)
        elif name.startswith("user."):
            user[name] = _hex(value)
        elif name.startswith(("trusted.", "security.")):
            priv[name] = _hex(value)
        else:
            raise MetadataError(f"Unsupported extended attribute namespace: {name.split('.', 1)[0]}.")
    return user, priv, acl


MAX_DEPTH = 200  # recursion over directory descriptors; deeper trees are refused, not truncated


def capture(root: Path | str, *, excluded: Iterable[str] = (), privileged: bool | None = None,
            max_entries: int = MAX_ENTRIES) -> dict[str, Any]:
    """Read-only metadata record of ``root`` (the root itself is entry ``""``).

    The walk is descriptor based: the root is opened with O_NOFOLLOW|O_DIRECTORY and every
    child is examined relative to its parent descriptor, so a directory swapped for a
    symlink during the walk is refused instead of followed. Hard-linked files whose other
    names are not all inside the captured tree (outside the root or under an excluded path)
    are refused, matching the legacy archive path's hard-link stance. Timestamps before the
    epoch are refused.
    """
    root_path = Path(root)
    priv = (os.geteuid() == 0) if privileged is None else bool(privileged)
    skip = set(excluded)
    entries: dict[str, dict[str, Any]] = {}
    inodes: dict[tuple[int, int], tuple[int, list[str]]] = {}
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        root_fd = os.open(root_path, flags)
    except OSError as exc:
        raise MetadataError("Capture root is missing, not a plain directory or a symlink.") from exc

    def record(rel: str, fd: int, name: str | None, details: os.stat_result) -> None:
        mode = details.st_mode
        if stat.S_ISDIR(mode):
            kind = "dir"
        elif stat.S_ISREG(mode):
            kind = "file"
        else:
            raise MetadataError(f"Only regular files and directories are allowed: {rel or '.'!r} is {_kind_name(mode)}.")
        if len(entries) >= max_entries:
            raise MetadataError("Entry cap exceeded; refusing instead of truncating.")
        if details.st_mtime_ns < 0:
            raise MetadataError(f"Timestamp before 1970-01-01 is not supported: {rel or '.'!r}.")
        # Final component is never followed (l*xattr); the parent is a pinned descriptor.
        path = f"/proc/self/fd/{fd}" + (f"/{name}" if name is not None else "")
        user, privx, acl = _xattrs(path, priv)
        item: dict[str, Any] = {
            "type": kind, "mode": stat.S_IMODE(mode), "uid": details.st_uid, "gid": details.st_gid,
            "mtime_ns": details.st_mtime_ns, "size": details.st_size if kind == "file" else 0,
            "link_group": None, "acl_access": acl.get(ACL_ACCESS), "acl_default": acl.get(ACL_DEFAULT),
            "xattrs": user, "priv_xattrs": privx,
        }
        entries[rel] = item
        if kind == "file" and details.st_nlink > 1:
            inodes.setdefault((details.st_dev, details.st_ino), (details.st_nlink, []))[1].append(rel)

    def walk(rel: str, fd: int, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise MetadataError("Directory nesting is too deep; refusing instead of truncating.")
        names = []
        with os.scandir(fd) as scanner:
            for child in scanner:
                check_name(child.name, f" under {rel or '.'!r}")
                names.append(child.name)
        for name in sorted(names, key=lambda n: n.encode("utf-8")):
            child_rel = f"{rel}/{name}" if rel else name
            if child_rel in skip:
                continue
            details = os.stat(name, dir_fd=fd, follow_symlinks=False)
            record(child_rel, fd, name, details)
            if stat.S_ISDIR(details.st_mode):
                child_fd = _open_dir(fd, name, details, child_rel)
                try:
                    walk(child_rel, child_fd, depth + 1)
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(details.st_mode):
                after = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if (after.st_dev, after.st_ino, after.st_mode, after.st_ctime_ns) != \
                        (details.st_dev, details.st_ino, details.st_mode, details.st_ctime_ns):
                    raise MetadataError(f"Entry changed during capture: {child_rel!r}.")

    try:
        record("", root_fd, None, os.fstat(root_fd))
        walk("", root_fd, 0)
    except OSError as exc:
        raise MetadataError(f"Capture failed ({errno.errorcode.get(exc.errno or 0, 'OSError')}).") from exc
    finally:
        os.close(root_fd)
    for count, members in inodes.values():
        if count != len(members):
            raise MetadataError(
                f"Hard-linked file {min(members)!r} has links outside the captured tree; refusing "
                "(a restored copy could not preserve the link).")
        group = min(members)
        for member in members:
            entries[member]["link_group"] = group
    unsupported = [] if priv else [UNSUPPORTED_PRIVILEGED_XATTRS]
    return {"schema": RECORD_SCHEMA, "privileged": priv, "unsupported": unsupported,
            "entries": dict(sorted(entries.items()))}


def _open_dir(parent_fd: int, name: str, expected: os.stat_result, rel: str) -> int:
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    now = os.fstat(fd)
    if (now.st_dev, now.st_ino) != (expected.st_dev, expected.st_ino):
        os.close(fd)
        raise MetadataError(f"Directory changed during capture: {rel!r}.")
    return fd


def _kind_name(mode: int) -> str:
    for test, name in ((stat.S_ISLNK, "a symlink"), (stat.S_ISFIFO, "a FIFO"), (stat.S_ISSOCK, "a socket"),
                       (stat.S_ISBLK, "a block device"), (stat.S_ISCHR, "a character device")):
        if test(mode):
            return name
    return "an unsupported file type"


# ------------------------------------------------------------------ serialization
def to_canonical(record: Mapping[str, Any], max_bytes: int = MAX_RECORD_BYTES) -> bytes:
    """Deterministic UTF-8 JSON. Refuses (never truncates) over ``max_bytes``."""
    validate_record(record)
    data = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(data) > max_bytes:
        raise MetadataError("Metadata record exceeds the size cap; refusing instead of truncating.")
    return data


def from_canonical(data: bytes) -> dict[str, Any]:
    try:
        record = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise MetadataError("Metadata record is not valid canonical JSON.") from None
    validate_record(record)
    if to_canonical(record) != data:
        raise MetadataError("Metadata record is not in canonical form.")
    return record


_ENTRY_KEYS = {"type", "mode", "uid", "gid", "mtime_ns", "size", "link_group", "acl_access", "acl_default",
               "xattrs", "priv_xattrs"}


def _is_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) % 2:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return value == value.lower()


def validate_record(record: Any) -> None:
    if not isinstance(record, dict) or set(record) != {"schema", "privileged", "unsupported", "entries"}:
        raise MetadataError("Metadata record has unexpected structure.")
    if record["schema"] != RECORD_SCHEMA:
        raise MetadataError("Unknown metadata record schema.")
    if not isinstance(record["privileged"], bool) or not isinstance(record["unsupported"], list) or \
            not all(isinstance(x, str) for x in record["unsupported"]) or not isinstance(record["entries"], dict):
        raise MetadataError("Metadata record has invalid top-level fields.")
    entries = record["entries"]
    if len(entries) > MAX_ENTRIES or "" not in entries or entries[""].get("type") != "dir":
        raise MetadataError("Metadata record must contain a directory root and stay under the entry cap.")
    for rel, item in entries.items():
        if rel:
            for part in rel.split("/"):
                check_name(part)
        if not isinstance(item, dict) or set(item) != _ENTRY_KEYS or item["type"] not in {"dir", "file"}:
            raise MetadataError("Metadata entry has unexpected structure.")
        for key in ("mode", "uid", "gid", "mtime_ns", "size"):
            if type(item[key]) is not int or item[key] < 0:
                raise MetadataError(f"Metadata entry field {key} is not a non-negative integer.")
        if item["mode"] > 0o7777:
            raise MetadataError("Metadata entry mode is out of range.")
        if item["link_group"] is not None:
            head = entries.get(item["link_group"]) if isinstance(item["link_group"], str) else None
            if item["type"] != "file" or not isinstance(head, dict) or head.get("type") != "file" or \
                    head.get("link_group") != item["link_group"] or item["link_group"] > rel:
                raise MetadataError("Metadata entry has an invalid hard-link group.")
        for key in ("acl_access", "acl_default"):
            if item[key] is not None and not _is_hex(item[key]):
                raise MetadataError(f"Metadata entry field {key} is not canonical hex.")
        for key in ("xattrs", "priv_xattrs"):
            if not isinstance(item[key], dict) or not all(isinstance(k, str) and _is_hex(v) for k, v in item[key].items()):
                raise MetadataError(f"Metadata entry field {key} is invalid.")
    members: dict[str, int] = {}
    for item in entries.values():
        if item["link_group"] is not None:
            members[item["link_group"]] = members.get(item["link_group"], 0) + 1
    if any(count < 2 for count in members.values()):
        raise MetadataError("Metadata record has a hard-link group with fewer than two members.")


# ------------------------------------------------------------------ comparison
@dataclass(frozen=True)
class Mismatch:
    path: str
    field: str
    expected: Any = None
    actual: Any = None
    sensitive: bool = False

    def describe(self) -> str:
        where = self.path or "."
        if self.sensitive:
            return f"{where}: {self.field} differs"
        return f"{where}: {self.field} expected {self.expected!r} actual {self.actual!r}"


@dataclass(frozen=True)
class Policy:
    """What the comparison may and may not accept. Defaults are the strict ones."""
    privileged: bool = field(default_factory=lambda: os.geteuid() == 0)
    accept_unprivileged: bool = False
    mtime_tolerance_ns: int = 0
    tolerance_declaration: Mapping[str, Any] | None = None
    declared_limits: frozenset[str] = frozenset()

    def validate(self, probe: Mapping[str, Any] | None = None) -> None:
        if not self.privileged and not self.accept_unprivileged:
            raise PolicyError("Unprivileged comparison/restoration is refused without an explicit declaration.")
        if self.mtime_tolerance_ns < 0:
            raise PolicyError("Timestamp tolerance cannot be negative.")
        if self.mtime_tolerance_ns:
            decl = self.tolerance_declaration or {}
            if not str(decl.get("owner_exception", "")).strip() or not str(decl.get("reason", "")).strip():
                raise PolicyError("Timestamp tolerance requires a recorded owner exception and reason.")
            granularity = (probe or {}).get("mtime_granularity_ns")
            if type(granularity) is not int or granularity <= 1 or granularity < self.mtime_tolerance_ns:
                raise PolicyError("Timestamp tolerance requires a capability probe showing coarser timestamps.")


@dataclass(frozen=True)
class Comparison:
    mismatches: tuple[Mismatch, ...]
    skipped: tuple[str, ...]
    declared: tuple[str, ...]

    @property
    def disposition(self) -> str:
        if self.mismatches:
            return "mismatch"
        return "verified-with-declared-limits" if self.skipped or self.declared else "verified"

    def to_evidence(self, policy: Policy | None = None) -> dict[str, Any]:
        evidence: dict[str, Any] = {
            "metadata_fidelity": self.disposition,
            "mismatches": [{"path": m.path, "field": m.field} | ({} if m.sensitive else
                           {"expected": m.expected, "actual": m.actual}) for m in self.mismatches],
            "skipped": list(self.skipped), "declared_limits": list(self.declared),
        }
        if policy is not None and policy.mtime_tolerance_ns:
            evidence["mtime_tolerance_ns"] = policy.mtime_tolerance_ns
            evidence["tolerance_declaration"] = dict(policy.tolerance_declaration or {})
        return evidence


def compare(expected: Mapping[str, Any], actual: Mapping[str, Any], policy: Policy | None = None,
            probe: Mapping[str, Any] | None = None) -> Comparison:
    """Per-attribute comparison; every difference is a named-field Mismatch."""
    policy = policy or Policy()
    validate_record(expected)
    validate_record(actual)
    policy.validate(probe)
    both_privileged = bool(policy.privileged and expected["privileged"] and actual["privileged"])
    skipped: list[str] = []
    mismatches: list[Mismatch] = []
    if not policy.privileged:
        skipped.append("ownership (uid/gid): unprivileged restoration declared")
    if not both_privileged:
        skipped.append(UNSUPPORTED_PRIVILEGED_XATTRS)
    for name in expected["unsupported"]:
        if name not in policy.declared_limits:
            mismatches.append(Mismatch("", f"unsupported:{name}", "verifiable", "undeclared"))
    left, right = expected["entries"], actual["entries"]
    for rel in sorted(set(left) - set(right)):
        mismatches.append(Mismatch(rel, "entry", "present", "missing"))
    for rel in sorted(set(right) - set(left)):
        mismatches.append(Mismatch(rel, "entry", "absent", "extra"))
    tolerance = policy.mtime_tolerance_ns
    for rel in sorted(set(left) & set(right)):
        want, got = left[rel], right[rel]
        for key in ("type", "mode", "size", "link_group"):
            if want[key] != got[key]:
                if key == "mode":
                    mismatches.append(Mismatch(rel, key, oct(want[key]), oct(got[key])))
                else:
                    mismatches.append(Mismatch(rel, key, want[key], got[key]))
        if policy.privileged:
            for key in ("uid", "gid"):
                if want[key] != got[key]:
                    mismatches.append(Mismatch(rel, key, want[key], got[key]))
        if abs(want["mtime_ns"] - got["mtime_ns"]) > tolerance:
            mismatches.append(Mismatch(rel, "mtime_ns", want["mtime_ns"], got["mtime_ns"]))
        for key in ("acl_access", "acl_default"):
            if want[key] != got[key]:
                mismatches.append(Mismatch(rel, key, sensitive=True))
        for group, prefix in (("xattrs", "xattr"), ("priv_xattrs", "priv_xattr")):
            if group == "priv_xattrs" and not both_privileged:
                continue
            for name in sorted(set(want[group]) | set(got[group])):
                if want[group].get(name) != got[group].get(name):
                    mismatches.append(Mismatch(rel, f"{prefix}:{name}", sensitive=True))
    if tolerance:
        skipped.append(f"mtime_ns: tolerance {tolerance} ns declared")
    declared = tuple(sorted(policy.declared_limits))
    return Comparison(tuple(mismatches), tuple(dict.fromkeys(skipped)), declared)


# ------------------------------------------------------------------ capability probe
def _create_file(path: str) -> None:
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))


def _acl(entries: Sequence[tuple[int, int, int]]) -> bytes:
    """Raw ``system.posix_acl_*`` bytes: version 2 header and (tag, perm, id) entries."""
    out = (2).to_bytes(4, "little")
    for tag, perm, ident in entries:
        out += tag.to_bytes(2, "little") + perm.to_bytes(2, "little") + ident.to_bytes(4, "little")
    return out


ACL_UNDEFINED_ID = 0xFFFFFFFF
PROBE_ACL = _acl([(1, 6, ACL_UNDEFINED_ID), (2, 4, 12345), (4, 4, ACL_UNDEFINED_ID),
                  (0x10, 4, ACL_UNDEFINED_ID), (0x20, 0, ACL_UNDEFINED_ID)])


def _try(check: Any) -> str:
    try:
        return SUPPORTED if check() else UNSUPPORTED
    except OSError:
        return UNSUPPORTED


def probe_capabilities(directory: Path | str, *, privileged: bool | None = None) -> dict[str, Any]:
    """Measure destination capabilities in a temporary subdirectory, then remove it.

    The directory listing is verified unchanged afterwards (C2); residue raises.
    """
    base = Path(directory)
    if base.is_symlink() or not base.is_dir():
        raise MetadataError("Probe directory is missing or not a plain directory.")
    priv = (os.geteuid() == 0) if privileged is None else bool(privileged)
    before = sorted(os.listdir(base))
    probe_dir = tempfile.mkdtemp(prefix=".foxden-probe-", dir=base)
    caps: dict[str, str] = {}
    granularity = 0
    failure: BaseException | None = None
    try:
        granularity = _run_probes(probe_dir, priv, caps)
    except BaseException as exc:  # cleanup must still run
        failure = exc
    finally:
        try:
            shutil.rmtree(probe_dir)
        except OSError as exc:
            raise MetadataError("Probe could not remove its temporary directory; destination is not clean.") from exc
    if sorted(os.listdir(base)) != before:
        raise MetadataError("Probe changed the destination listing; destination is not clean.")
    if failure is not None:
        raise failure
    return {"schema": PROBE_SCHEMA, "privileged": priv, "device": os.stat(base).st_dev,
            "mtime_granularity_ns": granularity, "capabilities": {k: caps[k] for k in CAPABILITY_KEYS}}


def _run_probes(probe_dir: str, priv: bool, caps: dict[str, str]) -> int:
    join = lambda name: os.path.join(probe_dir, name)  # noqa: E731
    sample = join("sample")
    _create_file(sample)

    def chown_check() -> bool:
        os.chown(sample, 12345, 23456)
        details = os.lstat(sample)
        return (details.st_uid, details.st_gid) == (12345, 23456)

    caps["chown"] = _try(chown_check) if priv else NOT_EXERCISED

    def xattr(name: str, value: bytes) -> bool:
        os.setxattr(sample, name, value)
        return os.getxattr(sample, name) == value

    caps["user_xattr"] = _try(lambda: xattr("user.foxden-probe", b"v"))
    caps["user_xattr_empty"] = _try(lambda: xattr("user.foxden-empty", b""))
    caps["trusted_xattr"] = _try(lambda: xattr("trusted.foxden-probe", b"v")) if priv else NOT_EXERCISED

    def acl_access() -> bool:
        os.setxattr(sample, ACL_ACCESS, PROBE_ACL)
        return os.getxattr(sample, ACL_ACCESS) == PROBE_ACL

    def acl_default() -> bool:
        directory = join("acldir")
        os.mkdir(directory)
        os.setxattr(directory, ACL_DEFAULT, PROBE_ACL)
        return os.getxattr(directory, ACL_DEFAULT) == PROBE_ACL

    caps["posix_acl_access"] = _try(acl_access)
    caps["posix_acl_default"] = _try(acl_default)

    def hardlink() -> bool:
        os.link(sample, join("link"))
        return os.lstat(sample).st_ino == os.lstat(join("link")).st_ino and os.lstat(sample).st_nlink == 2

    caps["hardlink"] = _try(hardlink)

    def special_bits() -> bool:
        target, folder = join("bits"), join("bitsdir")
        _create_file(target)
        os.mkdir(folder)
        results = []
        for path, mode in ((target, 0o4755), (target, 0o2755), (folder, 0o1777), (folder, 0o2770)):
            os.chmod(path, mode)
            results.append(stat.S_IMODE(os.lstat(path).st_mode) == mode)
        return all(results)

    caps["special_bits"] = _try(special_bits)

    def case_sensitive() -> bool:
        _create_file(join("case-a"))
        _create_file(join("CASE-A"))
        return {"case-a", "CASE-A"} <= set(os.listdir(probe_dir))

    def normalization() -> bool:
        nfc, nfd = unicodedata.normalize("NFC", "né"), unicodedata.normalize("NFD", "né")
        _create_file(join(nfc))
        _create_file(join(nfd))
        return {nfc, nfd} <= set(os.listdir(probe_dir))

    caps["case_sensitive"] = _try(case_sensitive)
    caps["normalization_preserving"] = _try(normalization)

    stamp = 1_700_000_000_123_456_789
    try:
        os.utime(sample, ns=(stamp, stamp), follow_symlinks=False)
        back = os.lstat(sample).st_mtime_ns
    except OSError:
        return 0
    if back == stamp:
        return 1
    for step in (1_000, 1_000_000, 1_000_000_000, 2_000_000_000):
        if back % step == 0 and 0 <= stamp - back < step:
            return step
    return 0


# ------------------------------------------------------------------ requirements
def required_capabilities(record: Mapping[str, Any], policy: Policy | None = None) -> set[str]:
    """Capabilities a destination must have to hold ``record`` faithfully."""
    policy = policy or Policy()
    validate_record(record)
    needed: set[str] = set()
    me = (os.geteuid(), os.getegid())
    for item in record["entries"].values():
        if policy.privileged and (item["uid"], item["gid"]) != me:
            needed.add("chown")
        if item["xattrs"]:
            needed.add("user_xattr")
        if any(value == "" for value in item["xattrs"].values()):
            needed.add("user_xattr_empty")
        if item["acl_access"] is not None:
            needed.add("posix_acl_access")
        if item["acl_default"] is not None:
            needed.add("posix_acl_default")
        if item["priv_xattrs"] and policy.privileged:
            needed.add("trusted_xattr")
        if item["link_group"] is not None:
            needed.add("hardlink")
        if item["mode"] & 0o7000:
            needed.add("special_bits")
    return needed


def require_capabilities(record: Mapping[str, Any], probe: Mapping[str, Any], policy: Policy | None = None) -> dict[str, Any]:
    """Refuse before restore if a needed capability is missing or not exercised.

    Returns the evidence block (required, declared-unsupported, collisions).
    A capability may be waived only by naming it in ``policy.declared_limits``.
    """
    policy = policy or Policy()
    if probe.get("schema") != PROBE_SCHEMA or set(probe.get("capabilities", {})) != set(CAPABILITY_KEYS):
        raise CapabilityError("Capability probe result is missing or malformed.")
    policy.validate(probe)
    caps = probe["capabilities"]
    refuse_collisions(record["entries"], probe)
    required = required_capabilities(record, policy)
    if not policy.mtime_tolerance_ns and probe.get("mtime_granularity_ns") != 1:
        required.add("mtime_exact")
    missing, declared = [], []
    for key in sorted(required):
        status = SUPPORTED if key == "mtime_exact" and probe.get("mtime_granularity_ns") == 1 else \
            (UNSUPPORTED if key == "mtime_exact" else caps[key])
        if status != SUPPORTED:
            (declared if key in policy.declared_limits else missing).append(key)
    if missing:
        raise CapabilityError("Destination lacks required capabilities (refusing before restore): " + ", ".join(missing))
    return {"required": sorted(required), "declared_unsupported": declared,
            "mtime_granularity_ns": probe.get("mtime_granularity_ns")}
