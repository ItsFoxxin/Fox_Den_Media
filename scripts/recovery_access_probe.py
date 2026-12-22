"""Effective service UID/GID access verification for a restored tree (WP-B04-3).

Verifies, per declared service identity, what the kernel actually allows on the
restored copy of each contract path: the owner can use what it consumes and
other service identities cannot read secrets they do not consume. Mechanism: for
each identity a forked child drops privilege (setgroups, setresgid, setresuid),
proves it cannot regain root, then performs non-mutating checks only. The
parent stays root solely to open the targets and compare results.

Semantics mirror Docker bind mounts: Docker resolves the host source as root, so
only the *leaf inode's* permission (mode, owner, ACL) is exercised. Host
ancestor directories and the restored root's own mode are NOT part of this
contract, and the probe says so in its result ("limits").

Directory rows use R|W|X for every DIRECTORY_ROLES path because each is a read-write bind in
deploy/compose.yaml (a test pins this); read-only mounts are the excluded shared library paths.

Safety: no writes, creates or renames anywhere; no command execution; the drop
is irreversible and re-checked in the child; a hung or failing child fails closed.
Dispositions: verified | mismatch | over-permissive | unverified | not-exercised.
"Verified" requires every applicable row to have been exercised and to match.
Synthetic, disposable test trees only: this module never repairs permissions.
"""
from __future__ import annotations

import errno
import json
import os
import select
import signal
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from host_permissions import DIRECTORY_ROLES, PUBLIC_FILES, SECRET_ROLES, PermissionSetupError, role_identity

SCHEMA = "foxden-recovery-access-probe/1"
CONTRACT_SCHEMA = "foxden-recovery-access-contract/1"
ROLES = ("FOXDEN", "MUSIC", "MEDIA", "QBIT", "JELLYFIN", "ROOT")
LIMITS = (
    "Only leaf-inode permission (mode, owner, ACL) is exercised, as Docker bind mounts resolve host paths as root; "
    "host ancestor directories and the restored root's own mode are not checked.",
    "Supplementary groups are not part of the declared identity model and are not exercised.",
    "UGOS/Samba/share-layer and real NAS ACL behaviour cannot be established by this probe.",
)
SUPPLEMENTARY_GROUPS = ("none: every child runs with an empty supplementary group list, matching a Compose file "
                        "that declares no group_add (a test pins this)")
ANCESTOR_TRAVERSAL = ("informational: positive rows record ancestors_traversable for in-tree ancestor directories; it "
                      "never gates a disposition because Docker resolves host sources as root and host_permissions "
                      "keeps the secrets directory private to the operator")
MAX_CHILD_SECONDS = 20.0
MAX_RESULT_BYTES = 1 << 20

MATCH, MISMATCH, OVER, UNVERIFIED, NA = "match", "mismatch", "over-permissive", "unverified", "not-applicable"


class ProbeError(Exception):
    pass


@dataclass(frozen=True)
class Identity:
    name: str
    uid: int
    gid: int
    groups: tuple[int, ...] = ()


def build_identities(values: Mapping[str, str]) -> tuple[dict[str, Identity], dict[str, str]]:
    """Derive identities from declarations only. Returns (identities, unverified reasons by role).

    Repository defaults and the Compose fallback to the FOXDEN identity are not accepted as
    verified: a non-FOXDEN role needs both its own <ROLE>_PUID and <ROLE>_PGID declared.
    """
    found: dict[str, Identity] = {"ROOT": Identity("ROOT", 0, 0)}
    reasons: dict[str, str] = {}
    for role in ROLES:
        if role == "ROOT":
            continue
        needed = ("FOXDEN_PUID", "FOXDEN_PGID") if role == "FOXDEN" else (f"{role}_PUID", f"{role}_PGID")
        missing = [key for key in needed if not str(values.get(key, "")).strip()]
        if missing:
            reasons[role] = "identity not declared: " + ", ".join(missing)
            continue
        try:
            uid, gid = role_identity(dict(values), role)
        except (PermissionSetupError, KeyError) as exc:
            reasons[role] = f"invalid declaration: {exc}"
            continue
        found[role] = Identity(role, uid, gid)
    return found, reasons


def build_contract(locations: Mapping[str, str]) -> dict[str, Any]:
    """Derive rows from host_permissions (no second table). `locations` maps secret/public file
    names and DIRECTORY_ROLES keys to paths relative to the restored root."""
    rows: list[dict[str, Any]] = []
    unknown = sorted({role for role in [*DIRECTORY_ROLES.values(), *SECRET_ROLES.values()] if role not in ROLES})
    if unknown:  # drift guard: host_permissions gained a role this probe has no identity/rows for
        raise ProbeError("host_permissions declares roles without probe coverage: " + ", ".join(unknown))
    for key, owner in sorted(DIRECTORY_ROLES.items()):
        rows.append({"kind": "dir", "name": key, "owner": owner, "identity": owner,
                     "check": "rwx-dir" if owner != "ROOT" else "root-owned", "expected": "allow",
                     "path": locations.get(key)})
    for name, owner in sorted(SECRET_ROLES.items()):
        rows.append({"kind": "secret", "name": name, "owner": owner, "identity": owner,
                     "check": "read-file" if owner != "ROOT" else "root-owned", "expected": "allow",
                     "path": locations.get(name)})
        for other in ROLES:
            if other not in ("ROOT", owner):  # root bypasses DAC; a root negative would be meaningless
                rows.append({"kind": "secret", "name": name, "owner": owner, "identity": other,
                             "check": "read-file", "expected": "deny", "path": locations.get(name)})
    for name in sorted(PUBLIC_FILES):
        for ident in ROLES:
            if ident != "ROOT":
                rows.append({"kind": "public", "name": name, "owner": "FOXDEN", "identity": ident,
                             "check": "read-file", "expected": "allow", "path": locations.get(name)})
    return {"schema": CONTRACT_SCHEMA, "rows": rows}


# ---------------------------------------------------------------- target opening (as root)
def _open_target(root_fd: int, rel: str) -> tuple[int, os.stat_result, list[int]]:
    """Open `rel` below the root without following symlinks.

    Returns an O_PATH fd, its fstat and the O_PATH fds of the in-tree ancestor directories (below the
    restored root, excluding the leaf), which the caller owns and must close."""
    if not isinstance(rel, str) or "\0" in rel:
        raise ProbeError("contract path is not a clean string")
    parts = Path(rel).parts
    if not parts or Path(rel).is_absolute() or ".." in parts or "." in parts:
        raise ProbeError("contract path must be relative and contain no dot components")
    held = os.dup(root_fd)
    ancestors: list[int] = []
    try:
        for index, part in enumerate(parts):
            flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
            nxt = os.open(part, flags, dir_fd=held)
            if index:
                ancestors.append(held)
            else:
                os.close(held)
            held = nxt
            info = os.fstat(held)
            if stat.S_ISLNK(info.st_mode):
                raise ProbeError("symlink in contract path")
            if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise ProbeError("non-directory component in contract path")
        return held, os.fstat(held), ancestors
    except BaseException:
        for fd in (held, *ancestors):
            os.close(fd)
        raise


# ---------------------------------------------------------------- child
def _child(identity: Identity, jobs: list[tuple[int, str, int, tuple[int, ...]]], keep: set[int], out_fd: int) -> None:
    """Runs in the forked child; always ends with os._exit."""
    code = 70
    try:
        for entry in os.listdir("/proc/self/fd"):
            fd = int(entry)
            if fd > 2 and fd not in keep and fd != out_fd:
                try:
                    os.close(fd)
                except OSError:
                    pass
        os.setgroups(list(identity.groups))
        os.setresgid(identity.gid, identity.gid, identity.gid)
        os.setresuid(identity.uid, identity.uid, identity.uid)
        if identity.uid != 0:
            try:
                os.setresuid(0, 0, 0)
                raise ProbeError("privilege drop is reversible")
            except PermissionError:
                pass
        if os.getresuid() != (identity.uid,) * 3 or os.getresgid() != (identity.gid,) * 3 \
                or sorted(os.getgroups()) != sorted(identity.groups):
            raise ProbeError("identity after drop differs from declaration")
        results = []
        for index, check, fd, ancestors in jobs:
            path = f"/proc/self/fd/{fd}"
            # Informational only (never gates): could this identity search every in-tree ancestor directory?
            walkable = all(os.access(f"/proc/self/fd/{a}", os.X_OK) for a in ancestors)
            if check == "rwx-dir":
                results.append([index, "allow" if os.access(path, os.R_OK | os.W_OK | os.X_OK) else "deny", 0, walkable])
                continue
            try:  # read-file: open the verified inode for reading; content is never read
                handle = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
                os.close(handle)
                results.append([index, "allow", 0, walkable])
            except OSError as exc:
                results.append([index, "deny" if exc.errno in (errno.EACCES, errno.EPERM) else "error",
                                exc.errno or 0, walkable])
        payload = json.dumps({"ok": True, "results": results}).encode()
        code = 0
    except BaseException as exc:  # noqa: BLE001 - child must report, never raise into the parent's frames
        payload = json.dumps({"ok": False, "error": type(exc).__name__}).encode()
    try:
        os.write(out_fd, payload)
    finally:
        os._exit(code)


def _reap(pid: int, deadline: float) -> int:
    """Wait for the child without an unbounded block: grace until the deadline (min 1s), then SIGKILL."""
    limit = max(deadline, time.monotonic() + 1.0)
    while time.monotonic() < limit:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return status
        time.sleep(0.01)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return os.waitpid(pid, 0)[1] | 0x100  # killed: never a clean exit status


def _run_identity(identity: Identity, jobs: list[tuple[int, str, int, tuple[int, ...]]], keep: set[int],
                  timeout: float) -> dict[str, Any]:
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        _child(identity, jobs, keep, write_fd)  # never returns
    os.close(write_fd)
    chunks: list[bytes] = []
    size = 0
    deadline = time.monotonic() + timeout
    timed_out = False
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([read_fd], [], [], left)
            if not ready:
                timed_out = True
                break
            data = os.read(read_fd, 65536)
            if not data:
                break
            chunks.append(data)
            size += len(data)
            if size > MAX_RESULT_BYTES:
                timed_out = True
                break
    finally:
        os.close(read_fd)
        if timed_out:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        status = _reap(pid, deadline)
    if timed_out:
        return {"ok": False, "error": "child timeout or oversized result"}
    try:
        parsed = json.loads(b"".join(chunks))
    except ValueError:
        return {"ok": False, "error": "child result unreadable"}
    if not isinstance(parsed, dict) or not parsed.get("ok") or not os.WIFEXITED(status) or os.WEXITSTATUS(status):
        return {"ok": False, "error": str(parsed.get("error", "child failed")) if isinstance(parsed, dict) else "child failed"}
    return parsed


# ---------------------------------------------------------------- probe
def _row(row: Mapping[str, Any], status: str, actual: str, detail: str = "") -> dict[str, Any]:
    out = {"identity": row["identity"], "path": row.get("path"), "name": row["name"], "check": row["check"],
           "expected": row["expected"], "actual": actual, "status": status}
    if detail:
        out["detail"] = detail
    return out


def probe(restored_root: Path | str, contract: Mapping[str, Any], *, identities: Mapping[str, Identity],
          unverified: Mapping[str, str] | None = None, timeout: float = MAX_CHILD_SECONDS) -> dict[str, Any]:
    """Run the contract against a restored tree. Read-only; see module docstring.

    A mutating mode is deliberately not provided: effective write access is established with
    access(2) on the verified inode, never by creating, renaming or deleting anything.
    """
    unverified = dict(unverified or {})
    privileged = os.geteuid() == 0 and hasattr(os, "setresuid") and os.path.isdir("/proc/self/fd")
    rows_in = list(contract["rows"]) if contract.get("schema") == CONTRACT_SCHEMA else None
    if rows_in is None:
        raise ProbeError("unsupported contract schema")
    result_rows: list[dict[str, Any]] = [None] * len(rows_in)  # type: ignore[list-item]
    # identities sharing uid/gid/groups cannot be distinguished: a negative between them is not applicable
    same = {}
    for ident in identities.values():
        same.setdefault((ident.uid, ident.gid, ident.groups), []).append(ident.name)
    collisions = sorted(sorted(names) for names in same.values() if len(names) > 1)
    if not privileged:
        for index, row in enumerate(rows_in):
            result_rows[index] = _row(row, UNVERIFIED, "not-exercised", "requires euid 0, setresuid and /proc")
        return _summarize(result_rows, privileged, collisions, unverified)
    try:
        root_fd = os.open(str(restored_root), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except (OSError, ValueError) as exc:
        for index, row in enumerate(rows_in):
            result_rows[index] = _row(row, UNVERIFIED, "unverified", f"restored root not usable: {type(exc).__name__}")
        return _summarize(result_rows, privileged, collisions, unverified)
    opened: list[int] = []
    jobs: dict[str, list[tuple[int, str, int, tuple[int, ...]]]] = {}
    try:
        for index, row in enumerate(rows_in):
            ident = identities.get(row["identity"])
            owner = identities.get(row["owner"])
            if row["identity"] not in identities:
                result_rows[index] = _row(row, UNVERIFIED, "unverified",
                                          unverified.get(row["identity"], "identity not declared"))
                continue
            if row["expected"] == "deny" and owner is None:
                result_rows[index] = _row(row, UNVERIFIED, "unverified", "owning identity not declared")
                continue
            if row["expected"] == "deny" and (ident.uid, ident.gid, ident.groups) == (owner.uid, owner.gid, owner.groups):
                result_rows[index] = _row(row, NA, "not-applicable", "identity collision with owner")
                continue
            if not row.get("path"):
                result_rows[index] = _row(row, UNVERIFIED, "unverified", "no restored location supplied")
                continue
            try:
                fd, info, ancestors = _open_target(root_fd, row["path"])
            except (ProbeError, OSError, ValueError) as exc:
                result_rows[index] = _row(row, UNVERIFIED, "unverified", f"target not usable: {type(exc).__name__}")
                continue
            opened.extend([fd, *ancestors])
            wanted_dir = row["check"] in ("rwx-dir",) or row["kind"] == "dir"
            if wanted_dir != stat.S_ISDIR(info.st_mode) or (not wanted_dir and not stat.S_ISREG(info.st_mode)):
                result_rows[index] = _row(row, MISMATCH, "wrong-type", "restored object type differs from contract")
                continue
            if row["check"] == "root-owned":
                ok = info.st_uid == 0 and not (stat.S_IMODE(info.st_mode) & 0o077)
                result_rows[index] = _row(row, MATCH if ok else MISMATCH, "root-only" if ok else "not-root-only")
                continue
            jobs.setdefault(row["identity"], []).append((index, row["check"], fd, tuple(ancestors)))
        keep = set(opened) | {root_fd}
        for name, items in jobs.items():
            outcome = _run_identity(identities[name], items, keep, timeout)
            if not outcome["ok"]:
                for index, *_ in items:
                    result_rows[index] = _row(rows_in[index], UNVERIFIED, "unverified", f"probe child failed: {outcome['error']}")
                continue
            got = {entry[0]: entry for entry in outcome["results"]}
            for index, *_ in items:
                row = rows_in[index]
                entry = got.get(index)
                if entry is None or entry[1] == "error":
                    detail = f"errno {entry[2]}" if entry else "no result"
                    result_rows[index] = _row(row, UNVERIFIED, "unverified", detail)
                elif entry[1] == row["expected"]:
                    result_rows[index] = _row(row, MATCH, entry[1])
                else:
                    result_rows[index] = _row(row, OVER if row["expected"] == "deny" else MISMATCH, entry[1])
                if row["expected"] == "allow" and entry is not None and len(entry) > 3:
                    result_rows[index]["ancestors_traversable"] = bool(entry[3])
    finally:
        for fd in opened:
            os.close(fd)
        os.close(root_fd)
    return _summarize(result_rows, privileged, collisions, unverified)


def _summarize(rows: list[dict[str, Any]], privileged: bool, collisions: list[list[str]],
               unverified: Mapping[str, str]) -> dict[str, Any]:
    statuses = {row["status"] for row in rows}
    if OVER in statuses:
        disposition = "over-permissive"
    elif MISMATCH in statuses:
        disposition = "mismatch"
    elif not privileged:
        disposition = "not-exercised"
    elif UNVERIFIED in statuses or not (statuses & {MATCH}):
        disposition = "unverified"
    else:
        disposition = "verified"
    counts = {name: sum(1 for row in rows if row["status"] == name) for name in (MATCH, MISMATCH, OVER, UNVERIFIED, NA)}
    return {"schema": SCHEMA, "privileged": privileged, "results": rows, "disposition": disposition,
            "counts": counts, "collisions": collisions, "unverified_identities": dict(unverified),
            "limits": list(LIMITS), "supplementary_groups": SUPPLEMENTARY_GROUPS,
            "ancestor_traversal": ANCESTOR_TRAVERSAL}
