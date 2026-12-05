"""Adversarial regressions for the B-06 security review (F-01 .. F-06).

Test kinds are labelled in each test's name or docstring:
* ``unit``    - extracted-function tests (no Restic process);
* ``real``    - genuine Restic against disposable local repositories with synthetic data. Crafted
                snapshots are created by Restic itself (``forge``): the repository holds genuine
                nodes while the embedded manifest or live tree was deliberately inconsistent;
* ``wrapper`` - a wrapper script injects a failure around a genuine Restic invocation.
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import shutil
import stat
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import restic_recovery as rr  # noqa: E402
import restic_safety as rs  # noqa: E402
from foxden import ConfigError  # noqa: E402
from migration import coverage_classification  # noqa: E402
from test_restic_recovery import (RESTIC_ABS, SENTINEL, Harness, real, refused,  # noqa: E402
                                  tree_digest)


# ============================================================ unit: canonical paths (F-01)
@pytest.mark.parametrize("raw", [
    "relative/path", "", "/", "//", "//double", "/a//b", "/a/./b", "/a/../b", "/a/b/", "/a/b/..", "/a/ b",
    "/a/b ", "/a/*", "/a/[x]", "/a/b\\c", "/a/\x00b", "/a/\nb", 5, None, b"/a", "/" + "x" * 5000,
    "/%s" % ("a/" * 10) + "..",
])
def test_unit_canonical_abs_rejects_unsafe_paths(raw) -> None:
    with pytest.raises(ConfigError):
        rs.canonical_abs(raw, "path")


@pytest.mark.parametrize("raw", ["/srv/data", "/srv/with space/data", "/a-b_c.d/e", "/srv/café"])
def test_unit_canonical_abs_accepts_canonical_paths(raw) -> None:
    assert rs.canonical_abs(raw, "path") == raw


@pytest.mark.parametrize("raw", ["", "/abs", "../x", "a/../b", "a//b", "a/./b", "a/", "x\x00y", "x\ny", 3, None])
def test_unit_canonical_rel_rejects_unsafe_entries(raw) -> None:
    with pytest.raises(ConfigError):
        rs.canonical_rel(raw, "entry")


def test_unit_canonical_rel_allows_legitimate_application_names() -> None:
    for name in ("Movie [1080p]/x.mkv", "a*b", "dir/sub dir/file (1).db"):
        assert rs.canonical_rel(name, "entry") == name
    with pytest.raises(ConfigError):
        rs.canonical_rel("a*b", "exclusion", patterns=True)


# ============================================================ unit: manifest schema (F-06)
def sample(mode: str = "music") -> dict:
    cov = coverage_classification(mode, False, False)
    roles = {r: {"path": f"/srv/{r}", "directories": ["", "d"],
                 "files": {"d/f": {"size": 3, "mode": 0o600, "sha256": "a" * 64}}} for r in cov["required_roles"]}
    return {"schema": rs.MANIFEST_SCHEMA, "operation_id": "a" * 32, "repository_id": "b" * 64,
            "created_at": "2026-12-05T00:00:00+00:00",
            "source": {"version": "0.10.0", "commit": "c" * 40, "commit_verified": True, "origin": "git"},
            "deployment": {"mode": mode, "with_jellyfin": False, "with_browser": False}, "coverage": cov,
            "roles": roles,
            "deployment_files": [{"path": "/etc/fox/env", "size": 1, "mode": 0o600, "sha256": "d" * 64}],
            "exclusions": [], "large_data_references": {"music-library": "offsite-music"},
            "images": {g: f"registry.invalid/{g}@sha256:" + "e" * 64 for g in ("portal", "music")},
            "writer_quiescence_sha256": "f" * 64}


def encode(manifest) -> bytes:
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()


def parse(manifest, **override) -> dict:
    raw = manifest if isinstance(manifest, bytes) else encode(manifest)
    arguments = dict(mode="music", with_jellyfin=False, with_browser=False, repository_id="b" * 64,
                     group_names={"portal", "music"})
    arguments.update(override)
    return rs.parse_manifest(raw, **arguments)


def test_unit_valid_sample_manifest_parses() -> None:
    assert parse(sample())["operation_id"] == "a" * 32


def _drop(*keys):
    def mutate(m):
        target = m
        for key in keys[:-1]:
            target = target[key]
        del target[keys[-1]]
    return mutate


def _set(value, *keys):
    def mutate(m):
        target = m
        for key in keys[:-1]:
            target = target[key]
        target[keys[-1]] = value
    return mutate


def _first_file(m):
    return next(iter(m["roles"].values()))["files"]["d/f"]


MUTATIONS = {
    "missing-schema": _drop("schema"), "missing-roles": _drop("roles"), "missing-images": _drop("images"),
    "missing-source": _drop("source"), "missing-deployment-files": _drop("deployment_files"),
    "unknown-top-field": _set(1, "extra"), "schema-bool": _set(True, "schema"), "schema-int": _set(1, "schema"),
    "schema-future": _set("foxden-restic-manifest/2", "schema"), "schema-null": _set(None, "schema"),
    "op-null": _set(None, "operation_id"), "op-short": _set("abc", "operation_id"),
    "op-upper": _set("A" * 32, "operation_id"), "op-int": _set(7, "operation_id"),
    "repo-other": _set("c" * 64, "repository_id"), "repo-null": _set(None, "repository_id"),
    "time-naive": _set("2026-12-05T00:00:00", "created_at"), "time-garbage": _set("yesterday", "created_at"),
    "time-int": _set(5, "created_at"),
    "source-unverified": _set(False, "source", "commit_verified"),
    "source-bool-string": _set("true", "source", "commit_verified"),
    "source-unknown-commit": _set("unknown", "source", "commit"), "source-short-commit": _set("abc", "source", "commit"),
    "source-origin": _set("export", "source", "origin"), "source-version": _set("1.2", "source", "version"),
    "deployment-mode": _set("full-managed", "deployment", "mode"),
    "deployment-jellyfin": _set(True, "deployment", "with_jellyfin"),
    "deployment-int-bool": _set(0, "deployment", "with_browser"),
    "coverage-tampered": _set(["portal-config"], "coverage", "required_roles"),
    "coverage-null": _set(None, "coverage"),
    "roles-list": _set([], "roles"), "roles-missing-one": lambda m: m["roles"].pop("portal-config"),
    "roles-extra": lambda m: m["roles"].__setitem__("jellyfin-config", copy.deepcopy(m["roles"]["portal-config"])),
    "role-null": _set(None, "roles", "portal-config"),
    "role-unknown-field": _set(1, "roles", "portal-config", "extra"),
    "role-path-relative": _set("srv/x", "roles", "portal-config", "path"),
    "role-path-traversal": _set("/srv/../etc", "roles", "portal-config", "path"),
    "role-path-root": _set("/", "roles", "portal-config", "path"),
    "role-path-alias": _set("/srv//x", "roles", "portal-config", "path"),
    "role-path-glob": _set("/srv/*", "roles", "portal-config", "path"),
    "role-path-int": _set(3, "roles", "portal-config", "path"),
    "role-overlap-nested": _set("/srv/foxden-secrets/inner", "roles", "portal-config", "path"),
    "role-overlap-same": _set("/srv/foxden-secrets", "roles", "portal-config", "path"),
    "dirs-null": _set(None, "roles", "portal-config", "directories"),
    "dirs-missing-root": _set(["d"], "roles", "portal-config", "directories"),
    "dirs-unsorted": _set(["", "z", "d"], "roles", "portal-config", "directories"),
    "dirs-duplicate": _set(["", "d", "d"], "roles", "portal-config", "directories"),
    "dirs-traversal": _set(["", "d", "../x"], "roles", "portal-config", "directories"),
    "dirs-orphan": _set(["", "d", "d/e/f"], "roles", "portal-config", "directories"),
    "files-list": _set([], "roles", "portal-config", "files"),
    "file-traversal": lambda m: m["roles"]["portal-config"]["files"].__setitem__(
        "../evil", {"size": 1, "mode": 0o600, "sha256": "a" * 64}),
    "file-absolute": lambda m: m["roles"]["portal-config"]["files"].__setitem__(
        "/evil", {"size": 1, "mode": 0o600, "sha256": "a" * 64}),
    "file-dot": lambda m: m["roles"]["portal-config"]["files"].__setitem__(
        "d/./f2", {"size": 1, "mode": 0o600, "sha256": "a" * 64}),
    "file-orphan": lambda m: m["roles"]["portal-config"]["files"].__setitem__(
        "nodir/f", {"size": 1, "mode": 0o600, "sha256": "a" * 64}),
    "file-is-also-dir": lambda m: m["roles"]["portal-config"]["files"].__setitem__(
        "d", {"size": 1, "mode": 0o600, "sha256": "a" * 64}),
    "file-under-file": lambda m: m["roles"]["portal-config"]["files"].__setitem__(
        "d/f/g", {"size": 1, "mode": 0o600, "sha256": "a" * 64}),
    "file-size-negative": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("size", -1),
    "file-size-bool": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("size", True),
    "file-size-float": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("size", 1.5),
    "file-size-null": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("size", None),
    "file-size-huge": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("size", 2 ** 70),
    "file-mode-large": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("mode", 0o70000),
    "file-mode-negative": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("mode", -1),
    "file-mode-bool": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("mode", True),
    "file-hash-short": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("sha256", "abc"),
    "file-hash-upper": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("sha256", "A" * 64),
    "file-hash-null": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("sha256", None),
    "file-unknown-field": lambda m: m["roles"]["portal-config"]["files"]["d/f"].__setitem__("x", 1),
    "deploy-empty": _set([], "deployment_files"),
    "deploy-relative": _set([{"path": "etc/env", "size": 1, "mode": 0o600, "sha256": "d" * 64}], "deployment_files"),
    "deploy-traversal": _set([{"path": "/etc/../env", "size": 1, "mode": 0o600, "sha256": "d" * 64}],
                             "deployment_files"),
    "deploy-inside-role": _set([{"path": "/srv/portal-config/env", "size": 1, "mode": 0o600, "sha256": "d" * 64}],
                               "deployment_files"),
    "deploy-manifest-name": _set([{"path": "/etc/" + rs.MANIFEST_NAME, "size": 1, "mode": 0o600, "sha256": "d" * 64}],
                                 "deployment_files"),
    "deploy-duplicate": lambda m: m["deployment_files"].append(copy.deepcopy(m["deployment_files"][0])),
    "deploy-unsorted": lambda m: m["deployment_files"].insert(0, {"path": "/zzz/env", "size": 1, "mode": 0o600,
                                                                  "sha256": "d" * 64}),
    "deploy-size-bool": lambda m: m["deployment_files"][0].__setitem__("size", True),
    "deploy-mode": lambda m: m["deployment_files"][0].__setitem__("mode", 99999),
    "deploy-hash": lambda m: m["deployment_files"][0].__setitem__("sha256", "zz"),
    "exclusions-null": _set(None, "exclusions"),
    "exclusion-incomplete": _set([{"role": "portal-config", "path": "x"}], "exclusions"),
    "exclusion-role": _set([{"role": "jellyfin-config", "path": "x", "reason": "r", "approved_by": "o"}], "exclusions"),
    "exclusion-traversal": _set([{"role": "portal-config", "path": "../x", "reason": "r", "approved_by": "o"}],
                                "exclusions"),
    "exclusion-duplicate": _set([{"role": "portal-config", "path": "x", "reason": "r", "approved_by": "o"}] * 2,
                                "exclusions"),
    "images-empty": _set({}, "images"), "images-missing-group": _drop("images", "portal"),
    "images-tag-only": _set("registry.invalid/p:latest", "images", "portal"),
    "images-name": lambda m: m["images"].__setitem__("BAD NAME", "registry.invalid/p@sha256:" + "e" * 64),
    "large-missing": _set({}, "large_data_references"),
    "large-extra": _set("offsite-media", "large_data_references", "media-library"),
    "large-value": _set("/mnt/pool/secret path", "large_data_references", "music-library"),
    "quiescence-hash": _set("abc", "writer_quiescence_sha256"),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_unit_malformed_manifest_is_refused_with_a_controlled_error(name: str) -> None:
    manifest = sample()
    MUTATIONS[name](manifest)
    with pytest.raises(ConfigError) as info:
        parse(manifest)
    assert type(info.value) is ConfigError and "Traceback" not in str(info.value)


def test_unit_manifest_byte_level_validation() -> None:
    good = encode(sample())
    assert parse(good)
    for bad in (b"", b"not json", b"[]", b"null", b"{", good + b" ", good.replace(b"\n", b"\r\n"),
                json.dumps(sample()).encode(), (json.dumps(sample(), indent=2, sort_keys=True)).encode(),
                good.replace(b'"mode": 384', b'"mode": NaN', 1), good.replace(b'"size": 3', b'"size": Infinity', 1),
                b'{"schema": "x", "schema": "y"}', b"\xff\xfe", b"[" * 100000, good * 2):
        with pytest.raises(ConfigError):
            parse(bad)
    with pytest.raises(ConfigError):
        parse(b"x" * (rs.MAX_MANIFEST_BYTES + 1))
    for bad_type in (None, "string", 7, [], {}):
        with pytest.raises(ConfigError):
            rs.parse_manifest(bad_type, mode="music", with_jellyfin=False, with_browser=False,
                              repository_id="b" * 64, group_names=set())


def test_unit_manifest_deployment_declaration_must_match_the_operator() -> None:
    manifest = sample()
    with pytest.raises(ConfigError, match="different deployment"):
        parse(manifest, mode="full-external")
    with pytest.raises(ConfigError, match="different deployment"):
        parse(manifest, with_jellyfin=True)
    with pytest.raises(ConfigError):
        parse(manifest, with_browser="yes")


# ============================================================ unit: trusted role binding (F-01)
def test_unit_recorded_roles_must_equal_the_trusted_mapping() -> None:
    manifest = parse(sample())
    trusted = {role: record["path"] for role, record in manifest["roles"].items()}
    rs.bind_roles(manifest, trusted, ["/etc/fox/env"])
    rs.bind_roles(manifest, trusted, None)
    redirected = dict(trusted, **{"portal-config": trusted["music-config"], "music-config": trusted["portal-config"]})
    with pytest.raises(ConfigError, match="role remapping"):
        rs.bind_roles(manifest, redirected, None)
    with pytest.raises(ConfigError, match="does not match the recorded datasets"):
        rs.bind_roles(manifest, {k: v for k, v in trusted.items() if k != "portal-config"}, None)
    with pytest.raises(ConfigError, match="deployment definition"):
        rs.bind_roles(manifest, trusted, ["/etc/other/env"])


# ============================================================ unit: inventory records (F-03)
def node(path, kind="file", size=1):
    record = {"struct_type": "node", "message_type": "node", "path": path, "type": kind, "name": "x"}
    if kind == "file":
        record["size"] = size
    return json.dumps(record)


def listing(*records) -> bytes:
    return ("\n".join([json.dumps({"struct_type": "snapshot", "message_type": "snapshot"}), *records]) + "\n").encode()


@pytest.mark.parametrize("records", [
    [node("/a", "symlink")], [node("/a", "dev")], [node("/a", "fifo")], [node("/a"), node("/a")],
    [node("/a", "file", -1)], [node("/a", "file", True)], [node("/a", "file", None)],
    [node("relative")], [node("/a/../b")], [node("/a//b")], [node("/a/./b")], [json.dumps({"type": "file"})],
    [json.dumps([1, 2])], ["not json"], [json.dumps({"struct_type": "node", "path": 5, "type": "dir"})],
])
def test_unit_unsafe_inventory_nodes_are_refused(records) -> None:
    with pytest.raises(ConfigError):
        rs.parse_inventory(listing(*records))


def test_unit_inventory_must_equal_the_manifest_plus_ancestors() -> None:
    manifest = parse(sample())
    mpath = "/tmp/m/" + rs.MANIFEST_NAME
    files = {mpath: 100, "/etc/fox/env": 1}
    dirs = set()
    for role in manifest["roles"].values():
        root = role["path"]
        dirs |= {root, root + "/d"}
        files[root + "/d/f"] = 3
    dirs |= {"/", "/srv", "/etc", "/etc/fox", "/tmp", "/tmp/m"}
    rs.validate_inventory(files, dirs, manifest, mpath, 100)
    for mutate in (lambda f, d: f.pop("/etc/fox/env"), lambda f, d: f.__setitem__("/srv/extra", 1),
                   lambda f, d: f.__setitem__(mpath, 99), lambda f, d: d.add("/srv/unexpected"),
                   lambda f, d: d.discard("/srv/portal-config/d"), lambda f, d: f.pop(mpath),
                   lambda f, d: f.__setitem__("/srv/portal-config/d/f", 4)):
        f, d = dict(files), set(dirs)
        mutate(f, d)
        with pytest.raises(ConfigError):
            rs.validate_inventory(f, d, manifest, mpath, 100)


# ============================================================ real: shared world + forging
class World:
    def __init__(self, tmp: Path) -> None:
        self.h = Harness(tmp)
        evidence = self.h.backup()
        self.base_snapshot = evidence["snapshot"]
        tag = next(t for t in self.base_snapshot["tags"] if t.startswith("foxden-manifest:"))
        self.manifest_path = tag.split(":", 1)[1]
        self.base = json.loads(self.h.restic(self.h.repo, "dump", self.base_snapshot["id"],
                                             self.manifest_path).stdout)
        self.counter = 0

    def dest(self, tmp: Path) -> Path:
        self.counter += 1
        return tmp / f"dest-{self.counter}"


@pytest.fixture(scope="module")
def world(tmp_path_factory) -> World:
    if not RESTIC_ABS:
        pytest.skip("no Restic executable (set FOXDEN_RESTIC_BINARY)")
    return World(tmp_path_factory.mktemp("security"))


def forge(w: World, mutate=None, tree=None, paths: list[str] | None = None) -> str:
    """Create a genuine Restic snapshot whose manifest and/or live tree is deliberately inconsistent."""
    manifest = copy.deepcopy(w.base)
    if mutate:
        mutate(manifest)
    operation = uuid.uuid4().hex
    manifest["operation_id"] = operation
    directory = w.h.base / "forge" / operation
    directory.mkdir(parents=True)
    target = directory / rs.MANIFEST_NAME
    target.write_bytes(encode(manifest))
    default = [r["path"] for r in w.base["roles"].values()] + [d["path"] for d in w.base["deployment_files"]]
    with (tree() if tree else contextlib.nullcontext()):
        w.h.restic(w.h.repo, "backup", "--host", "foxden-recovery", "--tag", "foxden-recovery",
                   "--tag", f"foxden-op:{operation}", "--tag", f"foxden-manifest:{target}",
                   *(paths if paths is not None else default), str(target))
    found = [s for s in w.h.snapshots() if f"foxden-op:{operation}" in s.get("tags", [])]
    assert len(found) == 1
    return found[0]["id"]


def refuses_everywhere(w: World, tmp_path: Path, snapshot: str, match: str, **extra) -> None:
    """Both planning and execution must refuse, before anything is restored."""
    for execute in (False, True):
        destination = w.dest(tmp_path)
        error = refused(rr.restore, match, **w.h.restore_kwargs(snapshot, destination, execute=execute, **extra))
        assert type(error) is ConfigError
        assert not destination.exists(), "restoration began before the unsafe snapshot was refused"
        record = w.h.last_evidence()
        assert record["outcome"] == "failed" and record["failure"]["accepted"] is False
        assert record["dispositions"]["restoration_verified"]["status"] != "completed"


def portal_file(w: World) -> Path:
    return w.h.data / "portal-config" / "state.bin"


@contextlib.contextmanager
def tree_edit(*actions):
    undo = []
    try:
        for do, revert in actions:
            do()
            undo.append(revert)
        yield
    finally:
        for revert in reversed(undo):
            revert()


def add_file(path: Path, data: bytes = b"unexpected"):
    return (lambda: path.write_bytes(data)), (lambda: path.unlink())


def add_dir(path: Path):
    return (lambda: path.mkdir()), (lambda: path.rmdir())


def remove_file(path: Path):
    saved = {}

    def do():
        saved["data"], saved["stat"] = path.read_bytes(), path.stat()
        path.unlink()

    def revert():
        path.write_bytes(saved["data"])
        os.chmod(path, stat.S_IMODE(saved["stat"].st_mode))
        os.utime(path, ns=(saved["stat"].st_atime_ns, saved["stat"].st_mtime_ns))
    return do, revert


def symlink_over(path: Path):
    saved = {}

    def do():
        saved["data"], saved["stat"] = path.read_bytes(), path.stat()
        path.unlink()
        path.symlink_to("/etc/hostname")

    def revert():
        path.unlink()
        path.write_bytes(saved["data"])
        os.chmod(path, stat.S_IMODE(saved["stat"].st_mode))
        os.utime(path, ns=(saved["stat"].st_atime_ns, saved["stat"].st_mtime_ns))
    return do, revert


def swap_role_paths(manifest) -> None:
    a, b = manifest["roles"]["portal-config"], manifest["roles"]["media-config"]
    a["path"], b["path"] = b["path"], a["path"]


# ------------------------------------------------------------ F-01 / F-06 on genuine snapshots
@real
def test_real_baseline_forged_snapshot_without_defects_restores(world: World, tmp_path: Path) -> None:
    """Control: the forging helper itself produces a restorable snapshot when nothing is wrong."""
    snapshot = forge(world)
    destination = world.dest(tmp_path)
    assert world.h.restore(snapshot, destination)["restore_status"] == "files-verified"


@real
@pytest.mark.parametrize("name, mutate, match", [
    ("role-redirection", lambda m: m["roles"]["portal-config"].__setitem__("path", m["roles"]["media-config"]["path"] + "-x"),
     "role remapping"),
    ("swapped-roles", lambda m: swap_role_paths(m), "role remapping"),
    ("traversal-role-path", lambda m: m["roles"]["portal-config"].__setitem__("path", "/srv/../etc"), "canonical"),
    ("relative-role-path", lambda m: m["roles"]["portal-config"].__setitem__("path", "etc"), "absolute"),
    ("root-role-path", lambda m: m["roles"]["portal-config"].__setitem__("path", "/"), "absolute|root"),
    ("alias-role-path", lambda m: m["roles"]["portal-config"].__setitem__("path", m["roles"]["portal-config"]["path"] + "//"),
     "canonical"),
    ("nested-roles", lambda m: m["roles"]["portal-config"].__setitem__(
        "path", m["roles"]["media-config"]["path"] + "/inner"), "overlap|remapping"),
    ("traversal-entry", lambda m: m["roles"]["portal-config"]["files"].__setitem__(
        "../../escape", {"size": 1, "mode": 0o600, "sha256": "a" * 64}), "canonical|entry"),
    ("file-dir-conflict", lambda m: m["roles"]["portal-config"]["files"].__setitem__(
        "dup", {"size": 1, "mode": 0o600, "sha256": "a" * 64}) or m["roles"]["portal-config"]["directories"].extend(["dup"])
     or m["roles"]["portal-config"]["directories"].sort(), "both file and directory"),
    ("relative-deployment-path", lambda m: m["deployment_files"][0].__setitem__("path", "deploy/rehearsal.env"),
     "absolute"),
    ("traversal-deployment-path", lambda m: m["deployment_files"][0].__setitem__(
        "path", m["deployment_files"][0]["path"] + "/../x"), "canonical"),
    ("deployment-inside-dataset", lambda m: m["deployment_files"][0].__setitem__(
        "path", m["roles"]["portal-config"]["path"] + "/env"), "overlaps"),
    ("negative-size", lambda m: m["roles"]["portal-config"]["files"]["state.bin"].__setitem__("size", -5), "size"),
    ("boolean-mode", lambda m: m["roles"]["portal-config"]["files"]["state.bin"].__setitem__("mode", True), "mode"),
    ("invalid-hash", lambda m: m["roles"]["portal-config"]["files"]["state.bin"].__setitem__("sha256", "xyz"), "digest"),
    ("future-schema", lambda m: m.__setitem__("schema", "foxden-restic-manifest/9"), "schema"),
    ("other-repository", lambda m: m.__setitem__("repository_id", "9" * 64), "different repository"),
    ("unverified-source", lambda m: m["source"].__setitem__("commit_verified", False), "exact verified"),
])
def test_real_unsafe_manifests_are_refused_before_restoration(world: World, tmp_path: Path, name, mutate, match) -> None:
    snapshot = forge(world, mutate)
    refuses_everywhere(world, tmp_path, snapshot, match)


@real
def test_real_garbage_manifest_is_a_controlled_failure(world: World, tmp_path: Path) -> None:
    operation = uuid.uuid4().hex
    directory = world.h.base / "forge" / operation
    directory.mkdir(parents=True)
    target = directory / rs.MANIFEST_NAME
    for index, payload in enumerate((b"not json at all", b'{"schema": [1]}', b"[" * 5000, b"\xff" * 10,
                                     encode(world.base)[:-5], b"")):
        target.write_bytes(payload)
        op = uuid.uuid4().hex
        paths = [r["path"] for r in world.base["roles"].values()] + [d["path"] for d in world.base["deployment_files"]]
        world.h.restic(world.h.repo, "backup", "--host", "foxden-recovery", "--tag", "foxden-recovery",
                       "--tag", f"foxden-op:{op}", "--tag", f"foxden-manifest:{target}", *paths, str(target))
        snapshot = next(s["id"] for s in world.h.snapshots() if f"foxden-op:{op}" in s.get("tags", []))
        refuses_everywhere(world, tmp_path, snapshot, "manifest|Manifest|recovery")


@real
@pytest.mark.parametrize("name, tree_factory, mutate, match", [
    ("missing-file", lambda w: tree_edit(remove_file(portal_file(w))), None, "does not match the manifest"),
    ("extra-file", lambda w: tree_edit(add_file(w.h.data / "portal-config" / "extra.bin")), None, "does not match"),
    ("extra-directory", lambda w: tree_edit(add_dir(w.h.data / "portal-config" / "extra-dir")), None, "unexpected"),
    ("unexpected-node-type", lambda w: tree_edit(symlink_over(portal_file(w))), None, "unsupported node type"),
    ("omitted-manifest-entry", None, lambda m: m["roles"]["portal-config"]["files"].pop("state.bin"), "does not match"),
    ("size-disagreement", None, lambda m: m["roles"]["portal-config"]["files"]["state.bin"].__setitem__("size", 1),
     "size differs"),
    ("omitted-directory", None, lambda m: m["roles"]["music-config"].__setitem__(
        "directories", [d for d in m["roles"]["music-config"]["directories"] if d != "empty-dir"]), "unexpected|missing"),
    ("missing-deployment-record", None, lambda m: m.__setitem__("deployment_files", [
        {**m["deployment_files"][0], "path": m["deployment_files"][0]["path"] + "-other"}]),
     "do not match|does not match"),
    ("incomplete-role-inventory", None, lambda m: m["roles"].pop("gluetun-config"), "required recovery datasets"),
])
def test_real_snapshot_inventory_must_match_manifest(world: World, tmp_path: Path, name, tree_factory, mutate,
                                                     match) -> None:
    snapshot = forge(world, mutate, tree=(lambda: tree_factory(world)) if tree_factory else None)
    refuses_everywhere(world, tmp_path, snapshot, match)


@real
def test_real_partial_restore_cannot_bypass_inventory_validation(world: World, tmp_path: Path) -> None:
    snapshot = forge(world, tree=lambda: tree_edit(add_file(world.h.data / "portal-config" / "extra.bin")))
    refuses_everywhere(world, tmp_path, snapshot, "does not match", roles=["media-config"])
    refuses_everywhere(world, tmp_path, snapshot, "does not match", roles=["deployment-definitions"])


@real
def test_real_restore_does_not_need_production_datasets_and_is_bound_to_declarations(world: World, tmp_path: Path) -> None:
    h = world.h
    gone = h.base / "data.gone"
    snapshot = world.base_snapshot["id"]
    data = h.data
    expected = {role: tree_digest(data / role) for role in h.roles}
    os.rename(data, gone)  # disaster: the production datasets no longer exist
    try:
        destination = world.dest(tmp_path)
        h.restore(snapshot, destination)
        for role in h.roles:
            assert tree_digest(destination / str(data / role).lstrip("/")) == expected[role]
        # An explicit, validated recovery mapping replaces the environment file entirely.
        mapping = tmp_path / "mapping.json"
        mapping.write_text(json.dumps({"schema": 1, "roles": {r: str(data / r) for r in h.roles},
                                       "deployment_files": [str(h.env_file)]}))
        destination = world.dest(tmp_path)
        assert h.restore(snapshot, destination, env_file=None, recovery_mapping=mapping)["restore_status"] == "files-verified"
        # Remapped roles, relative or malformed mappings are refused, never trusted implicitly.
        swapped = {r: str(data / r) for r in h.roles}
        swapped["portal-config"], swapped["media-config"] = swapped["media-config"], swapped["portal-config"]
        for payload, match in (({"schema": 1, "roles": swapped}, "role remapping"),
                               ({"schema": 1, "roles": {**swapped, "portal-config": "relative"}}, "absolute"),
                               ({"schema": 1, "roles": {r: str(data / r) for r in list(h.roles)[:-1]}}, "Recovery mapping"),
                               ({"schema": 2, "roles": swapped}, "Recovery mapping"),
                               ({"schema": 1, "roles": {r: str(data / r) for r in h.roles},
                                 "deployment_files": ["/somewhere/else.env"]}, "deployment definition")):
            mapping.write_text(json.dumps(payload))
            refused(rr.restore, match, **h.restore_kwargs(snapshot, world.dest(tmp_path), env_file=None,
                                                          recovery_mapping=mapping, execute=True))
        refused(rr.restore, "Provide --env", **h.restore_kwargs(snapshot, world.dest(tmp_path), env_file=None))
        # An environment file that disagrees with the recorded paths is a redirection attempt.
        relocated = tmp_path / "relocated.env"
        relocated.write_text("".join(f"{k}={v}\n" for k, v in {
            **h.values, "PORTAL_CONFIG_PATH": str(h.base / "other-portal")}.items()))
        refused(rr.restore, "role remapping", **h.restore_kwargs(snapshot, world.dest(tmp_path), env_file=relocated))
    finally:
        os.rename(gone, data)


# ------------------------------------------------------------ F-02 byte-level stability
def mutator(world: World, target: Path, *, revert: bool) -> Path:
    """Wrapper: same-size flip of one byte with mtime and mode preserved, around the real backup."""
    code = ("import os,sys;p=sys.argv[1];s=os.stat(p);d=bytearray(open(p,'rb').read());d[0]^=1;"
            "open(p,'wb').write(bytes(d));os.chmod(p,s.st_mode&0o7777);os.utime(p,ns=(s.st_atime_ns,s.st_mtime_ns))")
    python = sys.executable
    body = f'''if [ "$sub" = backup ]; then
  cp -p "{target}" "$LOG.orig"
  "{python}" -c "{code}" "{target}"
  "$REAL" "$@"; rc=$?
  {'cp -p "$LOG.orig" "' + str(target) + '"' if revert else ':'}
  exit $rc
fi'''
    return world.h.fake("mutate" + uuid.uuid4().hex[:6], body)


@real
@pytest.mark.parametrize("target_name, target", [
    ("dataset-file", lambda w: portal_file(w)),
    ("music-state", lambda w: w.h.data / "music-staging" / "pending" / "half-tagged.flac.part"),
    ("deployment-definition", lambda w: w.h.env_file),
])
def test_wrapper_same_size_mutation_with_preserved_metadata_is_not_accepted(world: World, target_name, target) -> None:
    h = world.h
    path = target(world)
    before = path.stat()
    prior = {s["id"] for s in h.snapshots()}
    wrapper = mutator(world, path, revert=False)
    try:
        error = refused(rr.backup, "changed \\(byte-level\\)", **h.kwargs(restic_binary=wrapper))
    finally:
        # restore the original byte so the shared world stays consistent
        data = bytearray(path.read_bytes())
        data[0] ^= 1
        path.write_bytes(bytes(data))
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert type(error) is ConfigError
    after = path.stat()
    assert (after.st_size, after.st_mtime_ns, stat.S_IMODE(after.st_mode)) == \
           (before.st_size, before.st_mtime_ns, stat.S_IMODE(before.st_mode)), "metadata must be identical"
    record = h.last_evidence()
    assert record["outcome"] == "failed" and record["failure"]["accepted"] is False
    assert record["dispositions"]["snapshot_content_verified"]["status"] != "completed"
    assert record.get("snapshot_unaccepted_id")
    assert prior <= {s["id"] for s in h.snapshots()}, "prior recovery points must be preserved"


@real
def test_wrapper_snapshot_bytes_differing_from_manifest_are_not_accepted(world: World, tmp_path: Path) -> None:
    """The live source is restored to match the manifest, but Restic captured different bytes."""
    h = world.h
    prior = {s["id"] for s in h.snapshots()}
    wrapper = mutator(world, portal_file(world), revert=True)
    error = refused(rr.backup, "differ from the manifest", **h.kwargs(restic_binary=wrapper))
    assert type(error) is ConfigError
    record = h.last_evidence()
    assert record["outcome"] == "failed"
    assert record["dispositions"]["snapshot_created"]["status"] == "completed"
    assert record["dispositions"]["snapshot_content_verified"]["status"] == "failed"
    assert record["source_stability"]["result"] == "unchanged"
    assert record["source_stability"]["atomicity_proven"] is False
    assert prior <= {s["id"] for s in h.snapshots()}
    assert h.restore(world.base_snapshot["id"], world.dest(tmp_path))["restore_status"] == "files-verified"


@real
def test_wrapper_growth_during_backup_is_not_accepted(world: World) -> None:
    h = world.h
    target = h.data / "portal-config" / "state.bin"
    original = target.read_bytes()
    stat_before = target.stat()
    wrapper = h.fake("grow" + uuid.uuid4().hex[:6], f'[ "$sub" = backup ] && {{ "$REAL" "$@"; rc=$?; '
                                                    f'printf late >> "{target}"; exit $rc; }}')
    try:
        refused(rr.backup, "changed \\(byte-level\\)", **h.kwargs(restic_binary=wrapper))
    finally:
        target.write_bytes(original)
        os.utime(target, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))
    assert h.last_evidence()["outcome"] == "failed"


@real
def test_real_content_verification_runs_in_every_successful_backup(world: World) -> None:
    evidence = world.h.backup()
    assert evidence["content_verification"]["result"] == "matched"
    assert evidence["dispositions"]["snapshot_content_verified"]["status"] == "completed"
    assert evidence["source_stability"]["quiescence_independently_proven"] is False


# ------------------------------------------------------------ F-04 exclusions with genuine Restic
@pytest.fixture
def qh(tmp_path: Path) -> Harness:
    if not RESTIC_ABS:
        pytest.skip("no Restic executable (set FOXDEN_RESTIC_BINARY)")
    h = Harness(tmp_path)
    qbit = h.data / "qbittorrent-config"
    (qbit / "qBittorrent" / "data" / "BT_backup").mkdir(parents=True)
    (qbit / "qBittorrent" / "data" / "BT_backup" / "n.fastresume").write_bytes(b"resume")
    (qbit / "qBittorrent" / "data" / "BT_backup" / "n.torrent").write_bytes(b"torrent")
    (qbit / "qBittorrent" / "data" / "BT_backup_old").mkdir()
    (qbit / "qBittorrent" / "data" / "BT_backup_old" / "stale.bin").write_bytes(b"stale")
    (qbit / "qBittorrent" / "logs").mkdir()
    (qbit / "qBittorrent" / "logs" / "a.log").write_bytes(b"log")
    media = h.data / "media-config"
    for name in ("cache", "cache2", "Xcache", "sub/cache", "sub/cache/deep", "databases"):
        (media / name).mkdir(parents=True, exist_ok=True)
    for name in ("cache/x", "cache2/x", "Xcache/x", "sub/cache/y", "sub/cache/deep/z", "sibling.txt"):
        (media / name).write_bytes(name.encode())
    (media / "databases" / "app.sqlite3").write_bytes(b"sqlite")
    (media / "databases" / "app.sqlite3-wal").write_bytes(b"wal")
    return h


def exclusions(path: Path, *items) -> Path:
    path.write_text(json.dumps({"schema": 1, "exclusions": [
        {"role": role, "path": rel, "reason": "approved synthetic exclusion", "approved_by": "owner"}
        for role, rel in items]}))
    return path


@real
@pytest.mark.parametrize("role, rel, match", [
    ("qbittorrent-config", "qBittorrent/data/BT_backup", "protected"),
    ("qbittorrent-config", "qBittorrent/data/BT_backup/n.fastresume", "protected"),
    ("qbittorrent-config", "qBittorrent/data/BT_backup/n.torrent", "protected"),
    ("qbittorrent-config", "qBittorrent/data", "parent of protected"),
    ("qbittorrent-config", "qBittorrent", "parent of protected"),
    ("music-staging", "pending", "cannot be excluded"),
    ("music-downloads", "state.bin", "cannot be excluded"),
    ("music-config", "foxden-music.db", "protected"),
    ("music-config", "wal-copy.db-wal", "protected"),
    ("media-config", "databases", "parent of protected"),
    ("media-config", "databases/app.sqlite3-wal", "protected"),
    ("media-config", "./cache", "canonical"), ("media-config", "cache/", "canonical"),
    ("media-config", "cache//x", "canonical"), ("media-config", "../cache", "canonical"),
    ("media-config", "/cache", "relative"), ("media-config", "ca*", "pattern"), ("media-config", "cache ", "canonical"),
    ("media-config", "cac[h]e", "pattern"), ("media-config", "cache\\x", "pattern"), ("media-config", "", "needs a role"),
    ("media-config", "does-not-exist", "does not exist"),
    ("jellyfin-config", "x", "not required"),
])
def test_real_unsafe_or_ambiguous_exclusions_are_refused(qh: Harness, tmp_path: Path, role, rel, match) -> None:
    refused(rr.backup, match, **qh.kwargs(exclusions_file=exclusions(tmp_path / "ex.json", (role, rel))))
    assert qh.snapshots() == [] and qh.last_evidence()["outcome"] == "failed"


@real
def test_real_nested_duplicate_and_malformed_exclusion_files_are_refused(qh: Harness, tmp_path: Path) -> None:
    refused(rr.backup, "Nested exclusions", **qh.kwargs(exclusions_file=exclusions(
        tmp_path / "a.json", ("media-config", "sub"), ("media-config", "sub/cache"))))
    refused(rr.backup, "Duplicate", **qh.kwargs(exclusions_file=exclusions(
        tmp_path / "b.json", ("media-config", "cache"), ("media-config", "cache"))))
    for payload in ({"schema": 2, "exclusions": []}, {"schema": 1}, {"schema": 1, "exclusions": "x"},
                    {"schema": 1, "exclusions": [1]}, {"schema": 1, "exclusions": [{"role": "media-config"}]},
                    {"schema": 1, "exclusions": [], "extra": 1}):
        (tmp_path / "c.json").write_text(json.dumps(payload))
        refused(rr.backup, None, **qh.kwargs(exclusions_file=tmp_path / "c.json"))
    assert qh.snapshots() == []


@real
def test_real_exclusion_matches_exactly_and_never_removes_unrelated_data(qh: Harness, tmp_path: Path) -> None:
    plan = exclusions(tmp_path / "ok.json", ("media-config", "cache"), ("media-config", "sub/cache"),
                      ("qbittorrent-config", "qBittorrent/data/BT_backup_old"))
    evidence = qh.backup(exclusions_file=plan)
    assert len(evidence["exclusions"]) == 3
    listing = qh.restic(qh.repo, "ls", evidence["snapshot"]["id"]).stdout.decode().splitlines()
    media = str(qh.data / "media-config")
    present = {line[len(media):] for line in listing if line.startswith(media)}
    assert "/cache" not in present and "/cache/x" not in present and "/sub/cache" not in present
    assert {"/cache2/x", "/Xcache/x", "/sibling.txt", "/sub", "/databases/app.sqlite3"} <= present
    qbit = str(qh.data / "qbittorrent-config")
    assert f"{qbit}/qBittorrent/data/BT_backup/n.fastresume" in listing
    assert f"{qbit}/qBittorrent/data/BT_backup/n.torrent" in listing
    assert not any("BT_backup_old" in line for line in listing)
    destination = tmp_path / "ex-restore"
    qh.restore(evidence["snapshot"]["id"], destination)
    for role in qh.roles:
        if role in ("media-config", "qbittorrent-config"):
            continue
        assert tree_digest(qh.data / role) == tree_digest(destination / str(qh.data / role).lstrip("/"))
    assert (destination / str(qh.data / "media-config").lstrip("/") / "cache2" / "x").read_bytes() == b"cache2/x"


# ------------------------------------------------------------ F-05 identity binding and races
def swap_in(monkeypatch, at: str, action) -> None:
    def checkpoint(name: str) -> None:
        if name == at:
            action()

    monkeypatch.setattr(rr, "_checkpoint", checkpoint)


def no_secret_leak(h: Harness, capsys, *secrets: str) -> None:
    out = capsys.readouterr()
    blob = out.out + out.err + "".join(p.read_text() for p in h.evidence.glob("restic-*.json"))
    for secret in (SENTINEL, *secrets):
        assert secret not in blob


@real
def test_real_credential_replacement_after_validation_is_refused(world: World, monkeypatch, capsys) -> None:
    h = world.h
    prior = {s["id"] for s in h.snapshots()}

    def replace() -> None:
        os.unlink(h.password_file)
        h.password_file.write_text("replacement-secret-for-race\n")
        h.password_file.chmod(0o600)

    swap_in(monkeypatch, "before-backup", replace)
    try:
        error = refused(rr.backup, "replaced or modified", **h.kwargs())
    finally:
        h.password_file.write_text(SENTINEL + "\n")
        h.password_file.chmod(0o600)
    assert type(error) is ConfigError and "replacement-secret-for-race" not in str(error)
    assert {s["id"] for s in h.snapshots()} == prior
    no_secret_leak(h, capsys, "replacement-secret-for-race")


@real
def test_real_credential_in_place_modification_and_permission_drift_are_refused(world: World, monkeypatch) -> None:
    h = world.h
    swap_in(monkeypatch, "before-backup", lambda: h.password_file.write_text("same-inode-new-secret\n"))
    try:
        refused(rr.backup, "replaced or modified", **h.kwargs())
    finally:
        h.password_file.write_text(SENTINEL + "\n")
    swap_in(monkeypatch, "before-backup", lambda: h.password_file.chmod(0o640))
    try:
        refused(rr.backup, "replaced or modified", **h.kwargs())
    finally:
        h.password_file.chmod(0o600)


@real
def test_real_credential_in_a_writable_directory_is_refused(world: World, tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    password = shared / "repo.pw"
    password.write_text(SENTINEL + "\n")
    password.chmod(0o600)
    refused(rr.backup, "writable directory", **world.h.kwargs(password_file=password))


@real
def test_real_repository_replacement_after_validation_is_refused(world: World, monkeypatch, tmp_path: Path) -> None:
    h = world.h
    prior = {s["id"] for s in h.snapshots()}
    original, moved = h.repo, h.base / "repo.moved"
    decoy = h.base / "decoy"
    h.init_repo(decoy)

    def replace() -> None:
        os.rename(original, moved)
        shutil.copytree(decoy, original)

    swap_in(monkeypatch, "before-backup", replace)
    try:
        error = refused(rr.backup, "replaced or its identity changed", **h.kwargs())
    finally:
        shutil.rmtree(original)
        os.rename(moved, original)
    assert type(error) is ConfigError
    assert {s["id"] for s in h.snapshots()} == prior
    assert not any((decoy / "snapshots").iterdir())

    def symlinked() -> None:
        os.rename(original, moved)
        os.symlink(moved, original)

    swap_in(monkeypatch, "before-backup", symlinked)
    try:
        refused(rr.backup, "replaced or its identity changed|symlink", **h.kwargs())
    finally:
        os.unlink(original)
        os.rename(moved, original)


@real
def test_wrapper_executable_replacement_after_validation_is_refused(world: World, monkeypatch) -> None:
    h = world.h
    wrapper = h.fake("swapme" + uuid.uuid4().hex[:6], ":")
    marker = h.tmp / "executed-after-swap"

    def replace() -> None:
        wrapper.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 0\n')

    swap_in(monkeypatch, "before-backup", replace)
    error = refused(rr.backup, "replaced or modified", **h.kwargs(restic_binary=wrapper))
    assert type(error) is ConfigError and not marker.exists()


@real
def test_real_evidence_directory_replacement_is_refused_without_writing_through_it(world: World, monkeypatch) -> None:
    h = world.h
    attacker = h.base / "attacker-dir"
    attacker.mkdir()
    moved = h.base / "evidence.moved"

    def replace() -> None:
        os.rename(h.evidence, moved)
        os.symlink(attacker, h.evidence)

    swap_in(monkeypatch, "after-preflight", replace)
    try:
        refused(rr.backup, "replaced after validation", **h.kwargs())
    finally:
        os.unlink(h.evidence)
        os.rename(moved, h.evidence)
    assert list(attacker.iterdir()) == [], "evidence must never be written through a replaced directory"


@real
def test_real_unsafe_evidence_location_is_refused_before_anything_is_created(world: World) -> None:
    h = world.h
    for unsafe in (h.data / "portal-config" / "evidence", h.repo / "evidence",
                   h.large["media-library"] / "evidence", h.env_file.parent / "x" / "y"):
        before = tree_digest(h.base)
        refused(rr.backup, "overlap|parent", **h.kwargs(evidence_dir=unsafe))
        assert not unsafe.exists()
        assert tree_digest(h.base) == before


@real
def test_real_restore_destination_replacement_before_restoration_is_refused(world: World, monkeypatch,
                                                                            tmp_path: Path) -> None:
    h = world.h
    snapshot = world.base_snapshot["id"]
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    destination = tmp_path / "late-swap"

    def to_symlink() -> None:
        os.rmdir(destination)
        os.symlink(elsewhere, destination)

    swap_in(monkeypatch, "before-restore", to_symlink)
    error = refused(rr.restore, "replaced after validation|symlink", **h.restore_kwargs(snapshot, destination))
    assert type(error) is ConfigError and list(elsewhere.iterdir()) == []
    os.unlink(destination)
    # a pre-existing empty destination that is swapped for another directory, or filled, is refused too
    existing = tmp_path / "existing-empty"
    existing.mkdir()
    swap_in(monkeypatch, "before-restore", lambda: (shutil.rmtree(existing), existing.mkdir()))
    refused(rr.restore, "replaced after validation", **h.restore_kwargs(snapshot, existing))
    swap_in(monkeypatch, "before-restore", lambda: (existing / "planted").write_text("x"))
    refused(rr.restore, "replaced after validation|empty directory", **h.restore_kwargs(snapshot, existing))
    assert [p.name for p in existing.iterdir()] == ["planted"]


@real
def test_real_restore_destination_cannot_be_a_production_or_recorded_path(world: World, tmp_path: Path) -> None:
    h = world.h
    snapshot = world.base_snapshot["id"]
    for forbidden in (h.data / "portal-config", h.data / "portal-config" / "inner", h.data.parent,
                      h.env_file.parent, h.large["torrent-data"], h.evidence / "sub"):
        refused(rr.restore, "overlaps|symlink|parent", **h.restore_kwargs(snapshot, forbidden))


@real
def test_real_failure_handling_never_discloses_credentials(world: World, capsys, tmp_path: Path) -> None:
    h = world.h
    wrapper = h.fake("leaky" + uuid.uuid4().hex[:6],
                     f'[ "$sub" = backup ] && {{ echo "password={SENTINEL} token={SENTINEL}" >&2; exit 1; }}')
    error = refused(rr.backup, "backup", **h.kwargs(restic_binary=wrapper))
    assert SENTINEL not in str(error)
    no_secret_leak(h, capsys)
    assert rr.main(["restore", "--env", str(h.env_file), "--mode", "full-managed", "--restic-binary", str(wrapper),
                    "--repository", str(h.repo), "--expected-repository-id", h.repo_id,
                    "--password-file", str(h.password_file), "--evidence-dir", str(h.evidence),
                    "--snapshot-id", "f" * 64, "--destination", str(tmp_path / "cli-dest")]) == 2
    no_secret_leak(h, capsys)
