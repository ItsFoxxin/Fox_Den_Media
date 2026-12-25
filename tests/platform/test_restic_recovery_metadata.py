"""WP-B04-2: Restic metadata capture, verification and restoration (synthetic data only).

Labels: tests marked ``needs_root`` are PRIVILEGED (run as euid 0 in a disposable identity) and are
reported as skipped ("not-exercised") otherwise; tests that monkeypatch ``os.geteuid`` SIMULATE the
privilege decision only and never claim to exercise privileged restoration. Genuine Restic is used
wherever the test name says "real". No NAS, real backup or real credential is involved.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import stat
import sys
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import recovery_metadata as rmeta  # noqa: E402
import restic_recovery as rr  # noqa: E402
import restic_safety as rs  # noqa: E402
from foxden import ConfigError  # noqa: E402
from test_restic_recovery import Harness, real  # noqa: E402
from test_restic_recovery_security import encode, parse, sample  # noqa: E402

IS_ROOT = os.geteuid() == 0
# CI sets FOXDEN_REQUIRE_PRIVILEGED=1 on its root step. There every capability the tests depend on
# (euid 0, user/trusted xattrs, POSIX ACLs, special modes, nanosecond timestamps) must be present, so
# a "not-exercised" outcome FAILS instead of skipping. Unset (local, unprivileged) they still skip.
REQUIRE_PRIVILEGED = os.environ.get("FOXDEN_REQUIRE_PRIVILEGED") == "1"


def not_exercised(reason: str) -> None:
    """Skip with a ``not-exercised`` reason, or fail when the capability gate is required."""
    message = f"not-exercised: {reason}"
    if REQUIRE_PRIVILEGED:
        pytest.fail(f"{message} (FOXDEN_REQUIRE_PRIVILEGED=1 forbids skipping this capability)", pytrace=False)
    pytest.skip(message)


@pytest.fixture
def require_root() -> None:
    if not IS_ROOT:
        not_exercised("requires euid 0 (privileged restoration)")


needs_root = pytest.mark.usefixtures("require_root")


@pytest.fixture(autouse=True)
def _checkout_code_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    """Privileged restores trust only root-owned code. A CI checkout is owned by the runner user, so
    (as in test_recovery_access_integration.py) the code-trust check itself is replaced here; its
    behaviour is covered separately by the ``_require_protected_path`` tests, which call it directly."""
    monkeypatch.setattr(rr, "_require_code_trust", lambda: None)
STAMP = 1_700_000_000_123_456_789
ROLE = sorted(sample()["roles"])[0]


# ============================================================ unit: manifest /2
def chmod(path: Path | str, mode: int) -> None:
    """Synthetic fixture modes (special bits, group/other bits) are the subject under test."""
    Path(path).chmod(mode)


def sample_v2() -> dict:
    manifest = sample()
    manifest["schema"] = rs.MANIFEST_SCHEMA_V2
    manifest["metadata"] = {}
    for name, role in manifest["roles"].items():
        entries = {"": entry("dir", 0o755), "d": entry("dir", 0o750)}
        for rel, record in role["files"].items():
            entries[rel] = entry("file", record["mode"], size=record["size"])
        manifest["metadata"][name] = {"schema": rmeta.RECORD_SCHEMA, "privileged": False,
                                      "unsupported": [rmeta.UNSUPPORTED_PRIVILEGED_XATTRS],
                                      "entries": dict(sorted(entries.items()))}
    return manifest


def entry(kind: str, mode: int, size: int = 0) -> dict:
    return {"type": kind, "mode": mode, "uid": 1000, "gid": 1000, "mtime_ns": STAMP, "size": size,
            "link_group": None, "acl_access": None, "acl_default": None, "xattrs": {}, "priv_xattrs": {}}


def parse_checked(manifest) -> dict:
    """What restore does: parse, then (after the inventory comparison) validate the metadata record."""
    parsed = parse(manifest)
    if "metadata" in parsed:
        rs.validate_metadata(parsed)
    return parsed


def test_unit_v2_manifest_parses_and_v1_still_parses() -> None:
    assert parse_checked(sample_v2())["schema"] == rs.MANIFEST_SCHEMA_V2
    assert "metadata" not in parse(sample())  # /1 snapshots stay restorable (fidelity "not-recorded")


@pytest.mark.parametrize("mutate", [
    lambda m: m.pop("metadata"),                                                  # /2 without a record
    lambda m: m.update(schema="foxden-restic-manifest/3"),
    lambda m: m["metadata"].pop(ROLE),                                        # missing dataset
    lambda m: m["metadata"].update(extra=m["metadata"][ROLE]),                # extra dataset
    lambda m: m["metadata"][ROLE]["entries"].pop("d/f"),                      # file record missing
    lambda m: m["metadata"][ROLE]["entries"].update(stray=entry("file", 0o600, 1)),
    lambda m: m["metadata"][ROLE]["entries"]["d/f"].update(type="dir"),
    lambda m: m["metadata"][ROLE]["entries"]["d/f"].update(size=99),          # disagrees with the file record
    lambda m: m["metadata"][ROLE]["entries"]["d/f"].update(mode=0o644),
    lambda m: m["metadata"][ROLE]["entries"]["d"].update(type="file"),
    lambda m: m["metadata"][ROLE]["entries"]["d/f"].update(acl_access="zz"),
    lambda m: m["metadata"][ROLE]["entries"]["d/f"].update(link_group="d/f"),  # singleton hard-link group
    lambda m: m["metadata"][ROLE].update(unsupported=["x" * 500]),
    lambda m: m["metadata"][ROLE].update(unsupported=["x"] * 40),
    lambda m: m["metadata"][ROLE].update(schema="other"),
])
def test_unit_invalid_v2_metadata_is_refused(mutate) -> None:
    manifest = sample_v2()
    mutate(manifest)
    with pytest.raises(ConfigError):
        parse_checked(manifest)


def test_unit_v1_manifest_with_metadata_key_is_refused() -> None:
    manifest = sample()
    manifest["metadata"] = {}
    with pytest.raises(ConfigError):
        parse(manifest)


# ============================================================ unit: helpers
def test_unit_acl_text_round_trips_to_the_raw_xattr() -> None:
    raw = rmeta._acl([(1, 6, 0xFFFFFFFF), (2, 5, 65534), (4, 4, 0xFFFFFFFF), (8, 4, 0), (0x10, 5, 0xFFFFFFFF),
                      (0x20, 0, 0xFFFFFFFF)])
    text = "user::rw-\nuser:65534:r-x\ngroup::r--\ngroup:0:r--\nmask::r-x\nother::---\n"
    assert rs.acl_text_to_xattr(text) == raw.hex()


@pytest.mark.parametrize("text", ["user:nobody:r--\n", "user::rwx-\n", "foo::r--\n", "user:1:2:r--\n",
                                  "user:99999999999:r--\n", "user::r--\nuser:-1:r--\n"])
def test_unit_acl_text_with_names_or_malformed_entries_is_refused(text) -> None:
    with pytest.raises(ConfigError):
        rs.acl_text_to_xattr(text)


@pytest.mark.parametrize("stamp, expected", [
    ("2026-12-09T12:35:06.474302824+01:00", 1_796_816_106_474_302_824),   # Europe/Stockholm
    ("2026-12-09T11:35:06.474302824Z", 1_796_816_106_474_302_824),         # the same instant in UTC
    ("2026-12-09T17:05:06.474302824+05:30", 1_796_816_106_474_302_824),    # half-hour zone
    ("2026-12-09T06:35:06.474302824-05:00", 1_796_816_106_474_302_824),    # west of Greenwich
    ("2026-12-09T12:35:06+01:00", 1_796_816_106_000_000_000),             # no fraction
    ("2026-01-01T00:30:00+01:00", 1_767_223_800_000_000_000),  # crosses the year boundary
])
def test_r1_snapshot_mtimes_accept_any_explicit_utc_offset(stamp, expected) -> None:
    """Restic stores times in the backup host's local zone; every offset must convert exactly."""
    line = json.dumps({"struct_type": "node", "path": "/a", "mtime": stamp})
    assert rs.snapshot_mtimes(line.encode()) == {"/a": expected}


@pytest.mark.parametrize("stamp", ["2026-12-09T12:35:06", "2026-12-09T12:35:06+0100", "2026-12-09T12:35:06+24:00",
                                   "2026-12-09T12:35:06+01:60", "2026-12-09 12:35:06Z", ""])
def test_r1_snapshot_mtimes_refuse_missing_or_invalid_offsets(stamp) -> None:
    with pytest.raises(ConfigError):
        rs.snapshot_mtimes(json.dumps({"struct_type": "node", "path": "/a", "mtime": stamp}).encode())


def test_r1_layer_one_compares_the_same_instant_in_any_zone() -> None:
    """The conversion must equal what capture() records for the same instant (integer nanoseconds)."""
    zoned = rs.snapshot_mtimes(json.dumps({"struct_type": "node", "path": "/x",
                                           "mtime": "2023-11-14T23:13:20.123456789+01:00"}).encode())
    assert zoned["/x"] == STAMP


def test_unit_snapshot_mtimes_are_exact_nanoseconds() -> None:
    line = json.dumps({"struct_type": "node", "path": "/a/b", "mtime": "2023-11-14T22:13:20.999999999Z"})
    short = json.dumps({"struct_type": "node", "path": "/a/c", "mtime": "2023-11-14T22:13:20Z"})
    assert rs.snapshot_mtimes((line + "\n" + short).encode()) == {
        "/a/b": 1_700_000_000_999_999_999, "/a/c": 1_700_000_000_000_000_000}
    for bad in ("2023-11-14T22:13:20", "yesterday", None):
        with pytest.raises(ConfigError):
            rs.snapshot_mtimes(json.dumps({"struct_type": "node", "path": "/a", "mtime": bad}).encode())


@pytest.mark.parametrize("rel", ["state/X.DB", "BT_BACKUP/x", "bt_backup", "a/BT_Backup/b", "x.Sqlite3", "y.TORRENT",
                                 unicodedata.normalize("NFD", "café.db"), "a/B.FastResume"])
def test_c5_casefold_protected_names_are_refused_for_exclusion(rel, tmp_path) -> None:
    assert rs.protected_by_name(rel)
    with pytest.raises(ConfigError, match="protected"):
        rs.check_exclusion("media-config", rel, tmp_path, set())


def test_c5_ordinary_names_are_not_protected() -> None:
    assert not any(rs.protected_by_name(x) for x in ("a/readme.txt", "BT_backups/x", "dbx", "a/db"))


@pytest.mark.parametrize("euid, privileged, accepted, ok", [
    (0, False, False, False),   # G8: root without the explicit flag
    (0, True, False, True),
    (0, True, True, False),
    (0, False, True, False),
    (1000, False, False, False),  # O-2: undeclared limited restoration
    (1000, False, True, True),
    (1000, True, False, False),
])
def test_g8_privilege_mode_matrix_is_explicit(monkeypatch, euid, privileged, accepted, ok) -> None:
    """SIMULATED: only the decision function is exercised, with a patched euid."""
    monkeypatch.setattr(os, "geteuid", lambda: euid)
    if ok:
        assert rr._check_privilege_mode(privileged, accepted) == (euid == 0)
    else:
        with pytest.raises(ConfigError):
            rr._check_privilege_mode(privileged, accepted)


@needs_root
def test_g9_unprotected_binary_or_code_path_is_refused_under_root(tmp_path) -> None:
    """PRIVILEGED: the ownership checks use real root-owned objects."""
    box = tmp_path / "bin"
    box.mkdir()
    program = box / "restic"
    program.write_text("#!/bin/sh\n")
    os.chown(box, 0, 0)
    os.chown(program, 0, 0)
    chmod(box, 0o755)
    chmod(program, 0o755)
    rr._require_protected_path(program, "program")  # protected: accepted
    chmod(program, 0o775)
    with pytest.raises(ConfigError, match="not protected"):
        rr._require_protected_path(program, "program")
    chmod(program, 0o755)
    chmod(box, 0o777)
    with pytest.raises(ConfigError, match="not protected"):
        rr._require_protected_path(program, "program")
    chmod(box, 0o755)
    os.chown(program, 1234, 0)
    with pytest.raises(ConfigError, match="not protected"):
        rr._require_protected_path(program, "program")


def fake_restic(tmp_path: Path, owner: int) -> tuple[Path, Path]:
    marker = tmp_path / "executed"
    box = tmp_path / "fake"
    box.mkdir()
    program = box / "restic"
    program.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
    chmod(box, 0o755)
    chmod(program, 0o755)
    os.chown(program, owner, 0)
    return program, marker


@real  # builds a real Restic repository; absent Restic is an explicit skip (a failure under FOXDEN_REQUIRE_RESTIC=1)
@needs_root
@pytest.mark.parametrize("command", ["restore", "backup"])
def test_r2_non_root_owned_restic_binary_is_refused_before_it_is_ever_executed(h_factory, tmp_path, command) -> None:
    """PRIVILEGED: under root the binary check precedes `restic version` and the repository open."""
    h = h_factory()
    program, marker = fake_restic(tmp_path, 1234)
    if command == "restore":
        kwargs = h.restore_kwargs("0" * 64, tmp_path / "dest", restic_binary=str(program))
        call = rr.restore
    else:
        kwargs = h.kwargs(restic_binary=str(program))
        call = rr.backup
    with pytest.raises(ConfigError, match="not protected"):
        call(**kwargs)
    assert not marker.exists(), "the unprotected binary was executed as root"


@needs_root
def test_r2_root_owned_protected_binary_still_reaches_execution(tmp_path) -> None:
    program, marker = fake_restic(tmp_path, 0)
    assert rr.validate_binary(str(program)) == program  # accepted; only then may it be run


def test_r2_code_trust_runs_first_for_privileged_backup_and_restore(tmp_path, monkeypatch) -> None:
    """SIMULATED: euid is patched to 0 and the trust check replaced by a sentinel; nothing is executed."""
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    def sentinel() -> None:
        raise ConfigError("sentinel: code trust checked first")

    monkeypatch.setattr(rr, "_require_code_trust", sentinel)
    common = dict(env_file=tmp_path / "missing.env", mode="full-managed", restic_binary="/nonexistent/restic",
                  repository=tmp_path / "repo", expected_repository_id="0" * 64, password_file=tmp_path / "pw",
                  evidence_dir=tmp_path / "evidence")
    with pytest.raises(ConfigError, match="sentinel"):
        rr.backup(**common, source_commit="0" * 40, images_file=tmp_path / "i", quiescence_file=tmp_path / "q",
                  large_data_references=[])
    with pytest.raises(ConfigError, match="sentinel"):
        rr.restore(**common, snapshot_id="0" * 64, destination=tmp_path / "dest", privileged_restore=True)
    assert not (tmp_path / "evidence").exists()


# ============================================================ real Restic
def rich_tree(h: Harness) -> Path:
    """Metadata-rich synthetic content inside the media-config dataset."""
    base = h.data / "media-config"
    (base / "special").mkdir()
    (base / "empty").mkdir()
    (base / "nested" / "deeper").mkdir(parents=True)
    plain = base / "special" / "plain.txt"
    plain.write_text("plain")
    os.link(plain, base / "nested" / "link.txt")
    xfile = base / "special" / "xattr.bin"
    xfile.write_bytes(b"x")
    try:
        os.setxattr(xfile, "user.note", b"hello\n\xff")
        os.setxattr(xfile, "user.empty", b"")
        os.setxattr(base / "nested", rmeta.ACL_DEFAULT, rmeta.PROBE_ACL)
        os.setxattr(plain, rmeta.ACL_ACCESS, rmeta.PROBE_ACL)
    except OSError:
        not_exercised("scratch filesystem lacks xattr/ACL support")
    for path in (plain, xfile, base / "nested", base / "empty"):
        os.utime(path, ns=(STAMP, STAMP + 7))
    chmod(base / "special", 0o2770)
    chmod(base / "empty", 0o1777)
    sbit = base / "special" / "sbit"
    sbit.write_text("s")
    chmod(sbit, 0o4755)
    if IS_ROOT:
        os.chown(xfile, 1234, 5678)
        os.chown(base / "nested", 1234, 5678)
        chmod(sbit, 0o4755)
    # Directory mtimes last (creating entries changed them).
    for directory in (base / "special", base / "nested", base / "nested" / "deeper", base / "empty", base):
        os.utime(directory, ns=(STAMP + 1, STAMP + 3))
    return base


def backup_rich(h: Harness) -> tuple[dict, str]:
    rich_tree(h)
    evidence = h.backup()
    return evidence, evidence["snapshot"]["id"]


def manifest_of(h: Harness, snapshot_id: str) -> dict:
    tag = next(t for t in next(s for s in h.snapshots() if s["id"] == snapshot_id)["tags"]
               if t.startswith("foxden-manifest:"))
    raw = h.restic(h.repo, "dump", snapshot_id, tag.split(":", 1)[1]).stdout
    return json.loads(raw)


def round_trip_feature(h: Harness, destination: Path) -> tuple[dict, dict, Path]:
    """Back up and restore one independently prepared metadata feature."""
    evidence = h.backup()
    snapshot_id = evidence["snapshot"]["id"]
    manifest = manifest_of(h, snapshot_id)
    restored = h.restore(snapshot_id, destination)
    assert restored["restore_status"] == "files-verified"
    assert restored["metadata_fidelity"] in ("verified", "verified-with-declared-limits")
    assert restored["metadata_verification"]["layer2"]["media-config"]["mismatches"] == []
    base = destination / str(h.data / "media-config").lstrip("/")
    return manifest["metadata"]["media-config"]["entries"], restored, base


def skip_unavailable(feature: str, exc: OSError) -> None:
    not_exercised(f"{feature} is unavailable on the scratch filesystem (errno={exc.errno})")


@real
def test_real_hard_links_round_trip_without_requiring_acl(h_factory, tmp_path) -> None:
    h = h_factory()
    base = h.data / "media-config"
    original = base / "hardlink-original.bin"
    linked = base / "hardlink-linked.bin"
    original.write_bytes(b"same inode")
    try:
        os.link(original, linked)
    except OSError as exc:
        skip_unavailable("hard links", exc)

    record, _, restored = round_trip_feature(h, tmp_path / "dest")
    assert record[original.name]["link_group"] == record[linked.name]["link_group"]
    assert record[original.name]["link_group"] is not None
    assert (restored / original.name).stat().st_ino == (restored / linked.name).stat().st_ino


@real
def test_real_binary_and_empty_user_xattrs_round_trip_without_requiring_acl(h_factory, tmp_path) -> None:
    h = h_factory()
    source = h.data / "media-config" / "user-xattrs.bin"
    source.write_bytes(b"x")
    binary = b"hello\n\xff\x00"
    try:
        os.setxattr(source, "user.binary", binary)
        os.setxattr(source, "user.empty", b"")
    except OSError as exc:
        skip_unavailable("binary and empty user xattrs", exc)

    record, _, restored = round_trip_feature(h, tmp_path / "dest")
    assert record[source.name]["xattrs"] == {"user.binary": binary.hex(), "user.empty": ""}
    assert os.getxattr(restored / source.name, "user.binary") == binary
    assert os.getxattr(restored / source.name, "user.empty") == b""


@real
def test_real_special_mode_bits_round_trip_without_requiring_acl(h_factory, tmp_path) -> None:
    h = h_factory()
    base = h.data / "media-config"
    special_dir = base / "setgid-dir"
    sticky_dir = base / "sticky-dir"
    special_dir.mkdir()
    sticky_dir.mkdir()
    special_file = special_dir / "setuid.bin"
    special_file.write_bytes(b"special")
    expected = {special_dir: 0o2770, sticky_dir: 0o1777, special_file: 0o4755}
    for path, mode in expected.items():
        chmod(path, mode)
        if stat.S_IMODE(path.stat().st_mode) != mode:
            not_exercised(f"special mode {mode:o} is unavailable on the scratch filesystem")

    record, _, restored = round_trip_feature(h, tmp_path / "dest")
    for source, mode in expected.items():
        relative = source.relative_to(base).as_posix()
        assert record[relative]["mode"] == mode
        assert stat.S_IMODE((restored / relative).stat().st_mode) == mode


@real
def test_real_nanosecond_timestamps_round_trip_without_requiring_acl(h_factory, tmp_path) -> None:
    h = h_factory()
    base = h.data / "media-config"
    directory = base / "nanoseconds"
    directory.mkdir()
    source = directory / "stamp.bin"
    source.write_bytes(b"timestamp")
    file_stamp = STAMP + 7
    directory_stamp = STAMP + 11
    os.utime(source, ns=(STAMP, file_stamp))
    os.utime(directory, ns=(STAMP, directory_stamp))
    if source.stat().st_mtime_ns != file_stamp or directory.stat().st_mtime_ns != directory_stamp:
        not_exercised("scratch filesystem does not retain the requested nanosecond timestamps")

    record, _, restored = round_trip_feature(h, tmp_path / "dest")
    assert record["nanoseconds/stamp.bin"]["mtime_ns"] == file_stamp
    assert record["nanoseconds"]["mtime_ns"] == directory_stamp
    assert (restored / "nanoseconds" / "stamp.bin").stat().st_mtime_ns == file_stamp
    assert (restored / "nanoseconds").stat().st_mtime_ns == directory_stamp


@real
def test_real_empty_directory_round_trip_without_requiring_acl(h_factory, tmp_path) -> None:
    h = h_factory()
    empty = h.data / "media-config" / "independent-empty"
    empty.mkdir()

    record, _, restored = round_trip_feature(h, tmp_path / "dest")
    assert record[empty.name]["type"] == "dir"
    restored_empty = restored / empty.name
    assert restored_empty.is_dir() and list(restored_empty.iterdir()) == []


@real
@pytest.mark.parametrize(("name", "attribute", "record_field", "target_kind"), [
    ("access", rmeta.ACL_ACCESS, "acl_access", "file"),
    ("default", rmeta.ACL_DEFAULT, "acl_default", "directory"),
])
def test_real_posix_acl_round_trip_is_independent_of_other_features(
        h_factory, tmp_path, name, attribute, record_field, target_kind) -> None:
    h = h_factory()
    target = h.data / "media-config" / f"acl-{name}"
    if target_kind == "directory":
        target.mkdir()
    else:
        target.write_bytes(b"acl")
    try:
        os.setxattr(target, attribute, rmeta.PROBE_ACL)
    except OSError as exc:
        skip_unavailable(f"POSIX {name} ACLs", exc)

    record, _, restored = round_trip_feature(h, tmp_path / "dest")
    assert record[target.name][record_field] == rmeta.PROBE_ACL.hex()
    assert os.getxattr(restored / target.name, attribute) == rmeta.PROBE_ACL


@real
@needs_root
def test_real_numeric_ownership_round_trip_is_independent_of_privileged_xattrs(h_factory, tmp_path) -> None:
    h = h_factory()
    source = h.data / "media-config" / "numeric-owner.bin"
    source.write_bytes(b"owner")
    os.chown(source, 1234, 5678)

    record, restored_evidence, restored = round_trip_feature(h, tmp_path / "dest")
    assert (record[source.name]["uid"], record[source.name]["gid"]) == (1234, 5678)
    details = (restored / source.name).stat()
    assert (details.st_uid, details.st_gid) == (1234, 5678)
    assert restored_evidence["ownership_applied"] is True


@real
@needs_root
def test_real_privileged_xattr_round_trip_is_independent_of_numeric_ownership(h_factory, tmp_path) -> None:
    h = h_factory()
    source = h.data / "media-config" / "privileged-xattr.bin"
    source.write_bytes(b"privileged xattr")
    value = b"trusted\x00value\xff"
    try:
        os.setxattr(source, "trusted.foxden-test", value)
    except OSError as exc:
        skip_unavailable("trusted.* xattrs", exc)

    record, _, restored = round_trip_feature(h, tmp_path / "dest")
    assert record[source.name]["priv_xattrs"]["trusted.foxden-test"] == value.hex()
    assert os.getxattr(restored / source.name, "trusted.foxden-test") == value


@real
def test_real_backup_records_v2_metadata_and_verifies_layer_one(h_factory) -> None:
    h = h_factory()
    evidence, snapshot_id = backup_rich(h)
    manifest = manifest_of(h, snapshot_id)
    assert manifest["schema"] == rs.MANIFEST_SCHEMA_V2
    record = manifest["metadata"]["media-config"]["entries"]
    assert record["special/sbit"]["mode"] == 0o4755 and record["special"]["mode"] == 0o2770
    assert record["empty"]["mode"] == 0o1777 and record["empty"]["type"] == "dir"
    assert record["special/plain.txt"]["link_group"] == record["nested/link.txt"]["link_group"] == "nested/link.txt"
    assert record["special/xattr.bin"]["xattrs"]["user.empty"] == ""
    assert record["nested"]["acl_default"] and record["special/plain.txt"]["acl_access"]
    assert evidence["metadata_capture"]["privileged_capture"] is IS_ROOT
    assert evidence["metadata_verification"]["entries_checked"] > 0
    assert "SECRET" not in json.dumps(evidence)


@real
def test_g1_g2_real_round_trip_has_zero_metadata_mismatches(h_factory, tmp_path, capsys) -> None:
    h = h_factory()
    _, snapshot_id = backup_rich(h)
    restored = h.restore(snapshot_id, tmp_path / "dest")
    assert restored["restore_status"] == "files-verified"
    assert restored["privileged"] is IS_ROOT and restored["ownership_applied"] is IS_ROOT
    if IS_ROOT:  # G1 (PRIVILEGED): ownership, trusted.* and everything else compared
        assert restored["metadata_fidelity"] == "verified" and restored["unsupported_metadata"] == []
        assert restored["metadata_acceptance"] == "full-metadata-verification"
        assert (tmp_path / "dest").stat().st_uid == 0 and stat.S_IMODE((tmp_path / "dest").stat().st_mode) == 0o700
    else:  # G2: own data, declared unprivileged restoration
        assert restored["metadata_fidelity"] == "verified-with-declared-limits"
        assert restored["metadata_acceptance"] == "limited-not-full-acceptance"
        assert any("ownership" in item or "trusted" in item for item in restored["unsupported_metadata"])
    assert restored["dispositions"]["operational_acceptance"]["status"] == "not-granted"
    assert "Metadata fidelity:" in capsys.readouterr().out


TAMPERS = {
    "dir_mode": (lambda d: chmod(d / "special", 0o755), "mode"),
    "default_acl": (lambda d: os.removexattr(d / "nested", rmeta.ACL_DEFAULT), "acl_default"),
    "user_xattr": (lambda d: os.setxattr(d / "special" / "xattr.bin", "user.note", b"other"), "xattr:user.note"),
    "empty_xattr_removed": (lambda d: os.removexattr(d / "special" / "xattr.bin", "user.empty"), "xattr:user.empty"),
    "file_mtime": (lambda d: os.utime(d / "special" / "plain.txt", ns=(STAMP, STAMP)), "mtime_ns"),
    "dir_mtime": (lambda d: os.utime(d / "nested" / "deeper", ns=(STAMP, STAMP)), "mtime_ns"),
    "hardlink_broken": (None, "link_group"),
}


@real
@pytest.mark.parametrize("name", sorted(TAMPERS))
def test_g5_real_tamper_before_verification_is_a_named_field_mismatch(h_factory, tmp_path, monkeypatch, name) -> None:
    h = h_factory()
    _, snapshot_id = backup_rich(h)
    dest = tmp_path / "dest"
    mutate, field = TAMPERS[name]
    base = dest / str(h.data / "media-config").lstrip("/")

    def tamper() -> None:
        if name == "hardlink_broken":
            data = (base / "nested" / "link.txt").read_bytes()
            stamp = (base / "nested" / "link.txt").stat().st_mtime_ns
            mode = stat.S_IMODE((base / "nested" / "link.txt").stat().st_mode)
            os.unlink(base / "nested" / "link.txt")
            (base / "nested" / "link.txt").write_bytes(data)
            chmod(base / "nested" / "link.txt", mode)
            os.utime(base / "nested" / "link.txt", ns=(stamp, stamp))
        else:
            mutate(base)

    original = rr._checkpoint
    monkeypatch.setattr(rr, "_checkpoint", lambda point: tamper() if point == "after-restore" else original(point))
    with pytest.raises(rr.MetadataMismatch, match="differs"):
        rr.restore(**h.restore_kwargs(snapshot_id, dest))
    evidence = h.last_evidence()
    assert evidence["metadata_fidelity"] == "mismatch" and evidence["outcome"] == "failed"
    assert evidence["dispositions"]["restoration_verified"]["status"] == "failed"
    assert evidence["dispositions"]["operational_acceptance"]["status"] == "not-granted"
    assert dest.exists()  # failed restoration evidence and data are preserved
    problems = json.dumps(evidence["failure"])
    assert field.split(":")[0] in problems or field in json.dumps(evidence["metadata_verification"])


@real
def test_r1_real_backup_and_restore_work_on_a_non_utc_host(h_factory, tmp_path) -> None:
    """Genuine Restic run with TZ set to a non-UTC zone: its node times carry a +01:00/+02:00 offset."""
    if not Path("/usr/share/zoneinfo/Europe/Stockholm").exists():
        not_exercised("no zoneinfo database")
    h = h_factory()
    wrapper = h.fake("tzrestic", 'export TZ=Europe/Stockholm')
    listing = h.restic(h.repo, "ls", "--json", "--long", "latest", check=False)  # (no snapshot yet: ignored)
    del listing
    evidence = h.backup(restic_binary=str(wrapper))
    snapshot_id = evidence["snapshot"]["id"]
    # prove the premise: through the wrapper the stored times really carry a non-UTC offset
    import subprocess
    out = subprocess.run([str(wrapper), "-r", str(h.repo), "--no-cache", "ls", "--json", "--long", snapshot_id],
                         env={"PATH": "/usr/bin:/bin", "RESTIC_PASSWORD_FILE": str(h.password_file),
                              "HOME": str(tmp_path)}, capture_output=True, check=True).stdout.decode()
    assert '+01:00"' in out or '+02:00"' in out
    restored = h.restore(snapshot_id, tmp_path / "dest", restic_binary=str(wrapper))
    assert restored["restore_status"] == "files-verified"
    assert restored["metadata_fidelity"] in ("verified", "verified-with-declared-limits")


@real
def test_g7_real_v1_snapshot_restores_as_not_recorded(h_factory, tmp_path, monkeypatch, capsys) -> None:
    h = h_factory()
    original = rr._build_manifest

    def legacy(ctx, evidence):
        manifest = original(ctx, evidence)
        del manifest["metadata"]
        manifest["schema"] = rs.MANIFEST_SCHEMA
        return manifest

    monkeypatch.setattr(rr, "_build_manifest", legacy)
    snapshot_id = h.backup()["snapshot"]["id"]
    restored = h.restore(snapshot_id, tmp_path / "dest")
    assert restored["metadata_fidelity"] == "not-recorded" and restored["restore_status"] == "files-verified"
    assert "METADATA FIDELITY NOT RECORDED" in capsys.readouterr().out


@real
@needs_root
def test_g10_real_destination_stays_root_0700_and_existing_loose_destination_is_refused(h_factory, tmp_path) -> None:
    h = h_factory()
    _, snapshot_id = backup_rich(h)
    loose = tmp_path / "loose"
    loose.mkdir(mode=0o755)
    chmod(loose, 0o755)
    with pytest.raises(ConfigError, match="0700"):
        rr.restore(**h.restore_kwargs(snapshot_id, loose))
    assert list(loose.iterdir()) == []  # nothing was restored into it
    dest = tmp_path / "dest"
    h.restore(snapshot_id, dest)
    details = os.lstat(dest)
    assert details.st_uid == 0 and stat.S_IMODE(details.st_mode) == 0o700


@real
def test_g11_real_oversize_manifest_is_refused_at_backup_not_truncated(h_factory, monkeypatch) -> None:
    h = h_factory()
    monkeypatch.setattr(rr, "MAX_MANIFEST_BYTES", 1024)
    with pytest.raises(ConfigError, match="size cap"):
        h.backup()
    assert h.snapshots() == []  # nothing reached the repository


@real
def test_g_real_unreadable_privilege_flags_are_required_by_restore(h_factory, tmp_path, monkeypatch) -> None:
    h = h_factory()
    snapshot_id = h.backup()["snapshot"]["id"]
    with pytest.raises(ConfigError, match="privileged|--accept-unprivileged-restore"):
        rr.restore(**h.restore_kwargs(snapshot_id, tmp_path / "d", privileged_restore=False,
                                      accept_unprivileged_restore=False))
    assert not (tmp_path / "d").exists()


@real
def test_c6_real_colliding_names_are_refused_on_a_case_insensitive_destination(h_factory, tmp_path, monkeypatch) -> None:
    h = h_factory()
    (h.data / "media-config" / "Name.txt").write_text("a")
    (h.data / "media-config" / "name.txt").write_text("b")
    snapshot_id = h.backup()["snapshot"]["id"]
    real_probe = rmeta.probe_capabilities

    def insensitive(directory, **kwargs):
        result = real_probe(directory, **kwargs)
        result["capabilities"]["case_sensitive"] = rmeta.UNSUPPORTED
        return result

    monkeypatch.setattr(rmeta, "probe_capabilities", insensitive)  # SIMULATED destination behaviour
    dest = tmp_path / "dest"
    with pytest.raises(ConfigError, match="collide"):
        rr.restore(**h.restore_kwargs(snapshot_id, dest))
    assert list(dest.iterdir()) == []  # refused before Restic wrote anything
    monkeypatch.setattr(rmeta, "probe_capabilities", real_probe)
    assert h.restore(snapshot_id, tmp_path / "dest2")["restore_status"] == "files-verified"


@real
def test_c3_real_missing_destination_capability_refuses_before_restore(h_factory, tmp_path, monkeypatch) -> None:
    h = h_factory()
    backup_rich(h)
    snapshot_id = h.snapshots()[-1]["id"]
    real_probe = rmeta.probe_capabilities

    def no_xattr(directory, **kwargs):
        result = real_probe(directory, **kwargs)
        result["capabilities"]["user_xattr"] = rmeta.UNSUPPORTED  # SIMULATED
        return result

    monkeypatch.setattr(rmeta, "probe_capabilities", no_xattr)
    dest = tmp_path / "dest"
    with pytest.raises(ConfigError, match="user_xattr"):
        rr.restore(**h.restore_kwargs(snapshot_id, dest))
    assert list(dest.iterdir()) == []
    evidence = h.last_evidence()
    assert evidence["outcome"] == "failed" and evidence["metadata_fidelity"] != "verified"


# ============================================================ Workstream D: limits and waivers
class FakeCtx:
    mode, with_jellyfin, with_browser = "core", False, False
    repo_info = {"id": "x"}
    groups: set = set()


def _built(raw_manifest: dict) -> bytes:
    import json
    return (json.dumps(raw_manifest, indent=2, sort_keys=True) + "\n").encode()


def test_d_manifest_cap_boundary_is_exact_and_diagnosed(monkeypatch) -> None:
    raw = _built(sample_v2())
    monkeypatch.setattr(rr, "parse_manifest", lambda *a, **k: None)  # isolate the size rule
    monkeypatch.setattr(rr, "MAX_MANIFEST_BYTES", len(raw))
    rr._check_manifest_limits(FakeCtx(), sample_v2(), raw)  # exactly at the cap: accepted
    monkeypatch.setattr(rr, "MAX_MANIFEST_BYTES", len(raw) - 1)
    with pytest.raises(ConfigError, match=r"size cap.*refusing instead of truncating.*entries per dataset"):
        rr._check_manifest_limits(FakeCtx(), sample_v2(), raw)


def test_d_manifest_that_restore_would_refuse_is_refused_before_any_snapshot(monkeypatch) -> None:
    manifest = sample_v2()
    raw = _built(manifest)
    def refuse(*a, **k):
        raise ConfigError("Manifest has too many entries")
    monkeypatch.setattr(rr, "parse_manifest", refuse)
    with pytest.raises(ConfigError, match="would not be accepted by restore.*before any snapshot"):
        rr._check_manifest_limits(FakeCtx(), manifest, raw)


def test_d_restic_safety_cap_is_still_64_mib() -> None:
    assert rs.MAX_MANIFEST_BYTES == 64 * 1024 * 1024 and rr.MAX_MANIFEST_BYTES == rs.MAX_MANIFEST_BYTES


@pytest.mark.parametrize("fidelity,privileged,expected", [
    ("verified", True, "full-metadata-verification"),
    ("verified", False, "not-established"),
    ("verified-with-declared-limits", True, "limited-not-full-acceptance"),
    ("verified-with-declared-limits", False, "limited-not-full-acceptance"),
    ("mismatch", True, "failed"), ("mismatch", False, "failed"),
    ("not-recorded", True, "not-established"), ("not-run", False, "not-established"),
])
def test_d_acceptance_class_never_upgrades_a_limited_result(fidelity, privileged, expected) -> None:
    assert rr._metadata_acceptance(fidelity, privileged) == expected


def _record(**changes) -> dict:
    base = entry("file", 0o644, size=3)
    base.update(changes)
    return {"schema": rmeta.RECORD_SCHEMA, "privileged": False, "unsupported": [rmeta.UNSUPPORTED_PRIVILEGED_XATTRS],
            "entries": {"": entry("dir", 0o755), "f": base}}


UNPRIV = rmeta.Policy(privileged=False, accept_unprivileged=True,
                      declared_limits=frozenset([rmeta.UNSUPPORTED_PRIVILEGED_XATTRS]))


@pytest.mark.parametrize("change,field", [
    ({"mode": 0o600}, "mode"), ({"size": 4}, "size"), ({"mtime_ns": STAMP + 1}, "mtime_ns"),
    ({"xattrs": {"user.a": "00"}}, "xattr:user.a"), ({"type": "dir"}, "type"),
])
def test_d_declared_limits_cannot_conceal_a_real_mismatch(change, field) -> None:
    result = rmeta.compare(_record(), _record(**change), UNPRIV)
    assert result.disposition == "mismatch"
    assert any(field in m.field for m in result.mismatches)


def test_d_declared_limit_that_the_record_does_not_declare_is_a_mismatch() -> None:
    expected = _record()
    expected["unsupported"] = ["acl_default"]
    result = rmeta.compare(expected, _record(), rmeta.Policy(privileged=False, accept_unprivileged=True))
    assert result.disposition == "mismatch"


def test_d_limited_unprivileged_result_is_never_plain_verified() -> None:
    result = rmeta.compare(_record(), _record(), UNPRIV)
    assert result.disposition == "verified-with-declared-limits"
    assert rr._metadata_acceptance(result.disposition, False) == "limited-not-full-acceptance"


def test_d_missing_entry_is_a_mismatch_even_with_declared_limits() -> None:
    actual = _record()
    del actual["entries"]["f"]
    assert rmeta.compare(_record(), actual, UNPRIV).disposition == "mismatch"


@pytest.fixture
def h_factory(tmp_path):
    return lambda **kwargs: Harness(tmp_path, **kwargs)
