"""Synthetic tests for scripts/recovery_metadata.py (T1-T9, C1-C6).

All data is synthetic and lives under pytest's tmp_path. Privilege-dependent
tests are *skipped with a "not-exercised" reason* when the process is not root,
and tests that need an unprivileged identity are skipped when running as root,
so a skip can never be mistaken for a pass of the privileged behaviour.
"""
from __future__ import annotations

import copy
import errno
import os
import shutil
import stat
import sys
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import recovery_metadata as rm  # noqa: E402
import restic_safety  # noqa: E402

IS_ROOT = os.geteuid() == 0
needs_root = pytest.mark.skipif(not IS_ROOT, reason="not-exercised: requires euid 0 (privileged behaviour)")
needs_nonroot = pytest.mark.skipif(IS_ROOT, reason="not-exercised: requires an unprivileged euid")

STAMP = 1_700_000_000_123_456_789


@pytest.fixture(scope="module")
def host_probe(tmp_path_factory):
    return rm.probe_capabilities(tmp_path_factory.mktemp("probe"))


def chmod(path: Path | str, mode: int) -> None:
    """Synthetic fixture modes (setuid/setgid/sticky, group/other bits) are the subject under test."""
    Path(path).chmod(mode)


def lenient(**kwargs) -> rm.Policy:
    """Declared-limits policy that a test run can satisfy at either privilege level."""
    declared = frozenset(kwargs.pop("declared_limits", ())) | \
        (frozenset() if IS_ROOT else frozenset({rm.UNSUPPORTED_PRIVILEGED_XATTRS}))
    return rm.Policy(accept_unprivileged=True, declared_limits=declared, **kwargs)


REQUIRE_PRIVILEGED = os.environ.get("FOXDEN_REQUIRE_PRIVILEGED") == "1"


def need(probe, *keys):
    for key in keys:
        if probe["capabilities"][key] != rm.SUPPORTED:
            if REQUIRE_PRIVILEGED:
                pytest.fail(f"privileged gate: scratch filesystem lacks {key}")
            pytest.skip(f"not-exercised: scratch filesystem lacks {key}")


def write(path: Path, data: bytes = b"data", mode: int = 0o644) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    chmod(path, mode)
    return path


def clone(src: Path, dst: Path) -> None:
    """Simulated faithful restore: apply every recorded attribute to a fresh tree."""
    record = rm.capture(src)
    entries = record["entries"]
    dst.mkdir()
    groups: dict[str, Path] = {}
    for rel, item in entries.items():
        target = dst / rel if rel else dst
        if item["type"] == "dir":
            if rel:
                target.mkdir()
        elif item["link_group"] and item["link_group"] in groups:
            os.link(groups[item["link_group"]], target)
        else:
            shutil.copyfile(src / rel, target)
            if item["link_group"]:
                groups[item["link_group"]] = target
    for rel, item in sorted(entries.items(), key=lambda kv: kv[0].count("/") * -1 if kv[0] else 1):
        target = dst / rel if rel else dst
        if IS_ROOT:
            os.chown(target, item["uid"], item["gid"])
        for name, value in item["xattrs"].items():
            os.setxattr(target, name, bytes.fromhex(value))
        for attr, name in (("acl_access", rm.ACL_ACCESS), ("acl_default", rm.ACL_DEFAULT)):
            if item[attr] is not None:
                os.setxattr(target, name, bytes.fromhex(item[attr]))
        chmod(target, item["mode"])
        os.utime(target, ns=(item["mtime_ns"], item["mtime_ns"]))


def tree(root: Path) -> Path:
    root.mkdir()
    write(root / "plain.txt")
    write(root / "sub" / "deep" / "file.bin", b"x" * 10)
    (root / "empty").mkdir()
    (root / "sub" / "emptier").mkdir()
    return root


def fields(result: rm.Comparison) -> set[tuple[str, str]]:
    return {(m.path, m.field) for m in result.mismatches}


# ------------------------------------------------------------------ T1-T4
def test_t1_exact_special_modes(tmp_path):
    root = tmp_path / "t"
    root.mkdir()
    write(root / "setuid", mode=0o4755)
    write(root / "setgid", mode=0o2755)
    for name, mode in (("sticky", 0o1777), ("sgdir", 0o2770)):
        (root / name).mkdir()
        chmod(root / name, mode)
    entries = rm.capture(root)["entries"]
    assert entries["setuid"]["mode"] == 0o4755
    assert entries["setgid"]["mode"] == 0o2755
    assert entries["sticky"]["mode"] == 0o1777
    assert entries["sgdir"]["mode"] == 0o2770


def test_t2_nanosecond_mtime_on_files_and_directories(tmp_path):
    root = tree(tmp_path / "t")
    os.utime(root / "plain.txt", ns=(STAMP, STAMP + 1))
    os.utime(root / "empty", ns=(STAMP, STAMP + 3))
    entries = rm.capture(root)["entries"]
    assert entries["plain.txt"]["mtime_ns"] == STAMP + 1
    assert entries["empty"]["mtime_ns"] == STAMP + 3
    shifted = rm.capture(root)
    shifted["entries"]["plain.txt"]["mtime_ns"] += 1
    assert ("plain.txt", "mtime_ns") in fields(rm.compare(rm.capture(root), shifted, lenient()))


def test_t3_empty_and_nested_directories(tmp_path):
    entries = rm.capture(tree(tmp_path / "t"))["entries"]
    assert {"", "empty", "sub", "sub/deep", "sub/emptier"} <= {k for k, v in entries.items() if v["type"] == "dir"}
    assert entries["empty"]["type"] == "dir" and entries["sub/emptier"]["type"] == "dir"


def test_t4_hard_link_groups(tmp_path, host_probe):
    need(host_probe, "hardlink")
    root = tree(tmp_path / "t")
    os.link(root / "plain.txt", root / "sub" / "alias.txt")
    os.link(root / "plain.txt", root / "alias2.txt")
    entries = rm.capture(root)["entries"]
    group = {k for k, v in entries.items() if v["link_group"]}
    assert group == {"plain.txt", "sub/alias.txt", "alias2.txt"}
    assert {entries[k]["link_group"] for k in group} == {"alias2.txt"}
    assert entries["sub/deep/file.bin"]["link_group"] is None


# ------------------------------------------------------------------ T5, T6
def test_t5_acl_access_and_default_round_trip(tmp_path, host_probe):
    need(host_probe, "posix_acl_access", "posix_acl_default")
    src = tree(tmp_path / "src")
    os.setxattr(src / "plain.txt", rm.ACL_ACCESS, rm.PROBE_ACL)
    os.setxattr(src / "empty", rm.ACL_DEFAULT, rm.PROBE_ACL)
    entry = rm.capture(src)["entries"]
    assert bytes.fromhex(entry["plain.txt"]["acl_access"]) == os.getxattr(src / "plain.txt", rm.ACL_ACCESS)
    assert bytes.fromhex(entry["empty"]["acl_default"]) == os.getxattr(src / "empty", rm.ACL_DEFAULT)
    dst = tmp_path / "dst"
    clone(src, dst)
    assert rm.compare(rm.capture(src), rm.capture(dst), lenient()).mismatches == ()


def test_t6_user_xattrs_including_empty_value(tmp_path, host_probe):
    need(host_probe, "user_xattr", "user_xattr_empty")
    src = tree(tmp_path / "src")
    os.setxattr(src / "plain.txt", "user.note", b"hello")
    os.setxattr(src / "plain.txt", "user.empty", b"")
    os.setxattr(src / "empty", "user.dir", b"\x00\xff")
    entry = rm.capture(src)["entries"]
    assert entry["plain.txt"]["xattrs"] == {"user.empty": "", "user.note": b"hello".hex()}
    assert entry["empty"]["xattrs"] == {"user.dir": "00ff"}
    dst = tmp_path / "dst"
    clone(src, dst)
    assert rm.compare(rm.capture(src), rm.capture(dst), lenient()).mismatches == ()


# ------------------------------------------------------------------ T7 tampers
def faithful(tmp_path, host_probe):
    """Source tree with every attribute class (as far as the scratch fs allows) plus a faithful clone."""
    src = tree(tmp_path / "src")
    if host_probe["capabilities"]["hardlink"] == rm.SUPPORTED:
        os.link(src / "plain.txt", src / "linked.txt")
    chmod(src / "empty", 0o2750)
    if host_probe["capabilities"]["user_xattr"] == rm.SUPPORTED:
        os.setxattr(src / "plain.txt", "user.note", b"v")
    if host_probe["capabilities"]["posix_acl_default"] == rm.SUPPORTED:
        os.setxattr(src / "sub", rm.ACL_DEFAULT, rm.PROBE_ACL)
    os.utime(src / "sub", ns=(STAMP, STAMP))
    dst = tmp_path / "dst"
    clone(src, dst)
    policy = lenient()
    assert rm.compare(rm.capture(src), rm.capture(dst), policy).disposition in {
        "verified", "verified-with-declared-limits"}
    return src, dst, policy


def check_tamper(tmp_path, host_probe, mutate, expect, requires=()):
    need(host_probe, *requires)
    src, dst, policy = faithful(tmp_path, host_probe)
    expected = rm.capture(src)
    mutate(dst)
    result = rm.compare(expected, rm.capture(dst), policy)
    assert result.disposition == "mismatch"
    assert expect in fields(result), fields(result)


def test_t7_directory_mode(tmp_path, host_probe):
    check_tamper(tmp_path, host_probe, lambda d: chmod(d / "empty", 0o750), ("empty", "mode"))


def test_t7_file_mode_setuid_bit(tmp_path, host_probe):
    check_tamper(tmp_path, host_probe, lambda d: chmod(d / "plain.txt", 0o4644), ("plain.txt", "mode"))


def test_t7_default_acl(tmp_path, host_probe):
    check_tamper(tmp_path, host_probe, lambda d: os.removexattr(d / "sub", rm.ACL_DEFAULT),
                 ("sub", "acl_default"), requires=("posix_acl_default",))


def test_t7_user_xattr_changed(tmp_path, host_probe):
    check_tamper(tmp_path, host_probe, lambda d: os.setxattr(d / "plain.txt", "user.note", b"other"),
                 ("plain.txt", "xattr:user.note"), requires=("user_xattr",))


def test_t7_user_xattr_removed(tmp_path, host_probe):
    check_tamper(tmp_path, host_probe, lambda d: os.removexattr(d / "plain.txt", "user.note"),
                 ("plain.txt", "xattr:user.note"), requires=("user_xattr",))


def test_t7_file_and_directory_mtimes(tmp_path, host_probe):
    check_tamper(tmp_path, host_probe, lambda d: os.utime(d / "plain.txt", ns=(STAMP, STAMP)), ("plain.txt", "mtime_ns"))


def test_t7_directory_mtime(tmp_path, host_probe):
    check_tamper(tmp_path, host_probe, lambda d: os.utime(d / "sub", ns=(STAMP + 1, STAMP + 1)), ("sub", "mtime_ns"))


def test_t7_broken_hard_link(tmp_path, host_probe):
    def break_link(d):
        data = (d / "linked.txt").read_bytes()
        os.unlink(d / "linked.txt")
        (d / "linked.txt").write_bytes(data)
        chmod(d / "linked.txt", 0o644)
    src, dst, policy = faithful(tmp_path, host_probe)
    need(host_probe, "hardlink")
    expected = rm.capture(src)
    break_link(dst)
    mtime = expected["entries"]["linked.txt"]["mtime_ns"]
    os.utime(dst / "linked.txt", ns=(mtime, mtime))
    result = rm.compare(expected, rm.capture(dst), policy)
    assert ("linked.txt", "link_group") in fields(result) or ("plain.txt", "link_group") in fields(result)


def test_t7_missing_and_extra_entries(tmp_path, host_probe):
    src, dst, policy = faithful(tmp_path, host_probe)
    expected = rm.capture(src)
    shutil.rmtree(dst / "sub" / "emptier")
    (dst / "stray").mkdir()
    assert {("sub/emptier", "entry"), ("stray", "entry")} <= fields(rm.compare(expected, rm.capture(dst), policy))


def test_t7_size_change(tmp_path, host_probe):
    check_tamper(tmp_path, host_probe, lambda d: (d / "plain.txt").write_bytes(b"longer than before"),
                 ("plain.txt", "size"))


@needs_root
def test_t7_ownership_privileged(tmp_path, host_probe):
    need(host_probe, "chown")
    src, dst, _ = faithful(tmp_path, host_probe)
    expected = rm.capture(src)
    os.chown(dst / "plain.txt", 12345, 23456)
    result = rm.compare(expected, rm.capture(dst), rm.Policy(privileged=True))
    assert {("plain.txt", "uid"), ("plain.txt", "gid")} <= fields(result)


@needs_root
def test_privileged_capture_reads_trusted_xattr(tmp_path, host_probe):
    need(host_probe, "trusted_xattr")
    src = tree(tmp_path / "src")
    os.setxattr(src / "plain.txt", "trusted.foxden", b"t")
    record = rm.capture(src)
    assert record["privileged"] and record["unsupported"] == []
    assert record["entries"]["plain.txt"]["priv_xattrs"] == {"trusted.foxden": b"t".hex()}
    dst = tmp_path / "dst"
    clone(src, dst)
    assert ("plain.txt", "priv_xattr:trusted.foxden") in fields(rm.compare(record, rm.capture(dst), rm.Policy(privileged=True)))


@needs_nonroot
def test_unprivileged_capture_lists_unsupported_and_refuses_undeclared(tmp_path):
    src = tree(tmp_path / "src")
    record = rm.capture(src)
    assert not record["privileged"] and record["unsupported"] == [rm.UNSUPPORTED_PRIVILEGED_XATTRS]
    with pytest.raises(rm.PolicyError):  # undeclared limited comparison is refused
        rm.compare(record, record)
    undeclared = rm.compare(record, record, rm.Policy(accept_unprivileged=True))
    assert undeclared.disposition == "mismatch"  # backup-side limitation not declared by name
    declared = rm.compare(record, record, rm.Policy(accept_unprivileged=True,
                                                    declared_limits=frozenset({rm.UNSUPPORTED_PRIVILEGED_XATTRS})))
    assert declared.disposition == "verified-with-declared-limits"
    assert any("ownership" in line for line in declared.skipped)


# ------------------------------------------------------------------ T8, T9
@pytest.mark.parametrize("kind", ["symlink", "broken-symlink", "fifo", "socket"])
def test_t8_symlink_and_special_files_refused(tmp_path, kind):
    import socket
    root = tree(tmp_path / "t")
    if kind == "symlink":
        os.symlink("plain.txt", root / "x")
    elif kind == "broken-symlink":
        os.symlink("/nonexistent-target", root / "x")
    elif kind == "fifo":
        os.mkfifo(root / "x")
    else:
        s = socket.socket(socket.AF_UNIX)
        s.bind(str(root / "x"))
        s.close()
    with pytest.raises(rm.MetadataError, match="regular files and directories"):
        rm.capture(root)


def test_t8_symlink_root_refused(tmp_path):
    real = tree(tmp_path / "real")
    os.symlink(real, tmp_path / "link")
    with pytest.raises(rm.MetadataError):
        rm.capture(tmp_path / "link")


def test_t9_non_utf8_name_refused(tmp_path):
    root = tree(tmp_path / "t")
    try:
        os.close(os.open(os.fsencode(root) + b"/bad\xff.txt", os.O_CREAT | os.O_WRONLY, 0o600))
    except OSError:
        pytest.skip("not-exercised: scratch filesystem rejects non-UTF-8 names")
    with pytest.raises(rm.MetadataError, match="UTF-8"):
        rm.capture(root)


@pytest.mark.parametrize("name", ["line\nbreak", "tab\tname", "bell\x07"])
def test_t9_control_character_names_refused(tmp_path, name):
    root = tree(tmp_path / "t")
    write(root / name)
    with pytest.raises(rm.MetadataError, match="control"):
        rm.capture(root)


def test_t9_unicode_names_are_encoded_deterministically(tmp_path):
    root = tree(tmp_path / "t")
    write(root / "café ☃.txt")
    record = rm.capture(root)
    assert rm.to_canonical(record) == rm.to_canonical(rm.from_canonical(rm.to_canonical(record)))
    assert b"caf\\u00e9" in rm.to_canonical(record)


# ------------------------------------------------------------------ serialization and policy
def test_canonical_serialization_round_trip_and_strictness(tmp_path):
    record = rm.capture(tree(tmp_path / "t"))
    data = rm.to_canonical(record)
    assert rm.from_canonical(data) == record
    assert data == rm.to_canonical(copy.deepcopy(record))
    with pytest.raises(rm.MetadataError):
        rm.from_canonical(data.replace(b"foxden-recovery-metadata/1", b"foxden-recovery-metadata/9"))
    with pytest.raises(rm.MetadataError):
        rm.from_canonical(b" " + data)  # not canonical
    broken = copy.deepcopy(record)
    broken["entries"]["plain.txt"]["acl_access"] = "XYZ"
    with pytest.raises(rm.MetadataError):
        rm.to_canonical(broken)
    extra = copy.deepcopy(record)
    extra["entries"]["plain.txt"]["surprise"] = 1
    with pytest.raises(rm.MetadataError):
        rm.to_canonical(extra)


def test_size_and_entry_caps_refuse_instead_of_truncating(tmp_path):
    root = tree(tmp_path / "t")
    with pytest.raises(rm.MetadataError, match="cap"):
        rm.to_canonical(rm.capture(root), max_bytes=100)
    with pytest.raises(rm.MetadataError, match="cap"):
        rm.capture(root, max_entries=3)


def test_excluded_paths_are_skipped(tmp_path):
    record = rm.capture(tree(tmp_path / "t"), excluded={"sub"})
    assert not any(k.startswith("sub") for k in record["entries"])


def test_mtime_tolerance_requires_probe_and_owner_exception(tmp_path):
    src = tree(tmp_path / "t")
    expected = rm.capture(src)
    actual = copy.deepcopy(expected)
    actual["entries"]["plain.txt"]["mtime_ns"] += 500
    exact = rm.compare(expected, actual, lenient())
    assert ("plain.txt", "mtime_ns") in fields(exact)  # no implicit tolerance
    declaration = {"owner_exception": "EXC-1", "reason": "2s granularity filesystem"}
    coarse = {"mtime_granularity_ns": 2_000_000_000}
    exact_probe = {"mtime_granularity_ns": 1}
    for policy, probe in (
            (lenient(mtime_tolerance_ns=1000), coarse),  # no declaration
            (lenient(mtime_tolerance_ns=1000, tolerance_declaration=declaration), exact_probe),
            (lenient(mtime_tolerance_ns=1000, tolerance_declaration=declaration), None),
            (lenient(mtime_tolerance_ns=-1), coarse)):
        with pytest.raises(rm.PolicyError):
            rm.compare(expected, actual, policy, probe)
    ok = lenient(mtime_tolerance_ns=1000, tolerance_declaration=declaration)
    result = rm.compare(expected, actual, ok, coarse)
    assert result.mismatches == () and result.disposition == "verified-with-declared-limits"
    assert result.to_evidence(ok)["tolerance_declaration"] == declaration
    actual["entries"]["plain.txt"]["mtime_ns"] += 5000
    assert ("plain.txt", "mtime_ns") in fields(rm.compare(expected, actual, ok, coarse))


def test_evidence_never_contains_xattr_or_acl_values(tmp_path, host_probe):
    need(host_probe, "user_xattr")
    src, dst, policy = faithful(tmp_path, host_probe)
    expected = rm.capture(src)
    os.setxattr(dst / "plain.txt", "user.note", b"SECRETVALUE")
    evidence = rm.compare(expected, rm.capture(dst), policy).to_evidence(policy)
    assert "SECRETVALUE" not in repr(evidence) and b"SECRETVALUE".hex() not in repr(evidence)


# ------------------------------------------------------------------ C1-C4 capability probe
def test_c1_probe_reports_every_capability_on_scratch_fs(host_probe):
    assert set(host_probe["capabilities"]) == set(rm.CAPABILITY_KEYS)
    assert host_probe["mtime_granularity_ns"] >= 1
    assert host_probe["capabilities"]["hardlink"] == rm.SUPPORTED
    assert host_probe["capabilities"]["special_bits"] == rm.SUPPORTED


@needs_nonroot
def test_c1_privileged_capabilities_not_exercised_unprivileged(host_probe):
    assert host_probe["capabilities"]["chown"] == rm.NOT_EXERCISED
    assert host_probe["capabilities"]["trusted_xattr"] == rm.NOT_EXERCISED


@needs_root
def test_c1_privileged_capabilities_exercised_as_root(tmp_path):
    probe = rm.probe_capabilities(tmp_path)
    assert probe["capabilities"]["chown"] in (rm.SUPPORTED, rm.UNSUPPORTED)
    assert probe["capabilities"]["trusted_xattr"] in (rm.SUPPORTED, rm.UNSUPPORTED)


def test_c1_probe_detects_missing_capabilities(tmp_path, monkeypatch):
    def refuse_xattr(*args, **kwargs):
        raise OSError(errno.ENOTSUP, "no xattr")

    def refuse_link(*args, **kwargs):
        raise OSError(errno.EPERM, "no hard links")

    monkeypatch.setattr(os, "setxattr", refuse_xattr)
    monkeypatch.setattr(os, "link", refuse_link)
    probe = rm.probe_capabilities(tmp_path)
    caps = probe["capabilities"]
    assert (caps["user_xattr"], caps["user_xattr_empty"], caps["posix_acl_access"], caps["posix_acl_default"],
            caps["hardlink"]) == (rm.UNSUPPORTED,) * 5


def test_c1_probe_detects_case_and_normalization_folding(tmp_path, monkeypatch):
    real = rm._create_file

    def folding(path: str) -> None:
        head, tail = os.path.split(path)
        real(os.path.join(head, unicodedata.normalize("NFC", tail).casefold()))

    monkeypatch.setattr(rm, "_create_file", folding)
    caps = rm.probe_capabilities(tmp_path)["capabilities"]
    assert caps["case_sensitive"] == rm.UNSUPPORTED
    assert caps["normalization_preserving"] == rm.UNSUPPORTED


def test_c1_probe_case_sensitive_on_posix_scratch(host_probe):
    assert host_probe["capabilities"]["case_sensitive"] == rm.SUPPORTED
    assert host_probe["capabilities"]["normalization_preserving"] == rm.SUPPORTED


def test_c2_destination_left_unchanged_after_probe(tmp_path):
    empty = tmp_path / "dest"
    empty.mkdir()
    rm.probe_capabilities(empty)
    assert os.listdir(empty) == []
    populated = tmp_path / "other"
    write(populated / "keep.txt")
    rm.probe_capabilities(populated)
    assert os.listdir(populated) == ["keep.txt"]


def test_c2_probe_cleans_up_after_internal_failure(tmp_path, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(rm, "_run_probes", boom)
    with pytest.raises(RuntimeError):
        rm.probe_capabilities(tmp_path)
    assert os.listdir(tmp_path) == []


def test_c2_probe_refuses_symlink_or_missing_directory(tmp_path):
    os.symlink(tmp_path, tmp_path / "link")
    for bad in (tmp_path / "link", tmp_path / "nope"):
        with pytest.raises(rm.MetadataError):
            rm.probe_capabilities(bad)


def probe_with(**overrides):
    caps = {key: rm.SUPPORTED for key in rm.CAPABILITY_KEYS}
    caps.update(overrides)
    return {"schema": rm.PROBE_SCHEMA, "privileged": True, "device": 1, "mtime_granularity_ns": 1, "capabilities": caps}


def rich_record(tmp_path, host_probe):
    need(host_probe, "user_xattr", "hardlink")
    src = tree(tmp_path / "t")
    os.setxattr(src / "plain.txt", "user.note", b"v")
    os.link(src / "plain.txt", src / "twin.txt")
    chmod(src / "empty", 0o2750)
    return rm.capture(src)


def test_c3_missing_required_capability_refuses_before_restore(tmp_path, host_probe):
    record = rich_record(tmp_path, host_probe)
    policy = rm.Policy(privileged=False, accept_unprivileged=True)
    assert rm.require_capabilities(record, probe_with(), policy)["required"] == [
        "hardlink", "special_bits", "user_xattr"]
    for key in ("user_xattr", "hardlink", "special_bits"):
        for status in (rm.UNSUPPORTED, rm.NOT_EXERCISED):
            with pytest.raises(rm.CapabilityError, match=key):
                rm.require_capabilities(record, probe_with(**{key: status}), policy)
    with pytest.raises(rm.CapabilityError, match="mtime_exact"):
        rm.require_capabilities(record, probe_with() | {"mtime_granularity_ns": 2_000_000_000}, policy)
    with pytest.raises(rm.CapabilityError, match="malformed"):
        rm.require_capabilities(record, {"schema": "other"}, policy)


def test_c3_only_needed_capabilities_are_required(tmp_path):
    record = rm.capture(tree(tmp_path / "t"))
    result = rm.require_capabilities(record, probe_with(user_xattr=rm.UNSUPPORTED, hardlink=rm.UNSUPPORTED,
                                                        posix_acl_access=rm.UNSUPPORTED),
                                     rm.Policy(privileged=False, accept_unprivileged=True))
    assert result["required"] == []


def test_c4_declared_limitation_is_copied_to_evidence(tmp_path, host_probe):
    record = rich_record(tmp_path, host_probe)
    policy = lenient(privileged=False, declared_limits={"user_xattr"})
    evidence = rm.require_capabilities(record, probe_with(user_xattr=rm.UNSUPPORTED), policy)
    assert evidence["declared_unsupported"] == ["user_xattr"]
    comparison = rm.compare(record, record, policy)
    assert comparison.disposition == "verified-with-declared-limits"
    assert "user_xattr" in comparison.to_evidence(policy)["declared_limits"]
    # declaring one limitation does not waive a different missing capability
    with pytest.raises(rm.CapabilityError, match="hardlink"):
        rm.require_capabilities(record, probe_with(user_xattr=rm.UNSUPPORTED, hardlink=rm.UNSUPPORTED), policy)


# ------------------------------------------------------------------ C5, C6
def test_c5_drift_guard_defaults_match_restic_safety():
    assert rm.DEFAULT_PROTECTED_COMPONENTS == frozenset(restic_safety.PROTECTED_COMPONENTS)
    assert rm.DEFAULT_PROTECTED_SUFFIXES == tuple(restic_safety.PROTECTED_SUFFIXES)


@pytest.mark.parametrize("rel", [
    "state/x.db", "state/X.DB", "state/x.Sqlite3", "state/Y.TORRENT", "state/z.FastResume", "x/a.DB-WAL",
    "BT_backup/a", "bt_backup/a", "BT_BACKUP/a", "data/BT_Backup/deep/file",
    unicodedata.normalize("NFD", "café.db"), unicodedata.normalize("NFC", "café.DB"),
])
def test_c5_casefold_protected_names_refused_for_exclusion(rel):
    assert rm.is_protected(rel)
    with pytest.raises(rm.MetadataError, match="protected"):
        rm.check_exclusion_name(rel)


@pytest.mark.parametrize("rel", ["state/readme.txt", "state/db", "BT_backups/a", "media/dbx", "x.dbz"])
def test_c5_unprotected_names_are_not_refused(rel):
    assert not rm.is_protected(rel)
    rm.check_exclusion_name(rel)


def test_c5_custom_protected_set_is_honoured_with_folding():
    assert rm.is_protected("A/CACHE/x", components={"cache"}, suffixes=())
    assert not rm.is_protected("A/other/x", components={"cache"}, suffixes=())


def test_c6_case_and_normalization_collisions_found():
    nfc, nfd = unicodedata.normalize("NFC", "café"), unicodedata.normalize("NFD", "café")
    assert rm.find_name_collisions(["a/File", "a/file", "b/other"]) == [["a/File", "a/file"]]
    assert rm.find_name_collisions([f"d/{nfc}", f"d/{nfd}"]) == [sorted([f"d/{nfc}", f"d/{nfd}"])]
    assert rm.find_name_collisions(["Dir/x", "dir/y"]) == []  # distinct leaves are not colliding files
    assert rm.find_name_collisions(["Dir", "dir", "Dir/x", "dir/x"]) == [["Dir", "dir"], ["Dir/x", "dir/x"]]
    assert rm.find_name_collisions(["a/b", "a/c"]) == []


def test_c6_collisions_refused_unless_destination_proven_case_sensitive():
    names = ["a/File", "a/file"]
    for caps in ({"case_sensitive": rm.UNSUPPORTED}, {"case_sensitive": rm.NOT_EXERCISED},
                 {"normalization_preserving": rm.UNSUPPORTED}, {"case_sensitive": rm.UNSUPPORTED,
                                                               "normalization_preserving": rm.UNSUPPORTED}):
        with pytest.raises(rm.CapabilityError, match="collide"):
            rm.refuse_collisions(names, probe_with(**caps))
    assert rm.refuse_collisions(names, probe_with()) == [names]  # provably case-sensitive: allowed
    assert rm.refuse_collisions(["a", "b"], probe_with(case_sensitive=rm.UNSUPPORTED)) == []


def test_c6_require_capabilities_refuses_colliding_manifest_on_case_insensitive_probe(tmp_path):
    root = tree(tmp_path / "t")
    write(root / "Name.txt")
    write(root / "name.txt")
    record = rm.capture(root)
    policy = rm.Policy(privileged=False, accept_unprivileged=True)
    with pytest.raises(rm.CapabilityError, match="collide"):
        rm.require_capabilities(record, probe_with(case_sensitive=rm.UNSUPPORTED), policy)
    assert rm.require_capabilities(record, probe_with(), policy)["required"] == []


def test_c6_collision_cannot_be_waived_by_declaration(tmp_path):
    root = tree(tmp_path / "t")
    write(root / "Name.txt")
    write(root / "name.txt")
    policy = rm.Policy(privileged=False, accept_unprivileged=True,
                       declared_limits=frozenset({"case_sensitive", "normalization_preserving"}))
    with pytest.raises(rm.CapabilityError, match="collide"):
        rm.require_capabilities(rm.capture(root), probe_with(case_sensitive=rm.UNSUPPORTED), policy)


# ------------------------------------------------------------------ review findings (PR #115 independent review)
def test_privileged_gate_requires_root_when_requested():
    """CI sets FOXDEN_REQUIRE_PRIVILEGED=1 on its root step so privileged tests cannot silently skip."""
    if not REQUIRE_PRIVILEGED:
        pytest.skip("not-exercised: privileged gate not requested (FOXDEN_REQUIRE_PRIVILEGED unset)")
    assert IS_ROOT, "privileged gate requested but the process is not euid 0"


def linked_record(tmp_path, host_probe):
    need(host_probe, "hardlink")
    root = tree(tmp_path / "t")
    os.link(root / "plain.txt", root / "alias.txt")
    os.link(root / "plain.txt", root / "zeta.txt")
    return rm.capture(root)


@pytest.mark.parametrize("mutate", [
    lambda e: e["zeta.txt"].update(link_group="sub"),                  # head is a directory
    lambda e: e["zeta.txt"].update(link_group="missing"),              # head absent
    lambda e: e["zeta.txt"].update(link_group=7),                      # not a string
    lambda e: e["alias.txt"].update(link_group="zeta.txt"),            # head not the minimum member
    lambda e: e["alias.txt"].update(link_group="plain.txt"),           # head's own group is another entry
    lambda e: [e[k].update(link_group=None) for k in ("alias.txt", "zeta.txt")],  # singleton group left
    lambda e: e["sub"].update(link_group="alias.txt"),                 # directory in a group
])
def test_n4_hand_made_hard_link_groups_are_rejected(tmp_path, host_probe, mutate):
    record = linked_record(tmp_path, host_probe)
    assert rm.from_canonical(rm.to_canonical(record)) == record
    mutate(record["entries"])
    with pytest.raises(rm.MetadataError):
        rm.validate_record(record)


def test_n2_hard_link_with_names_outside_the_tree_is_refused(tmp_path, host_probe):
    need(host_probe, "hardlink")
    root = tree(tmp_path / "t")
    write(tmp_path / "outside.txt")
    os.link(tmp_path / "outside.txt", root / "inside.txt")
    with pytest.raises(rm.MetadataError, match="outside the captured tree"):
        rm.capture(root)


def test_n2_hard_link_to_an_excluded_path_is_refused(tmp_path, host_probe):
    need(host_probe, "hardlink")
    root = tree(tmp_path / "t")
    os.link(root / "plain.txt", root / "sub" / "alias.txt")
    with pytest.raises(rm.MetadataError, match="outside the captured tree"):
        rm.capture(root, excluded={"sub"})
    assert "plain.txt" in rm.capture(root)["entries"]  # fully inside: fine


def test_n3_pre_1970_timestamp_is_refused_at_capture(tmp_path):
    root = tree(tmp_path / "t")
    try:
        os.utime(root / "plain.txt", ns=(-5_000_000_000, -5_000_000_000))
    except OSError:
        pytest.skip("not-exercised: scratch filesystem rejects pre-1970 timestamps")
    with pytest.raises(rm.MetadataError, match="before 1970"):
        rm.capture(root)


def swap_during_capture(monkeypatch, victim: str, action):
    real = rm._xattrs
    done = []

    def hooked(path, privileged):
        result = real(path, privileged)
        if path.endswith("/" + victim) and not done:
            done.append(True)
            action()
        return result

    monkeypatch.setattr(rm, "_xattrs", hooked)


def test_n5_directory_swapped_for_symlink_is_not_followed(tmp_path, monkeypatch):
    root = tree(tmp_path / "t")
    outside = tree(tmp_path / "outside")
    write(outside / "leaked.txt")

    def swap():
        shutil.move(root / "sub", tmp_path / "moved")
        os.symlink(outside, root / "sub")

    swap_during_capture(monkeypatch, "sub", swap)
    with pytest.raises(rm.MetadataError, match="ELOOP|ENOTDIR|changed"):
        rm.capture(root)


def test_n5_directory_replaced_by_another_directory_is_refused(tmp_path, monkeypatch):
    root = tree(tmp_path / "t")

    def swap():
        shutil.move(root / "sub", tmp_path / "moved")
        (root / "sub").mkdir()

    swap_during_capture(monkeypatch, "sub", swap)
    with pytest.raises(rm.MetadataError, match="changed during capture"):
        rm.capture(root)


def test_n5_file_replaced_during_capture_is_refused(tmp_path, monkeypatch):
    root = tree(tmp_path / "t")

    def swap():
        os.unlink(root / "plain.txt")
        os.symlink("/etc/hostname", root / "plain.txt")

    swap_during_capture(monkeypatch, "plain.txt", swap)
    with pytest.raises(rm.MetadataError, match="changed during capture"):
        rm.capture(root)


def test_n5_excessive_nesting_is_refused(tmp_path):
    root = tmp_path / "t"
    current = root
    for _ in range(rm.MAX_DEPTH + 3):
        current = current / "d"
    current.mkdir(parents=True) if len(str(current)) < 3800 else pytest.skip("not-exercised: path too long")
    with pytest.raises(rm.MetadataError, match="too deep"):
        rm.capture(root)
