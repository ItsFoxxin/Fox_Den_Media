"""Synthetic tests for scripts/recovery_access_probe.py (A1-A5 plus drift, collision, fail-closed cases).

All data is synthetic under pytest's tmp_path with arbitrary high UIDs. The probe forks
and drops privilege, so these tests need root; without root they skip with a
"not-exercised" reason and never count as a pass of the privileged behaviour.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import host_permissions as hp  # noqa: E402
import recovery_access_probe as rap  # noqa: E402
import recovery_metadata as rm  # noqa: E402

IS_ROOT = os.geteuid() == 0
needs_root = pytest.mark.skipif(not IS_ROOT, reason="not-exercised: requires euid 0 (fork/setresuid probes)")
REQUIRE_PRIVILEGED = os.environ.get("FOXDEN_REQUIRE_PRIVILEGED") == "1"

IDS = {"FOXDEN": 20001, "MUSIC": 20002, "MEDIA": 20003, "QBIT": 20004, "JELLYFIN": 20005}


def declared(**overrides: int) -> dict[str, str]:
    values = {"FOXDEN_PUID": str(IDS["FOXDEN"]), "FOXDEN_PGID": str(IDS["FOXDEN"])}
    for role in ("MUSIC", "MEDIA", "QBIT", "JELLYFIN"):
        values[f"{role}_PUID"] = values[f"{role}_PGID"] = str(overrides.get(role, IDS[role]))
    return values


def build_tree(base: Path, values: dict[str, str]) -> dict[str, str]:
    """A synthetic restored tree: secrets 0600 owned by their role, directories 0700, public file 0644."""
    secrets = base / "secrets"
    secrets.mkdir(mode=0o700)
    locations: dict[str, str] = {}
    for name, role in hp.SECRET_ROLES.items():
        path = secrets / name
        path.write_bytes(b"synthetic")
        uid, gid = hp.role_identity(values, role)
        os.chown(path, uid, gid)
        path.chmod(0o600)
        locations[name] = f"secrets/{name}"
    public = secrets / "identity-public.json"
    public.write_bytes(b"{}")
    os.chown(public, IDS["FOXDEN"], IDS["FOXDEN"])
    public.chmod(0o644)
    locations["identity-public.json"] = "secrets/identity-public.json"
    for key, role in hp.DIRECTORY_ROLES.items():
        path = base / "dirs" / key
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        uid, gid = hp.role_identity(values, role)
        os.chown(path, uid, gid)
        path.chmod(0o700)
        locations[key] = f"dirs/{key}"
    return locations


@pytest.fixture
def tree(tmp_path):
    if IS_ROOT and not Path("/proc/self/fd").is_dir():
        if REQUIRE_PRIVILEGED:
            pytest.fail("privileged gate: /proc unavailable")
        pytest.skip("not-exercised: /proc unavailable")
    values = declared()
    root = tmp_path / "restored"
    root.mkdir(mode=0o755)
    locations = build_tree(root, values) if IS_ROOT else {}
    return root, values, locations


def run(root, values, locations, **kwargs):
    identities, reasons = rap.build_identities(values)
    return rap.probe(root, rap.build_contract(locations), identities=identities, unverified=reasons, **kwargs)


def statuses(result, **match):
    return [r for r in result["results"] if all(r.get(k) == v for k, v in match.items())]


# ------------------------------------------------------------------ contract derivation (no root needed)
def test_contract_is_derived_and_complete():
    rows = rap.build_contract({})["rows"]
    positives = [r for r in rows if r["expected"] == "allow"]
    negatives = [r for r in rows if r["expected"] == "deny"]
    assert {r["name"] for r in rows if r["kind"] == "secret"} == set(hp.SECRET_ROLES)
    assert {r["name"] for r in rows if r["kind"] == "dir"} == set(hp.DIRECTORY_ROLES)
    assert len(negatives) == 41  # 9 non-root-owned secrets x 4 other non-root + wireguard key x 5
    assert all(r["identity"] != "ROOT" for r in negatives)
    assert len([r for r in positives if r["kind"] == "dir"]) == len(hp.DIRECTORY_ROLES)
    assert len([r for r in positives if r["kind"] == "secret"]) == len(hp.SECRET_ROLES)
    assert any(r["check"] == "root-owned" and r["name"] == "wireguard-private-key" for r in rows)


def test_new_host_permissions_role_without_coverage_is_refused(monkeypatch):
    monkeypatch.setitem(hp.SECRET_ROLES, "new-secret", "NEWSERVICE")
    with pytest.raises(rap.ProbeError, match="NEWSERVICE"):
        rap.build_contract({})


def test_identities_come_from_declarations_only():
    identities, reasons = rap.build_identities({"FOXDEN_PUID": "10001", "FOXDEN_PGID": "10001", "MEDIA_PUID": "7"})
    assert identities["FOXDEN"].uid == 10001 and identities["ROOT"].uid == 0
    for role in ("MUSIC", "QBIT", "JELLYFIN"):
        assert role in reasons and role not in identities
    assert "MEDIA_PGID" in reasons["MEDIA"]  # half-declared is not declared
    _, reasons = rap.build_identities({"FOXDEN_PUID": "x", "FOXDEN_PGID": "1"})
    assert "FOXDEN" in reasons


def test_no_mutating_mode_is_offered():
    with pytest.raises(TypeError):
        rap.probe("/nonexistent", {"schema": rap.CONTRACT_SCHEMA, "rows": []}, identities={}, mutating=True)


# ------------------------------------------------------------------ A4 not exercised
def test_a4_non_root_is_not_exercised(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    result = run(tmp_path, declared(), {})
    assert result["privileged"] is False and result["disposition"] == "not-exercised"
    assert all(r["status"] == rap.UNVERIFIED for r in result["results"])


# ------------------------------------------------------------------ A1-A3, A5
@needs_root
def test_a1_matching_tree_is_verified_and_a5_tree_unmodified(tree):
    root, values, locations = tree
    before = rm.capture(root)
    result = run(root, values, locations)
    assert result["privileged"] and result["disposition"] == "verified", [r for r in result["results"] if r["status"] != "match"]
    assert result["counts"]["match"] == len(result["results"])
    assert any("ancestor" in text for text in result["limits"])
    assert rm.capture(root) == before


@needs_root
def test_a2_flipped_owner_is_mismatch(tree):
    root, values, locations = tree
    os.chown(root / locations["music-csrf"], 29999, 29999)  # nobody declared
    result = run(root, values, locations)
    assert result["disposition"] == "mismatch"
    bad = statuses(result, name="music-csrf", identity="MUSIC", status=rap.MISMATCH)
    assert bad and bad[0]["actual"] == "deny"


@needs_root
def test_a2_unreadable_directory_is_mismatch(tree):
    root, values, locations = tree
    (root / locations["MEDIA_CONFIG_PATH"]).chmod(0o500)
    result = run(root, values, locations)
    assert result["disposition"] == "mismatch"
    assert statuses(result, name="MEDIA_CONFIG_PATH", status=rap.MISMATCH)


@needs_root
def test_a3_world_readable_secret_is_over_permissive(tree):
    root, values, locations = tree
    (root / locations["portal-secret"]).chmod(0o644)
    result = run(root, values, locations)
    assert result["disposition"] == "over-permissive"
    leaked = statuses(result, name="portal-secret", status=rap.OVER)
    assert {r["identity"] for r in leaked} == {"MUSIC", "MEDIA", "QBIT", "JELLYFIN"}


@needs_root
def test_root_secret_group_readable_is_flagged(tree):
    root, values, locations = tree
    path = root / locations["wireguard-private-key"]
    path.chmod(0o640)
    os.chown(path, 0, IDS["QBIT"])
    result = run(root, values, locations)
    assert result["disposition"] in ("over-permissive", "mismatch")
    assert statuses(result, name="wireguard-private-key", identity="ROOT", status=rap.MISMATCH)
    assert statuses(result, name="wireguard-private-key", identity="QBIT", status=rap.OVER)


@needs_root
def test_named_user_acl_grant_is_over_permissive(tree):
    root, values, locations = tree
    path = root / locations["portal-secret"]
    acl = rm._acl([(1, 6, rm.ACL_UNDEFINED_ID), (2, 4, IDS["MEDIA"]), (4, 0, rm.ACL_UNDEFINED_ID),
                   (0x10, 4, rm.ACL_UNDEFINED_ID), (0x20, 0, rm.ACL_UNDEFINED_ID)])
    try:
        os.setxattr(path, rm.ACL_ACCESS, acl)
    except OSError:
        if REQUIRE_PRIVILEGED:
            pytest.fail("privileged gate: filesystem lacks POSIX ACL support")
        pytest.skip("not-exercised: filesystem lacks POSIX ACL support")
    result = run(root, values, locations)
    assert result["disposition"] == "over-permissive"
    assert [r["identity"] for r in statuses(result, name="portal-secret", status=rap.OVER)] == ["MEDIA"]


# ------------------------------------------------------------------ unverified and fail-closed
@needs_root
def test_undeclared_identity_makes_result_unverified(tree):
    root, values, locations = tree
    for key in ("QBIT_PUID", "QBIT_PGID"):
        del values[key]
    result = run(root, values, locations)
    assert result["disposition"] == "unverified"
    assert "QBIT" in result["unverified_identities"]
    assert all(r["status"] == rap.UNVERIFIED for r in statuses(result, identity="QBIT"))


@needs_root
def test_identity_collision_is_reported_not_proven(tmp_path):
    values = declared(MEDIA=IDS["FOXDEN"])
    root = tmp_path / "restored"
    root.mkdir()
    locations = build_tree(root, values)
    result = run(root, values, locations)
    assert ["FOXDEN", "MEDIA"] in result["collisions"]
    na = statuses(result, status=rap.NA)
    assert na and all(r["identity"] in ("FOXDEN", "MEDIA") and r["expected"] == "deny" for r in na)
    assert result["disposition"] == "verified" and result["counts"]["not-applicable"] == len(na)


@needs_root
def test_missing_symlinked_and_wrong_type_targets(tree):
    root, values, locations = tree
    (root / locations["music-csrf"]).unlink()
    secret = root / locations["jellyfin-api-key"]
    secret.unlink()
    secret.symlink_to("../secrets/portal-secret")
    wrong = root / locations["MEDIA_CONFIG_PATH"]
    wrong.rmdir()
    wrong.write_bytes(b"x")
    result = run(root, values, locations)
    assert result["disposition"] == "mismatch"
    assert statuses(result, name="MEDIA_CONFIG_PATH", identity="MEDIA")[0]["actual"] == "wrong-type"
    for name in ("music-csrf", "jellyfin-api-key"):
        assert all(r["status"] == rap.UNVERIFIED for r in statuses(result, name=name))


@needs_root
def test_path_escape_is_refused_as_unverified(tree):
    root, values, locations = tree
    locations["portal-bootstrap"] = "../outside"
    result = run(root, values, locations)
    assert all(r["status"] == rap.UNVERIFIED for r in statuses(result, name="portal-bootstrap"))


@needs_root
def test_hung_child_fails_closed_and_is_reaped(tree, monkeypatch):
    root, values, locations = tree

    def hang(identity, jobs, keep, out_fd):
        time.sleep(60)
        os._exit(0)

    monkeypatch.setattr(rap, "_child", hang)
    started = time.monotonic()
    result = run(root, values, locations, timeout=0.5)
    assert time.monotonic() - started < 15
    assert result["disposition"] == "unverified"
    assert not any(r["status"] == rap.MATCH and r["check"] in ("read-file", "rwx-dir") for r in result["results"])
    assert any("timeout" in r.get("detail", "") for r in result["results"])
    with pytest.raises(ChildProcessError):
        os.waitpid(-1, os.WNOHANG)  # no stray children left


@needs_root
def test_failed_privilege_drop_fails_closed(tree, monkeypatch):
    root, values, locations = tree

    def boom(*args):
        raise PermissionError("denied")

    monkeypatch.setattr(os, "setresuid", boom)  # inherited by the forked child
    result = run(root, values, locations)
    assert result["disposition"] == "unverified"
    assert all(r["status"] != rap.MATCH for r in statuses(result, expected="deny"))


@needs_root
def test_supplementary_groups_of_the_parent_are_not_inherited(tree):
    """A secret readable only through a group the parent holds must stay unreadable to the child."""
    root, values, locations = tree
    path = root / locations["portal-secret"]
    os.chown(path, IDS["FOXDEN"], 30000)
    path.chmod(0o640)
    previous = os.getgroups()
    os.setgroups([0, 30000])
    try:
        result = run(root, values, locations)
    finally:
        os.setgroups(previous)
    assert result["disposition"] == "verified", [r for r in result["results"] if r["status"] != "match"]
    assert statuses(result, name="portal-secret", identity="MEDIA", status=rap.MATCH)


@needs_root
def test_reversible_privilege_drop_is_unverified(tree, monkeypatch):
    root, values, locations = tree
    real = os.setresuid

    def pretend_regain(ruid, euid, suid):
        if (ruid, euid, suid) == (0, 0, 0):
            return None  # the attempt to regain root "succeeds"
        return real(ruid, euid, suid)

    monkeypatch.setattr(os, "setresuid", pretend_regain)
    result = run(root, values, locations)
    assert result["disposition"] == "unverified"
    assert not any(r["status"] == rap.MATCH and r["check"] in ("read-file", "rwx-dir") for r in result["results"])
    assert any("reversible" in r.get("detail", "") or "ProbeError" in r.get("detail", "") for r in result["results"])


@needs_root
def test_child_that_closes_pipe_but_does_not_exit_is_killed(tree, monkeypatch):
    root, values, locations = tree

    def linger(identity, jobs, keep, out_fd):
        os.write(out_fd, b'{"ok": true, "results": []}')
        os.close(out_fd)
        time.sleep(60)
        os._exit(0)

    monkeypatch.setattr(rap, "_child", linger)
    started = time.monotonic()
    result = run(root, values, locations, timeout=0.5)
    assert time.monotonic() - started < 30
    assert result["disposition"] != "verified"
    with pytest.raises(ChildProcessError):
        os.waitpid(-1, os.WNOHANG)


@needs_root
def test_nul_bytes_and_bad_root_are_unverified_not_exceptions(tree):
    root, values, locations = tree
    locations["music-csrf"] = "secrets/mu\0sic"
    result = run(root, values, locations)
    assert all(r["status"] == rap.UNVERIFIED for r in statuses(result, name="music-csrf"))
    missing = run(root / "does-not-exist", values, locations)
    assert missing["disposition"] == "unverified" and missing["counts"]["match"] == 0
    assert "restored root" in missing["results"][0]["detail"]


def test_every_directory_role_is_a_read_write_compose_mount():
    """rwx-dir applies R|W|X to all DIRECTORY_ROLES: pin that none of them is a read-only mount."""
    lines = (ROOT / "deploy" / "compose.yaml").read_text().splitlines()
    for key in hp.DIRECTORY_ROLES:
        mounts = [line for line in lines if "${" + key in line and ("target:" in line or "source:" in line)]
        assert mounts, f"{key} is not mounted in compose.yaml"
        assert not any("read_only: true" in line for line in mounts), key


@needs_root
def test_ancestor_traversal_is_recorded_but_never_gates(tree):
    """Docker resolves host sources as root: a private in-tree ancestor must not fail a leaf-inode row."""
    root, values, locations = tree
    (root / "secrets").chmod(0o700)  # root-owned, as host_permissions keeps it
    result = run(root, values, locations)
    assert result["disposition"] == "verified"
    positive = statuses(result, name="music-csrf", identity="MUSIC")[0]
    assert positive["status"] == rap.MATCH and positive["ancestors_traversable"] is False
    (root / "secrets").chmod(0o755)
    again = statuses(run(root, values, locations), name="music-csrf", identity="MUSIC")[0]
    assert again["ancestors_traversable"] is True
    assert "informational" in result["ancestor_traversal"]


def test_compose_declares_no_supplementary_groups():
    """The probe models services with an empty supplementary group list; a group_add must be modelled first."""
    assert "group_add" not in (ROOT / "deploy" / "compose.yaml").read_text()
    assert rap.SUPPLEMENTARY_GROUPS.startswith("none")
