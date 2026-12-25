"""Synthetic tests I1-I14 for scripts/rehearsal_isolation.py. No Docker, NAS, Restic or real secrets."""
from __future__ import annotations

import copy
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import rehearsal_isolation as ri
from rehearsal_isolation import IsolationError

PROD_ENV = {
    "COMPOSE_PROJECT_NAME": "foxden-prod-custom",
    "FOXDEN_BIND_IP": "0.0.0.0", "QBIT_BIND_IP": "0.0.0.0",
    "FOXDEN_PORT": "8080", "QBIT_WEB_PORT": "8081",
    "FOXDEN_PUID": "1000", "FOXDEN_PGID": "100", "MUSIC_PUID": "1000005",
    "TZ": "Europe/Berlin", "JELLYFIN_IMAGE": "jellyfin/jellyfin:10.11@sha256:" + "a" * 64,
    "FOXDEN_APP_MEMORY_LIMIT": "1g",
    "PORTAL_OIDC_CLIENT_SECRET_FILE": "/prod/oidc",
    "PORTAL_OIDC_ISSUER": "https://idp.example.invalid",
    "MUSICBRAINZ_CONTACT": "ops@example.invalid",
    "BRAND_NEW_PROD_KEY": "x",
    "FOXDEN_SECRETS_DIR": "/prod/secrets", "MUSIC_CONFIG_PATH": "/prod/music",
    "WIREGUARD_ENDPOINT_PORT": "51820",
}


def make_env(tmp_path: Path, **kw):
    dest = tmp_path / "rehearsal"
    return dest, ri.build_rehearsal_env(PROD_ENV, dest, project_name="foxden-rehearsal-ab12cd34", **kw)


def good_model(root: Path, project: str = "foxden-rehearsal-ab12cd34") -> dict:
    return {
        "name": project,
        "services": {
            "portal": {"image": "portal:1", "ports": [{"host_ip": "127.0.0.1", "published": "18080", "target": 8080}],
                       "volumes": [{"type": "bind", "source": str(root / "portal-config"), "target": "/config"}],
                       "environment": {"WIREGUARD_ADDRESSES": "CHANGE_ME_X"}},
            "gluetun": {"image": "g:1", "cap_add": ["NET_ADMIN"], "devices": [{"source": "/dev/net/tun", "target": "/dev/net/tun"}]},
        },
        "networks": {"platform": {"name": f"{project}_platform", "internal": True}},
        "volumes": {},
        "secrets": {},
    }


# I1 ---------------------------------------------------------------------------------------
def test_i1_allow_list_drops_unknown_production_keys_and_lists_them(tmp_path):
    _, env = make_env(tmp_path)
    assert "BRAND_NEW_PROD_KEY" not in env.values and "BRAND_NEW_PROD_KEY" in env.dropped_keys
    assert "MUSICBRAINZ_CONTACT" in env.dropped_keys
    assert set(env.passed_through) >= {"FOXDEN_PUID", "FOXDEN_PGID", "MUSIC_PUID", "TZ", "JELLYFIN_IMAGE", "FOXDEN_APP_MEMORY_LIMIT"}
    assert env.values["FOXDEN_PUID"] == "1000"
    assert "example.invalid" not in json.dumps(env.values)
    assert "ops@" not in json.dumps(env.dropped_keys)  # names only


# I2 ---------------------------------------------------------------------------------------
def test_i2_path_and_file_keys_never_pass_through(tmp_path):
    prod = dict(PROD_ENV, SOMETHING_FILE="/x", OTHER_DIR="/y", TZ="/etc/passwd", JELLYFIN_IMAGE="/abs/path")
    env = ri.build_rehearsal_env(prod, tmp_path / "r", project_name="foxden-rehearsal-ab12cd34")
    for key in ("SOMETHING_FILE", "OTHER_DIR", "PORTAL_OIDC_CLIENT_SECRET_FILE"):
        assert key not in env.values
    assert {"TZ", "JELLYFIN_IMAGE"} <= set(env.rejected_values)
    assert "/prod/" not in json.dumps(env.values)
    assert env.values["PORTAL_OIDC_ISSUER"] == "" and env.values["PORTAL_AUTH_MODE"] == "local"


# I3 ---------------------------------------------------------------------------------------
def test_i3_bind_addresses_forced_to_loopback(tmp_path):
    _, env = make_env(tmp_path)
    assert env.values["FOXDEN_BIND_IP"] == env.values["QBIT_BIND_IP"] == "127.0.0.1"
    assert env.values["QBIT_URL"] == "http://127.0.0.1:1"


# I4 ---------------------------------------------------------------------------------------
def test_i4_ports_distinct_from_production_and_each_other(tmp_path):
    _, env = make_env(tmp_path)
    assert len(set(env.ports.values())) == 3 and not set(env.ports.values()) & ri.production_ports(PROD_ENV)
    with pytest.raises(IsolationError):
        ri.plan_ports(PROD_ENV, {"FOXDEN_PORT": 8080})
    with pytest.raises(IsolationError):
        ri.plan_ports(PROD_ENV, {"FOXDEN_PORT": 19000, "QBIT_WEB_PORT": 19000})
    with pytest.raises(IsolationError):
        ri.plan_ports({"FOXDEN_PORT": "18080"}, None)  # production already uses the default
    with pytest.raises(IsolationError):
        ri.plan_ports(PROD_ENV, {"FOXDEN_PORT": 80})
    with pytest.raises(IsolationError):
        ri.plan_ports(PROD_ENV, {"BOGUS": 20000})


# I5 ---------------------------------------------------------------------------------------
def test_i5_roles_absent_from_archive_never_keep_production_paths(tmp_path):
    dest, env = make_env(tmp_path, restored_roles=["music-config"])
    assert env.values["MUSIC_CONFIG_PATH"] == str(dest / "music-config")
    for variable in ri.ROLE_VARIABLES.values():
        assert env.values[variable].startswith(str(dest) + os.sep), variable
    assert env.values["FOXDEN_SECRETS_DIR"] == str(dest / "fresh" / "foxden-secrets")
    assert env.values["TORRENT_DATA_PATH"] == str(dest / "synthetic" / "torrent-data")
    with pytest.raises(IsolationError):
        ri.build_rehearsal_env(PROD_ENV, dest, project_name="foxden-rehearsal-ab12cd34", restored_roles=["nope"])
    with pytest.raises(IsolationError):
        ri.build_rehearsal_env(PROD_ENV, "relative/path", project_name="foxden-rehearsal-ab12cd34")


# I6 ---------------------------------------------------------------------------------------
def test_i6_project_name_unique_per_run():
    names = {ri.generate_project_name()[0] for _ in range(20)}
    assert len(names) == 20
    assert all(ri.PROJECT_NAME_RE.fullmatch(n) for n in names)
    name, op = ri.generate_project_name("0123456789abcdef")
    assert name == "foxden-rehearsal-01234567" and op == "0123456789abcdef"
    with pytest.raises(IsolationError):
        ri.generate_project_name("XYZ")


# I7 ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["foxden-media", "foxden-rehearsal", "foxden-rehearsal-", "Foxden-Rehearsal-abcd",
                                 "foxden-rehearsal-ab", "foxden-rehearsal--abcd", "other-abcd1234",
                                 "foxden-rehearsal-abcd/../x", "foxden-rehearsal-" + "a" * 42, "", None])
def test_i7_validator_refuses_malformed_names(bad):
    with pytest.raises(IsolationError):
        ri.validate_project_name(bad)


def test_i7_validator_refuses_production_env_name():
    assert ri.validate_project_name("foxden-rehearsal-ab12cd34") == "foxden-rehearsal-ab12cd34"
    with pytest.raises(IsolationError):
        ri.validate_project_name("foxden-rehearsal-ab12cd34", ["FOXDEN-REHEARSAL-AB12CD34"])
    with pytest.raises(IsolationError):
        ri.build_rehearsal_env({"COMPOSE_PROJECT_NAME": "foxden-rehearsal-ab12cd34"}, "/tmp/x", project_name="foxden-rehearsal-ab12cd34")


# I8 ---------------------------------------------------------------------------------------
def test_i8_overlap_equal_ancestor_descendant(tmp_path):
    prod = tmp_path / "prod"
    prod.mkdir()
    for label, path, rel in (("eq", prod, "equal"), ("inside", prod / "sub", "descendant"),
                             ("above", tmp_path, "ancestor")):
        res = ri.compute_overlaps({"dest": path}, {"role": prod})
        assert not res.ok and res.production_paths_reused and res.overlaps[0].relation == rel, label
    assert ri.compute_overlaps({"dest": tmp_path / "rehearsal"}, {"role": prod}).ok
    with pytest.raises(IsolationError):
        ri.require_no_overlap(ri.compute_overlaps({"dest": prod / "x"}, {"role": prod}))


def test_i8_overlap_symlink_and_casefold(tmp_path):
    prod = tmp_path / "Prod"
    prod.mkdir()
    link = tmp_path / "link"
    link.symlink_to(prod)
    assert not ri.compute_overlaps({"dest": link / "inner"}, {"role": prod}).ok
    assert not ri.compute_overlaps({"dest": tmp_path / "PROD" / "x"}, {"role": prod}).ok
    assert not ri.compute_overlaps({"dest": tmp_path / "pród"}, {"role": tmp_path / "pród"}).ok  # NFC/NFD
    with pytest.raises(IsolationError):
        ri.refuse_symlink_components(link / "inner")
    ri.refuse_symlink_components(prod / "inner")
    with pytest.raises(IsolationError):
        ri.compute_overlaps({"dest": "relative"}, {})
    assert not ri.compute_overlaps({"dest": "/"}, {"role": prod}).ok  # filesystem root


def _bind_mount(src, dst):
    """Real bind mount, or skip when the environment cannot create one (needs CAP_SYS_ADMIN)."""
    dst.mkdir(exist_ok=True)
    proc = subprocess.run(["mount", "--bind", str(src), str(dst)], capture_output=True, text=True)
    if proc.returncode != 0:
        message = f"not-exercised: bind mount not permitted here: {proc.stderr.strip()[:80]}"
        if os.environ.get("FOXDEN_REQUIRE_PRIVILEGED") == "1":
            pytest.fail(f"{message} (FOXDEN_REQUIRE_PRIVILEGED=1 forbids skipping this capability)", pytrace=False)
        pytest.skip(message)


def test_i8_overlap_bind_mount_alias_real(tmp_path):
    prod = tmp_path / "prod"
    (prod / "data").mkdir(parents=True)
    alias = tmp_path / "alias"
    _bind_mount(prod, alias)
    try:
        assert ri.compute_overlaps({"dest": tmp_path / "other"}, {"role": prod}).ok  # control
        for label, path, rel in (("eq", alias, "equal"), ("inside", alias / "data", "descendant"),
                                 ("not-yet-created", alias / "data" / "new" / "deeper", "descendant")):
            res = ri.compute_overlaps({"dest": path}, {"role": prod})
            assert not res.ok and res.production_paths_reused and res.overlaps[0].relation == rel, label
        # Exclusive (restore/rollback root) alias of production, and production as alias of rehearsal.
        assert not ri.compute_overlaps({"dest": tmp_path / "other"}, {"role": prod}, {"restore": alias / "r"}).ok
        assert not ri.compute_overlaps({"dest": alias}, {"role": prod / "data"}).ok
    finally:
        subprocess.run(["umount", str(alias)], capture_output=True)


def test_i8_overlap_alias_identity_synthetic(tmp_path, monkeypatch):
    """Portable negative test: model an alias by faking kernel identity (no mount privileges needed)."""
    prod, alias, other = tmp_path / "prod", tmp_path / "alias", tmp_path / "other"
    for d in (prod, alias, other):
        d.mkdir()
    real_stat = os.stat
    fake = {str(prod): (7, 4242), str(alias): (7, 4242)}

    def fake_stat(path, *a, **kw):
        st = real_stat(path, *a, **kw)
        key = os.fspath(path)
        if key in fake:
            return os.stat_result((st.st_mode, fake[key][1], fake[key][0], st.st_nlink, st.st_uid, st.st_gid,
                                   st.st_size, 0, 0, 0))
        return st

    monkeypatch.setattr(ri.os, "stat", fake_stat)
    assert not ri.compute_overlaps({"dest": alias / "x"}, {"role": prod}).ok
    assert ri.compute_overlaps({"dest": other / "x"}, {"role": prod}).ok


def test_i8_overlap_unidentifiable_path_fails_closed(tmp_path, monkeypatch):
    prod = tmp_path / "prod"
    prod.mkdir()
    real_stat = os.stat

    def deny(path, *a, **kw):
        if os.fspath(path) == str(prod):
            raise PermissionError("denied")
        return real_stat(path, *a, **kw)

    monkeypatch.setattr(ri.os, "stat", deny)
    with pytest.raises(IsolationError):
        ri.compute_overlaps({"dest": tmp_path / "rehearsal"}, {"role": prod})


def test_i8_overlap_exclusive_paths(tmp_path):
    reh, prod = tmp_path / "reh", tmp_path / "prod"
    paths = {"archive": tmp_path / "backup", "report": tmp_path / "report.json",
             "env": reh / "rehearsal.env", "restore": tmp_path / "restore", "rollback": tmp_path / "rollback"}
    assert ri.compute_overlaps({"dest": reh}, {"p": prod}, paths).ok
    for label, bad in (("archive", reh / "x"), ("rollback", tmp_path / "restore" / "deep"),
                       ("report", prod / "r.json")):
        mutated = dict(paths, **{label: bad})
        if label == "archive":
            mutated["archive"] = reh  # equal to rehearsal root
        res = ri.compute_overlaps({"dest": reh}, {"p": prod}, mutated)
        assert not res.ok, label
    # restore vs rollback nested
    assert not ri.compute_overlaps({"dest": reh}, {}, dict(paths, rollback=tmp_path / "restore" / "r")).ok


# I9 ---------------------------------------------------------------------------------------
def test_i9_external_credentials_replaced_and_leak_detected(tmp_path):
    plan = ri.classify_credentials(["wireguard-private-key", "oidc-client-secret", "portal-secret"])
    assert plan.external == ("oidc-client-secret", "wireguard-private-key")
    assert ri.synthetic_secret("wireguard-private-key").startswith(b"REHEARSAL-SYNTHETIC-UNUSABLE-")
    with pytest.raises(IsolationError):
        ri.synthetic_secret("portal-secret")
    prod_dir, root = tmp_path / "prodsecrets", tmp_path / "reh"
    prod_dir.mkdir()
    (root / "fresh").mkdir(parents=True)
    (prod_dir / "wireguard-private-key").write_bytes(b"SYNTHETIC-PRODUCTION-KEY\n")
    (root / "fresh" / "wireguard-private-key").write_bytes(ri.synthetic_secret("wireguard-private-key"))
    assert ri.find_leaked_credentials(prod_dir, root) == []
    ri.require_no_leaked_credentials(prod_dir, root)
    (root / "fresh" / "renamed-copy").write_bytes(b"SYNTHETIC-PRODUCTION-KEY\n")  # leaked under a different name
    assert ri.find_leaked_credentials(prod_dir, root) == ["wireguard-private-key"]
    with pytest.raises(IsolationError) as exc:
        ri.require_no_leaked_credentials(prod_dir, root)
    assert "SYNTHETIC-PRODUCTION-KEY" not in str(exc.value)


def test_i9_disable_consumers_option():
    plan = ri.classify_credentials(["wireguard-private-key"], external_action="disable-consumers")
    row = plan.inventory()[0]
    assert row["action"] == "disable-consumers" and row["consumers"] == ["gluetun", "qbittorrent"]
    with pytest.raises(IsolationError):
        ri.classify_credentials([], external_action="keep")


# I10 --------------------------------------------------------------------------------------
def test_i10_internal_secrets_listed_by_name_only_and_unknown_fails_closed():
    plan = ri.classify_credentials(["qbit-password", "music-csrf", "identity-public.json", "mystery-token"])
    assert plan.internal == ("music-csrf", "qbit-password") and plan.public == ("identity-public.json",)
    assert plan.unknown == ("mystery-token",) and not plan.ok
    with pytest.raises(IsolationError):
        ri.require_classified(plan)
    assert all(set(row) <= {"name", "class", "action", "consumers"} for row in plan.inventory())


def test_i10_every_repo_secret_role_is_classified():
    import host_permissions
    unclassified = (set(host_permissions.SECRET_ROLES) | host_permissions.PUBLIC_FILES) - set(ri.CREDENTIAL_CLASSES)
    assert not unclassified, f"new secret(s) need a rehearsal classification: {sorted(unclassified)}"
    assert not set(ri.CREDENTIAL_CLASSES) - set(host_permissions.SECRET_ROLES) - host_permissions.PUBLIC_FILES
    assert ri.ROLE_VARIABLES == {k: v for k, v in __import__("migration").PATH_ROLES.items()}


# I11 --------------------------------------------------------------------------------------
def make_root(tmp_path: Path, project="foxden-rehearsal-ab12cd34", op="ab12cd34ef"):
    root = tmp_path / "reh"
    (root / "data").mkdir(parents=True)
    marker = ri.build_marker(project, op, [str(root)], "0" * 64, "2026-12-07T00:00:00Z")
    ri.write_marker(root, marker)
    return root, project, op


def test_i11_teardown_plan_matches_only_its_own_project(tmp_path):
    root, project, op = make_root(tmp_path)
    plan = ri.teardown_plan(root, project, op)
    assert plan.ok and plan.directories == (str(root.resolve()),)
    cmd = plan.compose_down_command
    assert cmd == ("docker", "compose", "-p", project, "down") and "-v" not in cmd and "prune" not in " ".join(cmd)
    assert plan.resource_label_filter == f"label=com.docker.compose.project={project}"
    assert plan.as_dict()["plan_only"] is True
    other = ri.teardown_plan(root, "foxden-rehearsal-ffff0000", op)
    assert not other.ok and "marker-belongs-to-another-rehearsal" in other.refusals
    assert not ri.teardown_plan(root, project, "ffff0000ee").ok
    with pytest.raises(IsolationError):
        ri.teardown_plan(root, "foxden-media", op)
    assert (root / "data").exists()  # planning deletes nothing


# I12 --------------------------------------------------------------------------------------
def test_i12_teardown_refuses_symlink_mountpoint_foreign_marker(tmp_path, monkeypatch):
    root, project, op = make_root(tmp_path)
    link = tmp_path / "linkroot"
    link.symlink_to(root)
    assert "root-is-symlink" in ri.teardown_plan(link, project, op).refusals
    (root / "data" / "evil").symlink_to("/")
    assert any(r.startswith("symlink-inside-root") for r in ri.teardown_plan(root, project, op).refusals)
    (root / "data" / "evil").unlink()
    monkeypatch.setattr(os.path, "ismount", lambda p: str(p) == str(root))
    assert "root-is-mount-point" in ri.teardown_plan(root, project, op).refusals
    monkeypatch.undo()
    nested = root / "data"
    monkeypatch.setattr(os.path, "ismount", lambda p: str(p) == str(nested))
    assert any(r.startswith("mount-point-inside-root") for r in ri.teardown_plan(root, project, op).refusals)
    monkeypatch.undo()
    # foreign / absent / malformed / symlinked marker
    (root / ri.MARKER_NAME).write_text("not json")
    assert not ri.teardown_plan(root, project, op).ok
    (root / ri.MARKER_NAME).unlink()
    assert not ri.teardown_plan(root, project, op).ok
    (root / ri.MARKER_NAME).symlink_to(tmp_path / "elsewhere")
    assert not ri.teardown_plan(root, project, op).ok
    (root / ri.MARKER_NAME).unlink()
    ri.write_marker(root, ri.build_marker(project, op, ["/somewhere/else"], "0" * 64, "t"))
    assert "root-not-listed-in-marker" in ri.teardown_plan(root, project, op).refusals
    (root / ri.MARKER_NAME).unlink()
    ri.write_marker(root, ri.build_marker(project, op, [str(root)], "0" * 64, "t"))
    assert ri.teardown_plan(root, project, op).ok
    assert "root-overlaps-production" in ri.teardown_plan(root, project, op, {"p": root.parent}).refusals
    with pytest.raises(FileExistsError):
        ri.write_marker(root, {})


# I13 --------------------------------------------------------------------------------------
def test_i13_env_written_only_after_checks_mode_0600_atomic(tmp_path):
    dest, env = make_env(tmp_path)
    out = tmp_path / "out" / "rehearsal.env"
    ok_overlap = ri.compute_overlaps(env.role_paths, {"p": tmp_path / "prod"}, {"env": out})
    ok_creds = ri.classify_credentials(["portal-secret"])
    bad_overlap = ri.compute_overlaps({"dest": tmp_path / "prod" / "x"}, {"p": tmp_path / "prod"})
    with pytest.raises(IsolationError):
        ri.write_rehearsal_env(out, env, bad_overlap, ok_creds)
    with pytest.raises(IsolationError):
        ri.write_rehearsal_env(out, env, ok_overlap, ri.classify_credentials(["mystery"]))
    assert not out.exists() and not out.parent.exists() or not list(out.parent.iterdir())
    # F-6: result must cover this env's paths and output file, and include production input.
    with pytest.raises(IsolationError):
        ri.write_rehearsal_env(out, env, ri.compute_overlaps({"dest": dest}, {"p": tmp_path / "prod"}), ok_creds)
    with pytest.raises(IsolationError):
        ri.write_rehearsal_env(out, env, ri.compute_overlaps(env.role_paths, {}, {"env": out}), ok_creds)
    with pytest.raises(IsolationError):
        ri.write_rehearsal_env(tmp_path / "other.env", env, ok_overlap, ok_creds)
    seen = {}
    real_replace = os.replace
    os.replace = lambda src, dst: (seen.update(mode=stat.S_IMODE(os.stat(src).st_mode)), real_replace(src, dst))[1]
    try:
        old = os.umask(0)  # even with a permissive umask the temp file is never group/world readable
        try:
            ri.write_rehearsal_env(out, env, ok_overlap, ok_creds)
        finally:
            os.umask(old)
    finally:
        os.replace = real_replace
    assert seen["mode"] == 0o600
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert not [p for p in out.parent.iterdir() if p.name != out.name]  # no temp file left
    from foxden import load_env
    loaded = load_env(out)
    assert loaded["COMPOSE_PROJECT_NAME"] == "foxden-rehearsal-ab12cd34" and loaded["FOXDEN_BIND_IP"] == "127.0.0.1"
    with pytest.raises(IsolationError):  # never overwrites
        ri.write_rehearsal_env(out, env, ok_overlap, ok_creds)
    link = tmp_path / "out" / "lnk.env"
    link.symlink_to(tmp_path / "victim")
    with pytest.raises(IsolationError):
        ri.write_rehearsal_env(link, env, ok_overlap, ok_creds)
    assert not (tmp_path / "victim").exists()


# I14 --------------------------------------------------------------------------------------
def test_i14_production_paths_reused_is_computed(tmp_path):
    dest, env = make_env(tmp_path)
    clean = ri.compute_overlaps({"dest": dest}, {"p": tmp_path / "prod"})
    dirty = ri.compute_overlaps({"dest": tmp_path / "prod" / "d"}, {"p": tmp_path / "prod"})
    creds = ri.classify_credentials(["portal-secret"])
    model = ri.verify_compose_model(good_model(dest), expected_project=env.project_name, rehearsal_root=dest,
                                    production_paths={"p": tmp_path / "prod"})
    good = ri.build_evidence(env, clean, creds, model, operation_id="ab12cd34ef")
    assert good["production_paths_reused"] is False and good["isolation_verified"] is True
    bad = ri.build_evidence(env, dirty, creds, model, operation_id="ab12cd34ef")
    assert bad["production_paths_reused"] is True and bad["isolation_verified"] is False
    assert ri.build_evidence(env, clean, creds, None, operation_id="ab12cd34ef")["isolation_verified"] is False
    no_prod = ri.build_rehearsal_env(None, dest, project_name=env.project_name)
    assert ri.build_evidence(no_prod, clean, creds, model, operation_id="ab12cd34ef")["isolation_verified"] is False
    assert good["operational_acceptance"] == "not-granted"
    blob = json.dumps(good)
    assert "example.invalid" not in blob and "/prod/" not in blob


# Compose model verifier (JSON fixtures; K-series wiring comes in WP-B05-3) ---------------------
def codes(report):
    return {v.code for v in report.violations}


def test_model_positive(tmp_path):
    dest = tmp_path / "reh"
    rep = ri.verify_compose_model(good_model(dest), expected_project="foxden-rehearsal-ab12cd34", rehearsal_root=dest,
                                  production_paths={"cfg": tmp_path / "prod"})
    assert rep.ok, rep.violations
    assert rep.summary["services"]["portal"]["bind_sources"] == ["portal-config"]
    assert str(dest) not in json.dumps(rep.as_dict())  # relative only


def mutate(dest, fn):
    model = good_model(dest)
    fn(model)
    return model


@pytest.mark.parametrize("code,fn", [
    ("project-name-mismatch", lambda m: m.update(name="foxden-rehearsal-zzzz9999")),
    ("project-name-production", lambda m: m.update(name="foxden-media")),
    ("project-name-missing", lambda m: m.pop("name")),
    ("non-loopback-port", lambda m: m["services"]["portal"].update(ports=[{"host_ip": "0.0.0.0", "published": "18080", "target": 80}])),
    ("non-loopback-port", lambda m: m["services"]["portal"].update(ports=["18080:80"])),
    ("port-production", lambda m: m["services"]["portal"].update(ports=[{"host_ip": "127.0.0.1", "published": "8080", "target": 80}])),
    ("port-unpinned", lambda m: m["services"]["portal"].update(ports=[{"host_ip": "127.0.0.1", "published": "", "target": 80}])),
    ("network-mode-host", lambda m: m["services"]["portal"].update(network_mode="host")),
    ("privileged", lambda m: m["services"]["portal"].update(privileged=True)),
    ("cap-add", lambda m: m["services"]["portal"].update(cap_add=["SYS_ADMIN"])),
    ("pid-host", lambda m: m["services"]["portal"].update(pid="host")),
    ("device", lambda m: m["services"]["portal"].update(devices=[{"source": "/dev/sda"}])),
    ("fixed-container-name", lambda m: m["services"]["portal"].update(container_name="portal")),
    ("docker-socket", lambda m: m["services"]["portal"]["volumes"].append({"type": "bind", "source": "/var/run/docker.sock", "target": "/s"})),
    ("source-outside-rehearsal-root", lambda m: m["services"]["portal"]["volumes"].append({"type": "bind", "source": "/etc", "target": "/e"})),
    ("source-overlaps-production", lambda m: m["services"]["portal"]["volumes"].append({"type": "bind", "source": "PRODSUB", "target": "/p"})),
    ("external-network", lambda m: m["networks"].update(shared={"name": "prod_net", "external": True})),
    ("unprefixed-network", lambda m: m["networks"].update(shared={"name": "prod_net"})),
    ("external-volume", lambda m: m["volumes"].update(v={"name": "x", "external": True})),
    ("unprefixed-volume", lambda m: m["volumes"].update(v={"name": "somevol"})),
    ("external-secret", lambda m: m["secrets"].update(s={"external": True})),
    ("source-outside-rehearsal-root", lambda m: m["secrets"].update(s={"file": "/prod/secrets/wireguard-private-key"})),
    ("wireguard-not-placeholder", lambda m: m["services"]["portal"]["environment"].update(WIREGUARD_ADDRESSES="10.0.0.2/32")),
    ("services-missing", lambda m: m.update(services={})),
])
def test_model_negative_fixtures_fail_with_named_reason(tmp_path, code, fn):
    dest = tmp_path / "reh"
    prod = tmp_path / "prod"

    def prepared(m):
        fn(m)
        for svc in m["services"].values():
            for vol in svc.get("volumes", []):
                if vol["source"] == "PRODSUB":
                    vol["source"] = str(prod / "x")

    rep = ri.verify_compose_model(mutate(dest, prepared), expected_project="foxden-rehearsal-ab12cd34",
                                  rehearsal_root=dest, production_paths={"cfg": prod})
    assert not rep.ok and code in codes(rep), codes(rep)


def test_model_name_comes_from_model_not_env_text(tmp_path):
    dest = tmp_path / "reh"
    rep = ri.verify_compose_model(mutate(dest, lambda m: m.update(name="foxden-media")),
                                  expected_project="foxden-rehearsal-ab12cd34", rehearsal_root=dest)
    assert {"project-name-mismatch", "project-name-production"} <= codes(rep)
    assert not ri.verify_compose_model(good_model(dest), expected_project="foxden-media", rehearsal_root=dest).ok
    approved = mutate(dest, lambda m: m["services"]["portal"]["environment"].update(WIREGUARD_ADDRESSES="10.0.0.2/32"))
    assert ri.verify_compose_model(approved, expected_project="foxden-rehearsal-ab12cd34", rehearsal_root=dest,
                                   approved_wireguard={"WIREGUARD_ADDRESSES": "10.0.0.2/32"}).ok


def test_model_cli_exit_codes(tmp_path):
    dest = tmp_path / "reh"
    model_path = tmp_path / "model.json"
    model_path.write_text(json.dumps(good_model(dest)))
    cmd = [sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_isolation.py"), "verify-model",
           "--model", str(model_path), "--project-name", "foxden-rehearsal-ab12cd34", "--rehearsal-root", str(dest)]
    prod_path = tmp_path / "prod.json"
    prod_path.write_text(json.dumps({"paths": {"p": str(tmp_path / "prod")}}))
    cmd += ["--production-json", str(prod_path)]
    ok = subprocess.run(cmd, capture_output=True, text=True)
    assert ok.returncode == 0 and json.loads(ok.stdout)["result"] == "pass"
    bad = copy.deepcopy(good_model(dest))
    bad["services"]["portal"]["privileged"] = True
    model_path.write_text(json.dumps(bad))
    failed = subprocess.run(cmd, capture_output=True, text=True)
    assert failed.returncode == 1 and json.loads(failed.stdout)["violations"][0]["code"] == "privileged"
    model_path.write_text("not json")
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 2
    stdin = subprocess.run(cmd[:5] + ["-"] + cmd[6:], input=json.dumps(good_model(dest)), capture_output=True, text=True)
    assert stdin.returncode == 0


# --- review corrections F-1..F-6 ----------------------------------------------------------------
@pytest.mark.parametrize("code,fn", [
    ("network_mode-foreign-namespace", lambda m: m["services"]["portal"].update(network_mode="container:other")),
    ("network_mode-foreign-namespace", lambda m: m["services"]["portal"].update(network_mode="service:missing")),
    ("network_mode-foreign-namespace", lambda m: m["services"]["portal"].update(network_mode="service:portal")),
    ("pid-foreign-namespace", lambda m: m["services"]["portal"].update(pid="container:other")),
    ("ipc-foreign-namespace", lambda m: m["services"]["portal"].update(ipc="container:other")),
    ("volumes-from", lambda m: m["services"]["portal"].update(volumes_from=["container:prod"])),
    ("security-opt-unconfined", lambda m: m["services"]["portal"].update(security_opt=["seccomp=unconfined"])),
    ("volume-driver", lambda m: m["volumes"].update(v={"name": "foxden-rehearsal-ab12cd34_v", "driver": "nfs"})),
    ("volume-driver-opts", lambda m: m["volumes"].update(v={"name": "foxden-rehearsal-ab12cd34_v", "driver_opts": {"o": "bind"}})),
    ("source-overlaps-production", lambda m: m["volumes"].update(
        v={"name": "foxden-rehearsal-ab12cd34_v", "driver_opts": {"type": "none", "o": "bind", "device": "PRODDIR"}})),
    ("source-outside-rehearsal-root", lambda m: m["volumes"].update(
        v={"name": "foxden-rehearsal-ab12cd34_v", "driver_opts": {"type": "none", "o": "bind", "device": "/etc"}})),
    ("volume-undefined", lambda m: m["services"]["portal"]["volumes"].append({"type": "volume", "source": "ghost", "target": "/g"})),
    ("mount-type", lambda m: m["services"]["portal"]["volumes"].append({"type": "npipe", "source": "x", "target": "/g"})),
    ("environment-not-mapping", lambda m: m["services"]["portal"].update(environment=["WIREGUARD_ADDRESSES=10.0.0.2/32"])),
])
def test_review_f1_f3_negative_fixtures(tmp_path, code, fn):
    dest, prod = tmp_path / "reh", tmp_path / "prod"

    def prepared(m):
        fn(m)
        for v in m.get("volumes", {}).values():
            if v.get("driver_opts", {}).get("device") == "PRODDIR":
                v["driver_opts"]["device"] = str(prod / "d")

    rep = ri.verify_compose_model(mutate(dest, prepared), expected_project="foxden-rehearsal-ab12cd34",
                                  rehearsal_root=dest, production_paths={"cfg": prod})
    assert code in codes(rep), codes(rep)


def test_review_positive_variants_still_pass(tmp_path):
    dest = tmp_path / "reh"

    def fn(m):
        m["services"]["qbit"] = {"image": "q:1", "network_mode": "service:gluetun"}
        m["services"]["portal"]["volumes"].append({"type": "volume", "source": "data", "target": "/d"})
        m["services"]["portal"]["security_opt"] = ["no-new-privileges:true"]
        m["volumes"]["data"] = {"name": "foxden-rehearsal-ab12cd34_data"}
        m["volumes"]["bound"] = {"name": "foxden-rehearsal-ab12cd34_bound",
                                 "driver_opts": {"type": "none", "o": "bind", "device": str(dest / "b")}}
    rep = ri.verify_compose_model(mutate(dest, fn), expected_project="foxden-rehearsal-ab12cd34", rehearsal_root=dest)
    assert rep.ok, rep.violations


def test_review_f5_production_input_recorded_and_root_refused(tmp_path):
    dest = tmp_path / "reh"
    assert ri.verify_compose_model(good_model(dest), expected_project="foxden-rehearsal-ab12cd34",
                                   rehearsal_root=dest).as_dict()["production_input_supplied"] is False
    assert ri.verify_compose_model(good_model(dest), expected_project="foxden-rehearsal-ab12cd34", rehearsal_root=dest,
                                   production_paths={"p": tmp_path / "p"}).as_dict()["production_input_supplied"] is True
    with pytest.raises(IsolationError):
        ri.verify_compose_model(good_model(dest), expected_project="foxden-rehearsal-ab12cd34", rehearsal_root="/")
    root, project, op = make_root(tmp_path)
    assert ri.teardown_plan(root, project, op).as_dict()["production_input_supplied"] is False
    assert ri.teardown_plan(root, project, op, {"p": tmp_path / "x"}).as_dict()["production_input_supplied"] is True


def test_review_f4_leak_scan_variants(tmp_path):
    prod_dir, root = tmp_path / "ps", tmp_path / "reh"
    prod_dir.mkdir()
    root.mkdir()
    (prod_dir / "wireguard-private-key").write_bytes(b"  SYNTHETIC-KEY-0123456789\n")
    (root / "a").write_bytes(b"SYNTHETIC-KEY-0123456789")                      # whitespace differs
    assert ri.find_leaked_credentials(prod_dir, root) == ["wireguard-private-key"]
    (root / "a").write_bytes(b"[x]\nkey=SYNTHETIC-KEY-0123456789\n")            # embedded
    assert ri.find_leaked_credentials(prod_dir, root) == ["wireguard-private-key"]
    (root / "a").write_bytes(b"unrelated")
    assert ri.find_leaked_credentials(prod_dir, root) == []
    (prod_dir / "wireguard-private-key").write_bytes(b"\n")                    # empty secret never matches everything
    assert ri.find_leaked_credentials(prod_dir, root) == []


def test_review_f6_dollar_and_control_characters_refused(tmp_path):
    for bad in ("$HOME", "a`b", "a\nb"):
        with pytest.raises(IsolationError):
            ri.build_rehearsal_env(PROD_ENV, tmp_path / bad, project_name="foxden-rehearsal-ab12cd34")


# --- false-success correction: missing/empty production declarations never verify isolation ------
def _evidence(tmp_path, *, overlap_prod, model_prod):
    dest, env = make_env(tmp_path)
    overlap = ri.compute_overlaps({"dest": dest}, overlap_prod)
    model = ri.verify_compose_model(good_model(dest), expected_project=env.project_name, rehearsal_root=dest,
                                    production_paths=model_prod)
    creds = ri.classify_credentials(["portal-secret"])
    return ri.build_evidence(env, overlap, creds, model, operation_id="ab12cd34ef"), overlap, model


def test_declaration_state_contract():
    assert ri.declaration_state(None) == "missing"
    assert ri.declaration_state({}) == "empty"
    assert ri.declaration_state({"p": "/x"}) == "declared"
    for bad in ([], ["/x"], "/x", 0):
        with pytest.raises(IsolationError):
            ri.declaration_state(bad)
    with pytest.raises(IsolationError):
        ri.compute_overlaps({"d": "/tmp/a"}, {"p": ""})  # declared but unusable path is refused, not skipped


@pytest.mark.parametrize("overlap_prod,model_prod,expected_overlap,expected_model", [
    (None, None, "missing", "missing"),
    ({}, {}, "empty", "empty"),
    (None, "DECL", "missing", "declared"),
    ("DECL", None, "declared", "missing"),
    ({}, "DECL", "empty", "declared"),
    ("DECL", {}, "declared", "empty"),
])
def test_missing_or_empty_declaration_never_verifies_isolation(tmp_path, overlap_prod, model_prod, expected_overlap, expected_model):
    decl = {"p": tmp_path / "prod"}
    ev, overlap, model = _evidence(tmp_path, overlap_prod=decl if overlap_prod == "DECL" else overlap_prod,
                                   model_prod=decl if model_prod == "DECL" else model_prod)
    assert overlap.ok and model.ok  # nothing found, which is exactly the old false-success path
    assert ev["isolation_verified"] is False
    assert ev["production_declaration"] == {"overlap": expected_overlap, "compose_model": expected_model}
    assert ev["compose_model"]["production_declaration"] == expected_model


def test_valid_declaration_on_both_checks_verifies(tmp_path):
    decl = {"p": tmp_path / "prod"}
    ev, overlap, model = _evidence(tmp_path, overlap_prod=decl, model_prod=decl)
    assert ev["isolation_verified"] is True and overlap.production_input_supplied and model.as_dict()["production_input_supplied"]


def test_declared_declaration_does_not_mask_real_findings(tmp_path):
    decl = {"p": tmp_path / "prod"}
    dest, env = make_env(tmp_path)
    bad_overlap = ri.compute_overlaps({"dest": tmp_path / "prod" / "d"}, decl)
    model = ri.verify_compose_model(good_model(dest), expected_project=env.project_name, rehearsal_root=dest, production_paths=decl)
    creds = ri.classify_credentials(["portal-secret"])
    assert ri.build_evidence(env, bad_overlap, creds, model, operation_id="ab12cd34ef")["isolation_verified"] is False
    bad_model = ri.verify_compose_model(mutate(dest, lambda m: m["services"]["portal"].update(privileged=True)),
                                        expected_project=env.project_name, rehearsal_root=dest, production_paths=decl)
    good_overlap = ri.compute_overlaps({"dest": dest}, decl)
    assert ri.build_evidence(env, good_overlap, creds, bad_model, operation_id="ab12cd34ef")["isolation_verified"] is False
    assert ri.build_evidence(env, good_overlap, ri.classify_credentials(["mystery"]), model, operation_id="ab12cd34ef")["isolation_verified"] is False


def test_env_writer_and_teardown_report_declaration_state(tmp_path):
    dest, env = make_env(tmp_path)
    out = tmp_path / "o.env"
    creds = ri.classify_credentials(["portal-secret"])
    for prod in (None, {}):
        with pytest.raises(IsolationError):
            ri.write_rehearsal_env(out, env, ri.compute_overlaps(env.role_paths, prod, {"env": out}), creds)
    assert not out.exists()
    root, project, op = make_root(tmp_path)
    assert ri.teardown_plan(root, project, op).as_dict()["production_declaration"] == "missing"
    assert ri.teardown_plan(root, project, op, {}).as_dict()["production_declaration"] == "empty"
    assert ri.teardown_plan(root, project, op, {"p": tmp_path / "x"}).as_dict()["production_declaration"] == "declared"


def test_cli_reports_declaration_state(tmp_path):
    dest = tmp_path / "reh"
    model = tmp_path / "m.json"
    model.write_text(json.dumps(good_model(dest)))
    base = [sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_isolation.py"), "verify-model", "--model", str(model),
            "--project-name", "foxden-rehearsal-ab12cd34", "--rehearsal-root", str(dest)]
    states = {}
    for label, payload in (("missing", None), ("empty", {"paths": {}}), ("declared", {"paths": {"p": str(tmp_path / "p")}})):
        cmd = list(base)
        if payload is not None:
            pj = tmp_path / f"{label}.json"
            pj.write_text(json.dumps(payload))
            cmd += ["--production-json", str(pj)]
        out = json.loads(subprocess.run(cmd, capture_output=True, text=True).stdout)
        states[label] = out["production_declaration"]
    assert states == {"missing": "missing", "empty": "empty", "declared": "declared"}


# --- verify-model CLI: required declarations, exit status consistency ----------------------------
def run_cli(tmp_path, model, production=None, *, raw_production=None, extra=()):
    dest = tmp_path / "reh"
    mp = tmp_path / "model.json"
    mp.write_text(json.dumps(model) if not isinstance(model, str) else model)
    cmd = [sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_isolation.py"), "verify-model", "--model", str(mp),
           "--project-name", "foxden-rehearsal-ab12cd34", "--rehearsal-root", str(dest), *extra]
    if production is not None or raw_production is not None:
        pp = tmp_path / "prod.json"
        pp.write_text(raw_production if raw_production is not None else json.dumps(production))
        cmd += ["--production-json", str(pp)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc, json.loads(proc.stdout)


def test_cli_missing_declaration_is_explicit_and_not_success(tmp_path):
    proc, out = run_cli(tmp_path, good_model(tmp_path / "reh"))
    assert proc.returncode == 3 == out["exit_status"] and out["result"] == "incomplete"
    assert out["diagnostics"][0]["code"] == "production-declaration-missing" and out["violations"] == []
    assert "production-declaration-missing" not in proc.stderr and "--production-json" in proc.stderr


@pytest.mark.parametrize("payload,state", [({}, "missing"), ({"paths": {}}, "empty"), ({"paths": None}, "missing"),
                                           ({"ports": [8080]}, "missing"), ({"paths": {}, "ports": [8080]}, "empty")])
def test_cli_absent_or_empty_declaration_exit_3(tmp_path, payload, state):
    proc, out = run_cli(tmp_path, good_model(tmp_path / "reh"), payload)
    assert proc.returncode == 3 == out["exit_status"] and out["result"] == "incomplete"
    assert out["production_declaration"] == state and out["diagnostics"][0]["code"] == f"production-declaration-{state}"


def test_cli_valid_declaration_passes_with_matching_status(tmp_path):
    decl = {"paths": {"p": str(tmp_path / "prod")}, "ports": [8080, 8081], "project_names": ["foxden-media"]}
    proc, out = run_cli(tmp_path, good_model(tmp_path / "reh"), decl)
    assert proc.returncode == 0 == out["exit_status"] and out["result"] == "pass"
    assert out["production_declaration"] == "declared" and out["diagnostics"] == [] and proc.stderr == ""


@pytest.mark.parametrize("raw", ["not json", "[]", '{"paths": []}', '{"paths": "/x"}', '{"paths": {"p": ""}}',
                                 '{"paths": {"p": "relative"}}', '{"paths": {"p": "/x"}, "ports": []}',
                                 '{"paths": {"p": 5}}', '{"paths": {"p": null}}', '{"paths": {"p": ["/x"]}}',
                                 '{"paths": {"p": {"a": "/x"}}}', '{"paths": {"p": true}}', '{"paths": {"p": "/x"}, "ports": [0]}',
                                 '{"paths": {"p": "/x"}, "ports": [65536]}', '{"paths": {"p": "/x"}, "ports": [-1]}',
                                 '{"paths": {"p": "/x"}, "project_names": [1]}',
                                 '{"paths": {"p": "/x"}, "ports": ["80"]}', '{"paths": {"p": "/x"}, "ports": [true]}',
                                 '{"paths": {"p": "/x"}, "project_names": "foxden-media"}', '{"paths": {"p": "/x"}, "bogus": 1}'])
def test_cli_invalid_declaration_exit_2_without_echoing_input(tmp_path, raw):
    proc, out = run_cli(tmp_path, good_model(tmp_path / "reh"), raw_production=raw)
    assert proc.returncode == 2 == out["exit_status"] and out["result"] == "error"
    assert str(tmp_path) not in proc.stdout + proc.stderr and "relative" not in proc.stdout.replace("relative to", "")


def test_cli_unreadable_inputs_exit_2_without_paths(tmp_path):
    proc, out = run_cli(tmp_path, "{broken")
    assert proc.returncode == 2 and str(tmp_path) not in proc.stdout + proc.stderr
    cmd = [sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_isolation.py"), "verify-model", "--model", str(tmp_path / "nope.json"),
           "--project-name", "foxden-rehearsal-ab12cd34", "--rehearsal-root", str(tmp_path / "reh")]
    gone = subprocess.run(cmd, capture_output=True, text=True)
    assert gone.returncode == 2 and "nope.json" not in gone.stdout + gone.stderr


def test_cli_violations_exit_1_even_when_declared_or_undeclared(tmp_path):
    bad = mutate(tmp_path / "reh", lambda m: m["services"]["portal"].update(network_mode="container:other"))
    for decl in (None, {"paths": {"p": str(tmp_path / "prod")}}):
        proc, out = run_cli(tmp_path, bad, decl)
        assert proc.returncode == 1 == out["exit_status"] and out["result"] == "fail"
        assert out["violations"][0]["code"] == "network_mode-foreign-namespace"
    vol = mutate(tmp_path / "reh", lambda m: m["volumes"].update(v={"name": "foxden-rehearsal-ab12cd34_v", "driver_opts": {"o": "bind"}}))
    assert run_cli(tmp_path, vol, {"paths": {"p": str(tmp_path / "prod")}})[0].returncode == 1
    wg = mutate(tmp_path / "reh", lambda m: m["services"]["portal"].update(environment=["WIREGUARD_ADDRESSES=10.0.0.2/32"]))
    assert run_cli(tmp_path, wg, {"paths": {"p": str(tmp_path / "prod")}})[0].returncode == 1


def test_model_report_status_matches_result():
    dest = Path("/tmp/reh-x")
    for prod, status, result in ((None, 3, "incomplete"), ({}, 3, "incomplete"), ({"p": "/tmp/p"}, 0, "pass")):
        rep = ri.verify_compose_model(good_model(dest), expected_project="foxden-rehearsal-ab12cd34", rehearsal_root=dest, production_paths=prod)
        assert (rep.exit_status, rep.as_dict()["result"], rep.as_dict()["exit_status"]) == (status, result, status)


def test_library_rejects_non_string_paths_with_isolation_error(tmp_path):
    for bad in (5, None, ["/x"], b"/x", {"a": 1}):
        with pytest.raises(IsolationError):
            ri.compute_overlaps({"d": tmp_path}, {"p": bad})
        with pytest.raises(IsolationError):
            ri.verify_compose_model(good_model(tmp_path), expected_project="foxden-rehearsal-ab12cd34",
                                    rehearsal_root=tmp_path, production_paths={"p": bad})


def test_cli_invalid_path_value_has_no_traceback_and_no_echo(tmp_path):
    proc, out = run_cli(tmp_path, good_model(tmp_path / "reh"), raw_production='{"paths": {"p": 123456789}}')
    assert proc.returncode == 2 == out["exit_status"] and "Traceback" not in proc.stderr and "123456789" not in proc.stdout + proc.stderr
    proc, out = run_cli(tmp_path, good_model(tmp_path / "reh"), {"paths": {"p": str(tmp_path / "p")}, "ports": [8080, 65535, 1]})
    assert proc.returncode == 0  # boundary ports are valid
