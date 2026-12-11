"""WP-B04-3 integration: the Restic restore hook for effective service access (synthetic data only).

Labels: tests marked ``needs_root`` are PRIVILEGED (euid 0 in a disposable environment) and skip as
"not-exercised" otherwise. Genuine Restic is used where the name says "real". ``_require_code_trust`` is
monkeypatched in these tests only because a CI checkout is not root-protected; that check has its own tests in
test_restic_recovery_metadata.py. No NAS, real credential or real deployment is involved, and passing here never
establishes operational acceptance.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import host_permissions as hp  # noqa: E402
import restic_recovery as rr  # noqa: E402
from foxden import ConfigError  # noqa: E402
from test_restic_recovery import Harness, real  # noqa: E402

IS_ROOT = os.geteuid() == 0
needs_root = pytest.mark.skipif(not IS_ROOT, reason="not-exercised: requires euid 0 (privileged restoration)")
IDS = {"FOXDEN": 20001, "MUSIC": 20002, "MEDIA": 20003, "QBIT": 20004, "JELLYFIN": 20005}
DATASET_OWNER = {"portal-config": "FOXDEN", "music-config": "MUSIC", "music-staging": "MUSIC",
                 "media-config": "MEDIA", "qbittorrent-config": "QBIT", "gluetun-config": "ROOT"}


@pytest.fixture
def h(tmp_path, monkeypatch):
    monkeypatch.setattr(rr, "_require_code_trust", lambda: None)
    return Harness(tmp_path)


def declare(h: Harness) -> None:
    """Declare every service identity and give each synthetic dataset and secret its contract owner."""
    lines = [f"FOXDEN_PUID={IDS['FOXDEN']}", f"FOXDEN_PGID={IDS['FOXDEN']}"]
    for role in ("MUSIC", "MEDIA", "QBIT", "JELLYFIN"):
        lines += [f"{role}_PUID={IDS[role]}", f"{role}_PGID={IDS[role]}"]
    with h.env_file.open("a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    secrets = h.data / "foxden-secrets"
    for name, role in hp.SECRET_ROLES.items():
        (secrets / name).write_bytes(b"synthetic")
        os.chown(secrets / name, *hp.role_identity({"FOXDEN_PUID": str(IDS["FOXDEN"]), "FOXDEN_PGID": str(IDS["FOXDEN"]),
                                                     **{f"{r}_PUID": str(IDS[r]) for r in IDS if r != "FOXDEN"},
                                                     **{f"{r}_PGID": str(IDS[r]) for r in IDS if r != "FOXDEN"}}, role))
        (secrets / name).chmod(0o600)
    (secrets / "identity-public.json").write_bytes(b"{}")
    os.chown(secrets / "identity-public.json", IDS["FOXDEN"], IDS["FOXDEN"])
    (secrets / "identity-public.json").chmod(0o644)
    for dataset, role in DATASET_OWNER.items():
        uid = 0 if role == "ROOT" else IDS[role]
        os.chown(h.data / dataset, uid, uid)
        (h.data / dataset).chmod(0o700)


def snapshot(h: Harness) -> str:
    return h.backup()["snapshot"]["id"]


# ------------------------------------------------------------------ refusals (no root needed)
def test_flag_needs_a_privileged_restore(tmp_path, monkeypatch):
    env = tmp_path / "e.env"
    env.write_text("")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    with pytest.raises(ConfigError, match="needs --privileged-restore"):
        rr.restore(env_file=env, mode="full-managed", restic_binary="x", repository="x", expected_repository_id="x",
                   password_file="x", evidence_dir=tmp_path / "ev", snapshot_id="0" * 64, destination=tmp_path / "d",
                   accept_unprivileged_restore=True, verify_service_access=True)


def test_flag_needs_a_trusted_deployment_declaration(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(rr, "_require_code_trust", lambda: None)
    with pytest.raises(ConfigError, match="needs --env"):
        rr.restore(env_file=None, recovery_mapping=tmp_path / "m.json", mode="full-managed", restic_binary="x",
                   repository="x", expected_repository_id="x", password_file="x", evidence_dir=tmp_path / "ev",
                   snapshot_id="0" * 64, destination=tmp_path / "d", privileged_restore=True,
                   verify_service_access=True)


def test_cli_exposes_the_flag_and_limits_text_is_honest():
    out = subprocess.run([sys.executable, str(ROOT / "scripts" / "restic_recovery.py"), "restore", "--help"],
                         capture_output=True, text=True, check=True).stdout
    assert "--verify-service-access" in out
    text = " ".join(rr.METADATA_LIMITATIONS)
    assert "--verify-service-access" in text and "otherwise it is not verified" in text


def test_the_hook_runs_only_inside_the_trusted_privileged_code_set():
    assert rr._access_probe.__name__ == "recovery_access_probe"
    assert rr._host_permissions_module.__name__ == "host_permissions"


# ------------------------------------------------------------------ real Restic, privileged
@real
@needs_root
def test_real_privileged_restore_records_effective_access_without_granting_acceptance(h, tmp_path):
    declare(h)
    sid = snapshot(h)
    restored = h.restore(sid, tmp_path / "dest", verify_service_access=True)
    access = restored["effective_access"]
    assert restored["restore_status"] == "files-verified"
    assert access["counts"]["mismatch"] == 0 and access["counts"]["over-permissive"] == 0
    assert access["matched_rows"] > 0
    # Jellyfin and browser datasets are not part of this synthetic deployment: honest, never "verified".
    assert access["disposition"] == "unverified"
    assert {row["status"] for row in access["rows"]} == {"unverified"}
    assert all("no restored location" in row["detail"] for row in access["rows"])
    assert access["acceptance"].startswith("not-established")
    summary = access["ancestor_traversal"]
    assert summary["informational"] is True and summary["gates_disposition"] is False
    assert summary["positive_rows_recorded"] > 0 and isinstance(summary["rows_with_untraversable_ancestors"], int)
    assert restored["dispositions"]["operational_acceptance"]["status"] == "not-granted"
    assert "SECRET" not in str(access) and "synthetic" not in str(access)


@real
@needs_root
def test_real_over_permissive_secret_fails_the_restore_but_preserves_evidence(h, tmp_path):
    declare(h)
    (h.data / "foxden-secrets" / "portal-secret").chmod(0o644)  # recorded as such: metadata layer agrees
    sid = snapshot(h)
    with pytest.raises(rr.AccessMismatch, match="over-permissive"):
        h.restore(sid, tmp_path / "dest", verify_service_access=True)
    evidence = h.last_evidence()
    assert evidence["outcome"] == "failed" and evidence["restore_status"] == "access-mismatch"
    assert evidence["failure"]["accepted"] is False and "over-permissive" in evidence["failure"]["message"]
    assert evidence["dispositions"]["restoration_verified"]["status"] == "failed"
    assert evidence["metadata_fidelity"] == "verified"
    assert any(row["name"] == "portal-secret" and row["status"] == "over-permissive"
               for row in evidence["effective_access"]["rows"])
    assert (tmp_path / "dest").is_dir()  # preserved for inspection, never repaired


@real
@needs_root
def test_real_undeclared_identity_leaves_access_unverified_not_failed(h, tmp_path):
    declare(h)
    text = h.env_file.read_text().replace(f"QBIT_PUID={IDS['QBIT']}\n", "")
    h.env_file.write_text(text)
    sid = snapshot(h)
    restored = h.restore(sid, tmp_path / "dest", verify_service_access=True)
    access = restored["effective_access"]
    assert access["disposition"] == "unverified" and "QBIT" in access["unverified_identities"]


@real
@needs_root
def test_real_default_restore_does_not_probe(h, tmp_path):
    declare(h)
    sid = snapshot(h)
    restored = h.restore(sid, tmp_path / "dest")
    assert "effective_access" not in restored


# ------------------------------------------------------------------ F-1/F-2/F-3 (review of a292520)
@needs_root
@pytest.mark.parametrize("module_name", ["_access_probe", "_host_permissions_module"])
def test_tampered_probe_or_permission_module_is_refused_before_anything_runs(tmp_path, monkeypatch, module_name):
    """PRIVILEGED: a group/world-writable or non-root-owned copy of either module stops a privileged restore first."""
    box = tmp_path / "code"
    box.mkdir()
    os.chown(box, 0, 0)
    box.chmod(0o755)
    module = getattr(rr, module_name)
    copy = box / Path(module.__file__).name
    copy.write_bytes(Path(module.__file__).read_bytes())
    os.chown(copy, 0, 0)
    copy.chmod(0o755)
    monkeypatch.setattr(module, "__file__", str(copy))
    for mutate, what in ((lambda: copy.chmod(0o775), "group-writable"), (lambda: copy.chmod(0o757), "world-writable"),
                         (lambda: (copy.chmod(0o755), os.chown(copy, 1234, 0)), "non-root-owned")):
        mutate()
        with pytest.raises(ConfigError, match="not protected"):
            rr._require_code_trust()
    # ... and the privileged restore refuses first: no evidence directory is created.
    monkeypatch.undo()
    monkeypatch.setattr(module, "__file__", str(copy))
    env = tmp_path / "e.env"
    env.write_text("")
    with pytest.raises(ConfigError, match="not protected"):
        rr.restore(env_file=env, mode="full-managed", restic_binary="x", repository="x", expected_repository_id="x",
                   password_file="x", evidence_dir=tmp_path / "ev", snapshot_id="0" * 64, destination=tmp_path / "d",
                   privileged_restore=True, verify_service_access=True)
    assert not (tmp_path / "ev").exists()


class FullCoverageHarness(Harness):
    """Adds the Jellyfin datasets and the browser dataset so that every contract row has a restored location."""

    def __init__(self, tmp_path):
        super().__init__(tmp_path, with_browser=True)
        for role, key in (("jellyfin-config", "JELLYFIN_CONFIG_PATH"), ("jellyfin-cache", "JELLYFIN_CACHE_PATH")):
            (self.data / role).mkdir()
            (self.data / role / "state.bin").write_bytes(b"synthetic" + role.encode())
            self.values[key] = str(self.data / role)
        media = self.base / "large" / "jellyfin-media"
        media.mkdir(parents=True)
        (media / "huge.mkv").write_bytes(b"large")
        self.values["JELLYFIN_MEDIA_PATH"] = str(media)
        with self.env_file.open("a", encoding="utf-8") as handle:
            handle.write(f"JELLYFIN_CONFIG_PATH={self.values['JELLYFIN_CONFIG_PATH']}\n"
                         f"JELLYFIN_CACHE_PATH={self.values['JELLYFIN_CACHE_PATH']}\n"
                         f"JELLYFIN_MEDIA_PATH={media}\n")
        self.groups = rr.service_groups(set(rr.coverage_classification("full-managed", True, True)["required_roles"]))
        import hashlib
        import json
        self.images.write_text(json.dumps({"schema": 1, "images": {
            g: f"registry.invalid/fox/{g}@sha256:" + hashlib.sha256(g.encode()).hexdigest() for g in self.groups}}))
        self.refs = [*self.refs, "jellyfin-media=offsite-jellyfin-media-set"]
        self.write_quiescence(with_jellyfin=True, quiescent=sorted(self.groups | set(rr.EXTERNAL_WRITER_GROUPS)))

    def kwargs(self, **override):
        return super().kwargs(**{"with_jellyfin": True, **override})

    def restore_kwargs(self, snapshot_id, destination, **override):
        return super().restore_kwargs(snapshot_id, destination, **{"with_jellyfin": True, **override})


@real
@needs_root
def test_real_full_coverage_restore_reaches_verified_and_still_grants_no_acceptance(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rr, "_require_code_trust", lambda: None)
    full = FullCoverageHarness(tmp_path)
    declare(full)
    for dataset, role in (("jellyfin-config", "JELLYFIN"), ("jellyfin-cache", "JELLYFIN"), ("browser-config", "FOXDEN")):
        os.chown(full.data / dataset, IDS[role], IDS[role])
        (full.data / dataset).chmod(0o700)
    sid = snapshot(full)
    restored = full.restore(sid, tmp_path / "dest", verify_service_access=True)
    access = restored["effective_access"]
    assert access["disposition"] == "verified", access["rows"]
    assert access["rows"] == [] and access["counts"]["unverified"] == 0 and access["counts"]["mismatch"] == 0
    assert access["counts"]["over-permissive"] == 0 and access["matched_rows"] > 0
    assert access["acceptance"].startswith("not-established")
    assert restored["restore_status"] == "files-verified"
    assert restored["dispositions"]["operational_acceptance"]["status"] == "not-granted"
    assert "Effective service access: verified" in capsys.readouterr().out
