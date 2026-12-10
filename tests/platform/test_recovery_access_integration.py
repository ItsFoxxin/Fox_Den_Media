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
