"""PATCH-A (B05-2) call-site tests: prepare_rehearsal builds an isolated, allow-listed environment.

Replays reproduction cases G1 (inherited production values), G2 (production external credential
copied into the rehearsal) and G4 (constant project name). All data is synthetic. No Docker, NAS,
Restic or real credential is used.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from foxden import ConfigError
from migration import create_backup, prepare_rehearsal

WG_KEY = b"SYNTHETIC-PRODUCTION-WIREGUARD-KEY-0123456789\n"
NAME_RE = re.compile(r"^foxden-rehearsal-[a-z0-9][a-z0-9-]{3,40}$")


def production(tmp_path: Path) -> dict[str, str]:
    base = tmp_path / "live"
    values: dict[str, str] = {}
    for role, key in (("foxden-secrets", "FOXDEN_SECRETS_DIR"), ("portal-config", "PORTAL_CONFIG_PATH"),
                      ("music-staging", "MUSIC_STAGING_PATH"), ("music-downloads", "MUSIC_DOWNLOAD_PATH"),
                      ("media-config", "MEDIA_CONFIG_PATH"), ("gluetun-config", "GLUETUN_CONFIG_PATH"),
                      ("music-config", "MUSIC_CONFIG_PATH"), ("qbittorrent-config", "QBIT_CONFIG_PATH")):
        directory = base / role
        directory.mkdir(parents=True)
        (directory / "state.bin").write_bytes(f"synthetic-{role}".encode())
        values[key] = str(directory)
    secrets = base / "foxden-secrets"
    (secrets / "state.bin").unlink()
    (secrets / "portal-secret").write_bytes(b"SYNTHETIC-INTERNAL-PORTAL-SECRET\n")
    (secrets / "wireguard-private-key").write_bytes(WG_KEY)
    (base / "music-config" / "foxden-music.db").write_bytes(b"synthetic-sqlite-state")
    values.update({
        "FOXDEN_BIND_IP": "0.0.0.0", "QBIT_BIND_IP": "0.0.0.0", "QBIT_WEB_PORT": "8081", "FOXDEN_PORT": "8080",
        "FOXDEN_PUID": "1000", "FOXDEN_PGID": "100", "COMPOSE_PROJECT_NAME": "foxden-media",
        "PORTAL_OIDC_CLIENT_SECRET_FILE": "/prod/oidc", "BRAND_NEW_PRODUCTION_KEY": "distinctive-prod-value",
        "FOXDEN_PUBLIC_ORIGIN": "https://media.example.invalid",
    })
    return values


def backup(tmp_path: Path, values: dict[str, str]) -> Path:
    return create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)


def load(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, _, raw = line.partition("=")
        out[key] = json.loads(raw)
    return out


def rehearse(tmp_path: Path, values=None, archive=None, name="stack", **kwargs):
    values = values or production(tmp_path)
    archive = archive or backup(tmp_path, values)
    env = tmp_path / "private" / f"{name}.env"
    report = prepare_rehearsal(archive, tmp_path / name, values, env, execute=True, **kwargs)
    return report, load(env), values, env


# G1 ------------------------------------------------------------------------------------------
def test_g1_env_is_allow_listed_not_inherited_from_production(tmp_path):
    report, env, values, _ = rehearse(tmp_path)
    assert env["FOXDEN_BIND_IP"] == env["QBIT_BIND_IP"] == "127.0.0.1"
    assert env["FOXDEN_PORT"] != "8080" and env["QBIT_WEB_PORT"] != "8081" and env["FOXDEN_PORT"] != env["QBIT_WEB_PORT"]
    assert "PORTAL_OIDC_CLIENT_SECRET_FILE" not in env and "BRAND_NEW_PRODUCTION_KEY" not in env
    assert env["FOXDEN_PUBLIC_ORIGIN"].startswith("http://127.0.0.1:")
    assert env["FOXDEN_PUID"] == "1000"  # explicit safe pass-through
    assert "BRAND_NEW_PRODUCTION_KEY" in report["dropped_production_keys"]
    assert "PORTAL_OIDC_CLIENT_SECRET_FILE" in report["dropped_production_keys"]
    blob = json.dumps(report)
    assert "distinctive-prod-value" not in blob and "/prod/oidc" not in blob and "example.invalid" not in blob


def test_g1_no_environment_value_points_into_production(tmp_path):
    _, env, values, _ = rehearse(tmp_path)
    prod_paths = [v for k, v in values.items() if k.endswith(("_PATH", "_DIR")) and v]
    for key, value in env.items():
        assert not any(str(value) == p or str(value).startswith(p + os.sep) for p in prod_paths), key


def test_g1_roles_absent_from_archive_never_keep_production_paths(tmp_path):
    values = production(tmp_path)
    archive = backup(tmp_path, values)  # the archive does not cover Jellyfin or the large-data roles
    prod_env = dict(values, JELLYFIN_CONFIG_PATH=str(tmp_path / "prod-jellyfin"), TORRENT_DATA_PATH=str(tmp_path / "prod-torrents"))
    _, env, _, _ = rehearse(tmp_path, prod_env, archive)
    stack = str((tmp_path / "stack").resolve())
    assert env["JELLYFIN_CONFIG_PATH"].startswith(stack + os.sep)
    assert env["TORRENT_DATA_PATH"] == stack + "/synthetic-torrents"  # existing synthetic layout preserved
    assert "prod-" not in json.dumps(env)


# G2 ------------------------------------------------------------------------------------------
def test_g2_external_credential_replaced_internal_retained_names_only(tmp_path):
    report, _, values, _ = rehearse(tmp_path)
    stack = tmp_path / "stack"
    assert (stack / "foxden-secrets" / "wireguard-private-key").read_bytes().startswith(b"REHEARSAL-SYNTHETIC-UNUSABLE-")
    assert (stack / "foxden-secrets" / "portal-secret").read_bytes() == b"SYNTHETIC-INTERNAL-PORTAL-SECRET\n"
    for path in stack.rglob("*"):
        if path.is_file():
            assert WG_KEY.strip() not in path.read_bytes(), path
    assert report["external_credentials_replaced"] == ["wireguard-private-key"]
    inventory = {row["name"]: row["class"] for row in report["credential_classification"]}
    assert inventory == {"portal-secret": "internal", "wireguard-private-key": "external"}
    assert "SYNTHETIC-INTERNAL" not in json.dumps(report) and WG_KEY.strip().decode() not in json.dumps(report)
    assert (tmp_path / "live" / "foxden-secrets" / "wireguard-private-key").read_bytes() == WG_KEY  # production untouched


def test_g2_unclassified_secret_refused_and_env_not_written(tmp_path):
    values = production(tmp_path)
    (tmp_path / "live" / "foxden-secrets" / "mystery-token").write_bytes(b"x" * 16)
    archive = backup(tmp_path, values)
    env = tmp_path / "private" / "r.env"
    with pytest.raises(ConfigError, match="Unclassified credential"):
        prepare_rehearsal(archive, tmp_path / "stack", values, env, execute=True)
    assert not env.exists() and not (tmp_path / "stack" / ".foxden-rehearsal").exists()
    assert (tmp_path / "stack" / "foxden-secrets").is_dir()  # failed evidence preserved for inspection
    # ...but the preserved root never holds the production external credential (replaced before the refusal)
    assert (tmp_path / "stack" / "foxden-secrets" / "wireguard-private-key").read_bytes().startswith(b"REHEARSAL-SYNTHETIC-UNUSABLE-")
    for path in (tmp_path / "stack").rglob("*"):
        if path.is_file():
            assert WG_KEY.strip() not in path.read_bytes(), path


def test_g2_leak_check_refuses_embedded_production_key(tmp_path, monkeypatch):
    import migration
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    original = migration._replace_external_credentials

    def leaky(destination, plan):  # simulates a copy surviving replacement under another name
        (destination / "portal-config" / "copied.txt").write_bytes(b"key=" + WG_KEY.strip())
        return original(destination, plan)
    monkeypatch.setattr(migration, "_replace_external_credentials", leaky)
    env = tmp_path / "private" / "r.env"
    with pytest.raises(ConfigError, match="external credential"):
        prepare_rehearsal(archive, tmp_path / "stack", values, env, execute=True)
    assert not env.exists()


# G4 ------------------------------------------------------------------------------------------
def test_g4_project_name_unique_per_run_and_consistent(tmp_path):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    names = []
    for index in range(2):
        report, env, _, _ = rehearse(tmp_path, values, archive, name=f"stack{index}")
        marker = json.loads((tmp_path / f"stack{index}" / ".foxden-rehearsal").read_text(encoding="utf-8"))
        assert NAME_RE.fullmatch(report["compose_project"]) and env["COMPOSE_PROJECT_NAME"] == report["compose_project"]
        assert marker["project"] == report["compose_project"] and marker["operation_id"] == report["operation_id"]
        names.append(report["compose_project"])
    assert names[0] != names[1]


def test_g4_supplied_name_honoured_production_names_refused(tmp_path):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    report, env, _, _ = rehearse(tmp_path, values, archive, project_name="foxden-rehearsal-nightly1", operation_id="0123456789ab")
    assert report["compose_project"] == env["COMPOSE_PROJECT_NAME"] == "foxden-rehearsal-nightly1"
    for bad in ("foxden-media", "foxden-rehearsal", "Foxden-Rehearsal-ABCD", "other-abcd1234"):
        for execute in (False, True):
            with pytest.raises(ConfigError):
                prepare_rehearsal(archive, tmp_path / f"s-{bad}-{execute}", values, tmp_path / "x.env", execute=execute, project_name=bad)
    values["COMPOSE_PROJECT_NAME"] = "foxden-rehearsal-nightly2"
    with pytest.raises(ConfigError):
        prepare_rehearsal(archive, tmp_path / "s2", values, tmp_path / "x.env", execute=True, project_name="foxden-rehearsal-nightly2")
    assert not (tmp_path / "s2").exists()


# production declaration, overlap and output safety -------------------------------------------
def test_missing_production_declaration_warns_in_dry_run_and_refuses_execute(tmp_path, capsys):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    bare = {"COMPOSE_PROJECT_NAME": "foxden-media"}
    assert prepare_rehearsal(archive, tmp_path / "stack", bare, tmp_path / "r.env", execute=False) is None
    assert "WARNING" in capsys.readouterr().err
    with pytest.raises(ConfigError, match="declares no role paths"):
        prepare_rehearsal(archive, tmp_path / "stack", bare, tmp_path / "r.env", execute=True)
    assert not (tmp_path / "stack").exists() and not (tmp_path / "r.env").exists()


def test_destination_inside_production_or_backup_directory_refused_before_any_write(tmp_path):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    before = sorted(p.name for p in (tmp_path / "live" / "portal-config").iterdir())
    for target in (tmp_path / "live" / "portal-config" / "rehearsal", tmp_path / "live" / "foxden-secrets",
                   tmp_path / "backups" / "rehearsal", tmp_path / "live"):
        with pytest.raises(ConfigError, match="overlap"):
            prepare_rehearsal(archive, target, values, tmp_path / "private" / "r.env", execute=True)
    assert sorted(p.name for p in (tmp_path / "live" / "portal-config").iterdir()) == before
    assert not (tmp_path / "backups" / "rehearsal").exists() and not (tmp_path / "private").exists()


def test_destination_through_symlink_refused(tmp_path):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ConfigError):
        prepare_rehearsal(archive, tmp_path / "link" / "stack", values, tmp_path / "r.env", execute=True)
    assert not any((tmp_path / "elsewhere").iterdir())


def test_env_file_private_atomic_and_never_overwritten(tmp_path):
    _, _, values, env_path = rehearse(tmp_path)
    assert stat.S_IMODE(env_path.stat().st_mode) == 0o600
    assert [p.name for p in env_path.parent.iterdir()] == [env_path.name]
    values2 = production(tmp_path / "second")
    archive2 = backup(tmp_path / "second", values2)
    before = env_path.read_bytes()
    with pytest.raises(ConfigError):
        prepare_rehearsal(archive2, tmp_path / "stack-b", values2, env_path, execute=True)
    assert env_path.read_bytes() == before


def test_report_computes_production_reuse_and_never_claims_verified_isolation(tmp_path):
    report, _, _, _ = rehearse(tmp_path)
    assert report["production_paths_reused"] is False and report["network_ready"] is False
    evidence = report["isolation_evidence"]
    assert evidence["isolation_verified"] is False and evidence["compose_model"] is None  # needs WP-B05-3 verifier
    assert evidence["production_declaration"]["overlap"] == "declared"
    assert evidence["operational_acceptance"] == "not-granted"


def test_cli_prepare_accepts_and_validates_project_name(tmp_path):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    env_file = tmp_path / "production.env"
    env_file.write_text("\n".join(f"{k}={json.dumps(v)}" for k, v in values.items()) + "\n", encoding="utf-8")
    base = [sys.executable, "-B", str(ROOT / "scripts" / "migration.py"), "prepare-rehearsal", str(archive),
            "--env", str(env_file), "--destination", str(tmp_path / "stack"), "--output-env", str(tmp_path / "private" / "r.env"),
            "--report", str(tmp_path / "report.json"), "--execute"]
    bad = subprocess.run(base + ["--project-name", "foxden-media"], capture_output=True, text=True)
    assert bad.returncode == 2 and not (tmp_path / "stack").exists()
    good = subprocess.run(base + ["--project-name", "foxden-rehearsal-clitest"], capture_output=True, text=True)
    assert good.returncode == 0, good.stderr
    assert json.loads((tmp_path / "report.json").read_text())["compose_project"] == "foxden-rehearsal-clitest"


def test_leak_check_that_cannot_run_blocks_execute_before_any_write(tmp_path, capsys):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    undeclared = {k: v for k, v in values.items() if k != "FOXDEN_SECRETS_DIR"}
    missing_dir = dict(values, FOXDEN_SECRETS_DIR=str(tmp_path / "gone"))
    for label, prod in (("undeclared", undeclared), ("missing-directory", missing_dir)):
        env = tmp_path / "private" / f"{label}.env"
        assert prepare_rehearsal(archive, tmp_path / f"dry-{label}", prod, env, execute=False) is None  # dry run only warns
        assert "leak check cannot run" in capsys.readouterr().err
        with pytest.raises(ConfigError, match="leak check cannot run"):
            prepare_rehearsal(archive, tmp_path / f"stack-{label}", prod, env, execute=True)
        assert not (tmp_path / f"stack-{label}").exists() and not env.exists()  # nothing written
    ok, _, _, _ = rehearse(tmp_path, values, archive, name="stack-ok")
    assert ok["credential_leak_check"] == "passed"


def test_cli_execute_refused_without_production_secrets_directory(tmp_path):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    env_file = tmp_path / "production.env"
    env_file.write_text("\n".join(f"{k}={json.dumps(v)}" for k, v in values.items() if k != "FOXDEN_SECRETS_DIR") + "\n", encoding="utf-8")
    cmd = [sys.executable, "-B", str(ROOT / "scripts" / "migration.py"), "prepare-rehearsal", str(archive), "--env", str(env_file),
           "--destination", str(tmp_path / "stack"), "--output-env", str(tmp_path / "private" / "r.env")]
    dry = subprocess.run(cmd, capture_output=True, text=True)
    assert dry.returncode == 0 and "leak check cannot run" in dry.stderr
    done = subprocess.run(cmd + ["--execute"], capture_output=True, text=True)
    assert done.returncode == 2 and not (tmp_path / "stack").exists()


def test_report_path_is_part_of_the_overlap_check(tmp_path):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    for bad_report in (tmp_path / "live" / "portal-config" / "report.json", tmp_path / "private" / "r.env"):
        with pytest.raises(ConfigError, match="overlap"):
            prepare_rehearsal(archive, tmp_path / "stack", values, tmp_path / "private" / "r.env", execute=True,
                              report_path=bad_report)
        assert not (tmp_path / "stack").exists()
    prepare_rehearsal(archive, tmp_path / "stack", values, tmp_path / "private" / "r.env", execute=True,
                      report_path=tmp_path / "reports" / "ok.json")


def test_cli_refuses_report_inside_production_before_any_write(tmp_path):
    values = production(tmp_path)
    archive = backup(tmp_path, values)
    env_file = tmp_path / "production.env"
    env_file.write_text("\n".join(f"{k}={json.dumps(v)}" for k, v in values.items()) + "\n", encoding="utf-8")
    cmd = [sys.executable, "-B", str(ROOT / "scripts" / "migration.py"), "prepare-rehearsal", str(archive),
           "--env", str(env_file), "--destination", str(tmp_path / "stack"), "--output-env", str(tmp_path / "private" / "r.env"),
           "--report", str(tmp_path / "live" / "portal-config" / "r.json"), "--execute"]
    done = subprocess.run(cmd, capture_output=True, text=True)
    assert done.returncode == 2 and "overlap" in done.stderr and not (tmp_path / "stack").exists()
    helped = subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "migration.py"), "prepare-rehearsal", "--help"],
                            capture_output=True, text=True)
    assert "PRODUCTION environment file" in helped.stdout and "--project-name" in helped.stdout


def test_ci_cli_exercise_uses_a_classified_secret_name():
    workflow = (ROOT / ".github" / "workflows" / "monorepo.yml").read_text(encoding="utf-8")
    assert "source/secrets/portal-secret" in workflow
    assert "for role in portal staging downloads media gluetun browser; do" in workflow  # secrets role no longer gets state.bin
