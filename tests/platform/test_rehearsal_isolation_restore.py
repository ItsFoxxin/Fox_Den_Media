"""PATCH-B (B05-2, G3): restore-rehearsal and rollback-rehearsal refuse destinations that overlap production.

Replays G3 (a destination nested in a production role directory or inside the backup directory was
accepted, in dry run and execute). Synthetic data only; no Docker, NAS or real credentials.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from foxden import ConfigError
from migration import create_backup, restore_rehearsal, rollback_rehearsal

COMMANDS = [("restore-rehearsal", restore_rehearsal), ("rollback-rehearsal", rollback_rehearsal)]


def production(tmp_path: Path) -> dict[str, str]:
    base = tmp_path / "live"
    values: dict[str, str] = {}
    for role, key in (("foxden-secrets", "FOXDEN_SECRETS_DIR"), ("portal-config", "PORTAL_CONFIG_PATH"),
                      ("music-staging", "MUSIC_STAGING_PATH"), ("music-downloads", "MUSIC_DOWNLOAD_PATH"),
                      ("media-config", "MEDIA_CONFIG_PATH"), ("gluetun-config", "GLUETUN_CONFIG_PATH"),
                      ("music-config", "MUSIC_CONFIG_PATH"), ("qbittorrent-config", "QBIT_CONFIG_PATH")):
        directory = base / role
        directory.mkdir(parents=True)
        (directory / ("portal-secret" if role == "foxden-secrets" else "state.bin")).write_bytes(f"synthetic-{role}".encode())
        values[key] = str(directory)
    (base / "music-config" / "foxden-music.db").write_bytes(b"synthetic-sqlite-state")
    return values


def setup(tmp_path: Path):
    values = production(tmp_path)
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    return values, archive


def snapshot(*roots: Path) -> list[str]:
    return sorted(str(p.relative_to(roots[0].parent)) for r in roots for p in [r, *r.rglob("*")] if r.exists())


@pytest.mark.parametrize("name,run", COMMANDS)
@pytest.mark.parametrize("execute", [False, True])
def test_g3_destination_overlapping_production_or_backup_refused_before_any_write(tmp_path, name, run, execute):
    values, archive = setup(tmp_path)
    live, backups = tmp_path / "live", tmp_path / "backups"
    before = snapshot(live, backups)
    for target in (live / "portal-config" / "rehearsal",          # nested inside a production role
                   backups / "rehearsal",                        # inside the backup directory
                   backups):                                     # the backup directory itself (ancestor of the archive)
        with pytest.raises(ConfigError, match="overlap"):
            run(archive, target, execute=execute, production_env=values)
    with pytest.raises(ConfigError, match="overlap"):            # an ancestor of production roles
        run(archive, live, execute=execute, production_env=values)
    assert snapshot(live, backups) == before                      # nothing written anywhere


@pytest.mark.parametrize("name,run", COMMANDS)
def test_g3_case_folded_and_symlinked_destinations_refused(tmp_path, name, run):
    values, archive = setup(tmp_path)
    with pytest.raises(ConfigError, match="overlap"):
        run(archive, tmp_path / "LIVE" / "Portal-Config" / "x", execute=True, production_env=values)
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "live" / "portal-config")
    with pytest.raises(ConfigError):
        run(archive, tmp_path / "link" / "x", execute=True, production_env=values)
    (tmp_path / "link2").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ConfigError, match="symbolic link"):
        run(archive, tmp_path / "link2" / "stack", execute=True, production_env=values)
    assert not any((tmp_path / "elsewhere").iterdir())


@pytest.mark.parametrize("name,run", COMMANDS)
def test_g3_report_path_must_not_overlap_production(tmp_path, name, run):
    values, archive = setup(tmp_path)
    with pytest.raises(ConfigError, match="overlap"):
        run(archive, tmp_path / "stack", execute=True, production_env=values,
            report_path=tmp_path / "live" / "portal-config" / "report.json")
    assert not (tmp_path / "stack").exists()
    report = run(archive, tmp_path / "ok", execute=True, production_env=values, report_path=tmp_path / "reports" / "r.json")
    assert report["result"] == "pass" and (tmp_path / "reports" / "r.json").is_file()


@pytest.mark.parametrize("name,run", COMMANDS)
def test_valid_destination_restores_and_records_declared_isolation(tmp_path, name, run):
    values, archive = setup(tmp_path)
    report = run(archive, tmp_path / "ok", execute=True, production_env=values)
    assert report["result"] == "pass"
    assert report["isolation"] == {"production_declaration": "declared", "overlap_checked": True,
                                   "production_paths_reused": False, "isolation_verified": False,
                                   "operational_acceptance": "not-granted"}
    assert (tmp_path / "ok" / "portal-config" / "state.bin").read_bytes() == b"synthetic-portal-config"
    if name == "rollback-rehearsal":
        assert report["kind"] == "rollback-rehearsal"


@pytest.mark.parametrize("name,run", COMMANDS)
def test_empty_production_declaration_refuses_execute_and_never_verifies(tmp_path, name, run, capsys):
    values, archive = setup(tmp_path)
    with pytest.raises(ConfigError, match="declares no role paths"):
        run(archive, tmp_path / "stack", execute=True, production_env={"TZ": "UTC"})
    assert not (tmp_path / "stack").exists()
    assert run(archive, tmp_path / "dry", execute=False, production_env={"TZ": "UTC"}) is None
    assert "no production-path declaration" in capsys.readouterr().err


@pytest.mark.parametrize("name,run", COMMANDS)
def test_legacy_callers_without_declaration_still_restore_but_are_marked_unverified(tmp_path, name, run, capsys):
    _, archive = setup(tmp_path)
    report = run(archive, tmp_path / "legacy", execute=True)
    assert report["result"] == "pass" and report["isolation"]["production_declaration"] == "missing"
    assert report["isolation"]["isolation_verified"] is False
    assert "isolation is not verified" in capsys.readouterr().err


def cli(*args):
    return subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "migration.py"), *args], capture_output=True, text=True)


@pytest.mark.parametrize("name,run", COMMANDS)
def test_cli_requires_production_env_for_execute_and_checks_overlap(tmp_path, name, run):
    values, archive = setup(tmp_path)
    env_file = tmp_path / "production.env"
    env_file.write_text("\n".join(f"{k}={json.dumps(v)}" for k, v in values.items()) + "\n", encoding="utf-8")
    base = [name, str(archive), "--destination", str(tmp_path / "stack")]
    no_env = cli(*base, "--execute")
    assert no_env.returncode == 2 and "--production-env" in no_env.stderr and not (tmp_path / "stack").exists()
    dry = cli(*base)
    assert dry.returncode == 0 and "WARNING" in dry.stderr and not (tmp_path / "stack").exists()
    nested = cli(name, str(archive), "--destination", str(tmp_path / "live" / "portal-config" / "x"),
                 "--production-env", str(env_file), "--execute")
    assert nested.returncode == 2 and "overlap" in nested.stderr
    nested_dry = cli(name, str(archive), "--destination", str(tmp_path / "backups" / "x"), "--production-env", str(env_file))
    assert nested_dry.returncode == 2 and "overlap" in nested_dry.stderr
    ok = cli(*base, "--production-env", str(env_file), "--report", str(tmp_path / "r.json"), "--execute")
    assert ok.returncode == 0, ok.stderr
    assert json.loads((tmp_path / "r.json").read_text())["isolation"]["production_declaration"] == "declared"


def test_ci_workflow_passes_the_production_env_to_restore_and_rollback():
    import re
    text = (ROOT / ".github" / "workflows" / "monorepo.yml").read_text(encoding="utf-8")
    for command in ("restore-rehearsal", "rollback-rehearsal"):
        match = re.search(rf'migration\.py {command} "\$archive" \\\n(?:.*\\\n)*?.*--execute', text)
        assert match and '--production-env "$RUNNER_TEMP/rehearsal.env"' in match.group(0), command
