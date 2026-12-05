from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from foxden import ConfigError
from migration import (BACKUP_ROLES, coverage_classification, LARGE_DATA_ROLES, PATH_ROLES, archive_coverage, backup_coverage_plan,
                       required_backup_roles, EVIDENCE_GATES, REPO_ROOT, MODE_INVENTORY_ROLES, create_backup,
                       discover_qbittorrent_state, discover_sqlite_state, docker_inventory,
                       hardware_inventory, inventory, load_evidence, prepare_rehearsal,
                       readiness, require_complete_inventory, resolve_source_identity, restore_rehearsal,
                       rollback_rehearsal, verify_backup)


def fixture_values(tmp_path: Path) -> dict[str, str]:
    music = tmp_path / "live-fixture" / "music-config"
    qbit = tmp_path / "live-fixture" / "qbittorrent-config"
    music.mkdir(parents=True)
    qbit.mkdir(parents=True)
    (music / "foxden-music.db").write_bytes(b"synthetic-sqlite-state")
    (qbit / "BT_backup").mkdir()
    (qbit / "BT_backup" / "example.fastresume").write_bytes(b"synthetic-resume-state")
    return {"MUSIC_CONFIG_PATH": str(music), "QBIT_CONFIG_PATH": str(qbit)}


def complete_values(tmp_path: Path) -> dict[str, str]:
    """Synthetic full-managed deployment: every required recovery dataset exists."""
    values = fixture_values(tmp_path)
    base = tmp_path / "live-fixture"
    for role, key in (("foxden-secrets", "FOXDEN_SECRETS_DIR"), ("portal-config", "PORTAL_CONFIG_PATH"),
                      ("music-staging", "MUSIC_STAGING_PATH"), ("music-downloads", "MUSIC_DOWNLOAD_PATH"),
                      ("media-config", "MEDIA_CONFIG_PATH"), ("gluetun-config", "GLUETUN_CONFIG_PATH")):
        (base / role).mkdir()
        (base / role / "state.bin").write_bytes(f"synthetic-{role}".encode())
        values[key] = str(base / role)
    return values


def git_source(tmp_path: Path, version: str = "9.8.7", name: str = "src") -> tuple[Path, str]:
    root = tmp_path / name
    root.mkdir()
    (root / "VERSION").write_text(version + "\n", encoding="utf-8")
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "VERSION"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "fixture"], check=True)
    head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    return root, head


def exported_source(tmp_path: Path, version: str = "9.8.7") -> Path:
    root = tmp_path / "export"
    root.mkdir()
    (root / "VERSION").write_text(version + "\n", encoding="utf-8")
    return root


def test_source_identity_matches_reviewed_version_and_head(tmp_path: Path) -> None:
    source, head = git_source(tmp_path)
    identity = resolve_source_identity(source, require_exact=True)
    assert identity == {"version": "9.8.7", "commit": head, "commit_verified": True, "origin": "git",
                        "ambiguity": []}
    assert resolve_source_identity(source, supplied_commit=head, supplied_version="9.8.7",
                                   require_exact=True)["commit"] == head
    real = resolve_source_identity(REPO_ROOT)
    assert real["version"] == (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip() != "0.9.1"


@pytest.mark.parametrize("bad", ["", "abc", "A" * 40, "a" * 39, "a" * 41, "g" * 40, "a" * 64])
def test_malformed_source_commit_is_rejected(tmp_path: Path, bad: str) -> None:
    source, _ = git_source(tmp_path)
    with pytest.raises(ConfigError, match="40-character"):
        resolve_source_identity(source, supplied_commit=bad)


def test_arbitrary_well_formed_sha_cannot_establish_identity(tmp_path: Path) -> None:
    source, _ = git_source(tmp_path)
    with pytest.raises(ConfigError, match="does not match checkout HEAD"):
        resolve_source_identity(source, supplied_commit="a" * 40)
    with pytest.raises(ConfigError, match="does not match checkout HEAD"):
        create_backup(complete_values(tmp_path), tmp_path / "b", mode="full-managed", execute=True, writers_stopped=True,
                      source_commit="a" * 40, source_root=source)
    export = exported_source(tmp_path)
    with pytest.raises(ConfigError, match="cannot be verified"):
        resolve_source_identity(export, supplied_commit="a" * 40, require_exact=True)
    # A tree nested inside an unrelated repository must not borrow that repository's HEAD.
    outer, _ = git_source(tmp_path, name="outer")
    nested = outer / "nested"
    nested.mkdir()
    (nested / "VERSION").write_text("1.2.3\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="cannot be verified"):
        resolve_source_identity(nested, require_exact=True)


def test_unknown_and_missing_identity_rejected_for_acceptance(tmp_path: Path) -> None:
    source, _ = git_source(tmp_path)
    with pytest.raises(ConfigError, match="unknown"):
        resolve_source_identity(source, supplied_commit="unknown", require_exact=True)
    packaged = tmp_path / "packaged"
    packaged.mkdir()
    with pytest.raises(ConfigError, match="cannot be verified"):
        resolve_source_identity(packaged, require_exact=True)
    assert resolve_source_identity(packaged) == {"version": "unknown", "commit": "unknown",
                                                 "commit_verified": False, "origin": "packaged",
                                                 "ambiguity": ["not-a-git-checkout"]}


def test_mismatched_version_and_dirty_checkout_rejected(tmp_path: Path) -> None:
    source, _ = git_source(tmp_path)
    with pytest.raises(ConfigError, match="does not match the source tree VERSION"):
        resolve_source_identity(source, supplied_version="9.8.6", require_exact=True)
    (source / "VERSION").write_text("9.8.8\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="tracked-modified"):
        resolve_source_identity(source, require_exact=True)
    diagnostic = resolve_source_identity(source)
    assert diagnostic["commit"] == "unknown" and diagnostic["commit_verified"] is False
    assert diagnostic["origin"] == "git-ambiguous" and diagnostic["ambiguity"] == ["tracked-modified"]
    (source / "VERSION").write_text("not-a-version\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="not a valid"):
        resolve_source_identity(source)


def commit_all(root: Path, message: str = "more") -> str:
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", message], check=True)
    return subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()


def test_detached_clean_checkout_is_accepted(tmp_path: Path) -> None:
    source, head = git_source(tmp_path)
    subprocess.run(["git", "-C", str(source), "checkout", "-q", "--detach"], check=True)
    assert resolve_source_identity(source, require_exact=True)["commit"] == head


@pytest.mark.parametrize("relative, body", [
    ("sitecustomize.py", "print('x')\n"),
    ("scripts/foxden.py", "print('shadow')\n"),
    ("notes.txt", "plain text still counts outside the operational policy\n"),
    ("tools/helper.pth", "import os\n"),
    ("reports/payload.py", "print('x')\n"),
    ("reports/blob", "#!/bin/sh\necho x\n"),
    ("reports/elf", "\x7fELF-binary"),
    ("__pycache__/x.cpython-312.pyc", "pyc"),
    ("scripts/__pycache__/foxden.cpython-312.pyc", "pyc"),
])
def test_untracked_executable_or_unclassified_material_is_rejected(tmp_path: Path, relative: str, body: str) -> None:
    source, _ = git_source(tmp_path)
    target = source / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body, encoding="utf-8")
    with pytest.raises(ConfigError, match="untracked-source"):
        resolve_source_identity(source, require_exact=True)
    report = resolve_source_identity(source)
    assert report["commit_verified"] is False and report["commit"] == "unknown"
    assert report["ambiguity"] == ["untracked-source"]


def test_ignored_executable_source_is_rejected(tmp_path: Path) -> None:
    source, _ = git_source(tmp_path)
    (source / ".gitignore").write_text("generated/\n*.hidden\n", encoding="utf-8")
    commit_all(source)
    (source / "generated").mkdir()
    (source / "generated" / "mod.py").write_text("print('x')\n", encoding="utf-8")
    (source / "tool.hidden").write_text("print('x')\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="ignored-source"):
        resolve_source_identity(source, require_exact=True)
    assert resolve_source_identity(source)["ambiguity"] == ["ignored-source"]


def test_info_exclude_and_hidden_tracked_state_are_not_blind_spots(tmp_path: Path) -> None:
    source, _ = git_source(tmp_path)
    (source / ".git" / "info" / "exclude").write_text("secret_mod.py\n", encoding="utf-8")
    (source / "secret_mod.py").write_text("print('x')\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="ignored-source"):
        resolve_source_identity(source, require_exact=True)
    (source / "secret_mod.py").unlink()
    (source / "VERSION").write_text("9.8.8\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(source), "update-index", "--assume-unchanged", "VERSION"], check=True)
    with pytest.raises(ConfigError, match="tracked-state-hidden"):
        resolve_source_identity(source, require_exact=True)


def test_symlink_and_executable_bit_in_operational_paths_rejected(tmp_path: Path) -> None:
    source, _ = git_source(tmp_path)
    (source / "reports").mkdir()
    (source / "reports" / "evidence.json").write_text("{}", encoding="utf-8")
    (source / "reports" / "link.json").symlink_to(source / "VERSION")
    with pytest.raises(ConfigError, match="untracked-source"):
        resolve_source_identity(source, require_exact=True)
    (source / "reports" / "link.json").unlink()
    (source / "reports" / "evidence.json").chmod(0o755)
    with pytest.raises(ConfigError, match="untracked-source"):
        resolve_source_identity(source, require_exact=True)


def test_documented_inert_operational_files_are_supported(tmp_path: Path) -> None:
    source, head = git_source(tmp_path)
    (source / "reports").mkdir()
    (source / "reports" / "readiness.json").write_text("{}", encoding="utf-8")
    (source / "private-reports").mkdir()
    (source / "private-reports" / "evidence.json").write_text("{}", encoding="utf-8")
    (source / ".pytest_cache").mkdir()
    (source / ".pytest_cache" / "README.md").write_text("cache", encoding="utf-8")
    (source / ".env").write_text("SYNTHETIC=1\n", encoding="utf-8")
    (source / "rehearsal.env").write_text("SYNTHETIC=1\n", encoding="utf-8")
    (source / "migration-evidence.json").write_text("{}", encoding="utf-8")
    identity = resolve_source_identity(source, require_exact=True)
    assert identity["commit"] == head and identity["commit_verified"] is True and identity["ambiguity"] == []


def test_git_inspection_failure_is_rejected(tmp_path: Path, monkeypatch) -> None:
    import migration
    source, _ = git_source(tmp_path)
    real = migration._git

    def failing(root, *args):
        return None if args and args[0] in {"status", "ls-files"} else real(root, *args)

    monkeypatch.setattr(migration, "_git", failing)
    with pytest.raises(ConfigError, match="git-inspection-failed"):
        resolve_source_identity(source, require_exact=True)
    diagnostic = resolve_source_identity(source)
    assert diagnostic["commit_verified"] is False and diagnostic["ambiguity"] == ["git-inspection-failed"]
    monkeypatch.setattr(migration, "_git", lambda *a, **k: None)
    with pytest.raises(ConfigError, match="cannot be verified"):
        resolve_source_identity(source, require_exact=True)


def test_ambiguous_checkout_never_stamps_head_or_trusts_supplied_sha(tmp_path: Path) -> None:
    source, head = git_source(tmp_path)
    (source / "extra.py").write_text("print('x')\n", encoding="utf-8")
    values = complete_values(tmp_path)
    archive = create_backup(values, tmp_path / "b", mode="full-managed", execute=True, writers_stopped=True,
                            source_commit=head, source_root=source)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["source_identity"] == {"origin": "git-ambiguous", "commit_verified": False,
                                           "ambiguity": ["untracked-source"]}
    with pytest.raises(ConfigError, match="does not match checkout HEAD"):
        create_backup(values, tmp_path / "b3", mode="full-managed", execute=True, writers_stopped=True,
                      source_commit="a" * 40, source_root=source)


def test_exported_source_records_version_and_unverified_commit(tmp_path: Path) -> None:
    export = exported_source(tmp_path)
    values = complete_values(tmp_path)
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True,
                            writers_stopped=True, source_root=export)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["platform_version"] == "9.8.7" and manifest["source_commit"] == "unknown"
    assert manifest["source_identity"] == {"origin": "export", "commit_verified": False,
                                           "ambiguity": ["not-a-git-checkout"]}
    with pytest.raises(ConfigError, match="cannot be verified"):
        create_backup(values, tmp_path / "b2", mode="full-managed", execute=False, writers_stopped=False,
                      require_exact_source=True, source_root=export)


def test_exact_dry_run_validates_identity_but_writes_nothing(tmp_path: Path, capsys) -> None:
    source, head = git_source(tmp_path)
    values = complete_values(tmp_path)
    assert create_backup(values, tmp_path / "b", mode="full-managed", execute=False, writers_stopped=False,
                         require_exact_source=True, source_root=source) is None
    assert f"commit={head}" in capsys.readouterr().out
    assert not (tmp_path / "b").exists()
    assert create_backup(values, tmp_path / "b", mode="full-managed", execute=False, writers_stopped=False) is None
    assert not (tmp_path / "b").exists()


def test_historical_archive_stays_readable_and_unchanged(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True,
                            source_root=exported_source(tmp_path))
    external = archive.with_suffix(archive.suffix + ".manifest.json")
    # Rebuild the archive as a legacy one: stale platform version, unknown commit, no source_identity.
    manifest = json.loads(external.read_text(encoding="utf-8"))
    manifest.update(platform_version="0.9.1", source_commit="unknown")
    manifest.pop("source_identity")
    manifest.pop("coverage")
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    legacy = tmp_path / "legacy" / archive.name
    legacy.parent.mkdir()
    with tarfile.open(archive) as old, tarfile.open(legacy, "w:gz", format=tarfile.PAX_FORMAT) as new:
        for member in old.getmembers():
            if member.name == "backup-manifest.json":
                member.size = len(raw)
                new.addfile(member, io.BytesIO(raw))
            else:
                new.addfile(member, old.extractfile(member) if member.isfile() else None)
    legacy.with_suffix(legacy.suffix + ".manifest.json").write_bytes(raw)
    legacy.with_suffix(legacy.suffix + ".sha256").write_text(
        hashlib.sha256(legacy.read_bytes()).hexdigest() + f"  {legacy.name}\n", encoding="ascii")
    before = [path.read_bytes() for path in sorted(legacy.parent.iterdir())]
    assert verify_backup(legacy)
    report = restore_rehearsal(legacy, tmp_path / "restored", execute=True)
    assert report["result"] == "pass"
    assert report["backup_source"] == {"platform_version": "0.9.1", "source_commit": "unknown", "identity": None}
    assert report["backup_coverage"]["status"] == "not-recorded"
    assert report["restore_utility_version"] == (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert [path.read_bytes() for path in sorted(legacy.parent.iterdir())] == before


def test_inventory_is_read_only_and_excludes_contents(tmp_path: Path) -> None:
    report = inventory(fixture_values(tmp_path))
    assert report["read_only"] is True
    assert {entry["role"] for entry in report["entries"]} == {"music-config", "qbittorrent-config"}
    assert "synthetic-sqlite-state" not in str(report)


def test_inventory_fails_closed_when_required_roles_are_missing(tmp_path: Path) -> None:
    partial = inventory(fixture_values(tmp_path), MODE_INVENTORY_ROLES["full-managed"])
    assert partial["complete"] is False
    assert "qbittorrent-config" not in partial["missing_required_roles"]
    assert "portal-config" in partial["missing_required_roles"]
    with pytest.raises(ConfigError, match="incomplete production inventory"):
        require_complete_inventory(partial)

    blank = inventory({}, MODE_INVENTORY_ROLES["music"])
    assert blank["entries"] == []
    assert any("Docker metadata alone" in warning for warning in blank["warnings"])


def _bencode(value) -> bytes:
    if isinstance(value, int):
        return b"i" + str(value).encode() + b"e"
    if isinstance(value, bytes):
        return str(len(value)).encode() + b":" + value
    if isinstance(value, list):
        return b"l" + b"".join(_bencode(item) for item in value) + b"e"
    if isinstance(value, dict):
        return b"d" + b"".join(_bencode(key) + _bencode(value[key]) for key in sorted(value)) + b"e"
    raise TypeError(value)


def test_qbittorrent_discovery_validates_pairs_without_network(tmp_path: Path) -> None:
    config = tmp_path / "copied-qbit"
    backup = config / "qBittorrent" / "BT_backup"
    backup.mkdir(parents=True)
    torrent_data = _bencode({
        b"announce": b"https://tracker.invalid/announce",
        b"info": {b"length": 7, b"name": b"fixture.bin", b"piece length": 16384, b"pieces": b"x" * 20},
    })
    info_data = _bencode({b"length": 7, b"name": b"fixture.bin", b"piece length": 16384, b"pieces": b"x" * 20})
    torrent_hash = hashlib.sha1(info_data).hexdigest()
    (backup / f"{torrent_hash}.torrent").write_bytes(torrent_data)
    (backup / f"{torrent_hash}.fastresume").write_bytes(_bencode({
        b"save_path": b"/old/downloads/fixture", b"qBt-category": b"movies", b"seed_mode": 1,
    }))

    report = discover_qbittorrent_state(config)
    assert report["offline"] is True
    assert report["pair_count"] == 1
    assert report["complete_pairs"] is True
    assert report["records"][0]["fastresume_bencode_valid"] is True
    assert report["records"][0]["torrent_bencode_valid"] is True
    assert report["records"][0]["hash_matches_filename"] is True
    assert report["records"][0]["resume_metadata"]["save_path"] == "/old/downloads/fixture"
    assert report["records"][0]["absolute_paths"] == ["/old/downloads/fixture"]


def test_qbittorrent_discovery_rejects_unpaired_or_invalid_state(tmp_path: Path) -> None:
    backup = tmp_path / "qbit" / "BT_backup"
    backup.mkdir(parents=True)
    (backup / ("b" * 40 + ".torrent")).write_bytes(b"not-bencode")
    report = discover_qbittorrent_state(tmp_path / "qbit")
    assert report["complete_pairs"] is False
    assert report["records"][0]["paired"] is False


def test_sqlite_discovery_is_read_only_and_reports_structure(tmp_path: Path) -> None:
    state = tmp_path / "copied-state"
    state.mkdir()
    database = state / "application.db"
    with sqlite3.connect(database) as connection:
        connection.execute("PRAGMA user_version=23")
        connection.execute("CREATE TABLE jobs (id INTEGER PRIMARY KEY, title TEXT)")
    before = database.stat().st_mtime_ns
    report = discover_sqlite_state(state)
    assert report["immutable"] is True
    assert report["structurally_readable"] is True
    assert report["databases"][0]["user_version"] == 23
    assert report["databases"][0]["tables"] == ["jobs"]
    assert database.stat().st_mtime_ns == before


def test_backup_requires_writer_stop_confirmation(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="writers-stopped"):
        create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=False)


def test_backup_verify_and_isolated_restore_round_trip(tmp_path: Path) -> None:
    source, head = git_source(tmp_path)
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True,
                            writers_stopped=True, source_commit=head, source_root=source)
    assert archive is not None and verify_backup(archive)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["source_commit"] == head
    assert manifest["platform_version"] == "9.8.7"
    assert all(item["sha256"] for item in manifest["files"])
    restore = tmp_path / "restore"
    report = restore_rehearsal(archive, restore, execute=True)
    assert report and report["result"] == "pass"
    assert (restore / "music-config" / "foxden-music.db").read_bytes() == b"synthetic-sqlite-state"
    assert (restore / "qbittorrent-config" / "BT_backup" / "example.fastresume").exists()


def test_restore_refuses_nonempty_destination(tmp_path: Path) -> None:
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    destination = tmp_path / "restore"
    destination.mkdir()
    (destination / "keep.txt").write_text("do not overwrite", encoding="utf-8")
    with pytest.raises(ConfigError, match="empty"):
        restore_rehearsal(archive, destination, execute=True)


def test_backup_verification_rejects_manifest_tampering(tmp_path: Path) -> None:
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    manifest_path = archive.with_suffix(archive.suffix + ".manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"][0]["sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ConfigError, match="manifests do not match"):
        verify_backup(archive)


def test_rollback_rehearsal_restores_only_to_empty_isolated_target(tmp_path: Path) -> None:
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    report = rollback_rehearsal(archive, tmp_path / "rollback", execute=True)
    assert report and report["kind"] == "rollback-rehearsal"
    assert report["result"] == "pass"


def test_prepare_rehearsal_uses_copied_state_and_synthetic_payload_roots(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    output_env = tmp_path / "private" / "rehearsal.env"
    report = prepare_rehearsal(archive, tmp_path / "rehearsal", values, output_env, execute=True)
    rendered = output_env.read_text(encoding="utf-8")
    assert report and report["production_paths_reused"] is False
    assert report["network_ready"] is False
    assert "live-fixture" not in rendered
    assert 'COMPOSE_PROJECT_NAME="foxden-rehearsal"' in rendered
    assert "CHANGE_ME_REHEARSAL_WIREGUARD" in rendered
    assert (tmp_path / "rehearsal" / "synthetic-media" / "music").is_dir()


def test_large_data_roots_are_inventory_only_and_not_backed_up(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    library = tmp_path / "media-library"
    library.mkdir()
    (library / "large-placeholder.mkv").write_bytes(b"fixture")
    values["MEDIA_LIBRARY_PATH"] = str(library)

    report = inventory(values)
    media = next(entry for entry in report["entries"] if entry["role"] == "media-library")
    assert media["content_scan"] == "skipped-large-data-root"
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    assert archive is not None
    restore = tmp_path / "restore-large"
    restore_rehearsal(archive, restore, execute=True)
    assert not (restore / "media-library").exists()


def test_jellyfin_state_is_backed_up_but_media_is_inventory_only(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    config = tmp_path / "jellyfin" / "config"
    cache = tmp_path / "jellyfin" / "cache"
    media = tmp_path / "jellyfin" / "media"
    for path in (config, cache, media):
        path.mkdir(parents=True)
    (config / "jellyfin.db").write_bytes(b"synthetic-jellyfin-database")
    (cache / "image.cache").write_bytes(b"synthetic-cache")
    (media / "movie.mkv").write_bytes(b"synthetic-media")
    values.update(JELLYFIN_CONFIG_PATH=str(config), JELLYFIN_CACHE_PATH=str(cache), JELLYFIN_MEDIA_PATH=str(media))
    with pytest.raises(ConfigError, match="inapplicable-configured"):
        create_backup(values, tmp_path / "undeclared", mode="full-managed", execute=False, writers_stopped=False)
    report = inventory(values)
    assert next(item for item in report["entries"] if item["role"] == "jellyfin-media")["content_scan"] == "skipped-large-data-root"
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", with_jellyfin=True,
                            execute=True, writers_stopped=True)
    restore = tmp_path / "restore-jellyfin"
    restore_rehearsal(archive, restore, execute=True)
    assert (restore / "jellyfin-config" / "jellyfin.db").exists()
    assert (restore / "jellyfin-cache" / "image.cache").exists()
    assert not (restore / "jellyfin-media").exists()


NAS_GATES = {"inventory_reviewed", "writers_stopped", "final_backup_verified",
             "client_validation_passed", "cutover_approved"}


def evidence_for(commit: str, version: str = "9.8.7", approved: bool = True) -> list[dict]:
    return [{
        "test_name": key,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": "ci" if key == "hosted_ci_passed" else ("nas" if key in NAS_GATES else "isolated-staging"),
        "source_version": version, "source_commit": commit, "artifact_id": f"artifact-{key}",
        "result": "pass", "checksums": {"report": "c" * 64},
        "operator_approval_required": key == "cutover_approved",
        "operator_approved": approved if key == "cutover_approved" else False,
        "failure_details": None, "critical": True,
    } for key in EVIDENCE_GATES]


def test_readiness_stays_closed_until_every_evidence_gate_passes(tmp_path: Path) -> None:
    from test_deployment import configured
    values = configured(tmp_path, "music")
    source, head = git_source(tmp_path)
    pending = readiness(values, "music", source_root=source)
    assert pending["ready_for_cutover"] is False and pending["decision"] == "BLOCKED"
    assert any(item["status"] == "missing" for item in pending["checks"])

    evidence = evidence_for(head)
    passed = readiness(values, "music", evidence, source_root=source, require_exact_source=True)
    assert passed["ready_for_cutover"] is True and passed["decision"] == "CUTOVER_READY"
    assert passed["grade"] == "acceptance" and passed["source_commit"] == head
    assert passed["source_identity"]["commit_verified"] is True
    assert all(item["status"] == "pass" for item in passed["checks"])
    # Non-strict invocation on a verified checkout binds to the verified identity as well.
    assert readiness(values, "music", evidence, source_root=source)["decision"] == "CUTOVER_READY"

    next(item for item in evidence if item["test_name"] == "rollback_confirmed")["result"] = "fail"
    assert readiness(values, "music", evidence, source_root=source)["ready_for_cutover"] is False


def test_readiness_never_ready_for_invalid_source_identity(tmp_path: Path) -> None:
    from test_deployment import configured
    values = configured(tmp_path, "music")
    source, head = git_source(tmp_path)
    other = "d" * 40
    # 1/2: omitted commit must not accept evidence from unrelated or mixed commits.
    assert readiness(values, "music", evidence_for(other), source_root=source)["decision"] == "BLOCKED"
    mixed = evidence_for(head)
    mixed[0]["source_commit"] = other
    mixed_report = readiness(values, "music", mixed, source_root=source)
    assert mixed_report["decision"] == "BLOCKED"
    assert any(item["status"] == "fail" for item in mixed_report["checks"])
    # 3/4: explicit mismatches cannot override the verified identity.
    with pytest.raises(ConfigError, match="does not match checkout HEAD"):
        readiness(values, "music", evidence_for(other), source_commit=other, source_root=source)
    with pytest.raises(ConfigError, match="does not match the source tree VERSION"):
        readiness(values, "music", evidence_for(head, "9.8.6"), source_version="9.8.6", source_root=source)
    # Evidence for the right commit but another version is rejected too.
    assert readiness(values, "music", evidence_for(head, "9.8.6"), source_root=source)["decision"] == "BLOCKED"
    # 5: exported source with a caller-supplied SHA is diagnostic only.
    export = exported_source(tmp_path)
    exported = readiness(values, "music", evidence_for(head), source_commit=head, source_root=export)
    assert exported["decision"] == "BLOCKED" and exported["grade"] == "diagnostic"
    assert exported["source_identity"]["commit_verified"] is False
    with pytest.raises(ConfigError, match="cannot be verified"):
        readiness(values, "music", evidence_for(head), source_commit=head, source_root=export,
                  require_exact_source=True)
    # 6: dirty or ambiguous checkout with otherwise passing evidence.
    (source / "extra.py").write_text("print('x')\n", encoding="utf-8")
    ambiguous = readiness(values, "music", evidence_for(head), source_root=source)
    assert ambiguous["decision"] == "BLOCKED" and ambiguous["grade"] == "diagnostic"
    assert "untracked-source" in ambiguous["source_identity"]["ambiguity"]
    with pytest.raises(ConfigError, match="untracked-source"):
        readiness(values, "music", evidence_for(head), source_root=source, require_exact_source=True)
    # 7: unknown identity (no VERSION, no Git) cannot be ready or even evaluated without a version.
    packaged = tmp_path / "packaged"
    packaged.mkdir()
    with pytest.raises(ConfigError, match="unknown"):
        readiness(values, "music", evidence_for(head), source_root=packaged)
    unknown = readiness(values, "music", evidence_for("unknown"), source_version="9.8.7", source_root=packaged)
    assert unknown["decision"] == "BLOCKED"
    # 8: non-strict diagnostic invocation labels itself.
    assert readiness(values, "music", [], source_root=source)["grade"] == "diagnostic"


def test_readiness_manual_approval_gate_still_required(tmp_path: Path) -> None:
    from test_deployment import configured
    values = configured(tmp_path, "music")
    source, head = git_source(tmp_path)
    report = readiness(values, "music", evidence_for(head, approved=False), source_root=source,
                       require_exact_source=True)
    assert report["decision"] == "BLOCKED"
    assert any(item["status"] == "manual-approval-required" for item in report["checks"])
    missing = [item for item in evidence_for(head) if item["test_name"] != "cutover_approved"]
    assert readiness(values, "music", missing, source_root=source)["decision"] == "BLOCKED"


def test_legacy_boolean_evidence_can_never_authorize_cutover(tmp_path: Path) -> None:
    from test_deployment import configured
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps({key: True for key in EVIDENCE_GATES}), encoding="utf-8")
    report = readiness(configured(tmp_path, "music"), "music", load_evidence(path))
    assert report["decision"] == "BLOCKED"


def test_evidence_parser_rejects_unknown_or_non_boolean_values(tmp_path: Path) -> None:
    bad = tmp_path / "bad-evidence.json"
    bad.write_text('{"inventory_reviewed": "yes", "secret": true}', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_evidence(bad)


def test_docker_inventory_redacts_secrets_and_health_commands() -> None:
    container = {
        "Id": "1" * 64, "Image": "sha256:image", "Name": "/foxden-portal",
        "Config": {"Image": "foxden-portal:0.8.0", "User": "1000:1000",
                   "Env": ["PUID=1000", "PGID=1000", "TOKEN=must-not-leak"],
                   "Labels": {"com.docker.compose.project": "foxden", "com.docker.compose.service": "portal",
                              "traefik.http.middlewares.secret.basicauth.users": "must-not-leak"},
                   "Healthcheck": {"Test": ["CMD", "curl", "?token=must-not-leak"], "Retries": 3}},
        "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}, "Devices": []},
        "State": {"Status": "running", "Health": {"Status": "healthy"}},
        "NetworkSettings": {"Ports": {"8020/tcp": [{"HostPort": "8020"}]}, "Networks": {"platform": {}}},
        "Mounts": [{"Type": "bind", "Source": "/srv/portal", "Destination": "/config", "RW": True}],
    }

    def runner(command, **_kwargs):
        if command[:2] == ["docker", "version"]:
            output = json.dumps({"Version": "29", "ApiVersion": "1.52", "Os": "linux", "Arch": "amd64"})
        elif command[:3] == ["docker", "ps", "-a"]:
            output = "1" * 64 + "\n"
        elif command[:2] == ["docker", "inspect"]:
            output = json.dumps([container])
        elif command[:3] == ["docker", "image", "inspect"]:
            output = json.dumps([{"Id": "sha256:image", "RepoDigests": ["foxden@sha256:" + "d" * 64]}])
        elif command[:3] == ["docker", "volume", "ls"] or command[:3] == ["docker", "network", "ls"]:
            output = ""
        else:
            raise AssertionError(command)
        return SimpleNamespace(stdout=output, stderr="", returncode=0)

    report = docker_inventory(runner)
    serialized = json.dumps(report)
    assert "must-not-leak" not in serialized
    assert report["containers"][0]["identity_environment"] == {"PUID": "1000", "PGID": "1000"}
    assert report["containers"][0]["healthcheck"]["configured"] is True
    assert report["containers"][0]["compose"]["project"] == "foxden"


def test_hardware_inventory_never_claims_transcoding_from_device_discovery(tmp_path: Path) -> None:
    report = hardware_inventory(tmp_path / "missing-dri", runner=lambda *_args, **_kwargs: (_ for _ in ()).throw(FileNotFoundError()))
    assert report["read_only"] is True
    assert report["transcode_proven"] is False


# ---- B-02: required backup dataset coverage -------------------------------------------------

import foxden  # noqa: E402

ROLE_VARIABLE = dict(PATH_ROLES)
unprivileged = pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses permission checks; run as an unprivileged uid")


def mode_values(tmp_path: Path, mode: str, with_jellyfin: bool = False) -> dict[str, str]:
    """Synthetic deployment containing exactly the roles the declared mode requires."""
    values: dict[str, str] = {}
    for role in sorted(required_backup_roles(mode, with_jellyfin)):
        directory = tmp_path / "deployment" / role
        directory.mkdir(parents=True)
        (directory / "state.bin").write_bytes(f"synthetic-{role}".encode())
        values[ROLE_VARIABLE[role]] = str(directory)
    return values


def attempt(values: dict[str, str], tmp_path: Path, mode: str = "full-managed", **kwargs) -> Path | None:
    return create_backup(values, tmp_path / "backups", mode=mode, execute=kwargs.pop("execute", True),
                         writers_stopped=True, **kwargs)


def refused(tmp_path: Path, values: dict[str, str], mode: str, match: str, **kwargs) -> str:
    """Assert that BOTH dry-run and execution refuse identically and that nothing was written."""
    messages = []
    for execute in (False, True):
        with pytest.raises(ConfigError, match=match) as caught:
            attempt(values, tmp_path, mode, execute=execute, **kwargs)
        messages.append(str(caught.value))
    assert messages[0] == messages[1]
    assert not (tmp_path / "backups").exists()
    return messages[0]


MODE_CASES = [("music", False), ("media", False), ("jellyfin", False), ("full-external", False),
              ("full-managed", False), ("full-managed", True), ("music", True), ("media", True)]


@pytest.mark.parametrize(("mode", "with_jellyfin"), MODE_CASES)
def test_complete_required_coverage_in_every_supported_mode(tmp_path: Path, mode: str, with_jellyfin: bool,
                                                           capsys) -> None:
    values = mode_values(tmp_path, mode, with_jellyfin)
    assert attempt(values, tmp_path, mode, execute=False, with_jellyfin=with_jellyfin) is None
    assert not (tmp_path / "backups").exists()
    archive = attempt(values, tmp_path, mode, with_jellyfin=with_jellyfin)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    required = required_backup_roles(mode, with_jellyfin)
    assert {item["role"] for item in manifest["roles"]} == required
    assert manifest["coverage"]["status"] == "complete"
    assert manifest["coverage"]["required_roles"] == sorted(required) == manifest["coverage"]["covered_roles"]
    assert archive_coverage(manifest)["status"] == "recorded-complete"
    assert verify_backup(archive)
    assert "coverage recorded complete" in capsys.readouterr().out


def test_required_roles_match_supported_deployment_definitions() -> None:
    """The coverage table must track the real Compose profiles and configuration validation."""
    foxden_roles = {
        "core": {"FOXDEN_SECRETS_DIR", "PORTAL_CONFIG_PATH"},
        "music": set(foxden.MUSIC_PATHS), "media": set(foxden.MEDIA_PATHS),
        "managed": set(foxden.MANAGED_PATHS), "jellyfin": set(foxden.JELLYFIN_PATHS),
    }
    variable_backup = {ROLE_VARIABLE[role] for role in BACKUP_ROLES}
    large = {ROLE_VARIABLE[role] for role in LARGE_DATA_ROLES}
    assert not variable_backup & large
    for mode, definition in foxden.MODES.items():
        expected = set(foxden_roles["core"])
        for module in definition["modules"]:
            expected |= foxden_roles[module]
        if "managed" in definition["profiles"]:
            expected |= foxden_roles["managed"]
        if "jellyfin" in definition["profiles"]:
            expected |= foxden_roles["jellyfin"]
        assert {ROLE_VARIABLE[role] for role in required_backup_roles(mode)} == expected & variable_backup, mode
        with_jellyfin = expected | foxden_roles["jellyfin"]
        assert {ROLE_VARIABLE[role] for role in required_backup_roles(mode, True)} == with_jellyfin & variable_backup


def test_unknown_mode_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Unknown deployment mode"):
        attempt(mode_values(tmp_path, "music"), tmp_path, "everything")


def test_cli_requires_declared_mode_and_has_no_coverage_bypass(tmp_path: Path) -> None:
    env = tmp_path / "x.env"
    env.write_text("", encoding="utf-8")
    base = [sys.executable, "-B", str(ROOT / "scripts" / "migration.py"), "backup", "--env", str(env),
            "--destination", str(tmp_path / "b")]
    assert subprocess.run(base, capture_output=True, text=True).returncode == 2
    result = subprocess.run([*base, "--mode", "music"], capture_output=True, text=True)
    assert result.returncode == 2 and "missing-key" in result.stderr
    for flag in ("--allow-partial", "--skip-coverage", "--allow-missing"):
        assert subprocess.run([*base, "--mode", "music", flag], capture_output=True, text=True).returncode == 2
    assert not (tmp_path / "b").exists()


@pytest.mark.parametrize(("mode", "with_jellyfin"), MODE_CASES)
def test_every_required_role_failure_is_reported_for_every_mode(tmp_path: Path, mode: str,
                                                               with_jellyfin: bool) -> None:
    values = mode_values(tmp_path, mode, with_jellyfin)
    for role in sorted(required_backup_roles(mode, with_jellyfin)):
        broken = dict(values)
        del broken[ROLE_VARIABLE[role]]
        message = refused(tmp_path, broken, mode, f"{role} \\({ROLE_VARIABLE[role]}\\): missing-key",
                          with_jellyfin=with_jellyfin)
        assert message.count("\n  - ") == 1


def test_missing_blank_placeholder_and_relative_values_fail(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    for value, code in (("", "blank"), ("   ", "blank"), ("CHANGE_ME_music", "placeholder"),
                        ("relative/music", "not-absolute")):
        broken = dict(values, MUSIC_CONFIG_PATH=value)
        refused(tmp_path, broken, "full-managed", f"music-config \\(MUSIC_CONFIG_PATH\\): {code}")


def test_nonexistent_required_path_is_not_a_disabled_service(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    values["QBIT_CONFIG_PATH"] = str(tmp_path / "gone")
    message = refused(tmp_path, values, "full-managed", "qbittorrent-config \\(QBIT_CONFIG_PATH\\): nonexistent")
    # Previously this role silently vanished from the archive; the other roles must not rescue it.
    assert "disabled" in message and str(tmp_path) not in message


def test_inappropriate_filesystem_object_fails(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    regular = tmp_path / "regular-file"
    regular.write_text("not a directory", encoding="utf-8")
    refused(tmp_path, dict(values, MUSIC_STAGING_PATH=str(regular)), "full-managed",
            "music-staging \\(MUSIC_STAGING_PATH\\): not-directory")
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    refused(tmp_path, dict(values, MUSIC_STAGING_PATH=str(fifo)), "full-managed", "not-directory")
    under_file = regular / "child"
    refused(tmp_path, dict(values, MUSIC_STAGING_PATH=str(under_file)), "full-managed", "nonexistent")


def test_symlink_inside_required_role_fails_in_dry_run_too(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    (Path(values["PORTAL_CONFIG_PATH"]) / "link").symlink_to(tmp_path)
    refused(tmp_path, values, "full-managed", "portal-config \\(PORTAL_CONFIG_PATH\\): contains-symlink")


def test_symlinked_dataset_root_or_ancestor_is_never_followed(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    real = Path(values["MUSIC_STAGING_PATH"])
    root_link = tmp_path / "root-link"
    root_link.symlink_to(real, target_is_directory=True)
    refused(tmp_path, dict(values, MUSIC_STAGING_PATH=str(root_link)), "full-managed",
            "music-staging \\(MUSIC_STAGING_PATH\\): symlinked-path")
    parent_link = tmp_path / "parent-link"
    parent_link.symlink_to(real.parent, target_is_directory=True)
    refused(tmp_path, dict(values, MUSIC_STAGING_PATH=str(parent_link / real.name)), "full-managed",
            "music-staging \\(MUSIC_STAGING_PATH\\): symlinked-path")
    broken = tmp_path / "broken-link"
    broken.symlink_to(tmp_path / "nowhere")
    message = refused(tmp_path, dict(values, MUSIC_STAGING_PATH=str(broken)), "full-managed", "symlinked-path")
    assert str(tmp_path) not in message
    # A valid regular directory is still accepted, and nothing was created by the refusals above.
    assert attempt(values, tmp_path, execute=False) is None
    assert not (tmp_path / "backups").exists()


def test_empty_valid_required_directory_is_covered_not_missing(tmp_path: Path, capsys) -> None:
    values = complete_values(tmp_path)
    empty = tmp_path / "empty-gluetun"
    empty.mkdir()
    values["GLUETUN_CONFIG_PATH"] = str(empty)
    assert attempt(values, tmp_path, execute=False) is None
    assert "empty but valid: gluetun-config" in capsys.readouterr().out
    archive = attempt(values, tmp_path)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert next(item for item in manifest["roles"] if item["role"] == "gluetun-config")["files"] == 0
    report = restore_rehearsal(archive, tmp_path / "restored", execute=True)
    assert (tmp_path / "restored" / "gluetun-config").is_dir() and report["result"] == "pass"


@unprivileged
def test_inaccessible_required_datasets_fail_before_archive_creation(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    locked = Path(values["MEDIA_CONFIG_PATH"])
    nested = Path(values["PORTAL_CONFIG_PATH"]) / "inner"
    nested.mkdir()
    (nested / "secret.bin").write_bytes(b"x")
    hidden_parent = tmp_path / "hidden-parent"
    child = hidden_parent / "music"
    child.mkdir(parents=True)
    unreadable_file = Path(values["MUSIC_DOWNLOAD_PATH"]) / "state.bin"
    try:
        os.chmod(locked, 0)
        os.chmod(nested, 0)
        os.chmod(hidden_parent, 0)
        os.chmod(unreadable_file, 0)
        broken = dict(values, MUSIC_CONFIG_PATH=str(child))
        message = refused(tmp_path, broken, "full-managed", "media-config \\(MEDIA_CONFIG_PATH\\): inaccessible")
        assert "music-config (MUSIC_CONFIG_PATH): inaccessible" in message
        assert "portal-config (PORTAL_CONFIG_PATH): unreadable-entry" in message
        assert "music-downloads (MUSIC_DOWNLOAD_PATH): unreadable-entry" in message
        assert str(tmp_path) not in message and "secret.bin" not in message
    finally:
        for path in (locked, nested, hidden_parent, unreadable_file):
            os.chmod(path, 0o700)


def test_explicitly_disabled_optional_services_need_no_paths(tmp_path: Path) -> None:
    # music mode declares Movies/TV, qBittorrent, Gluetun and Jellyfin inapplicable: none are required.
    values = mode_values(tmp_path, "music")
    plan = backup_coverage_plan(values, "music")
    assert set(plan["coverage"]["inapplicable_roles"]) == BACKUP_ROLES - required_backup_roles("music")
    assert "media-config" in plan["coverage"]["inapplicable_roles"]
    archive = attempt(values, tmp_path, "music")
    assert verify_backup(archive)


def test_configured_role_outside_declared_deployment_is_ambiguous(tmp_path: Path) -> None:
    values = mode_values(tmp_path, "music")
    stray = tmp_path / "stray"
    stray.mkdir()
    values["JELLYFIN_CONFIG_PATH"] = str(stray)
    message = refused(tmp_path, values, "music", "jellyfin-config \\(JELLYFIN_CONFIG_PATH\\): inapplicable-configured")
    assert "--with-jellyfin" in message
    # Declaring it makes the configuration unambiguous and its sibling roles then become required.
    refused(tmp_path, values, "music", "jellyfin-cache \\(JELLYFIN_CACHE_PATH\\): missing-key", with_jellyfin=True)


def test_portal_modules_must_agree_with_declared_mode(tmp_path: Path) -> None:
    values = mode_values(tmp_path, "media")
    agree = dict(values, PORTAL_MODULES_JSON='[{"id": "media"}]')
    assert attempt(agree, tmp_path, "media", execute=False) is None
    for bad in ('[{"id": "music"}]', '[{"id": "music"}, {"id": "media"}]', "[]", "not json", '{"id": "media"}'):
        refused(tmp_path, dict(values, PORTAL_MODULES_JSON=bad), "media",
                "deployment \\(PORTAL_MODULES_JSON\\): ambiguous-service-configuration")


def test_large_data_roles_are_separate_and_never_required(tmp_path: Path, capsys) -> None:
    values = mode_values(tmp_path, "full-external")
    assert not {"music-library", "media-library", "torrent-data"} & set(required_backup_roles("full-external"))
    # Large-data paths are neither required to exist nor archived, and are reported as separate.
    values["MUSIC_LIBRARY_PATH"] = str(tmp_path / "does-not-exist-library")
    archive = attempt(values, tmp_path, "full-external")
    out = capsys.readouterr().out
    assert "NOT in this archive" in out and "music-library" in out
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["coverage"]["large_data_roles_excluded"] == ["media-library", "music-library", "torrent-data"]
    assert not {item["role"] for item in manifest["roles"]} & LARGE_DATA_ROLES


def test_failure_leaves_no_archive_manifest_or_success_message(tmp_path: Path, capsys) -> None:
    values = complete_values(tmp_path)
    values["GLUETUN_CONFIG_PATH"] = str(tmp_path / "gone")
    destination = tmp_path / "backups"
    destination.mkdir()
    with pytest.raises(ConfigError):
        create_backup(values, destination, mode="full-managed", execute=True, writers_stopped=True)
    assert list(destination.iterdir()) == []
    out = capsys.readouterr().out
    assert "Created and verified" not in out and "Required coverage complete" not in out


def test_cli_failure_exit_and_no_credential_or_path_disclosure(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    values["QBIT_CONFIG_PATH"] = str(tmp_path / "gone")
    env = tmp_path / "prod.env"
    env.write_text("".join(f"{key}={value}\n" for key, value in values.items())
                   + "WIREGUARD_PRIVATE_KEY=super-secret-value\n", encoding="utf-8")
    result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "migration.py"), "backup", "--env", str(env),
                             "--destination", str(tmp_path / "b"), "--mode", "full-managed",
                             "--writers-stopped", "--execute"], capture_output=True, text=True)
    assert result.returncode == 2 and "qbittorrent-config (QBIT_CONFIG_PATH): nonexistent" in result.stderr
    assert "super-secret-value" not in result.stdout + result.stderr and str(tmp_path) not in result.stderr
    assert not (tmp_path / "b").exists()


def test_exact_source_identity_still_enforced_with_coverage(tmp_path: Path) -> None:
    source, head = git_source(tmp_path)
    values = complete_values(tmp_path)
    with pytest.raises(ConfigError, match="does not match checkout HEAD"):
        attempt(values, tmp_path, source_commit="a" * 40, source_root=source)
    with pytest.raises(ConfigError, match="cannot be verified"):
        attempt(values, tmp_path, require_exact_source=True, source_root=exported_source(tmp_path))
    archive = attempt(values, tmp_path, source_commit=head, require_exact_source=True, source_root=source)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["source_commit"] == head and manifest["source_identity"]["commit_verified"] is True


def test_destination_overlap_still_rejected(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    inside = Path(values["PORTAL_CONFIG_PATH"]) / "dest"
    for execute in (False, True):
        with pytest.raises(ConfigError, match="must not overlap"):
            create_backup(values, inside, mode="full-managed", execute=execute, writers_stopped=True)
        with pytest.raises(ConfigError, match="must not overlap"):
            create_backup(values, tmp_path / "live-fixture", mode="full-managed", execute=execute,
                          writers_stopped=True)
    assert not inside.exists()


def test_unsafe_archive_paths_are_still_rejected_on_verify(tmp_path: Path) -> None:
    archive = attempt(complete_values(tmp_path), tmp_path)
    manifest_path = archive.with_suffix(archive.suffix + ".manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"][0]["path"] = "../escape"
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    forged = tmp_path / "forged" / archive.name
    forged.parent.mkdir()
    with tarfile.open(archive) as old, tarfile.open(forged, "w:gz", format=tarfile.PAX_FORMAT) as new:
        for member in old.getmembers():
            if member.name == "backup-manifest.json":
                member.size = len(raw)
                new.addfile(member, io.BytesIO(raw))
            else:
                new.addfile(member, old.extractfile(member) if member.isfile() else None)
    forged.with_suffix(forged.suffix + ".manifest.json").write_bytes(raw)
    forged.with_suffix(forged.suffix + ".sha256").write_text(
        hashlib.sha256(forged.read_bytes()).hexdigest() + f"  {forged.name}\n", encoding="ascii")
    with pytest.raises(ConfigError, match="unsafe path"):
        verify_backup(forged)


def test_historical_archive_is_not_retroactively_complete(tmp_path: Path, capsys) -> None:
    archive = attempt(mode_values(tmp_path, "music"), tmp_path, "music")
    external = archive.with_suffix(archive.suffix + ".manifest.json")
    manifest = json.loads(external.read_text(encoding="utf-8"))
    manifest.pop("coverage")
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    legacy = tmp_path / "legacy" / archive.name
    legacy.parent.mkdir()
    with tarfile.open(archive) as old, tarfile.open(legacy, "w:gz", format=tarfile.PAX_FORMAT) as new:
        for member in old.getmembers():
            if member.name == "backup-manifest.json":
                member.size = len(raw)
                new.addfile(member, io.BytesIO(raw))
            else:
                new.addfile(member, old.extractfile(member) if member.isfile() else None)
    legacy.with_suffix(legacy.suffix + ".manifest.json").write_bytes(raw)
    legacy.with_suffix(legacy.suffix + ".sha256").write_text(
        hashlib.sha256(legacy.read_bytes()).hexdigest() + f"  {legacy.name}\n", encoding="ascii")
    capsys.readouterr()
    assert verify_backup(legacy)
    assert "coverage NOT recorded" in capsys.readouterr().out
    assert archive_coverage(manifest)["status"] == "not-recorded"
    assert restore_rehearsal(legacy, tmp_path / "restored", execute=True)["backup_coverage"]["status"] == "not-recorded"


def test_inconsistent_coverage_record_is_rejected(tmp_path: Path) -> None:
    manifest = json.loads(json.dumps({"roles": [{"role": "portal-config"}], "coverage": {
        "schema": 1, "status": "complete", "mode": "music", "with_jellyfin": False,
        "required_roles": sorted(required_backup_roles("music")),
        "covered_roles": sorted(required_backup_roles("music")),
        "inapplicable_roles": [], "large_data_roles_excluded": []}}))
    with pytest.raises(ConfigError, match="invalid or inconsistent"):
        archive_coverage(manifest)


# ---- B-02 review corrections (B02-REV-01..03) ---------------------------------------------

import copy  # noqa: E402


def recorded_manifest(tmp_path: Path, mode: str = "full-managed", with_jellyfin: bool = False) -> dict:
    archive = attempt(mode_values(tmp_path, mode, with_jellyfin), tmp_path, mode, with_jellyfin=with_jellyfin)
    return json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))


def mutated(manifest: dict, change) -> dict:
    clone = copy.deepcopy(manifest)
    change(clone)
    return clone


def rejects(manifest: dict) -> None:
    with pytest.raises(ConfigError, match="invalid or inconsistent"):
        archive_coverage(manifest)


@pytest.mark.parametrize(("mode", "with_jellyfin"), MODE_CASES)
def test_recorded_classification_matches_canonical_for_every_mode(tmp_path: Path, mode: str,
                                                                 with_jellyfin: bool) -> None:
    manifest = recorded_manifest(tmp_path, mode, with_jellyfin)
    record = manifest["coverage"]
    assert {key: record[key] for key in ("required_roles", "covered_roles", "inapplicable_roles",
                                          "large_data_roles_excluded")} == coverage_classification(mode, with_jellyfin)
    assert archive_coverage(manifest)["status"] == "recorded-complete"


@pytest.mark.parametrize("key", ["required_roles", "covered_roles", "inapplicable_roles",
                                 "large_data_roles_excluded"])
def test_every_classification_list_is_validated_exactly(tmp_path: Path, key: str) -> None:
    manifest = recorded_manifest(tmp_path)
    original = manifest["coverage"][key]
    assert original, key
    rejects(mutated(manifest, lambda m: m["coverage"].update({key: original[:-1]})))          # missing
    rejects(mutated(manifest, lambda m: m["coverage"].update({key: [*original, "bogus-role"]})))  # unknown
    rejects(mutated(manifest, lambda m: m["coverage"].update({key: [*original, original[0]]})))   # duplicate
    rejects(mutated(manifest, lambda m: m["coverage"].update({key: list(reversed(original))}) if len(original) > 1
                    else m["coverage"].update({key: []})))
    rejects(mutated(manifest, lambda m: m["coverage"].update({key: []})))
    rejects(mutated(manifest, lambda m: m["coverage"].update({key: "not-a-list"})))
    rejects(mutated(manifest, lambda m: m["coverage"].update({key: [["unhashable"]]})))
    rejects(mutated(manifest, lambda m: m["coverage"].update({key: [original[0], {"a": 1}]})))
    rejects(mutated(manifest, lambda m: m["coverage"].pop(key)))
    # Swapping a role between classes is rejected too.
    other = "large_data_roles_excluded" if key != "large_data_roles_excluded" else "inapplicable_roles"
    rejects(mutated(manifest, lambda m: m["coverage"].update({other: [*m["coverage"][other], original[0]]})))


def test_classification_must_match_declared_deployment(tmp_path: Path) -> None:
    manifest = recorded_manifest(tmp_path, "music")
    rejects(mutated(manifest, lambda m: m["coverage"].update(mode="media")))
    rejects(mutated(manifest, lambda m: m["coverage"].update(with_jellyfin=True)))
    rejects(mutated(manifest, lambda m: m["coverage"].update(extra="field")))
    rejects(mutated(manifest, lambda m: m["coverage"].update(status="partial")))
    rejects(mutated(manifest, lambda m: m["coverage"].update(status=True)))


@pytest.mark.parametrize("schema", [True, "1", 1.0, 2, 0, None, [1], {"v": 1}])
def test_unsupported_schema_values_are_rejected(tmp_path: Path, schema) -> None:
    rejects(mutated(recorded_manifest(tmp_path), lambda m: m["coverage"].update(schema=schema)))


def test_missing_schema_is_rejected(tmp_path: Path) -> None:
    rejects(mutated(recorded_manifest(tmp_path), lambda m: m["coverage"].pop("schema")))


@pytest.mark.parametrize("mode", [[], ["music"], {}, {"m": 1}, 1, 1.5, None, True, "", "everything", "MUSIC"])
def test_invalid_recorded_mode_types_are_controlled(tmp_path: Path, mode) -> None:
    rejects(mutated(recorded_manifest(tmp_path), lambda m: m["coverage"].update(mode=mode)))


@pytest.mark.parametrize("flag", [1, 0, "true", "false", None, [], {}, [True]])
def test_invalid_recorded_jellyfin_flag_types_are_controlled(tmp_path: Path, flag) -> None:
    rejects(mutated(recorded_manifest(tmp_path), lambda m: m["coverage"].update(with_jellyfin=flag)))


@pytest.mark.parametrize("record", [None, [], "complete", 1, True])
def test_malformed_coverage_record_is_controlled(tmp_path: Path, record) -> None:
    rejects(mutated(recorded_manifest(tmp_path), lambda m: m.update(coverage=record)))


def test_manifest_role_records_must_agree_with_coverage(tmp_path: Path) -> None:
    manifest = recorded_manifest(tmp_path)
    first = manifest["roles"][0]
    rejects(mutated(manifest, lambda m: m["roles"].append(copy.deepcopy(first))))            # duplicate
    rejects(mutated(manifest, lambda m: m["roles"].pop()))                                    # missing
    rejects(mutated(manifest, lambda m: m["roles"].append({"role": "media-library"})))        # large data
    rejects(mutated(manifest, lambda m: m["roles"].append("portal-config")))                  # malformed
    rejects(mutated(manifest, lambda m: m["roles"].append({"role": ["portal-config"]})))      # unhashable
    rejects(mutated(manifest, lambda m: m["roles"].append({"no-role": 1})))
    rejects(mutated(manifest, lambda m: m["roles"].append(None)))
    rejects(mutated(manifest, lambda m: m.update(roles="portal-config")))
    rejects(mutated(manifest, lambda m: m.update(roles={"portal-config": 1})))
    rejects(mutated(manifest, lambda m: m.pop("roles")))
    rejects(mutated(manifest, lambda m: m["files"].append({"role": "media-library", "path": "x"})))
    rejects(mutated(manifest, lambda m: m["files"].append({"role": ["x"], "path": "x"})))
    rejects(mutated(manifest, lambda m: m["files"].append("not-a-record")))


def forge(archive: Path, manifest: dict, destination: Path) -> Path:
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    forged = destination / archive.name
    destination.mkdir()
    with tarfile.open(archive) as old, tarfile.open(forged, "w:gz", format=tarfile.PAX_FORMAT) as new:
        for member in old.getmembers():
            if member.name == "backup-manifest.json":
                member.size = len(raw)
                new.addfile(member, io.BytesIO(raw))
            else:
                new.addfile(member, old.extractfile(member) if member.isfile() else None)
    forged.with_suffix(forged.suffix + ".manifest.json").write_bytes(raw)
    forged.with_suffix(forged.suffix + ".sha256").write_text(
        hashlib.sha256(forged.read_bytes()).hexdigest() + f"  {forged.name}\n", encoding="ascii")
    return forged


@pytest.mark.parametrize("change", [
    lambda m: m["coverage"].update(schema=True),
    lambda m: m["coverage"].update(mode=["music"]),
    lambda m: m["coverage"].update(inapplicable_roles=[]),
    lambda m: m["coverage"]["covered_roles"].append(m["coverage"]["covered_roles"][0]),
    lambda m: m["roles"].append(copy.deepcopy(m["roles"][0])),
])
def test_verify_and_restore_reject_forged_coverage_with_controlled_errors(tmp_path: Path, change) -> None:
    archive = attempt(mode_values(tmp_path, "music"), tmp_path, "music")
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    forged = forge(archive, mutated(manifest, change), tmp_path / "forged")
    with pytest.raises(ConfigError):
        verify_backup(forged)
    with pytest.raises(ConfigError):
        restore_rehearsal(forged, tmp_path / "restored", execute=True)
    assert not (tmp_path / "restored").exists()


@pytest.mark.parametrize("modules", [
    '[{"id": ["media"]}]', '[{"id": {"a": 1}}]', '[{"id": 5}]', '[{"id": null}]', '[{}]', "[1]", '["media"]',
    "[null]", "[[]]", "null", '"media"', "5", '{"id": "media"}', '[{"id": "media"}, {"id": "media"}]',
    '[{"id": "media"}, {"id": ["x"]}]', "{", ""])
def test_malformed_portal_modules_fail_closed_without_traceback(tmp_path: Path, modules: str) -> None:
    values = mode_values(tmp_path, "media")
    if modules == "":
        assert attempt(values | {"PORTAL_MODULES_JSON": modules}, tmp_path, "media", execute=False) is None
        return
    refused(tmp_path, values | {"PORTAL_MODULES_JSON": modules}, "media",
            "deployment \\(PORTAL_MODULES_JSON\\): ambiguous-service-configuration")


def test_non_text_configuration_values_fail_closed(tmp_path: Path) -> None:
    values = mode_values(tmp_path, "music")
    for bad in (["x"], {"a": 1}, 5, True):
        refused(tmp_path, values | {"MUSIC_CONFIG_PATH": bad}, "music",
                "music-config \\(MUSIC_CONFIG_PATH\\): invalid-value")
        refused(tmp_path, values | {"JELLYFIN_CONFIG_PATH": bad}, "music", "inapplicable-configured")
        refused(tmp_path, values | {"PORTAL_MODULES_JSON": bad}, "music", "ambiguous-service-configuration")


@pytest.mark.parametrize("mode", [[], {}, 1, None, ["music"], "everything"])
def test_invalid_declared_mode_types_are_controlled(tmp_path: Path, mode) -> None:
    values = mode_values(tmp_path, "music")
    for execute in (False, True):
        with pytest.raises(ConfigError, match="Unknown deployment mode"):
            create_backup(values, tmp_path / "backups", mode=mode, execute=execute, writers_stopped=True)
    assert not (tmp_path / "backups").exists()


@pytest.mark.parametrize("flag", [1, "true", None, [], {}])
def test_invalid_declared_jellyfin_flag_types_are_controlled(tmp_path: Path, flag) -> None:
    values = mode_values(tmp_path, "music")
    for execute in (False, True):
        with pytest.raises(ConfigError, match="must be a boolean"):
            create_backup(values, tmp_path / "backups", mode="music", with_jellyfin=flag, execute=execute,
                          writers_stopped=True)
    assert not (tmp_path / "backups").exists()


ROOT_SPELLINGS = ["/", "//", "///", "/.", "/./", "/./.", "/..", "/../..", "/./..", " / "]


@pytest.mark.parametrize("spelling", ROOT_SPELLINGS)
def test_filesystem_root_in_any_spelling_is_refused_by_the_cli(tmp_path: Path, spelling: str) -> None:
    values = mode_values(tmp_path, "music") | {"MUSIC_CONFIG_PATH": spelling}
    env = tmp_path / "prod.env"
    env.write_text("".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8")
    destination = tmp_path / "b"
    for extra in ([], ["--writers-stopped", "--execute"]):
        result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "migration.py"), "backup",
                                 "--env", str(env), "--destination", str(destination), "--mode", "music", *extra],
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 2 and "Traceback" not in result.stderr, result.stderr
        assert "music-config (MUSIC_CONFIG_PATH): " in result.stderr
        assert "filesystem-root" in result.stderr
        assert not destination.exists()
        assert "Created and verified" not in result.stdout


def test_root_refusal_precedes_any_filesystem_access(tmp_path: Path, monkeypatch) -> None:
    import migration

    def forbidden(*args, **kwargs):
        raise AssertionError("filesystem touched for a root-only path")

    for spelling in ("/", "//", "/.", "/..", "/../.."):
        monkeypatch.setattr(migration.os, "lstat", forbidden)
        monkeypatch.setattr(migration.os, "walk", forbidden)
        assert migration._check_required_root(spelling) == (None, "filesystem-root")


def test_root_normalisation_does_not_hide_symlink_or_other_failures(tmp_path: Path) -> None:
    import migration

    link = tmp_path / "link"
    link.symlink_to(tmp_path, target_is_directory=True)
    assert migration._check_required_root(str(link))[1] == "symlinked-path"
    assert migration._check_required_root(str(link / ".."))[1] == "symlinked-path"
    assert migration._check_required_root(str(tmp_path / "missing" / ".."))[1] == "nonexistent"
    clean = tmp_path / "clean"
    clean.mkdir()
    assert migration._check_required_root(str(clean))[1] is None
