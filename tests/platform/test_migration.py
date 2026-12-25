from __future__ import annotations

import hashlib
import io
import json
import os
import re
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
        # The secrets directory must hold only classified credential names (B05-2 fails closed otherwise).
        (base / role / ("portal-secret" if role == "foxden-secrets" else "state.bin")).write_bytes(f"synthetic-{role}".encode())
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
    # L3: a pre-coverage archive needs no new manifest field and still never reports complete metadata fidelity.
    assert report["metadata_fidelity"]["complete"] is False
    assert report["metadata_fidelity"]["classes"]["xattr"]["disposition"] == "not-recorded"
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
    assert re.search(r'COMPOSE_PROJECT_NAME="foxden-rehearsal-[a-z0-9-]{4,41}"', rendered)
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
        (directory / ("portal-secret" if role == "foxden-secrets" else "state.bin")).write_bytes(f"synthetic-{role}".encode())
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
                                          "large_data_roles_excluded", "browser")} == coverage_classification(mode, with_jellyfin)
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


@pytest.mark.parametrize("schema", [True, "2", 2.0, 1, 3, 0, None, [2], {"v": 2}])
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


# ---- B-03: browser configuration recovery coverage ------------------------------------------

import migration  # noqa: E402

BROWSER_VAR = "BROWSER_CONFIG_PATH"
MUSIC_MODES = ["music", "full-external", "full-managed"]
NON_MUSIC_MODES = ["media", "jellyfin"]


def browser_values(tmp_path: Path, mode: str = "music", with_jellyfin: bool = False) -> dict[str, str]:
    """Synthetic browser-enabled deployment. Browser content is invented; nothing real is used."""
    values = mode_values(tmp_path, mode, with_jellyfin)
    directory = tmp_path / "deployment" / "browser-config"
    (directory / "profile").mkdir(parents=True)
    (directory / "profile" / "prefs.js").write_bytes(b"synthetic-browser-prefs")
    (directory / "profile" / "cookies.synthetic").write_bytes(b"synthetic-session-placeholder")
    values[BROWSER_VAR] = str(directory)
    return values


def forged_with(archive: Path, change, destination: Path) -> Path:
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    return forge(archive, mutated(manifest, change), destination)


def downgrade_to_schema_1(manifest: dict) -> None:
    coverage = manifest["coverage"]
    coverage["schema"] = 1
    coverage.pop("with_browser"), coverage.pop("browser")
    coverage["inapplicable_roles"] = [r for r in coverage["inapplicable_roles"] if r != "browser-config"]


def test_browser_role_is_a_distinct_canonical_backup_role() -> None:
    assert PATH_ROLES["browser-config"] == BROWSER_VAR
    assert "browser-config" in BACKUP_ROLES and "browser-config" not in migration.BACKUP_ROLES_V1
    assert "browser-config" not in LARGE_DATA_ROLES
    for role in ("music-staging", "music-downloads", "music-config"):
        assert PATH_ROLES[role] != BROWSER_VAR
    for mode, roles in migration.MODE_INVENTORY_ROLES.items():
        assert "browser-config" not in roles, mode  # never implied by a mode


@pytest.mark.parametrize("mode", MUSIC_MODES)
@pytest.mark.parametrize("with_jellyfin", [False, True])
def test_browser_enabled_classification_requires_the_role(mode: str, with_jellyfin: bool) -> None:
    enabled = coverage_classification(mode, with_jellyfin, True)
    disabled = coverage_classification(mode, with_jellyfin, False)
    assert enabled["browser"] == "required" and disabled["browser"] == "inapplicable"
    assert "browser-config" in enabled["required_roles"] == enabled["covered_roles"]
    assert "browser-config" not in enabled["inapplicable_roles"]
    assert "browser-config" in disabled["inapplicable_roles"]
    assert "browser-config" not in disabled["required_roles"]
    assert set(enabled["required_roles"]) - {"browser-config"} == set(disabled["required_roles"])
    assert enabled["large_data_roles_excluded"] == disabled["large_data_roles_excluded"]


@pytest.mark.parametrize("mode", NON_MUSIC_MODES)
def test_browser_declaration_requires_a_music_mode(tmp_path: Path, mode: str) -> None:
    values = mode_values(tmp_path, mode)
    for execute in (False, True):
        with pytest.raises(ConfigError, match="requires a Music deployment mode"):
            attempt(values, tmp_path, mode, execute=execute, with_browser=True)
    assert not (tmp_path / "backups").exists()


@pytest.mark.parametrize("flag", [1, 0, "true", None, [], {}])
def test_invalid_browser_declaration_types_are_controlled(tmp_path: Path, flag) -> None:
    values = browser_values(tmp_path)
    for execute in (False, True):
        with pytest.raises(ConfigError, match="browser declaration must be a boolean"):
            attempt(values, tmp_path, "music", execute=execute, with_browser=flag)
    assert not (tmp_path / "backups").exists()


@pytest.mark.parametrize(("mode", "with_jellyfin"), [(m, j) for m in MUSIC_MODES for j in (False, True)])
def test_browser_backup_verify_and_restore_in_every_supported_music_mode(tmp_path: Path, mode: str,
                                                                        with_jellyfin: bool, capsys) -> None:
    values = browser_values(tmp_path, mode, with_jellyfin)
    assert attempt(values, tmp_path, mode, execute=False, with_jellyfin=with_jellyfin, with_browser=True) is None
    assert not (tmp_path / "backups").exists()
    archive = attempt(values, tmp_path, mode, with_jellyfin=with_jellyfin, with_browser=True)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["coverage"]["schema"] == 2 and manifest["coverage"]["with_browser"] is True
    assert manifest["coverage"]["browser"] == "required"
    assert {item["role"] for item in manifest["roles"]} == required_backup_roles(mode, with_jellyfin, True)
    recorded = archive_coverage(manifest)
    assert recorded["status"] == "recorded-complete" and recorded["browser"] == "required"
    capsys.readouterr()
    assert verify_backup(archive)
    assert "browser: required" in capsys.readouterr().out
    restored = tmp_path / "restored"
    report = restore_rehearsal(archive, restored, execute=True)
    assert report["result"] == "pass" and report["backup_coverage"]["browser"] == "required"
    assert (restored / "browser-config" / "profile" / "prefs.js").read_bytes() == b"synthetic-browser-prefs"
    assert (restored / "browser-config" / "profile" / "cookies.synthetic").exists()
    assert not str(tmp_path / "deployment") in json.dumps(report)  # no source paths in the report


def test_browser_disabled_archive_records_inapplicable_and_has_no_browser_role(tmp_path: Path) -> None:
    archive = attempt(mode_values(tmp_path, "music"), tmp_path, "music")
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["coverage"]["with_browser"] is False and manifest["coverage"]["browser"] == "inapplicable"
    assert "browser-config" in manifest["coverage"]["inapplicable_roles"]
    assert "browser-config" not in {item["role"] for item in manifest["roles"]}
    assert archive_coverage(manifest)["browser"] == "inapplicable"


def test_empty_valid_browser_directory_is_covered(tmp_path: Path, capsys) -> None:
    values = browser_values(tmp_path)
    for child in list(Path(values[BROWSER_VAR]).rglob("*"))[::-1]:
        child.unlink() if child.is_file() else child.rmdir()
    archive = attempt(values, tmp_path, "music", with_browser=True)
    assert "browser-config" in capsys.readouterr().out
    restored = tmp_path / "restored"
    restore_rehearsal(archive, restored, execute=True)
    assert (restored / "browser-config").is_dir() and not any((restored / "browser-config").iterdir())


@pytest.mark.parametrize("value", [None, "", "   ", "CHANGE_ME_browser", "relative/browser", "~nonexistent-user-xyz/b"])
def test_missing_blank_placeholder_and_relative_browser_paths_fail(tmp_path: Path, value) -> None:
    values = browser_values(tmp_path)
    if value is None:
        del values[BROWSER_VAR]
    else:
        values[BROWSER_VAR] = value
    message = refused(tmp_path, values, "music", "browser-config \\(BROWSER_CONFIG_PATH\\): ", with_browser=True)
    assert message.count("\n  - ") == 1 and "no archive was created" in message
    assert str(tmp_path) not in message  # diagnostics never expose paths


def test_nonexistent_and_non_directory_browser_paths_fail(tmp_path: Path) -> None:
    values = browser_values(tmp_path)
    refused(tmp_path, values | {BROWSER_VAR: str(tmp_path / "absent")}, "music",
            "browser-config \\(BROWSER_CONFIG_PATH\\): nonexistent", with_browser=True)
    refused(tmp_path, values | {BROWSER_VAR: str(Path(values[BROWSER_VAR]) / "profile" / "prefs.js")}, "music",
            "browser-config \\(BROWSER_CONFIG_PATH\\): not-directory", with_browser=True)


@pytest.mark.parametrize("bad", [["x"], {"a": 1}, 5, True, 0])
def test_non_text_browser_path_fails_closed(tmp_path: Path, bad) -> None:
    refused(tmp_path, browser_values(tmp_path) | {BROWSER_VAR: bad}, "music",
            "browser-config \\(BROWSER_CONFIG_PATH\\): invalid-value", with_browser=True)


@unprivileged
def test_inaccessible_and_unreadable_browser_paths_fail_closed(tmp_path: Path) -> None:
    values = browser_values(tmp_path)
    directory = Path(values[BROWSER_VAR])
    secret = directory / "profile" / "cookies.synthetic"
    try:
        os.chmod(secret, 0)
        refused(tmp_path, values, "music", "browser-config \\(BROWSER_CONFIG_PATH\\): unreadable-entry",
                with_browser=True)
        os.chmod(secret, 0o600)
        os.chmod(directory, 0)
        refused(tmp_path, values, "music", "browser-config \\(BROWSER_CONFIG_PATH\\): inaccessible",
                with_browser=True)
    finally:
        os.chmod(directory, 0o700)
        os.chmod(secret, 0o600)
    hidden = tmp_path / "hidden"
    child = hidden / "browser"
    child.mkdir(parents=True)
    try:
        os.chmod(hidden, 0)
        refused(tmp_path, values | {BROWSER_VAR: str(child)}, "music",
                "browser-config \\(BROWSER_CONFIG_PATH\\): inaccessible", with_browser=True)
    finally:
        os.chmod(hidden, 0o700)


def test_symlinked_browser_root_ancestor_broken_link_and_contents_are_refused(tmp_path: Path) -> None:
    values = browser_values(tmp_path)
    real = Path(values[BROWSER_VAR])
    root_link = tmp_path / "browser-link"
    root_link.symlink_to(real, target_is_directory=True)
    refused(tmp_path, values | {BROWSER_VAR: str(root_link)}, "music",
            "browser-config \\(BROWSER_CONFIG_PATH\\): symlinked-path", with_browser=True)
    ancestor = tmp_path / "ancestor-link"
    ancestor.symlink_to(real.parent, target_is_directory=True)
    refused(tmp_path, values | {BROWSER_VAR: str(ancestor / "browser-config")}, "music",
            "browser-config \\(BROWSER_CONFIG_PATH\\): symlinked-path", with_browser=True)
    broken = tmp_path / "broken-link"
    broken.symlink_to(tmp_path / "gone")
    refused(tmp_path, values | {BROWSER_VAR: str(broken)}, "music",
            "browser-config \\(BROWSER_CONFIG_PATH\\): symlinked-path", with_browser=True)
    (real / "profile" / "lock").symlink_to("/etc/hostname")
    refused(tmp_path, values, "music", "browser-config \\(BROWSER_CONFIG_PATH\\): contains-symlink",
            with_browser=True)


@pytest.mark.parametrize("spelling", ROOT_SPELLINGS)
def test_filesystem_root_is_refused_for_the_browser_role(tmp_path: Path, spelling: str) -> None:
    refused(tmp_path, browser_values(tmp_path) | {BROWSER_VAR: spelling}, "music",
            "browser-config \\(BROWSER_CONFIG_PATH\\): filesystem-root", with_browser=True)


def test_browser_directory_must_not_overlap_music_downloads_or_staging(tmp_path: Path) -> None:
    values = browser_values(tmp_path)
    downloads = Path(values["MUSIC_DOWNLOAD_PATH"])
    inside = downloads / "browser"
    inside.mkdir()
    refused(tmp_path, values | {BROWSER_VAR: str(inside)}, "music", "overlapping-role", with_browser=True)
    refused(tmp_path, values | {BROWSER_VAR: str(downloads)}, "music", "overlapping-role", with_browser=True)
    refused(tmp_path, values | {BROWSER_VAR: str(downloads.parent)}, "music", "overlapping-role",
            with_browser=True)
    staging = values["MUSIC_STAGING_PATH"]
    refused(tmp_path, values | {BROWSER_VAR: staging}, "music", "overlapping-role", with_browser=True)


def test_configured_browser_state_without_declaration_is_ambiguous(tmp_path: Path) -> None:
    values = browser_values(tmp_path)
    message = refused(tmp_path, values, "music", "browser-config \\(BROWSER_CONFIG_PATH\\): inapplicable-configured")
    assert "--with-browser" in message
    # A configured-but-blank browser variable is treated as unset: the browser is simply not declared.
    assert attempt(values | {BROWSER_VAR: "  "}, tmp_path, "music", execute=False) is None
    # Declaring the browser makes the same configuration valid.
    assert attempt(values, tmp_path, "music", execute=False, with_browser=True) is None


def test_declared_browser_never_inferred_from_absent_directory(tmp_path: Path) -> None:
    values = browser_values(tmp_path)
    shutil_target = Path(values[BROWSER_VAR])
    for child in sorted(shutil_target.rglob("*"), reverse=True):
        child.unlink() if child.is_file() else child.rmdir()
    shutil_target.rmdir()
    refused(tmp_path, values, "music", "browser-config \\(BROWSER_CONFIG_PATH\\): nonexistent", with_browser=True)


def test_browser_and_other_required_role_failures_are_reported_together(tmp_path: Path) -> None:
    values = browser_values(tmp_path, "full-managed", True)
    del values[BROWSER_VAR]
    del values["JELLYFIN_CONFIG_PATH"]
    message = refused(tmp_path, values, "full-managed", "browser-config", with_jellyfin=True, with_browser=True)
    assert "jellyfin-config" in message and message.count("\n  - ") == 2


def test_b01_source_identity_and_b02_completeness_still_apply_with_browser(tmp_path: Path) -> None:
    values = browser_values(tmp_path)
    source, head = git_source(tmp_path)
    archive = create_backup(values, tmp_path / "backups", mode="music", with_browser=True, execute=True,
                            writers_stopped=True, source_commit=head, require_exact_source=True,
                            source_root=source)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["source_commit"] == head and manifest["source_identity"]["commit_verified"] is True
    other = tmp_path / "other"
    with pytest.raises(ConfigError, match="does not match checkout HEAD"):
        create_backup(values, other, mode="music", with_browser=True, execute=True, writers_stopped=True,
                      source_commit="a" * 40, source_root=source)
    assert not other.exists()
    incomplete = dict(values)
    del incomplete["MUSIC_CONFIG_PATH"]
    with pytest.raises(ConfigError, match="music-config"):
        create_backup(incomplete, other, mode="music", with_browser=True, execute=True, writers_stopped=True,
                      source_commit=head, source_root=source)
    assert not other.exists()


def test_backup_destination_overlap_with_browser_source_is_refused(tmp_path: Path) -> None:
    values = browser_values(tmp_path)
    with pytest.raises(ConfigError, match="must not overlap"):
        create_backup(values, Path(values[BROWSER_VAR]) / "backups", mode="music", with_browser=True,
                      execute=False, writers_stopped=False)


# ---- schema compatibility ------------------------------------------------------------------

def test_historical_pre_b02_archive_is_still_not_recorded(tmp_path: Path, capsys) -> None:
    archive = attempt(mode_values(tmp_path, "music"), tmp_path, "music")
    legacy = forged_with(archive, lambda m: m.pop("coverage"), tmp_path / "legacy")
    capsys.readouterr()
    assert verify_backup(legacy)
    out = capsys.readouterr().out
    assert "coverage NOT recorded" in out
    report = restore_rehearsal(legacy, tmp_path / "restored", execute=True)
    assert report["backup_coverage"]["status"] == "not-recorded"
    assert report["metadata_fidelity"]["complete"] is False and report["metadata_fidelity"]["content_verified"] is True
    with pytest.raises(ConfigError, match="did not record browser"):
        prepare_rehearsal(legacy, tmp_path / "rehearsal", {}, tmp_path / "r.env", execute=False,
                          require_browser=True)


@pytest.mark.parametrize(("mode", "with_jellyfin"), MODE_CASES)
def test_historical_b02_schema_1_archives_verify_and_restore(tmp_path: Path, mode: str, with_jellyfin: bool,
                                                            capsys) -> None:
    archive = attempt(mode_values(tmp_path, mode, with_jellyfin), tmp_path, mode, with_jellyfin=with_jellyfin)
    schema1 = forged_with(archive, downgrade_to_schema_1, tmp_path / "schema1")
    manifest = json.loads(schema1.with_suffix(schema1.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["coverage"]["schema"] == 1 and "with_browser" not in manifest["coverage"]
    recorded = archive_coverage(manifest)
    assert recorded["status"] == "recorded-complete" and recorded["schema"] == 1
    assert recorded["browser"] == "not-recorded"  # never retroactively claim browser completeness
    capsys.readouterr()
    assert verify_backup(schema1)
    out = capsys.readouterr().out
    assert "browser configuration coverage was NOT recorded" in out
    report = restore_rehearsal(schema1, tmp_path / "restored", execute=True)
    assert report["result"] == "pass" and report["backup_coverage"]["browser"] == "not-recorded"
    with pytest.raises(ConfigError, match="did not record browser"):
        prepare_rehearsal(schema1, tmp_path / "rehearsal", {}, tmp_path / "r.env", execute=False,
                          require_browser=True)


def test_historical_schema_1_classification_uses_historical_role_definitions() -> None:
    old = coverage_classification("music", False, False, schema=1)
    assert "browser" not in old and "browser-config" not in old["inapplicable_roles"]
    assert set(old["inapplicable_roles"]) | set(old["required_roles"]) == set(migration.BACKUP_ROLES_V1)
    with pytest.raises(ConfigError, match="schema 1 cannot represent"):
        coverage_classification("music", False, True, schema=1)
    for bad in (0, 3, True, "2", None, 2.0):
        with pytest.raises(ConfigError, match="Unsupported backup coverage schema"):
            coverage_classification("music", schema=bad)


def test_schema_1_record_cannot_claim_or_contain_browser_state(tmp_path: Path) -> None:
    archive = attempt(browser_values(tmp_path), tmp_path, "music", with_browser=True)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    rejects(mutated(manifest, downgrade_to_schema_1))  # roles still contain browser-config
    rejects(mutated(manifest, lambda m: m["coverage"].update(schema=1)))  # extra schema-2 keys
    plain = recorded_manifest(tmp_path / "plain", "music")
    rejects(mutated(plain, lambda m: m["coverage"].update(with_browser=False, browser="inapplicable", schema=1)))
    legacy = mutated(plain, downgrade_to_schema_1)
    assert archive_coverage(legacy)["status"] == "recorded-complete"
    rejects(mutated(legacy, lambda m: m["roles"].append({"role": "browser-config"})))
    rejects(mutated(legacy, lambda m: m["files"].append({"role": "browser-config", "path": "x"})))
    rejects(mutated(legacy, lambda m: m["coverage"]["inapplicable_roles"].append("browser-config")))


@pytest.mark.parametrize("flag", [1, 0, "true", None, [], {}, [True]])
def test_invalid_recorded_browser_flag_types_are_controlled(tmp_path: Path, flag) -> None:
    manifest = recorded_manifest(tmp_path / "a", "music")
    rejects(mutated(manifest, lambda m: m["coverage"].update(with_browser=flag)))


@pytest.mark.parametrize("value", ["required", "inapplicable", "", "Required", 1, True, None, [], {}, "not-recorded"])
def test_recorded_browser_classification_must_match_the_declaration(tmp_path: Path, value) -> None:
    disabled = recorded_manifest(tmp_path / "off", "music")
    if value != "inapplicable":
        rejects(mutated(disabled, lambda m: m["coverage"].update(browser=value)))
    values = browser_values(tmp_path / "on")
    archive = attempt(values, tmp_path / "on", "music", with_browser=True)
    enabled = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert archive_coverage(enabled)["browser"] == "required"
    if value != "required":
        rejects(mutated(enabled, lambda m: m["coverage"].update(browser=value)))


def test_browser_declaration_must_agree_with_roles_and_mode(tmp_path: Path) -> None:
    on = json.loads((lambda a: a.with_suffix(a.suffix + ".manifest.json").read_text(encoding="utf-8"))(
        attempt(browser_values(tmp_path / "on"), tmp_path / "on", "music", with_browser=True)))
    off = recorded_manifest(tmp_path / "off", "music")
    rejects(mutated(on, lambda m: m["coverage"].update(with_browser=False, browser="inapplicable")))
    rejects(mutated(off, lambda m: m["coverage"].update(with_browser=True, browser="required")))
    rejects(mutated(on, lambda m: m["roles"].remove(next(i for i in m["roles"] if i["role"] == "browser-config"))))
    rejects(mutated(on, lambda m: m["coverage"].update(required_roles=[r for r in m["coverage"]["required_roles"]
                                                                       if r != "browser-config"])))
    rejects(mutated(on, lambda m: m["coverage"].update(inapplicable_roles=[*m["coverage"]["inapplicable_roles"],
                                                                           "browser-config"])))
    rejects(mutated(on, lambda m: m["coverage"].pop("with_browser")))
    rejects(mutated(on, lambda m: m["coverage"].pop("browser")))
    rejects(mutated(on, lambda m: m["coverage"].update(extra=1)))
    for mode in NON_MUSIC_MODES:  # a browser declaration for a mode without Music is impossible
        rejects(mutated(on, lambda m, mode=mode: m["coverage"].update(mode=mode)))
    rejects(mutated(on, lambda m: m["files"].append({"role": "media-library", "path": "x"})))


@pytest.mark.parametrize("change", [
    lambda m: m["coverage"].update(with_browser=1),
    lambda m: m["coverage"].update(browser=["required"]),
    lambda m: m["coverage"].update(schema=3),
    lambda m: m["coverage"].update(schema=True),
    lambda m: m["roles"].pop(),
])
def test_verify_and_restore_reject_forged_browser_coverage(tmp_path: Path, change) -> None:
    archive = attempt(browser_values(tmp_path), tmp_path, "music", with_browser=True)
    forged = forged_with(archive, change, tmp_path / "forged")
    with pytest.raises(ConfigError):
        verify_backup(forged)
    with pytest.raises(ConfigError):
        restore_rehearsal(forged, tmp_path / "restored", execute=True)
    with pytest.raises(ConfigError):
        prepare_rehearsal(forged, tmp_path / "rehearsal", {}, tmp_path / "r.env", execute=True,
                          require_browser=True)
    assert not (tmp_path / "restored").exists() and not (tmp_path / "rehearsal").exists()


def test_checksum_and_manifest_integrity_still_cover_browser_files(tmp_path: Path) -> None:
    archive = attempt(browser_values(tmp_path), tmp_path, "music", with_browser=True)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert any(item["role"] == "browser-config" and item["path"] == "profile/prefs.js" for item in manifest["files"])
    archive.write_bytes(archive.read_bytes() + b"\0")
    with pytest.raises(ConfigError, match="checksum"):
        verify_backup(archive)


# ---- restore and rehearsal mapping ---------------------------------------------------------

def rehearse(tmp_path: Path, archive: Path, production: dict[str, str], **kwargs):
    env = tmp_path / "private" / "rehearsal.env"
    report = prepare_rehearsal(archive, tmp_path / "stack", production, env, execute=True, **kwargs)
    values = {}
    for line in env.read_text(encoding="utf-8").splitlines():
        key, _, raw = line.partition("=")
        values[key] = json.loads(raw)
    return report, values


def test_rehearsal_maps_the_restored_isolated_browser_configuration(tmp_path: Path) -> None:
    production = browser_values(tmp_path)
    archive = attempt(production, tmp_path, "music", with_browser=True)
    report, values = rehearse(tmp_path, archive, production, require_browser=True)
    stack = (tmp_path / "stack").resolve()
    assert values[BROWSER_VAR] == str(stack / "browser-config")
    assert values[BROWSER_VAR] != production[BROWSER_VAR]
    assert (stack / "browser-config" / "profile" / "prefs.js").read_bytes() == b"synthetic-browser-prefs"
    assert report["browser_config"] == "restored-isolated" and report["production_paths_reused"] is False
    assert not (stack / "browser").exists()
    for key, value in values.items():  # nothing in the rehearsal environment points into production browser state
        assert not str(value).startswith(production[BROWSER_VAR]), key


def test_rehearsal_never_inherits_the_production_browser_path_even_when_not_archived(tmp_path: Path) -> None:
    production = browser_values(tmp_path)
    archive = attempt(mode_values(tmp_path / "plain", "music"), tmp_path / "plain", "music")
    report, values = rehearse(tmp_path, archive, production)
    stack = (tmp_path / "stack").resolve()
    assert values[BROWSER_VAR] == str(stack / "browser") and (stack / "browser").is_dir()
    assert not any((stack / "browser").iterdir())
    assert report["browser_config"] == "fresh-empty-isolated"


def test_rehearsal_refuses_incomplete_browser_recovery_point_before_writing(tmp_path: Path) -> None:
    production = browser_values(tmp_path)
    archive = attempt(mode_values(tmp_path / "plain", "music"), tmp_path / "plain", "music")  # browser inapplicable
    for execute in (False, True):
        with pytest.raises(ConfigError, match="did not record browser configuration as a required covered dataset"):
            prepare_rehearsal(archive, tmp_path / "stack", production, tmp_path / "private" / "r.env",
                              execute=execute, require_browser=True)
    assert not (tmp_path / "stack").exists() and not (tmp_path / "private").exists()
    with pytest.raises(ConfigError, match="must be a boolean"):
        prepare_rehearsal(archive, tmp_path / "stack", production, tmp_path / "r.env", execute=False,
                          require_browser="yes")


def test_rehearsal_does_not_overwrite_existing_destination_state(tmp_path: Path) -> None:
    production = browser_values(tmp_path)
    archive = attempt(production, tmp_path, "music", with_browser=True)
    stack = tmp_path / "stack"
    (stack / "browser-config").mkdir(parents=True)
    (stack / "browser-config" / "keep.txt").write_bytes(b"existing")
    with pytest.raises(ConfigError, match="must be empty"):
        prepare_rehearsal(archive, stack, production, tmp_path / "r.env", execute=True, require_browser=True)
    assert (stack / "browser-config" / "keep.txt").read_bytes() == b"existing"
    assert not (tmp_path / "r.env").exists()


def test_restore_refuses_a_non_empty_destination_for_browser_archives(tmp_path: Path) -> None:
    archive = attempt(browser_values(tmp_path), tmp_path, "music", with_browser=True)
    target = tmp_path / "restored"
    target.mkdir()
    (target / "x").write_bytes(b"x")
    with pytest.raises(ConfigError, match="must be empty"):
        restore_rehearsal(archive, target, execute=True)


# ---- CLI -----------------------------------------------------------------------------------

def cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "migration.py"), *args],
                          capture_output=True, text=True, timeout=120)


def write_env(tmp_path: Path, values: dict[str, str]) -> Path:
    env = tmp_path / "prod.env"
    env.write_text("".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8")
    return env


def test_cli_backup_verify_prepare_with_browser_and_dry_run_equivalence(tmp_path: Path) -> None:
    values = browser_values(tmp_path)
    env = write_env(tmp_path, values)
    destination = tmp_path / "b"
    undeclared = cli("backup", "--env", str(env), "--destination", str(destination), "--mode", "music")
    assert undeclared.returncode == 2 and "browser-config (BROWSER_CONFIG_PATH): inapplicable-configured" in undeclared.stderr
    assert not destination.exists()
    base = ["backup", "--env", str(env), "--destination", str(destination), "--mode", "music", "--with-browser"]
    dry = cli(*base)
    assert dry.returncode == 0 and "with_browser=True" in dry.stdout and not destination.exists()
    done = cli(*base, "--writers-stopped", "--execute")
    assert done.returncode == 0, done.stderr
    archive = next(destination.glob("foxden-state-*.tar.gz"))
    assert cli("verify", str(archive)).returncode == 0
    prepared = cli("prepare-rehearsal", str(archive), "--env", str(env), "--destination", str(tmp_path / "stack"),
                   "--output-env", str(tmp_path / "out.env"), "--require-browser", "--execute")
    assert prepared.returncode == 0, prepared.stderr
    assert str((tmp_path / "stack").resolve() / "browser-config") in (tmp_path / "out.env").read_text()
    assert "synthetic" not in done.stdout + done.stderr + prepared.stdout  # contents are never printed


def test_cli_rejects_browser_declaration_for_a_non_music_mode(tmp_path: Path) -> None:
    env = write_env(tmp_path, mode_values(tmp_path, "media"))
    result = cli("backup", "--env", str(env), "--destination", str(tmp_path / "b"), "--mode", "media",
                 "--with-browser")
    assert result.returncode == 2 and "requires a Music deployment mode" in result.stderr
    assert "Traceback" not in result.stderr and not (tmp_path / "b").exists()


def test_host_inventory_and_readiness_use_the_browser_declaration(tmp_path: Path, monkeypatch) -> None:
    values = browser_values(tmp_path)
    required = migration._declared_roles("music", False, True)
    assert "browser-config" in required and "browser-config" not in migration._declared_roles("music", False)
    report = migration.inventory(values, required)
    assert "browser-config" in report["configured_roles"] and "browser-config" not in report["missing_required_roles"]
    blank = dict(values) | {BROWSER_VAR: ""}
    assert "browser-config" in migration.inventory(blank, required)["missing_required_roles"]
    assert "browser-config" not in migration.inventory(blank, migration._declared_roles("music", False))["missing_required_roles"]
    with pytest.raises(ConfigError, match="requires a Music deployment mode"):
        migration._declared_roles("jellyfin", False, True)
    # Readiness judges the optional browser path only when it is declared.
    missing = dict(values) | {BROWSER_VAR: str(tmp_path / "gone")}
    source, _ = git_source(tmp_path)
    plain = migration.readiness(missing, "music", source_root=source)
    declared = migration.readiness(missing, "music", source_root=source, with_browser=True)
    status = lambda r: next(c for c in r["checks"] if c["name"] == "configured-paths")["status"]  # noqa: E731
    assert status(declared) == "fail" and "browser-config" in next(
        c for c in declared["checks"] if c["name"] == "configured-paths")["detail"]
    assert "browser-config" not in next(c for c in plain["checks"] if c["name"] == "configured-paths")["detail"]


# ---- B03-R01: browser-declared readiness and host-inventory ---------------------------------

def readiness_values(tmp_path: Path, browser_dir: bool = True) -> dict[str, str]:
    from test_deployment import configured
    values = configured(tmp_path, "music")
    if browser_dir:
        Path(values[BROWSER_VAR]).mkdir(parents=True, exist_ok=True)
    return values


def check_of(report: dict, name: str) -> dict:
    return next(item for item in report["checks"] if item["name"] == name)


def ready_with_evidence(values: dict, tmp_path: Path, **kwargs) -> dict:
    source, head = git_source(tmp_path)
    return readiness(values, "music", evidence_for(head), source_root=source, require_exact_source=True, **kwargs)


def test_valid_declared_browser_reaches_cutover_ready_only_with_everything(tmp_path: Path) -> None:
    values = readiness_values(tmp_path)
    report = ready_with_evidence(values, tmp_path, with_browser=True)
    assert check_of(report, "browser-recovery")["status"] == "pass"
    assert check_of(report, "configuration")["status"] == "pass"
    assert report["decision"] == "CUTOVER_READY" and report["ready_for_cutover"] is True
    # Existing source identity and evidence gates still decide: without evidence it stays BLOCKED.
    source, _ = git_source(tmp_path, name="src2")
    pending = readiness(values, "music", source_root=source, with_browser=True)
    assert pending["decision"] == "BLOCKED" and check_of(pending, "browser-recovery")["status"] == "pass"
    diagnostic = readiness(values, "music", with_browser=True, source_root=exported_source(tmp_path))
    assert diagnostic["decision"] == "BLOCKED" and diagnostic["grade"] == "diagnostic"


def test_undeclared_browser_is_never_required_by_readiness(tmp_path: Path) -> None:
    for browser_dir in (True, False):
        values = readiness_values(tmp_path / str(browser_dir), browser_dir)
        for variant in (values, {k: v for k, v in values.items() if k != BROWSER_VAR}, values | {BROWSER_VAR: ""}):
            sub = tmp_path / f"{browser_dir}-{len(variant)}-{variant.get(BROWSER_VAR) == ''}"
            sub.mkdir()
            report = ready_with_evidence(variant, sub)
            assert report["decision"] == "CUTOVER_READY"
            assert not any(item["name"] == "browser-recovery" for item in report["checks"])


@pytest.mark.parametrize("case", ["absent", "blank", "whitespace", "placeholder", "relative", "nonexistent",
                                  "file", "symlink", "root", "non-text", "overlap-downloads", "overlap-parent"])
def test_declared_browser_failures_block_readiness_even_with_all_evidence(tmp_path: Path, case: str) -> None:
    values = readiness_values(tmp_path)
    browser = Path(values[BROWSER_VAR])
    (browser / "f").write_bytes(b"synthetic")
    link = tmp_path / "link"
    link.symlink_to(browser, target_is_directory=True)
    changes = {
        "absent": None, "blank": "", "whitespace": "  ", "placeholder": "CHANGE_ME_browser",
        "relative": "relative/browser", "nonexistent": str(tmp_path / "missing"), "file": str(browser / "f"),
        "symlink": str(link), "root": "/", "non-text": ["x"],
        "overlap-downloads": values["MUSIC_DOWNLOAD_PATH"],
        "overlap-parent": str(Path(values["MUSIC_STAGING_PATH"]).parent),
    }
    variant = {k: v for k, v in values.items() if k != BROWSER_VAR}
    if changes[case] is not None:
        variant[BROWSER_VAR] = changes[case]
    report = ready_with_evidence(variant, tmp_path, with_browser=True)
    assert report["decision"] == "BLOCKED" and report["ready_for_cutover"] is False
    assert check_of(report, "browser-recovery")["status"] == "fail"
    assert check_of(report, "configuration")["status"] == "fail" or case in {"symlink", "root"}
    assert str(tmp_path) not in check_of(report, "browser-recovery")["detail"]


def test_overlapping_browser_directory_fails_the_configuration_check(tmp_path: Path) -> None:
    values = readiness_values(tmp_path)
    inside = Path(values["MUSIC_DOWNLOAD_PATH"]) / "browser"
    inside.mkdir()
    report = ready_with_evidence(values | {BROWSER_VAR: str(inside)}, tmp_path, with_browser=True)
    assert check_of(report, "configuration")["status"] == "fail"
    assert check_of(report, "browser-recovery")["status"] == "fail"
    assert report["decision"] == "BLOCKED"


@pytest.mark.parametrize("mode", NON_MUSIC_MODES)
def test_unsupported_browser_mode_combination_fails_readiness_in_a_controlled_way(tmp_path: Path, mode: str) -> None:
    from test_deployment import configured
    values = configured(tmp_path, mode)
    Path(values[BROWSER_VAR]).mkdir(parents=True, exist_ok=True)
    source, head = git_source(tmp_path)
    report = readiness(values, mode, evidence_for(head), source_root=source, require_exact_source=True,
                       with_browser=True)
    assert report["decision"] == "BLOCKED"
    assert check_of(report, "browser-recovery")["status"] == "fail"
    assert "Music deployment mode" in check_of(report, "browser-recovery")["detail"]


@pytest.mark.parametrize("flag", [1, "true", None, [], {}])
def test_invalid_browser_declaration_type_blocks_readiness(tmp_path: Path, flag) -> None:
    report = ready_with_evidence(readiness_values(tmp_path), tmp_path, with_browser=flag)
    assert report["decision"] == "BLOCKED"
    assert check_of(report, "browser-recovery")["status"] == "fail"
    assert check_of(report, "configuration")["status"] == "fail"


def test_cli_readiness_with_browser_fails_closed_on_missing_variable(tmp_path: Path) -> None:
    values = readiness_values(tmp_path)
    del values[BROWSER_VAR]
    env = write_env(tmp_path, values)
    result = cli("readiness", "--env", str(env), "--mode", "music", "--output", str(tmp_path / "r.json"),
                 "--with-browser")
    assert result.returncode == 0 and "Traceback" not in result.stderr
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert report["decision"] == "BLOCKED" and check_of(report, "browser-recovery")["status"] == "fail"
    assert "missing-key" in check_of(report, "browser-recovery")["detail"]


def host_inventory_main(tmp_path: Path, monkeypatch, values: dict, *extra: str) -> tuple[int, dict]:
    monkeypatch.setattr(migration, "docker_inventory", lambda: {"schema": 1})
    env = write_env(tmp_path, values)
    output = tmp_path / "inv.json"
    output.unlink(missing_ok=True)
    monkeypatch.setattr(sys, "argv", ["migration.py", "host-inventory", "--env", str(env), "--expected-mode",
                                      "music", "--output", str(output), *extra])
    code = migration.main()
    return code, json.loads(output.read_text(encoding="utf-8")) if output.exists() else {}


def test_inventory_completeness_is_role_presence_and_browser_recoverability_is_explicit(tmp_path: Path,
                                                                                         monkeypatch) -> None:
    monkeypatch.setattr(migration, "docker_inventory", lambda: {"schema": 1})
    values = browser_values(tmp_path)
    report = migration.inventory(values, migration._declared_roles("music", False, True))
    assert report["complete_scope"] == "role-presence"
    migration.add_browser_recoverability(report, values, "music")
    assert report["browser"] == {"declared": True, "recoverable": True, "failure": None, "variable": BROWSER_VAR}
    # Present but not recoverable (a symlink): role presence passes, recoverability fails.
    link = tmp_path / "link"
    link.symlink_to(values[BROWSER_VAR], target_is_directory=True)
    bad = values | {BROWSER_VAR: str(link)}
    report = migration.inventory(bad, migration._declared_roles("music", False, True))
    assert report["complete"] is True or "browser-config" in report["configured_roles"]
    migration.add_browser_recoverability(report, bad, "music")
    assert report["complete"] is False and report["browser"]["failure"] == "symlinked-path"
    assert any("not a recoverable dataset" in warning and str(tmp_path) not in warning for warning in report["warnings"])


def test_cli_host_inventory_browser_semantics_and_allow_partial(tmp_path: Path, monkeypatch, capsys) -> None:
    values = browser_values(tmp_path)
    (tmp_path / "library").mkdir()
    values["MUSIC_LIBRARY_PATH"] = str(tmp_path / "library")
    code, report = host_inventory_main(tmp_path, monkeypatch, values, "--with-browser")
    assert code == 0 and report["complete"] is True and report["browser"]["recoverable"] is True
    # Not declared: the browser role is neither required nor validated.
    code, report = host_inventory_main(tmp_path, monkeypatch, values | {BROWSER_VAR: ""})
    assert code == 0 and "browser" not in report
    for bad in (None, "", str(tmp_path / "nope"), "/", str(tmp_path / "link")):
        (tmp_path / "link").symlink_to(values[BROWSER_VAR], target_is_directory=True) \
            if bad == str(tmp_path / "link") and not (tmp_path / "link").exists() else None
        variant = {k: v for k, v in values.items() if k != BROWSER_VAR}
        if bad is not None:
            variant[BROWSER_VAR] = bad
        code, report = host_inventory_main(tmp_path, monkeypatch, variant, "--with-browser")
        assert code == 2 and report["complete"] is False and report["browser"]["recoverable"] is False, bad
        # --allow-partial keeps writing an explicitly incomplete report and exits 0.
        code, partial = host_inventory_main(tmp_path, monkeypatch, variant, "--with-browser", "--allow-partial")
        assert code == 0 and partial["complete"] is False and partial["browser"]["failure"], bad
        assert str(tmp_path) not in json.dumps(partial["warnings"])
    capsys.readouterr()
    # An unsupported browser/mode combination is a controlled error.
    monkeypatch.setattr(sys, "argv", ["migration.py", "host-inventory", "--env", str(write_env(tmp_path, values)),
                                      "--expected-mode", "media", "--output", str(tmp_path / "x.json"),
                                      "--with-browser"])
    assert migration.main() == 2 and "Music deployment mode" in capsys.readouterr().err


# ---- Issue #117 (WP-B04-4 L1): legacy restore applies ownership before special mode bits ---------

import stat as _stat  # noqa: E402

SPECIAL_FILE_MODES = {"setuid.bin": 0o4755, "setgid.bin": 0o2755, "setuid-setgid.bin": 0o6750, "plain.bin": 0o640}
SPECIAL_ROLE_DIR = "gluetun-config"  # a role directory; its setgid bit is recorded as the role mode
@pytest.fixture
def require_root() -> None:
    """Real chown needs root. CI's root step sets FOXDEN_REQUIRE_PRIVILEGED=1 so a missing capability fails there."""
    if os.geteuid() != 0:
        message = "not-exercised: PRIVILEGED real chown needs root; run in a disposable root identity"
        if os.environ.get("FOXDEN_REQUIRE_PRIVILEGED") == "1":
            pytest.fail(f"{message} (FOXDEN_REQUIRE_PRIVILEGED=1 forbids skipping this capability)", pytrace=False)
        pytest.skip(message)


needs_root = pytest.mark.usefixtures("require_root")


def special_bit_archive(tmp_path: Path, owner: tuple[int, int] | None = None) -> tuple[Path, dict[str, int]]:
    values = complete_values(tmp_path)
    base = Path(values["GLUETUN_CONFIG_PATH"])
    for name, mode in SPECIAL_FILE_MODES.items():
        (base / name).write_bytes(b"synthetic-" + name.encode())
        if owner is not None:
            os.chown(base / name, *owner)
        (base / name).chmod(mode)
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    assert archive is not None and verify_backup(archive)
    return archive, SPECIAL_FILE_MODES


def assert_special_modes(destination: Path, modes: dict[str, int]) -> None:
    for name, mode in modes.items():
        actual = _stat.S_IMODE((destination / SPECIAL_ROLE_DIR / name).stat().st_mode)
        assert actual == mode, f"{name}: recorded {mode:o}, restored {actual:o}"


def test_archive_records_special_bits_in_manifest(tmp_path: Path) -> None:
    archive, modes = special_bit_archive(tmp_path)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    recorded = {Path(i["path"]).name: i["mode"] for i in manifest["files"] if i["role"] == SPECIAL_ROLE_DIR}
    assert {k: recorded[k] for k in modes} == modes


def test_restore_without_ownership_preserves_special_bits(tmp_path: Path) -> None:
    archive, modes = special_bit_archive(tmp_path)
    report = restore_rehearsal(archive, tmp_path / "restore", execute=True)
    assert report and report["result"] == "pass" and report["ownership_applied"] is False
    assert_special_modes(tmp_path / "restore", modes)


def simulate_kernel_chown(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """SIMULATED (not privileged): emulate Linux chown(2), which clears setuid/setgid on regular files."""
    import migration
    calls: list[str] = []

    def fake_chown(path, uid, gid, *a, **k):
        calls.append(str(path))
        details = os.stat(path)
        if _stat.S_ISREG(details.st_mode):
            os.chmod(path, _stat.S_IMODE(details.st_mode) & ~0o6000)

    monkeypatch.setattr(migration.os, "chown", fake_chown)
    monkeypatch.setattr(migration.os, "geteuid", lambda: 0)
    return calls


def test_simulated_ownership_change_keeps_special_bits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive, modes = special_bit_archive(tmp_path)
    calls = simulate_kernel_chown(monkeypatch)
    report = restore_rehearsal(archive, tmp_path / "restore", execute=True, apply_ownership=True)
    assert report and report["result"] == "pass" and report["ownership_applied"] is True and calls
    assert_special_modes(tmp_path / "restore", modes)


def test_simulated_restore_fails_closed_when_special_bits_are_lost(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If the filesystem still drops a recorded bit after the final chmod, restore must not report success."""
    import migration
    archive, _ = special_bit_archive(tmp_path)
    simulate_kernel_chown(monkeypatch)
    real_chmod = os.chmod
    monkeypatch.setattr(migration.os, "chmod", lambda p, m, *a, **k: real_chmod(p, m & ~0o6000, *a, **k))
    with pytest.raises(ConfigError, match="special permission bits"):
        restore_rehearsal(archive, tmp_path / "restore", execute=True, apply_ownership=True)


@needs_root
def test_privileged_real_chown_preserves_special_bits(tmp_path: Path) -> None:
    """PRIVILEGED: real chown to a different non-root owner on a real filesystem (requires root)."""
    for path in (tmp_path,):
        path.chmod(0o755)
    archive, modes = special_bit_archive(tmp_path, owner=(65534, 65533))
    report = restore_rehearsal(archive, tmp_path / "restore", execute=True, apply_ownership=True)
    assert report and report["result"] == "pass" and report["ownership_applied"] is True
    assert_special_modes(tmp_path / "restore", modes)
    for name in modes:
        details = (tmp_path / "restore" / SPECIAL_ROLE_DIR / name).stat()
        assert (details.st_uid, details.st_gid) == (65534, 65533)


def test_apply_ownership_still_refused_for_non_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import migration
    archive, _ = special_bit_archive(tmp_path)
    monkeypatch.setattr(migration.os, "geteuid", lambda: 1000)
    with pytest.raises(ConfigError, match="requires root"):
        restore_rehearsal(archive, tmp_path / "restore", execute=True, apply_ownership=True)


# ---- Issue #118 (WP-B04-4 L2): legacy hard-link relationships are refused, never silently broken ----
# Real-filesystem tests: os.link on the pytest tmp filesystem (no privilege needed). Archives are synthetic.


def hardlink_values(tmp_path: Path) -> tuple[dict[str, str], Path]:
    values = complete_values(tmp_path)
    base = Path(values["GLUETUN_CONFIG_PATH"])
    (base / "original.bin").write_bytes(b"shared-inode-content")
    return values, base


def test_backup_refuses_hard_linked_source_before_writing_anything(tmp_path: Path) -> None:
    values, base = hardlink_values(tmp_path)
    os.link(base / "original.bin", base / "alias.bin")
    destination = tmp_path / "backups"
    with pytest.raises(ConfigError, match="hard-linked file group") as caught:
        create_backup(values, destination, mode="full-managed", execute=True, writers_stopped=True)
    assert "gluetun-config/alias.bin" in str(caught.value) and "gluetun-config/original.bin" in str(caught.value)
    assert not destination.exists()  # no archive, checksum or manifest was left behind
    assert (base / "alias.bin").stat().st_ino == (base / "original.bin").stat().st_ino  # source untouched


def test_backup_refuses_hard_links_across_roles(tmp_path: Path) -> None:
    values, base = hardlink_values(tmp_path)
    os.link(base / "original.bin", Path(values["PORTAL_CONFIG_PATH"]) / "cross-role.bin")
    with pytest.raises(ConfigError, match="hard-linked file group"):
        create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    assert not (tmp_path / "backups").exists()


def test_backup_refuses_a_link_whose_other_name_is_outside_the_backup_set(tmp_path: Path) -> None:
    values, base = hardlink_values(tmp_path)
    os.link(base / "original.bin", tmp_path / "outside-the-backup.bin")
    with pytest.raises(ConfigError, match="hard-linked file group"):
        create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)


def test_dry_run_is_unchanged_for_hard_linked_source(tmp_path: Path) -> None:
    values, base = hardlink_values(tmp_path)
    os.link(base / "original.bin", base / "alias.bin")
    assert create_backup(values, tmp_path / "backups", mode="full-managed", execute=False, writers_stopped=False) is None


def test_independent_files_with_identical_content_still_round_trip_as_independent_files(tmp_path: Path) -> None:
    values, base = hardlink_values(tmp_path)
    (base / "twin.bin").write_bytes(b"shared-inode-content")  # same bytes, different inode: not a hard link
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    assert archive is not None
    report = restore_rehearsal(archive, tmp_path / "restore", execute=True)
    assert report and report["result"] == "pass"
    one, two = (tmp_path / "restore" / "gluetun-config" / n for n in ("original.bin", "twin.bin"))
    assert one.read_bytes() == two.read_bytes() and one.stat().st_ino != two.stat().st_ino
    assert one.stat().st_nlink == 1 and two.stat().st_nlink == 1


def forge_hardlink_archive(archive: Path, victim: str, target: str | None, tmp_path: Path) -> None:
    """Rewrite *archive* so *victim* (or an extra member when target is None and victim is new) is a hard-link
    member, then refresh the checksum. The embedded and external manifests are untouched (a crafted or damaged
    archive that content matching alone would not catch)."""
    rewritten = tmp_path / "forged.tar.gz"
    with tarfile.open(archive, "r:gz") as source, tarfile.open(rewritten, "w:gz", format=tarfile.PAX_FORMAT) as out:
        for member in source.getmembers():
            if member.name == victim and target is not None:
                link = tarfile.TarInfo(victim)
                link.type, link.linkname, link.mode = tarfile.LNKTYPE, target, member.mode
                out.addfile(link)
            else:
                out.addfile(member, source.extractfile(member) if member.isfile() else None)
        if target is None:
            extra = tarfile.TarInfo(victim)
            extra.type, extra.linkname = tarfile.LNKTYPE, "gluetun-config/state.bin"
            out.addfile(extra)
    rewritten.replace(archive)
    archive.with_suffix(archive.suffix + ".sha256").write_text(f"{_hash(archive)}  {archive.name}\n", encoding="ascii")


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("victim,target", [("gluetun-config/twin.bin", "gluetun-config/original.bin"),
                                           ("gluetun-config/extra-link.bin", None)])
def test_verify_and_restore_refuse_hard_link_members_without_writing(tmp_path: Path, victim: str, target: str | None) -> None:
    values, base = hardlink_values(tmp_path)
    (base / "twin.bin").write_bytes(b"shared-inode-content")
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    assert archive is not None
    forge_hardlink_archive(archive, victim, target, tmp_path)
    with pytest.raises(ConfigError, match="hard-link member"):
        verify_backup(archive)
    destination = tmp_path / "restore"
    with pytest.raises(ConfigError, match="hard-link member"):
        restore_rehearsal(archive, destination, execute=True)
    assert not destination.exists() or not any(destination.iterdir())
    assert archive.exists()  # the failed archive is preserved as evidence, never deleted or repaired


# ---- Issue #119 (WP-B04-4 L3): legacy restore reports metadata fidelity, never inferred from content ----

NOT_RECORDED = {"acl", "xattr", "file-capabilities", "subdirectories-and-empty-directories", "hard-link-identity",
                "atime-ctime", "special-files"}


def fidelity_archive(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    values = complete_values(tmp_path)
    base = Path(values["GLUETUN_CONFIG_PATH"])
    (base / "nested").mkdir()
    (base / "nested" / "empty-dir").mkdir()
    kept = base / "nested" / "kept.bin"
    kept.write_bytes(b"synthetic-nested")
    kept.chmod(0o640)
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    assert archive is not None
    return archive, values


def test_restore_report_separates_content_from_metadata_fidelity(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    archive, _ = fidelity_archive(tmp_path)
    report = restore_rehearsal(archive, tmp_path / "restore", execute=True)
    assert report and report["result"] == "pass"
    fidelity = report["metadata_fidelity"]
    classes = fidelity["classes"]
    assert fidelity["content_verified"] is True and fidelity["complete"] is False
    assert classes["content"]["disposition"] == "verified"
    assert classes["file-mode"]["disposition"] == "verified" and classes["file-mtime"]["disposition"] == "verified"
    assert classes["file-mode"]["checked"] > 0
    assert classes["file-ownership"]["disposition"] == "recorded-not-applied"
    assert "directory-metadata" not in classes  # replaced by explicit role-root classes (applied and re-read)
    assert classes["role-root-directory-mode"]["disposition"] == "verified" and classes["role-root-directory-mode"]["checked"] > 0
    assert classes["role-root-directory-ownership"]["disposition"] == "recorded-not-applied"
    assert classes["role-root-directory-mtime"]["disposition"] == "recorded-not-applied"
    assert all(classes[name]["disposition"] == "not-recorded" for name in NOT_RECORDED)
    assert "does not establish metadata fidelity" in fidelity["statement"]
    assert "NOT recorded or verified" in capsys.readouterr().out
    # The empty directory was never recorded and is therefore not restored: reported, not silently claimed.
    assert not (tmp_path / "restore" / "gluetun-config" / "nested" / "empty-dir").exists()


def test_report_never_claims_complete_fidelity_even_with_perfect_content(tmp_path: Path) -> None:
    archive, _ = fidelity_archive(tmp_path)
    report = restore_rehearsal(archive, tmp_path / "restore", execute=True)
    assert report is not None
    classes = report["metadata_fidelity"]["classes"]
    assert report["metadata_fidelity"]["complete"] is False
    assert not any(c["disposition"] == "verified" for n, c in classes.items() if n in NOT_RECORDED)


def test_mode_drift_after_restore_is_reported_as_mismatch_not_verified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """SIMULATED: the filesystem silently ignores chmod for one restored file."""
    import migration
    archive, _ = fidelity_archive(tmp_path)
    real_chmod = os.chmod

    def drifting_chmod(path, mode, *a, **k):
        real_chmod(path, 0o600 if str(path).endswith("kept.bin") else mode, *a, **k)

    monkeypatch.setattr(migration.os, "chmod", drifting_chmod)
    report = restore_rehearsal(archive, tmp_path / "restore", execute=True)
    assert report is not None and report["result"] == "pass"  # content is intact
    mode = report["metadata_fidelity"]["classes"]["file-mode"]
    assert mode["disposition"] == "mismatch" and mode["mismatches"] >= 1
    assert report["metadata_fidelity"]["content_verified"] is True


def test_content_failure_keeps_the_fidelity_block_in_the_preserved_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import migration
    archive, _ = fidelity_archive(tmp_path)
    real_sha = migration._sha256
    monkeypatch.setattr(migration, "_sha256",
                        lambda p: "0" * 64 if str(p).endswith("kept.bin") else real_sha(p))
    evidence = tmp_path / "failed-report.json"
    with pytest.raises(ConfigError, match="Restore verification failed"):
        restore_rehearsal(archive, tmp_path / "restore", execute=True, report_path=evidence)
    saved = json.loads(evidence.read_text(encoding="utf-8"))
    assert saved["result"] == "fail" and saved["metadata_fidelity"]["content_verified"] is False
    assert saved["metadata_fidelity"]["classes"]["content"]["disposition"] == "mismatch"
    assert saved["metadata_fidelity"]["complete"] is False


@pytest.mark.skipif(not all(__import__("shutil").which(t) for t in ("setfacl", "setfattr")),
                    reason="SKIPPED: setfacl/setfattr unavailable; ACL/xattr source not exercised")
def test_real_acl_and_xattr_on_the_source_are_reported_not_recorded(tmp_path: Path) -> None:
    values = complete_values(tmp_path)
    target = Path(values["GLUETUN_CONFIG_PATH"]) / "state.bin"
    probe = subprocess.run(["setfattr", "-n", "user.fixture", "-v", "1", str(target)], capture_output=True)
    if probe.returncode != 0:
        pytest.skip("SKIPPED: filesystem does not support user xattrs")
    subprocess.run(["setfacl", "-m", "u:65534:r", str(target)], capture_output=True)
    archive = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True, writers_stopped=True)
    report = restore_rehearsal(archive, tmp_path / "restore", execute=True)
    assert report is not None
    restored = tmp_path / "restore" / "gluetun-config" / "state.bin"
    assert subprocess.run(["getfattr", "-n", "user.fixture", str(restored)], capture_output=True).returncode != 0
    classes = report["metadata_fidelity"]["classes"]
    assert classes["xattr"]["disposition"] == "not-recorded" and classes["acl"]["disposition"] == "not-recorded"


@needs_root
def test_privileged_ownership_is_verified_against_the_restored_files(tmp_path: Path) -> None:
    """PRIVILEGED: real chown to a non-root owner, then the report re-reads uid/gid (root only)."""
    tmp_path.chmod(0o755)
    archive, _ = special_bit_archive(tmp_path, owner=(65534, 65533))
    report = restore_rehearsal(archive, tmp_path / "restore", execute=True, apply_ownership=True)
    assert report is not None
    ownership = report["metadata_fidelity"]["classes"]["file-ownership"]
    assert ownership["disposition"] == "verified" and ownership["checked"] > 0 and ownership["mismatches"] == 0


def test_fidelity_never_reports_verified_when_nothing_was_checked(tmp_path: Path) -> None:
    """Review findings 1 and 2: checked == 0 can never be `verified`; role-root mode is applied and re-read."""
    import migration
    # No uid/gid recorded anywhere, ownership requested: not-recorded, not a vacuous `verified`.
    manifest = {"files": [{"role": "r", "path": "a", "mode": 0o640, "mtime_ns": 1, "size": 1, "sha256": "0" * 64}],
                "roles": [{"role": "r", "mode": 0o700}]}
    (tmp_path / "r").mkdir(mode=0o700)
    (tmp_path / "r" / "a").write_bytes(b"x")
    (tmp_path / "r" / "a").chmod(0o640)
    os.utime(tmp_path / "r" / "a", ns=(1, 1))
    classes = migration._metadata_fidelity(manifest, tmp_path, True, [])["classes"]
    assert classes["file-ownership"] == {"disposition": "not-recorded", "checked": 0, "mismatches": 0}
    assert classes["role-root-directory-ownership"]["disposition"] == "not-recorded"
    assert classes["file-mode"]["disposition"] == "verified" and classes["file-mode"]["checked"] == 1
    # Without --apply-ownership and no recorded ids: not-recorded rather than recorded-not-applied.
    assert migration._metadata_fidelity(manifest, tmp_path, False, [])["classes"]["file-ownership"]["disposition"] == "not-recorded"
    # No files at all: nothing to compare.
    empty = migration._metadata_fidelity({"files": [], "roles": []}, tmp_path, True, [])["classes"]
    for name in ("content", "file-mode", "file-mtime", "role-root-directory-mode"):
        assert empty[name]["disposition"] == "not-applicable" and empty[name]["checked"] == 0, name
    assert empty["file-ownership"]["disposition"] == "not-recorded"


def test_role_root_mode_drift_is_reported(tmp_path: Path) -> None:
    import migration
    manifest = {"files": [], "roles": [{"role": "r", "mode": 0o700}]}
    (tmp_path / "r").mkdir(mode=0o755)
    (tmp_path / "r").chmod(0o755)
    mode = migration._metadata_fidelity(manifest, tmp_path, False, [])["classes"]["role-root-directory-mode"]
    assert mode["disposition"] == "mismatch" and mode["mismatches"] == 1


# --- interrupted-operation behaviour (Workstream E) ---------------------------------------------

def test_interrupted_backup_leaves_no_archive_like_files(tmp_path: Path, monkeypatch) -> None:
    import migration

    def boom(*_a, **_k):
        raise KeyboardInterrupt

    values = complete_values(tmp_path)
    monkeypatch.setattr(tarfile.TarFile, "add", boom)
    with pytest.raises(KeyboardInterrupt):
        create_backup(values, tmp_path / "backups", mode="full-managed", execute=True,
                      writers_stopped=True)
    assert list((tmp_path / "backups").iterdir()) == []
    monkeypatch.undo()
    assert migration.RESTORE_INCOMPLETE_MARKER  # constant exported for operators and tests
    assert create_backup(values, tmp_path / "backups", mode="full-managed", execute=True,
                         writers_stopped=True) is not None


def test_failed_backup_verification_removes_what_this_run_created(tmp_path: Path, monkeypatch) -> None:
    import migration
    monkeypatch.setattr(migration, "verify_backup",
                        lambda _a: (_ for _ in ()).throw(ConfigError("forced verification failure")))
    with pytest.raises(ConfigError, match="forced"):
        create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True,
                      writers_stopped=True)
    assert list((tmp_path / "backups").iterdir()) == []


def test_backup_never_overwrites_an_existing_archive(tmp_path: Path, monkeypatch) -> None:
    import migration

    class Fixed(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 1, 2, 3, 4, 5, tzinfo=tz)

    monkeypatch.setattr(migration, "datetime", Fixed)
    values = complete_values(tmp_path)
    first = create_backup(values, tmp_path / "backups", mode="full-managed", execute=True,
                          writers_stopped=True)
    before = first.read_bytes()
    with pytest.raises(ConfigError, match="already exists"):
        create_backup(values, tmp_path / "backups", mode="full-managed", execute=True,
                      writers_stopped=True)
    assert first.read_bytes() == before and verify_backup(first)


def test_successful_restore_leaves_no_incomplete_marker(tmp_path: Path) -> None:
    import migration
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True,
                            writers_stopped=True)
    destination = tmp_path / "restore"
    assert restore_rehearsal(archive, destination, execute=True)["result"] == "pass"
    assert not (destination / migration.RESTORE_INCOMPLETE_MARKER).exists()


def test_interrupted_restore_is_marked_and_refused_for_reuse(tmp_path: Path, monkeypatch) -> None:
    import migration
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True,
                            writers_stopped=True)
    destination = tmp_path / "restore"

    def boom(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr(migration.shutil, "copyfileobj", boom)
    with pytest.raises(KeyboardInterrupt):
        restore_rehearsal(archive, destination, execute=True)
    monkeypatch.undo()
    assert (destination / migration.RESTORE_INCOMPLETE_MARKER).is_file()
    with pytest.raises(ConfigError, match="interrupted or unverified restore"):
        restore_rehearsal(archive, destination, execute=True)


def test_restore_with_failed_verification_keeps_the_marker(tmp_path: Path, monkeypatch) -> None:
    import migration
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True,
                            writers_stopped=True)
    destination = tmp_path / "restore"
    monkeypatch.setattr(migration.shutil, "copyfileobj",
                        lambda _src, dst, *_a, **_k: dst.write(b"corrupted-in-flight"))
    with pytest.raises(ConfigError, match="verification failed"):
        restore_rehearsal(archive, destination, execute=True)
    assert (destination / migration.RESTORE_INCOMPLETE_MARKER).is_file()


def test_backup_refuses_and_preserves_preexisting_same_stamp_sidecars(tmp_path: Path, monkeypatch) -> None:
    import migration

    class Fixed(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 1, 2, 3, 4, 5, tzinfo=tz)

    monkeypatch.setattr(migration, "datetime", Fixed)
    values = complete_values(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    stale = {name: backups / name for name in ("foxden-state-20260102T030405Z.tar.gz.sha256",
                                               "foxden-state-20260102T030405Z.tar.gz.manifest.json",
                                               "foxden-state-20260102T030405Z.tar.gz.partial")}
    for name, path in stale.items():
        path.write_text("keep-" + name, encoding="utf-8")
        with pytest.raises(ConfigError, match="already exists"):
            create_backup(values, backups, mode="full-managed", execute=True, writers_stopped=True)
        assert path.read_text(encoding="utf-8") == "keep-" + name
        path.unlink()


# --- rollback validation coverage (Workstream E) -------------------------------------------------

def test_rollback_rehearsal_refuses_tampered_archive_before_writing(tmp_path: Path) -> None:
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True,
                            writers_stopped=True)
    with archive.open("ab") as handle:
        handle.write(b"tamper")
    destination = tmp_path / "rollback"
    with pytest.raises(ConfigError):
        rollback_rehearsal(archive, destination, execute=True)
    assert not destination.exists()


def test_rollback_rehearsal_refuses_missing_sidecars_and_nonempty_destination(tmp_path: Path) -> None:
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True,
                            writers_stopped=True)
    busy = tmp_path / "busy"
    busy.mkdir()
    (busy / "keep.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ConfigError, match="empty"):
        rollback_rehearsal(archive, busy, execute=True)
    assert (busy / "keep.txt").read_text(encoding="utf-8") == "x"
    archive.with_suffix(archive.suffix + ".manifest.json").unlink()
    with pytest.raises(ConfigError, match="missing"):
        rollback_rehearsal(archive, tmp_path / "rollback2", execute=True)
    assert not (tmp_path / "rollback2").exists()


def test_rollback_rehearsal_dry_run_writes_nothing_and_report_records_the_rule(tmp_path: Path) -> None:
    archive = create_backup(complete_values(tmp_path), tmp_path / "backups", mode="full-managed", execute=True,
                            writers_stopped=True)
    destination = tmp_path / "rollback"
    assert rollback_rehearsal(archive, destination, execute=False) is None
    assert not destination.exists()
    report = rollback_rehearsal(archive, destination, execute=True)
    assert report["old_binary_database_rule"] == "never-use-a-database-modified-by-a-newer-incompatible-version"
    assert report["recovery_source"] == "immutable-pre-migration-backup"
    assert report["failures"] == [] and report["files_verified"] > 0
    assert report["isolation"]["operational_acceptance"] == "not-granted"
    assert report["isolation"]["isolation_verified"] is False
