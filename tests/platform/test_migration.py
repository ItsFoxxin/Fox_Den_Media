from __future__ import annotations

import hashlib
import io
import json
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
from migration import (EVIDENCE_GATES, REPO_ROOT, MODE_INVENTORY_ROLES, create_backup,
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
    assert identity == {"version": "9.8.7", "commit": head, "commit_verified": True, "origin": "git"}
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
        create_backup(fixture_values(tmp_path), tmp_path / "b", execute=True, writers_stopped=True,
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
                                                 "commit_verified": False, "origin": "packaged"}


def test_mismatched_version_and_dirty_checkout_rejected(tmp_path: Path) -> None:
    source, _ = git_source(tmp_path)
    with pytest.raises(ConfigError, match="does not match the source tree VERSION"):
        resolve_source_identity(source, supplied_version="9.8.6", require_exact=True)
    (source / "VERSION").write_text("9.8.8\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="uncommitted"):
        resolve_source_identity(source, require_exact=True)
    assert resolve_source_identity(source)["commit"] == "unknown"
    (source / "VERSION").write_text("not-a-version\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="not a valid"):
        resolve_source_identity(source)


def test_exported_source_records_version_and_unverified_commit(tmp_path: Path) -> None:
    export = exported_source(tmp_path)
    values = fixture_values(tmp_path)
    archive = create_backup(values, tmp_path / "backups", execute=True,
                            writers_stopped=True, source_root=export)
    manifest = json.loads(archive.with_suffix(archive.suffix + ".manifest.json").read_text(encoding="utf-8"))
    assert manifest["platform_version"] == "9.8.7" and manifest["source_commit"] == "unknown"
    assert manifest["source_identity"] == {"origin": "export", "commit_verified": False}
    with pytest.raises(ConfigError, match="cannot be verified"):
        create_backup(values, tmp_path / "b2", execute=False, writers_stopped=False,
                      require_exact_source=True, source_root=export)


def test_exact_dry_run_validates_identity_but_writes_nothing(tmp_path: Path, capsys) -> None:
    source, head = git_source(tmp_path)
    values = fixture_values(tmp_path)
    assert create_backup(values, tmp_path / "b", execute=False, writers_stopped=False,
                         require_exact_source=True, source_root=source) is None
    assert f"commit={head}" in capsys.readouterr().out
    assert not (tmp_path / "b").exists()
    assert create_backup(values, tmp_path / "b", execute=False, writers_stopped=False) is None
    assert not (tmp_path / "b").exists()


def test_historical_archive_stays_readable_and_unchanged(tmp_path: Path) -> None:
    values = fixture_values(tmp_path)
    archive = create_backup(values, tmp_path / "backups", execute=True, writers_stopped=True,
                            source_root=exported_source(tmp_path))
    external = archive.with_suffix(archive.suffix + ".manifest.json")
    # Rebuild the archive as a legacy one: stale platform version, unknown commit, no source_identity.
    manifest = json.loads(external.read_text(encoding="utf-8"))
    manifest.update(platform_version="0.9.1", source_commit="unknown")
    manifest.pop("source_identity")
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
        create_backup(fixture_values(tmp_path), tmp_path / "backups", execute=True, writers_stopped=False)


def test_backup_verify_and_isolated_restore_round_trip(tmp_path: Path) -> None:
    source, head = git_source(tmp_path)
    archive = create_backup(fixture_values(tmp_path), tmp_path / "backups", execute=True,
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
    archive = create_backup(fixture_values(tmp_path), tmp_path / "backups", execute=True, writers_stopped=True)
    destination = tmp_path / "restore"
    destination.mkdir()
    (destination / "keep.txt").write_text("do not overwrite", encoding="utf-8")
    with pytest.raises(ConfigError, match="empty"):
        restore_rehearsal(archive, destination, execute=True)


def test_backup_verification_rejects_manifest_tampering(tmp_path: Path) -> None:
    archive = create_backup(fixture_values(tmp_path), tmp_path / "backups", execute=True, writers_stopped=True)
    manifest_path = archive.with_suffix(archive.suffix + ".manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"][0]["sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ConfigError, match="manifests do not match"):
        verify_backup(archive)


def test_rollback_rehearsal_restores_only_to_empty_isolated_target(tmp_path: Path) -> None:
    archive = create_backup(fixture_values(tmp_path), tmp_path / "backups", execute=True, writers_stopped=True)
    report = rollback_rehearsal(archive, tmp_path / "rollback", execute=True)
    assert report and report["kind"] == "rollback-rehearsal"
    assert report["result"] == "pass"


def test_prepare_rehearsal_uses_copied_state_and_synthetic_payload_roots(tmp_path: Path) -> None:
    values = fixture_values(tmp_path)
    archive = create_backup(values, tmp_path / "backups", execute=True, writers_stopped=True)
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
    values = fixture_values(tmp_path)
    library = tmp_path / "media-library"
    library.mkdir()
    (library / "large-placeholder.mkv").write_bytes(b"fixture")
    values["MEDIA_LIBRARY_PATH"] = str(library)

    report = inventory(values)
    media = next(entry for entry in report["entries"] if entry["role"] == "media-library")
    assert media["content_scan"] == "skipped-large-data-root"
    archive = create_backup(values, tmp_path / "backups", execute=True, writers_stopped=True)
    assert archive is not None
    restore = tmp_path / "restore-large"
    restore_rehearsal(archive, restore, execute=True)
    assert not (restore / "media-library").exists()


def test_jellyfin_state_is_backed_up_but_media_is_inventory_only(tmp_path: Path) -> None:
    values = fixture_values(tmp_path)
    config = tmp_path / "jellyfin" / "config"
    cache = tmp_path / "jellyfin" / "cache"
    media = tmp_path / "jellyfin" / "media"
    for path in (config, cache, media):
        path.mkdir(parents=True)
    (config / "jellyfin.db").write_bytes(b"synthetic-jellyfin-database")
    (cache / "image.cache").write_bytes(b"synthetic-cache")
    (media / "movie.mkv").write_bytes(b"synthetic-media")
    values.update(JELLYFIN_CONFIG_PATH=str(config), JELLYFIN_CACHE_PATH=str(cache), JELLYFIN_MEDIA_PATH=str(media))
    report = inventory(values)
    assert next(item for item in report["entries"] if item["role"] == "jellyfin-media")["content_scan"] == "skipped-large-data-root"
    archive = create_backup(values, tmp_path / "backups", execute=True, writers_stopped=True)
    restore = tmp_path / "restore-jellyfin"
    restore_rehearsal(archive, restore, execute=True)
    assert (restore / "jellyfin-config" / "jellyfin.db").exists()
    assert (restore / "jellyfin-cache" / "image.cache").exists()
    assert not (restore / "jellyfin-media").exists()


def test_readiness_stays_closed_until_every_evidence_gate_passes(tmp_path: Path) -> None:
    from test_deployment import configured
    values = configured(tmp_path, "music")
    pending = readiness(values, "music")
    assert pending["ready_for_cutover"] is False
    assert pending["decision"] == "BLOCKED"
    assert any(item["status"] == "missing" for item in pending["checks"])

    commit = "b" * 40
    nas = {"inventory_reviewed", "writers_stopped", "final_backup_verified",
           "client_validation_passed", "cutover_approved"}
    evidence = [{
        "test_name": key,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": "ci" if key == "hosted_ci_passed" else ("nas" if key in nas else "isolated-staging"),
        "source_version": "9.8.7", "source_commit": commit, "artifact_id": f"artifact-{key}",
        "result": "pass", "checksums": {"report": "c" * 64},
        "operator_approval_required": key == "cutover_approved",
        "operator_approved": key == "cutover_approved", "failure_details": None, "critical": True,
    } for key in EVIDENCE_GATES]
    export = exported_source(tmp_path)
    passed = readiness(values, "music", evidence, source_commit=commit, source_root=export)
    assert passed["source_version"] == "9.8.7"
    with pytest.raises(ConfigError, match="cannot be verified"):
        readiness(values, "music", evidence, source_commit=commit, source_root=export, require_exact_source=True)
    assert passed["ready_for_cutover"] is True
    assert passed["decision"] == "CUTOVER_READY"
    assert all(item["status"] == "pass" for item in passed["checks"])

    next(item for item in evidence if item["test_name"] == "rollback_confirmed")["result"] = "fail"
    assert readiness(values, "music", evidence, source_commit=commit,
                     source_root=export)["ready_for_cutover"] is False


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
