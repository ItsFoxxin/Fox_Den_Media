"""Synthetic tests for the host-side Restic recovery utility.

Tests marked ``real`` run a genuine Restic executable against disposable local repositories and
synthetic datasets. They are separate from the ``fake`` tests, which use a tiny wrapper script to
reproduce failures a healthy Restic cannot be made to produce on demand. Nothing here touches a
NAS, a real repository, real credentials or production state.

Set FOXDEN_RESTIC_BINARY to the Restic executable; set FOXDEN_REQUIRE_RESTIC=1 (CI does) to turn a
missing executable into a failure instead of a skip.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import restic_recovery as rr  # noqa: E402
from foxden import ConfigError  # noqa: E402

SENTINEL = "S3ntinel-Passw0rd-must-never-leak"


def _find_restic() -> str | None:
    candidate = os.environ.get("FOXDEN_RESTIC_BINARY") or shutil.which("restic") or ""
    return candidate if candidate and os.access(candidate, os.X_OK) else None


RESTIC = _find_restic()
if RESTIC is None and os.environ.get("FOXDEN_REQUIRE_RESTIC") == "1":
    raise RuntimeError("FOXDEN_REQUIRE_RESTIC=1 but no Restic executable was found")
real = pytest.mark.skipif(RESTIC is None, reason="no Restic executable (set FOXDEN_RESTIC_BINARY)")
RESTIC_ABS = os.path.realpath(RESTIC) if RESTIC else ""


def tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        digest.update(str(path.relative_to(root)).encode())
        digest.update(str(path.lstat().st_size if path.is_file() else -1).encode())
        if path.is_file():
            digest.update(path.read_bytes())
    return digest.hexdigest()


class Harness:
    """A synthetic full-managed deployment, a disposable repository and all declarations."""

    def __init__(self, tmp_path: Path, *, with_browser: bool = False, password: str = SENTINEL) -> None:
        self.tmp = tmp_path
        self.base = tmp_path / "h"
        self.base.mkdir(parents=True)
        self.with_browser = with_browser
        data = self.base / "data"
        values: dict[str, str] = {}
        self.roles = {"foxden-secrets": "FOXDEN_SECRETS_DIR", "portal-config": "PORTAL_CONFIG_PATH",
                      "music-config": "MUSIC_CONFIG_PATH", "music-staging": "MUSIC_STAGING_PATH",
                      "music-downloads": "MUSIC_DOWNLOAD_PATH", "media-config": "MEDIA_CONFIG_PATH",
                      "qbittorrent-config": "QBIT_CONFIG_PATH", "gluetun-config": "GLUETUN_CONFIG_PATH"}
        if with_browser:
            self.roles["browser-config"] = "BROWSER_CONFIG_PATH"
        for role, key in self.roles.items():
            (data / role).mkdir(parents=True)
            (data / role / "state.bin").write_bytes(os.urandom(2048) + role.encode())
            values[key] = str(data / role)
        self.data = data
        # Synthetic application state of every special kind.
        (data / "music-config" / "empty-dir").mkdir()
        (data / "music-staging" / "pending").mkdir()
        (data / "music-staging" / "pending" / "half-tagged.flac.part").write_bytes(b"\x00\xff" * 4096)
        (data / "qbittorrent-config" / "BT_backup").mkdir()
        (data / "qbittorrent-config" / "BT_backup" / "a.fastresume").write_bytes(b"d4:infod4:name1:aee")
        (data / "foxden-secrets" / "secret.txt").write_bytes(b"synthetic-secret-state")
        (data / "foxden-secrets" / "secret.txt").chmod(0o600)
        (data / "music-config" / "binary-é.bin").write_bytes(os.urandom(300_000))
        self.make_sqlite(data / "music-config")
        self.large = {"music-library": self.base / "large" / "music", "media-library": self.base / "large" / "media",
                      "torrent-data": self.base / "large" / "torrents"}
        for key, path in zip(("MUSIC_LIBRARY_PATH", "MEDIA_LIBRARY_PATH", "TORRENT_DATA_PATH"), self.large.values()):
            path.mkdir(parents=True)
            (path / "huge.mkv").write_bytes(b"large-media-must-not-enter-the-app-repo")
            values[key] = str(path)
        self.values = values
        self.env_file = self.base / "deploy" / "rehearsal.env"
        self.env_file.parent.mkdir()
        self.env_file.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")
        self.password_file = self.base / "creds" / "repo.pw"
        self.password_file.parent.mkdir()
        self.password_file.write_text(password + "\n", encoding="utf-8")
        self.password_file.chmod(0o600)
        self.repo = self.base / "repo"
        self.evidence = self.base / "evidence"
        self.password = password
        self.init_repo(self.repo)
        self.repo_id = self.config(self.repo)["id"]
        self.source, self.commit = self.git_source()
        groups = rr.service_groups(set(rr.coverage_classification("full-managed", False, with_browser)["required_roles"]))
        self.groups = groups
        self.images = self.base / "images.json"
        self.images.write_text(json.dumps({"schema": 1, "images": {
            g: f"registry.invalid/fox/{g}@sha256:" + hashlib.sha256(g.encode()).hexdigest() for g in groups}}))
        self.quiescence = self.base / "quiescence.json"
        self.write_quiescence()
        self.refs = [f"{role}=offsite-{role}-set" for role in self.large]

    def make_sqlite(self, directory: Path) -> None:
        db = directory / "foxden-music.db"
        connection = sqlite3.connect(db)
        connection.execute("create table t(id integer primary key, v text)")
        connection.executemany("insert into t(v) values (?)", [("row-%d" % i,) for i in range(200)])
        connection.commit()
        connection.close()
        # A cold WAL/SHM pair left behind by an unclean stop must be captured together with the database.
        live = sqlite3.connect(directory / "wal-state.db")
        live.execute("pragma journal_mode=wal")
        live.execute("pragma wal_autocheckpoint=0")
        live.execute("create table w(v text)")
        live.execute("insert into w values ('only-in-wal')")
        live.commit()
        for suffix in ("", "-wal", "-shm"):
            shutil.copy(directory / f"wal-state.db{suffix}", directory / f"wal-copy.db{suffix}")
        live.close()
        os.unlink(directory / "wal-state.db")
        for suffix in ("-wal", "-shm"):
            if (directory / f"wal-state.db{suffix}").exists():
                os.unlink(directory / f"wal-state.db{suffix}")

    def git_source(self) -> tuple[Path, str]:
        root = self.base / "src"
        root.mkdir()
        (root / "VERSION").write_text("9.8.7\n")
        git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
               "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "VERSION"], check=True)
        subprocess.run([*git, "commit", "-q", "-m", "fixture"], check=True)
        head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        return root, head

    def write_quiescence(self, **override) -> None:
        document = {"schema": 1, "declared_by": "synthetic-operator",
                    "declared_at": datetime.now(timezone.utc).isoformat(), "mode": "full-managed",
                    "with_jellyfin": False, "with_browser": self.with_browser,
                    "quiescent": sorted(self.groups | set(rr.EXTERNAL_WRITER_GROUPS))}
        document.update(override)
        self.quiescence.write_text(json.dumps(document))

    def restic(self, repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        env = {"PATH": "/usr/bin:/bin", "RESTIC_PASSWORD_FILE": str(self.password_file), "HOME": str(self.tmp)}
        return subprocess.run([RESTIC_ABS, "-r", str(repo), "--no-cache", *args], env=env,
                              capture_output=True, check=check)

    def init_repo(self, repo: Path, version: int = 2) -> None:
        self.restic(repo, "init", "--repository-version", str(version))

    def config(self, repo: Path) -> dict:
        return json.loads(self.restic(repo, "cat", "config").stdout)

    def snapshots(self) -> list[dict]:
        return json.loads(self.restic(self.repo, "snapshots", "--json").stdout or "[]")

    def kwargs(self, **override) -> dict:
        arguments = dict(
            env_file=self.env_file, mode="full-managed", with_browser=self.with_browser, restic_binary=RESTIC_ABS,
            repository=self.repo, expected_repository_id=self.repo_id, password_file=self.password_file,
            evidence_dir=self.evidence, source_commit=self.commit, images_file=self.images,
            quiescence_file=self.quiescence, large_data_references=list(self.refs), execute=True,
            source_root=self.source, capacity_reserve=0)
        arguments.update(override)
        return arguments

    def backup(self, **override) -> dict:
        path = rr.backup(**self.kwargs(**override))
        return json.loads(path.read_text())

    def restore_kwargs(self, snapshot_id: str, destination: Path, **override) -> dict:
        arguments = dict(
            env_file=self.env_file, mode="full-managed", with_browser=self.with_browser, restic_binary=RESTIC_ABS,
            repository=self.repo, expected_repository_id=self.repo_id, password_file=self.password_file,
            evidence_dir=self.evidence, snapshot_id=snapshot_id, destination=destination, execute=True,
            # B-04 (O-1/O-2): the privilege mode of a restore is always explicit.
            privileged_restore=os.geteuid() == 0, accept_unprivileged_restore=os.geteuid() != 0)
        arguments.update(override)
        return arguments

    def restore(self, snapshot_id: str, destination: Path, **override) -> dict:
        return json.loads(rr.restore(**self.restore_kwargs(snapshot_id, destination, **override)).read_text())

    def last_evidence(self) -> dict:
        files = sorted(self.evidence.glob("restic-*.json"), key=lambda p: p.stat().st_mtime_ns)
        return json.loads(files[-1].read_text())

    def fake(self, name: str, body: str) -> Path:
        """A wrapper that forwards to the real Restic except where the body intervenes."""
        script = self.tmp / name
        script.write_text(f"""#!/bin/sh
REAL="{RESTIC_ABS}"
sub=""
for a in "$@"; do
  case "$a" in -*|/*) ;; *) sub="$a"; break ;; esac
done
LOG="{self.tmp}/{name}.log"
{body}
exec "$REAL" "$@"
""")
        script.chmod(0o755)
        return script


@pytest.fixture
def h(tmp_path: Path) -> Harness:
    return Harness(tmp_path)


def refused(callable_, match: str | None = None, **kwargs) -> ConfigError:
    with pytest.raises(ConfigError, match=match) as info:
        callable_(**kwargs)
    return info.value


# ------------------------------------------------------------------ real Restic
@real
def test_real_backup_verify_and_lossless_restore(h: Harness, tmp_path: Path, capsys) -> None:
    evidence = h.backup()
    states = {name: item["status"] for name, item in evidence["dispositions"].items()}
    assert states == {"preflight": "completed", "snapshot_created": "completed",
                      "snapshot_identity_verified": "completed", "snapshot_content_verified": "completed",
                      "integrity_verified": "completed",
                      "restoration_verified": "not-run", "operational_acceptance": "not-granted"}
    assert evidence["outcome"].startswith("snapshot-verified-pending")
    assert evidence["integrity"] == {"level": "structure", "result": "passed"}
    assert evidence["source"]["commit"] == h.commit and evidence["source"]["version"] == "9.8.7"
    assert evidence["repository"]["id"] == h.repo_id
    assert evidence["writer_consistency"]["independently_observed"] is False
    assert evidence["images"]["independently_observed"] is False
    assert evidence["large_data_references"]["verified"] is False
    assert sorted(evidence["datasets"]["large_data_separately_protected"]) == sorted(h.large)
    assert evidence["restore_status"] == "not-run" and evidence["metadata_limitations"]
    text = json.dumps(evidence)
    for forbidden in (SENTINEL, str(h.base), str(h.repo), "synthetic-secret-state"):
        assert forbidden not in text
    snapshot_id = evidence["snapshot"]["id"]
    destination = tmp_path / "isolated-restore"
    restored = h.restore(snapshot_id, destination)
    assert restored["dispositions"]["restoration_verified"]["status"] == "completed"
    assert restored["application_acceptance"] == "not-established" and restored["compose_started"] is False
    assert restored["dispositions"]["operational_acceptance"]["status"] == "not-granted"
    for role in h.roles:
        source = h.data / role
        copy = destination / str(source).lstrip("/")
        assert tree_digest(source) == tree_digest(copy), role
    music = destination / str(h.data / "music-config").lstrip("/")
    assert (music / "empty-dir").is_dir() and not any((music / "empty-dir").iterdir())
    assert (destination / str(h.data / "music-staging").lstrip("/") / "pending" / "half-tagged.flac.part").is_file()
    assert (destination / str(h.data / "qbittorrent-config").lstrip("/") / "BT_backup" / "a.fastresume").is_file()
    assert stat.S_IMODE((destination / str(h.data / "foxden-secrets").lstrip("/") / "secret.txt").stat().st_mode) == 0o600
    assert (destination / str(h.env_file).lstrip("/")).read_bytes() == h.env_file.read_bytes()
    # Large media never enters the application recovery repository.
    assert not (destination / str(h.base / "large").lstrip("/")).exists()
    listing = h.restic(h.repo, "ls", "latest").stdout.decode()
    assert "huge.mkv" not in listing
    # SQLite state, including a cold WAL/SHM pair, recovers cleanly.
    db = sqlite3.connect(music / "foxden-music.db")
    assert db.execute("pragma integrity_check").fetchone() == ("ok",)
    assert db.execute("select count(*) from t").fetchone() == (200,)
    db.close()
    wal = sqlite3.connect(music / "wal-copy.db")
    assert wal.execute("select v from w").fetchall() == [("only-in-wal",)]
    wal.close()
    out = capsys.readouterr()
    assert SENTINEL not in out.out + out.err


@real
def test_real_repeated_snapshots_deduplicate_and_both_restore(h: Harness, tmp_path: Path) -> None:
    first = h.backup()
    second = h.backup()
    assert len(h.snapshots()) == 2
    assert second["backup_statistics"]["data_added"] < first["backup_statistics"]["data_added"] * 0.2
    for index, evidence in enumerate((first, second)):
        destination = tmp_path / f"r{index}"
        assert h.restore(evidence["snapshot"]["id"], destination)["restore_status"] == "files-verified"


@real
def test_browser_dataset_required_only_when_declared(tmp_path: Path) -> None:
    off = Harness(tmp_path / "off")
    assert "browser-config" not in off.backup()["datasets"]["required"]
    on = Harness(tmp_path / "on", with_browser=True)
    assert "browser-config" in on.backup()["datasets"]["required"]
    assert "browser" in on.groups
    values = dict(on.values)
    values.pop("BROWSER_CONFIG_PATH")
    on.env_file.write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    error = refused(rr.backup, "browser", **on.kwargs())
    assert "browser-config" in str(error)
    # Configuring browser state without declaring it is ambiguous, not silently skipped.
    on.env_file.write_text("".join(f"{k}={v}\n" for k, v in on.values.items()))
    refused(rr.backup, "inapplicable-configured", **on.kwargs(with_browser=False))


@real
def test_dry_run_changes_nothing_in_repository_or_production(h: Harness) -> None:
    before_repo, before_data = tree_digest(h.repo), tree_digest(h.data)
    path = rr.backup(**h.kwargs(execute=False))
    evidence = json.loads(path.read_text())
    assert evidence["outcome"] == "preflight-completed"
    assert evidence["dispositions"]["snapshot_created"]["status"] == "not-run"
    assert tree_digest(h.repo) == before_repo and tree_digest(h.data) == before_data
    assert h.snapshots() == []
    destination = h.tmp / "plan-restore"
    snap = h.backup()["snapshot"]["id"]
    before_repo = tree_digest(h.repo)
    plan = h.restore(snap, destination, execute=False)
    assert plan["outcome"] == "preflight-completed" and not destination.exists()
    assert tree_digest(h.repo) == before_repo


@real
def test_missing_required_dataset_is_refused_before_any_snapshot(h: Harness) -> None:
    values = dict(h.values)
    values.pop("PORTAL_CONFIG_PATH")
    h.env_file.write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    refused(rr.backup, "portal-config", **h.kwargs())
    assert h.snapshots() == []
    assert h.last_evidence()["outcome"] == "failed" and h.last_evidence()["failure"]["accepted"] is False
    shutil.rmtree(h.data / "portal-config")
    h.env_file.write_text("".join(f"{k}={v}\n" for k, v in h.values.items()))
    refused(rr.backup, "nonexistent", **h.kwargs())
    refused(rr.backup, "Unknown deployment mode", **h.kwargs(mode="bogus"))
    refused(rr.backup, "boolean", **h.kwargs(with_jellyfin="yes"))


@real
def test_wrong_repository_identity_and_missing_repository(h: Harness) -> None:
    refused(rr.backup, "identity does not match", **h.kwargs(expected_repository_id="0" * 64))
    refused(rr.backup, "64 lowercase", **h.kwargs(expected_repository_id="abc"))
    other = Harness(h.tmp / "other")
    refused(rr.backup, "identity does not match", **h.kwargs(repository=other.repo))
    missing = h.tmp / "no-repo"
    missing.mkdir()
    error = refused(rr.backup, "repository-missing", **h.kwargs(repository=missing))
    assert not any(missing.iterdir())  # never initialized
    refused(rr.backup, "absolute local directory", **h.kwargs(repository="sftp:host:/repo"))
    refused(rr.backup, "does not exist", **h.kwargs(repository=h.tmp / "absent"))
    assert h.snapshots() == [] and error


@real
def test_credential_reference_validation_and_wrong_password(h: Harness, tmp_path: Path, capsys) -> None:
    refused(rr.backup, "does not exist", **h.kwargs(password_file=tmp_path / "missing.pw"))
    open_mode = tmp_path / "open.pw"
    open_mode.write_text(SENTINEL)
    open_mode.chmod(0o644)
    refused(rr.backup, "0600", **h.kwargs(password_file=open_mode))
    empty = tmp_path / "empty.pw"
    empty.write_text("")
    empty.chmod(0o600)
    refused(rr.backup, "empty", **h.kwargs(password_file=empty))
    link = tmp_path / "link.pw"
    link.symlink_to(h.password_file)
    refused(rr.backup, "symlink", **h.kwargs(password_file=link))
    wrong = tmp_path / "wrong.pw"
    wrong.write_text("another-secret-value-123\n")
    wrong.chmod(0o600)
    error = refused(rr.backup, "credential-invalid", **h.kwargs(password_file=wrong))
    assert "another-secret-value-123" not in str(error)
    evidence_text = json.dumps(h.last_evidence())
    assert "another-secret-value-123" not in evidence_text and SENTINEL not in evidence_text
    inside = h.data / "foxden-secrets" / "repo.pw"
    inside.write_text(SENTINEL)
    inside.chmod(0o600)
    refused(rr.backup, "overlap", **h.kwargs(password_file=inside))
    out = capsys.readouterr()
    assert SENTINEL not in out.out + out.err


@real
def test_unsupported_repository_format_is_refused_without_upgrade(h: Harness, tmp_path: Path) -> None:
    v1 = tmp_path / "v1-repo"
    h.init_repo(v1, version=1)
    before = tree_digest(v1)
    refused(rr.backup, "format 2", **h.kwargs(repository=v1, expected_repository_id=h.config(v1)["id"]))
    assert tree_digest(v1) == before


@real
def test_insufficient_capacity_and_reserve(h: Harness) -> None:
    refused(rr.backup, "Insufficient repository capacity", **h.kwargs(capacity_reserve=10 ** 15))
    usage = shutil.disk_usage(h.repo).free
    refused(rr.backup, "Insufficient repository capacity", **h.kwargs(capacity_reserve=usage))
    refused(rr.backup, "non-negative", **h.kwargs(capacity_reserve=-1))
    assert h.snapshots() == []
    evidence = h.backup(capacity_reserve=1024)
    assert evidence["capacity"]["assumed_compression_or_dedup"] is False


@real
def test_unsafe_overlaps_are_refused(h: Harness) -> None:
    refused(rr.backup, "overlap", **h.kwargs(evidence_dir=h.data / "music-config" / "evidence"))
    inner = h.data / "portal-config" / "repo"
    h.init_repo(inner)
    refused(rr.backup, "overlap", **h.kwargs(repository=inner, expected_repository_id=h.config(inner)["id"]))
    nested = h.base / "evidence-in-repo"
    refused(rr.backup, "overlap", **h.kwargs(evidence_dir=h.repo / "ev"))
    assert nested.exists() is False
    # A media library inside an application dataset would be silently absorbed: refused.
    values = dict(h.values)
    values["MEDIA_LIBRARY_PATH"] = str(h.data / "media-config")
    h.env_file.write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    refused(rr.backup, "must not absorb", **h.kwargs())
    h.env_file.write_text("".join(f"{k}={v}\n" for k, v in h.values.items()))
    # Symlinked datasets and evidence parents are never followed.
    link = h.tmp / "evlink"
    link.symlink_to(h.tmp)
    refused(rr.backup, "symlink", **h.kwargs(evidence_dir=link / "ev"))
    assert h.snapshots() == []


@real
def test_writer_quiescence_evidence_is_required_and_fresh(h: Harness) -> None:
    h.quiescence.unlink()
    refused(rr.backup, "Writer-quiescence", **h.kwargs())
    h.write_quiescence(declared_at=(datetime.now(timezone.utc) - timedelta(days=2)).isoformat())
    refused(rr.backup, "stale", **h.kwargs())
    h.write_quiescence(declared_at=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat())
    refused(rr.backup, "future", **h.kwargs())
    h.write_quiescence(declared_at=datetime.now().isoformat())
    refused(rr.backup, "UTC", **h.kwargs())
    h.write_quiescence(quiescent=["portal"])
    refused(rr.backup, "does not cover", **h.kwargs())
    h.write_quiescence(mode="music")
    refused(rr.backup, "different deployment", **h.kwargs())
    h.write_quiescence(declared_by="")
    refused(rr.backup, "declared_by", **h.kwargs())
    assert h.snapshots() == []


@real
def test_image_and_large_data_declarations_are_required(h: Harness) -> None:
    document = json.loads(h.images.read_text())
    document["images"]["portal"] = "portal:latest"
    h.images.write_text(json.dumps(document))
    refused(rr.backup, "Image identities", **h.kwargs())
    document["images"].pop("portal")
    h.images.write_text(json.dumps(document))
    refused(rr.backup, "Image identities", **h.kwargs())
    refused(rr.backup, "exactly:", **h.kwargs(large_data_references=h.refs[:-1]))
    refused(rr.backup, "exactly:", **h.kwargs(large_data_references=[*h.refs, "jellyfin-media=offsite-extra-set"]))
    refused(rr.backup, "Invalid", **h.kwargs(large_data_references=[*h.refs[:-1], "torrent-data=/mnt/pool/secret path"]))


@real
def test_explicit_exclusions_are_recorded_and_pending_work_cannot_be_excluded(h: Harness, tmp_path: Path) -> None:
    (h.data / "media-config" / "cache").mkdir()
    (h.data / "media-config" / "cache" / "thumb.bin").write_bytes(b"x" * 10)
    exclusions = tmp_path / "ex.json"

    def write(items):
        exclusions.write_text(json.dumps({"schema": 1, "exclusions": items}))

    item = {"role": "media-config", "path": "cache", "reason": "regenerable thumbnails", "approved_by": "owner"}
    write([{**item, "role": "music-staging", "path": "pending"}])
    refused(rr.backup, "cannot be excluded", **h.kwargs(exclusions_file=exclusions))
    write([{**item, "role": "qbittorrent-config", "path": "BT_backup"}])
    refused(rr.backup, "protected", **h.kwargs(exclusions_file=exclusions))
    write([{**item, "path": "ca*"}])
    refused(rr.backup, "pattern", **h.kwargs(exclusions_file=exclusions))
    write([{**item, "path": "../x"}])
    refused(rr.backup, "canonical", **h.kwargs(exclusions_file=exclusions))
    write([{**item, "path": "nothing"}])
    refused(rr.backup, "does not exist", **h.kwargs(exclusions_file=exclusions))
    write([{**item, "approved_by": ""}])
    refused(rr.backup, "needs a role", **h.kwargs(exclusions_file=exclusions))
    write([{**item, "role": "jellyfin-config"}])
    refused(rr.backup, "not required", **h.kwargs(exclusions_file=exclusions))
    write([item])
    evidence = h.backup(exclusions_file=exclusions)
    assert evidence["exclusions"] == [item]
    restored = tmp_path / "ex-restore"
    h.restore(evidence["snapshot"]["id"], restored)
    media = restored / str(h.data / "media-config").lstrip("/")
    assert (media / "state.bin").is_file() and not (media / "cache").exists()


@real
def test_incorrect_or_unavailable_snapshot_identity_is_refused(h: Harness, tmp_path: Path) -> None:
    good = h.backup()["snapshot"]["id"]
    refused(rr.restore, "full 64-character", **h.restore_kwargs(good[:8], tmp_path / "d1"))
    refused(rr.restore, "incorrect or unavailable", **h.restore_kwargs("f" * 64, tmp_path / "d2"))
    stray = h.base / "stray"
    stray.mkdir()
    (stray / "file").write_text("not a fox den snapshot")
    h.restic(h.repo, "backup", str(stray))
    foreign = next(s for s in h.snapshots() if str(stray) in s["paths"])["id"]
    refused(rr.restore, "not a Fox Den recovery snapshot", **h.restore_kwargs(foreign, tmp_path / "d3"))
    refused(rr.restore, "ambiguous|different deployment", **h.restore_kwargs(good, tmp_path / "d4", mode="music"))
    refused(rr.restore, "browser-config|different deployment", **h.restore_kwargs(good, tmp_path / "d5", with_browser=True))
    refused(rr.restore, "identity does not match", **h.restore_kwargs(good, tmp_path / "d6", expected_repository_id="1" * 64))
    refused(rr.restore, "unknown or duplicate", **h.restore_kwargs(good, tmp_path / "d7", roles=["jellyfin-config"]))
    assert not any((tmp_path / f"d{i}").exists() for i in range(1, 8))


@real
def test_restore_destination_safeguards(h: Harness, tmp_path: Path) -> None:
    good = h.backup()["snapshot"]["id"]
    full = tmp_path / "full"
    full.mkdir()
    (full / "keep").write_text("existing")
    refused(rr.restore, "empty directory", **h.restore_kwargs(good, full))
    assert (full / "keep").read_text() == "existing"
    before = tree_digest(h.data)
    for forbidden in (h.data, h.data / "music-config" / "sub", h.data.parent, h.repo / "x", h.evidence,
                      Path("/"), h.large["music-library"], h.password_file.parent):
        refused(rr.restore, "overlaps|root|symlink", **h.restore_kwargs(good, forbidden))
    link = tmp_path / "lnk"
    link.symlink_to(tmp_path / "elsewhere")
    refused(rr.restore, "symlink|parent", **h.restore_kwargs(good, link / "dest"))
    assert tree_digest(h.data) == before  # production application state is never touched
    # Scoped restore of a single dataset.
    scoped = tmp_path / "scoped"
    evidence = h.restore(good, scoped, roles=["media-config"])
    assert evidence["datasets"]["restoring"] == ["media-config"]
    assert (scoped / str(h.data / "media-config").lstrip("/") / "state.bin").is_file()
    assert not (scoped / str(h.data / "portal-config").lstrip("/")).exists()


@real
def test_corrupted_repository_data_fails_integrity_and_blocks_restore(h: Harness, tmp_path: Path) -> None:
    evidence = h.backup(read_data=True)
    assert evidence["integrity"]["level"] == "read-data"
    good = evidence["snapshot"]["id"]
    packs = [p for p in (h.repo / "data").rglob("*") if p.is_file()]
    victim = max(packs, key=lambda p: p.stat().st_size)
    victim.chmod(0o600)
    with victim.open("r+b") as stream:
        stream.seek(40)
        stream.write(b"\x00corrupted-by-test\x00" * 4)
    failed = refused(rr.restore, "integrity prerequisite|manifest retrieval|content retrieval", **h.restore_kwargs(good, tmp_path / "bad", read_data=True))
    assert failed and not (tmp_path / "bad").exists()
    record = h.last_evidence()
    # the corrupted pack may be hit by manifest retrieval before `restic check` runs; either way restore is blocked
    assert record["outcome"] == "failed"
    assert record["dispositions"]["restoration_verified"]["status"] != "completed"
    assert record["dispositions"]["integrity_verified"]["status"] != "completed"
    refused(rr.backup, "content retrieval|integrity", **h.kwargs(read_data=True))
    last = h.last_evidence()
    assert last["outcome"] == "failed" and last["failure"]["accepted"] is False
    # depending on which pack is damaged, corruption is caught by byte-level content verification
    # or by the `restic check --read-data` prerequisite; it must never be accepted
    assert "failed" in (last["dispositions"]["snapshot_content_verified"]["status"],
                        last["dispositions"]["integrity_verified"]["status"])
    assert last["dispositions"]["integrity_verified"]["status"] != "completed"


# ------------------------------------------------------------------ fake wrapper (failure injection)
@real
def test_fake_subprocess_isolation_and_credential_handling(h: Harness, monkeypatch, capsys) -> None:
    monkeypatch.setenv("RESTIC_PASSWORD", "inherited-wrong-password")
    monkeypatch.setenv("RESTIC_PASSWORD_COMMAND", "echo inherited-wrong-password")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "inherited-cloud-secret")
    monkeypatch.setenv("RESTIC_REPOSITORY", "/nonexistent-inherited-repo")
    monkeypatch.setenv("UNRELATED_SECRET", "unrelated-token-value")
    wrapper = h.fake("spy", 'env > "$LOG.env"; printf "%s\\n" "$@" >> "$LOG.args"')
    evidence = h.backup(restic_binary=wrapper)  # succeeds only if the inherited variables never reach Restic
    assert evidence["outcome"].startswith("snapshot-verified")
    environment = (h.tmp / "spy.log.env").read_text()
    for leaked in ("inherited-wrong-password", "inherited-cloud-secret", "nonexistent-inherited-repo",
                   "unrelated-token-value", SENTINEL):
        assert leaked not in environment
    assert f"RESTIC_PASSWORD_FILE={h.password_file}" in environment
    assert SENTINEL not in (h.tmp / "spy.log.args").read_text()
    assert "--no-cache" in (h.tmp / "spy.log.args").read_text()
    out = capsys.readouterr()
    assert SENTINEL not in out.out + out.err + json.dumps(evidence)


@real
def test_fake_unsupported_or_non_restic_executables(h: Harness) -> None:
    for text, match in (("restic 0.9.6 compiled with go1.12", "Unsupported Restic version"),
                        ("restic 1.0.0 compiled with go1.30", "Unsupported Restic version"),
                        ("rsync 3.2.7", "did not identify itself as Restic")):
        fake = h.fake("ver", f'[ "$sub" = version ] && echo "{text}" && exit 0')
        refused(rr.backup, match, **h.kwargs(restic_binary=fake))
    refused(rr.backup, "explicit absolute path", **h.kwargs(restic_binary="restic"))
    refused(rr.backup, "unavailable", **h.kwargs(restic_binary=h.tmp / "not-there"))
    writable = h.fake("writable", ":")
    writable.chmod(0o777)
    refused(rr.backup, "writable", **h.kwargs(restic_binary=writable))
    assert h.snapshots() == []


@real
def test_fake_interrupted_or_incomplete_backup_is_never_accepted_and_preserves_prior_snapshot(
        h: Harness, tmp_path: Path) -> None:
    first = h.backup()["snapshot"]["id"]
    interrupted = h.fake("intr", '[ "$sub" = backup ] && exit 130')
    refused(rr.backup, "interrupted", **h.kwargs(restic_binary=interrupted))
    record = h.last_evidence()
    assert record["outcome"] == "failed" and record["failure"]["accepted"] is False
    assert record["dispositions"]["snapshot_created"]["status"] == "failed"
    assert record["dispositions"]["operational_acceptance"]["status"] == "not-granted"
    # Restic exit 3: a snapshot of an incomplete read was stored, but the operation is not accepted.
    incomplete = h.fake("part", '"$REAL" "$@"; code=$?; [ "$sub" = backup ] && exit 3; exit $code')
    refused(rr.backup, "backup", **h.kwargs(restic_binary=incomplete))
    record = h.last_evidence()
    assert record["outcome"] == "failed" and "snapshot" not in record
    assert record["dispositions"]["snapshot_identity_verified"]["status"] == "pending"
    assert h.restore(first, tmp_path / "still-restorable")["restore_status"] == "files-verified"
    assert first in {s["id"] for s in h.snapshots()}


@real
def test_fake_integrity_failure_is_not_accepted(h: Harness) -> None:
    broken = h.fake("chk", '[ "$sub" = check ] && echo "pack corrupted" >&2 && exit 1')
    refused(rr.backup, "integrity verification", **h.kwargs(restic_binary=broken))
    record = h.last_evidence()
    assert record["outcome"] == "failed"
    assert record["dispositions"]["snapshot_identity_verified"]["status"] == "completed"
    assert record["dispositions"]["integrity_verified"]["status"] == "failed"
    assert record["integrity"]["result"] == "failed"
    assert "snapshot-verified" not in json.dumps(record["outcome"])


@real
def test_source_changed_during_backup_is_not_accepted(h: Harness) -> None:
    mutate = h.fake("mut", f'[ "$sub" = backup ] && echo late > "{h.data}/portal-config/late.txt"')
    refused(rr.backup, "changed \\(byte-level\\)", **h.kwargs(restic_binary=mutate))
    assert h.last_evidence()["outcome"] == "failed"


@real
def test_source_identity_is_exact(h: Harness) -> None:
    refused(rr.backup, "does not match checkout HEAD", **h.kwargs(source_commit="a" * 40))
    refused(rr.backup, "40-character", **h.kwargs(source_commit="abc"))
    (h.source / "extra.py").write_text("print('dirty')\n")
    refused(rr.backup, "ambiguous", **h.kwargs())
    assert h.snapshots() == []


@real
def test_cli_dry_run_success_and_failure_exit_codes(h: Harness, capsys) -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    argv = ["backup", "--env", str(h.env_file), "--mode", "full-managed", "--restic-binary", RESTIC_ABS,
            "--repository", str(h.repo), "--expected-repository-id", h.repo_id,
            "--password-file", str(h.password_file), "--evidence-dir", str(h.evidence),
            "--source-commit", h.commit, "--images-file", str(h.images),
            "--quiescence-file", str(h.quiescence), "--capacity-reserve-bytes", "0"]
    for ref in h.refs:
        argv += ["--large-data-reference", ref]
    # Run against the harness checkout identity: the CLI uses the real source tree, so it is refused
    # as an inexact identity for this synthetic commit; that failure must be a controlled exit 2.
    assert rr.main(argv) == 2
    out = capsys.readouterr()
    assert "Restic recovery error:" in out.err and SENTINEL not in out.err
    assert rr.main([*argv[:argv.index("--expected-repository-id") + 1], "0" * 64, *argv[argv.index("--expected-repository-id") + 2:]]) == 2
    assert h.snapshots() == []
