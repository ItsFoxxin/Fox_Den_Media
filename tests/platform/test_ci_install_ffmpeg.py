"""Isolated failure cases for the verified CI FFmpeg installer."""

import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = (ROOT / "scripts/ci_install_ffmpeg.sh").read_text()
ARCHIVE_ROOT = "ffmpeg-7.0.2-amd64-static"


def _archive(path: Path, names: tuple[str, ...]) -> None:
    with tarfile.open(path, "w:xz") as tar:
        for name in names:
            data = f"#!/bin/sh\necho '{name} version 7.0.2-static test'\n".encode()
            info = tarfile.TarInfo(f"{ARCHIVE_ROOT}/{name}")
            info.mode = 0o755
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def _run(tmp_path: Path, archive: Path | None, checksum: str) -> subprocess.CompletedProcess[str]:
    runner = tmp_path / "runner"
    runner.mkdir()
    mock_dir = tmp_path / "mock"
    mock_dir.mkdir()
    curl = mock_dir / "curl"
    curl.write_text('#!/bin/bash\nset -eu\nif [[ -z "${FFMPEG_TEST_ARCHIVE:-}" ]]; then exit 22; fi\ncp "$FFMPEG_TEST_ARCHIVE" "${@: -1}"\n')
    curl.chmod(0o755)
    script = tmp_path / "installer.sh"
    script.write_text(INSTALLER.replace(
        "abda8d77ce8309141f83ab8edf0596834087c52467f6badf376a6a2a4c87cf67", checksum))
    path_file = tmp_path / "github-path"
    path_file.write_text("")
    env = dict(os.environ, RUNNER_TEMP=str(runner), GITHUB_PATH=str(path_file),
               PATH=f"{mock_dir}:{os.environ['PATH']}")
    if archive is not None:
        env["FFMPEG_TEST_ARCHIVE"] = str(archive)
    else:
        env.pop("FFMPEG_TEST_ARCHIVE", None)
    result = subprocess.run(["bash", str(script)], env=env, text=True,
                            capture_output=True, timeout=30, check=False)
    if result.returncode:
        assert path_file.read_text() == ""
        assert not list(runner.iterdir())
    else:
        bin_dir = Path(path_file.read_text().strip())
        assert (bin_dir / "ffmpeg").is_file()
        assert (bin_dir / "ffprobe").is_file()
    return result


def test_installs_verified_archive(tmp_path: Path) -> None:
    archive = tmp_path / "valid.tar.xz"
    _archive(archive, ("ffmpeg", "ffprobe"))
    assert _run(tmp_path, archive, hashlib.sha256(archive.read_bytes()).hexdigest()).returncode == 0


def test_rejects_unavailable_archive(tmp_path: Path) -> None:
    assert _run(tmp_path, None, "0" * 64).returncode != 0


def test_rejects_checksum_mismatch(tmp_path: Path) -> None:
    archive = tmp_path / "valid.tar.xz"
    _archive(archive, ("ffmpeg", "ffprobe"))
    assert _run(tmp_path, archive, "0" * 64).returncode != 0


def test_rejects_corrupt_archive(tmp_path: Path) -> None:
    archive = tmp_path / "corrupt.tar.xz"
    archive.write_bytes(b"not an xz archive")
    assert _run(tmp_path, archive, hashlib.sha256(archive.read_bytes()).hexdigest()).returncode != 0


def test_rejects_missing_ffprobe(tmp_path: Path) -> None:
    archive = tmp_path / "missing.tar.xz"
    _archive(archive, ("ffmpeg",))
    assert _run(tmp_path, archive, hashlib.sha256(archive.read_bytes()).hexdigest()).returncode != 0
