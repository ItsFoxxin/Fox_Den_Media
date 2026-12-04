"""Synthetic fail-closed checks for the Noble CI package installer."""

import hashlib
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = (ROOT / "scripts/ci_install_ffmpeg.sh").read_text()
PIN = "1a23baace5f2688a47e28119aedae6993cd638e6279a7227dfc52d9a337a1c17"


def _run(tmp_path: Path, *, available: bool = True, matching_hash: bool = True,
         version: str = "6.1.1-3ubuntu5", probe_version: str = "6.1.1-3ubuntu5",
         probe: bool = True,
         codecs: bool = True, owned: bool = True) -> subprocess.CompletedProcess[str]:
    runner = tmp_path / "runner"
    runner.mkdir()
    mock = tmp_path / "mock"
    mock.mkdir()
    package = tmp_path / "package.deb"
    package.write_bytes(b"synthetic signed-index package bytes")
    package_hash = hashlib.sha256(package.read_bytes()).hexdigest()

    def executable(name: str, body: str) -> Path:
        path = mock / name
        path.write_text("#!/bin/bash\nset -eu\n" + body)
        path.chmod(0o755)
        return path

    executable("sudo", 'exec "$@"\n')
    executable("apt-get", '''
if [[ "$*" == *download* ]]; then
  [[ "${TEST_AVAILABLE:-0}" == 1 ]] || exit 22
  cp "$TEST_PACKAGE" ffmpeg_7%3a6.1.1-3ubuntu5_amd64.deb
fi
''')
    executable("dpkg-query", '''
if [[ "$1" == -W ]]; then echo '7:6.1.1-3ubuntu5'; exit; fi
[[ "${TEST_OWNED:-0}" == 1 ]] || exit 1
echo "ffmpeg: $2"
''')
    ffmpeg = executable("ffmpeg", '''
if [[ "$*" == *-encoders* ]]; then
  [[ "${TEST_CODECS:-0}" == 1 ]] && printf ' V..... mpeg4 codec\\n A..... aac codec\\n A..... flac codec\\n'
else echo "ffmpeg version ${TEST_VERSION}-static test"; fi
''')
    ffprobe = executable("ffprobe", 'echo "ffprobe version ${TEST_PROBE_VERSION}-static test"\n')
    script = tmp_path / "installer.sh"
    script.write_text(INSTALLER.replace(". /etc/os-release", "ID=ubuntu; VERSION_ID=24.04")
                      .replace(PIN, package_hash if matching_hash else "0" * 64)
                      .replace("/usr/bin/ffmpeg", str(ffmpeg))
                      .replace("/usr/bin/ffprobe", str(ffprobe)))
    if not probe:
        ffprobe.unlink()
    path_file = tmp_path / "github-path"
    path_file.write_text("")
    env = dict(os.environ, RUNNER_TEMP=str(runner), GITHUB_PATH=str(path_file),
               PATH=f"{mock}:{os.environ['PATH']}", TEST_PACKAGE=str(package),
               TEST_AVAILABLE="1" if available else "0", TEST_VERSION=version,
               TEST_PROBE_VERSION=probe_version,
               TEST_CODECS="1" if codecs else "0", TEST_OWNED="1" if owned else "0")
    result = subprocess.run(["bash", str(script)], env=env, text=True,
                            capture_output=True, timeout=10, check=False)
    assert path_file.read_text() == ""
    assert not list(runner.iterdir())
    return result


def test_verified_package_succeeds(tmp_path: Path) -> None:
    assert _run(tmp_path).returncode == 0


def test_unavailable_package_fails(tmp_path: Path) -> None:
    assert _run(tmp_path, available=False).returncode != 0


def test_checksum_mismatch_fails(tmp_path: Path) -> None:
    assert _run(tmp_path, matching_hash=False).returncode != 0


def test_wrong_ffmpeg_version_fails(tmp_path: Path) -> None:
    assert _run(tmp_path, version="6.0").returncode != 0


def test_wrong_ffprobe_version_fails(tmp_path: Path) -> None:
    assert _run(tmp_path, probe_version="6.0").returncode != 0


def test_missing_ffprobe_fails(tmp_path: Path) -> None:
    assert _run(tmp_path, probe=False).returncode != 0


def test_missing_codec_fails(tmp_path: Path) -> None:
    assert _run(tmp_path, codecs=False).returncode != 0


def test_unowned_binaries_fail(tmp_path: Path) -> None:
    assert _run(tmp_path, owned=False).returncode != 0
