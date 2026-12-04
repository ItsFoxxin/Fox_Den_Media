"""Synthetic fail-closed checks for the Noble CI package installer."""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = (ROOT / "scripts/ci_install_ffmpeg.sh").read_text()
PATH_ASSERTION = (ROOT / "scripts/ci_assert_ffmpeg_path.sh").read_text()
PIN = "1a23baace5f2688a47e28119aedae6993cd638e6279a7227dfc52d9a337a1c17"


@dataclass
class Run:
    result: subprocess.CompletedProcess[str]
    runner: Path
    path_file: Path
    env_file: Path
    apt_log: Path
    env: dict[str, str]
    assertion: Path
    verified: Path


def _run(tmp_path: Path, *, kernel: str = "Linux", arch: str = "x86_64",
         distro: str = "ubuntu", distro_version: str = "24.04",
         package_state: str = "regular", matching_hash: bool = True,
         apt_failure: str = "", installed_version: str = "7:6.1.1-3ubuntu5",
         version: str = "6.1.1-3ubuntu5", probe_version: str = "6.1.1-3ubuntu5",
         missing_binary: str = "", codecs: bool = True,
         owned: bool = True) -> Run:
    runner = tmp_path / "runner"
    runner.mkdir()
    mock = tmp_path / "mock"
    mock.mkdir()
    verified = tmp_path / "verified"
    verified.mkdir()
    package = tmp_path / "package.deb"
    package.write_bytes(b"synthetic signed-index package bytes")
    package_hash = hashlib.sha256(package.read_bytes()).hexdigest()
    apt_log = tmp_path / "apt.log"

    def executable(directory: Path, name: str, body: str) -> Path:
        path = directory / name
        path.write_text("#!/bin/bash\nset -eu\n" + body)
        path.chmod(0o755)
        return path

    executable(mock, "uname", '''
case "$1" in -s) echo "$TEST_KERNEL";; -m) echo "$TEST_ARCH";; esac
''')
    executable(mock, "sudo", 'exec "$@"\n')
    executable(mock, "apt-get", '''
case "$*" in
  *update*) echo update >> "$TEST_APT_LOG"; [[ "$TEST_APT_FAILURE" != update ]];;
  *download*)
    echo download >> "$TEST_APT_LOG"
    [[ "$TEST_APT_FAILURE" != download ]] || exit 22
    case "$TEST_PACKAGE_STATE" in
      regular) cp "$TEST_PACKAGE" ffmpeg_7%3a6.1.1-3ubuntu5_amd64.deb;;
      symlink) ln -s "$TEST_PACKAGE" ffmpeg_7%3a6.1.1-3ubuntu5_amd64.deb;;
      directory) mkdir ffmpeg_7%3a6.1.1-3ubuntu5_amd64.deb;;
    esac;;
  *install*) echo install >> "$TEST_APT_LOG"; [[ "$TEST_APT_FAILURE" != install ]];;
esac
''')
    executable(mock, "dpkg-query", '''
if [[ "$1" == -W ]]; then echo "$TEST_INSTALLED_VERSION"; exit; fi
[[ "$TEST_OWNED" == 1 ]] || exit 1
echo "ffmpeg: $2"
''')
    ffmpeg = executable(verified, "ffmpeg", '''
if [[ "$*" == *-encoders* ]]; then
  [[ "$TEST_CODECS" == 1 ]] && printf ' V..... mpeg4 codec\\n A..... aac codec\\n A..... flac codec\\n'
else echo "ffmpeg version ${TEST_VERSION} test"; fi
''')
    ffprobe = executable(verified, "ffprobe", 'echo "ffprobe version ${TEST_PROBE_VERSION} test"\n')
    if missing_binary == "ffmpeg":
        ffmpeg.unlink()
    if missing_binary == "ffprobe":
        ffprobe.unlink()
    for binary in ("ffmpeg", "ffprobe"):
        executable(mock, binary, f'echo "competing {binary}"\n')

    replacements = (("/usr/bin/ffmpeg", str(ffmpeg)),
                    ("/usr/bin/ffprobe", str(ffprobe)))
    script_text = INSTALLER.replace(". /etc/os-release", "ID=$TEST_DISTRO; VERSION_ID=$TEST_DISTRO_VERSION")
    script_text = script_text.replace(PIN, package_hash if matching_hash else "0" * 64)
    assertion_text = PATH_ASSERTION
    for old, new in replacements:
        script_text = script_text.replace(old, new)
        assertion_text = assertion_text.replace(old, new)
    assertion_text = assertion_text.replace('/usr/bin/$binary', '$TEST_VERIFIED_DIR/$binary')
    script = tmp_path / "installer.sh"
    script.write_text(script_text)
    assertion = tmp_path / "assert-path.sh"
    assertion.write_text(assertion_text)
    path_file = tmp_path / "github-path"
    path_file.write_text("")
    env_file = tmp_path / "github-env"
    env_file.write_text("")
    env = dict(os.environ, RUNNER_TEMP=str(runner), GITHUB_PATH=str(path_file),
               GITHUB_ENV=str(env_file), PATH=f"{mock}:{os.environ['PATH']}",
               TEST_PACKAGE=str(package), TEST_PACKAGE_STATE=package_state,
               TEST_VERIFIED_DIR=str(verified),
               TEST_APT_LOG=str(apt_log), TEST_APT_FAILURE=apt_failure,
               TEST_KERNEL=kernel, TEST_ARCH=arch, TEST_DISTRO=distro,
               TEST_DISTRO_VERSION=distro_version,
               TEST_INSTALLED_VERSION=installed_version, TEST_VERSION=version,
               TEST_PROBE_VERSION=probe_version,
               TEST_CODECS="1" if codecs else "0", TEST_OWNED="1" if owned else "0")
    result = subprocess.run(["bash", str(script)], env=env, text=True,
                            capture_output=True, timeout=10, check=False)
    assert not list(runner.glob("foxden-ci-ffmpeg.*"))
    return Run(result, runner, path_file, env_file, apt_log, env, assertion, verified)


def _assert_failed(run: Run) -> None:
    assert run.result.returncode != 0
    assert run.path_file.read_text() == ""
    assert run.env_file.read_text() == ""
    assert not list(run.runner.iterdir())


def test_verified_package_controls_downstream_path(tmp_path: Path) -> None:
    run = _run(tmp_path)
    assert run.result.returncode == 0, run.result.stderr
    bin_dir = Path(run.path_file.read_text().strip())
    assert run.env_file.read_text() == f"FOX_DEN_CI_FFMPEG_BIN_DIR={bin_dir}\n"
    assert bin_dir.is_dir()
    assert (bin_dir / "ffmpeg").resolve() == run.verified / "ffmpeg"
    assert (bin_dir / "ffprobe").resolve() == run.verified / "ffprobe"
    env = dict(run.env, FOX_DEN_CI_FFMPEG_BIN_DIR=str(bin_dir),
               PATH=f"{bin_dir}:{run.env['PATH']}")
    result = subprocess.run(["bash", str(run.assertion)], env=env, text=True,
                            capture_output=True, check=False)
    assert result.returncode == 0, result.stderr
    assert f"CI ffmpeg executable: {bin_dir}/ffmpeg -> {run.verified}/ffmpeg" in result.stdout
    assert f"CI ffprobe executable: {bin_dir}/ffprobe -> {run.verified}/ffprobe" in result.stdout
    # A later step that prepends competing binaries fails before application tests.
    env["PATH"] = f"{run.env['PATH']}:{bin_dir}"
    result = subprocess.run(["bash", str(run.assertion)], env=env, text=True,
                            capture_output=True, check=False)
    assert result.returncode != 0
    assert bin_dir.is_dir()  # Package-download cleanup did not remove it.


@pytest.mark.parametrize(("condition", "value"), [
    ("kernel", "Darwin"), ("arch", "aarch64"),
    ("distro", "debian"), ("distro_version", "22.04"),
])
def test_unsupported_platform_fails_before_apt(tmp_path: Path, condition: str, value: str) -> None:
    run = _run(tmp_path, **{condition: value})
    _assert_failed(run)
    assert not run.apt_log.exists()


@pytest.mark.parametrize("package_state", ["missing", "directory", "symlink"])
def test_invalid_package_rejected_before_install(tmp_path: Path, package_state: str) -> None:
    run = _run(tmp_path, package_state=package_state)
    _assert_failed(run)
    assert "install" not in run.apt_log.read_text()


def test_checksum_mismatch_rejected_before_install(tmp_path: Path) -> None:
    run = _run(tmp_path, matching_hash=False)
    _assert_failed(run)
    assert "install" not in run.apt_log.read_text()


@pytest.mark.parametrize("stage", ["update", "download", "install"])
def test_apt_failure_fails(tmp_path: Path, stage: str) -> None:
    _assert_failed(_run(tmp_path, apt_failure=stage))


@pytest.mark.parametrize("changes", [
    {"installed_version": "7:6.0-1"}, {"version": "6.0"},
    {"probe_version": "6.0"}, {"missing_binary": "ffmpeg"},
    {"missing_binary": "ffprobe"}, {"codecs": False}, {"owned": False},
])
def test_installed_package_validation_fails(tmp_path: Path, changes: dict) -> None:
    _assert_failed(_run(tmp_path, **changes))
