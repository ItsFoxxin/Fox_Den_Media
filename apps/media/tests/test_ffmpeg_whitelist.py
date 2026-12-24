"""Pin the FFmpeg/ffprobe protocol and demuxer whitelists used by Media.

Every Media call site that hands staged (untrusted) files to FFmpeg or ffprobe
must restrict the protocols to ``file`` and the demuxers to ``files.DEMUXERS``.
These tests fail if a restriction is removed or widened, or if a new
FFmpeg/ffprobe call is added without it (relevant to CVE-2026-6653, where the
exposure is reduced only by these command-line arguments).
"""
import ast
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import files

APP_DIR = Path(files.__file__).resolve().parent

EXPECTED_DEMUXERS = {"mov", "matroska", "webm", "avi", "mpegts", "mp3", "flac", "aac", "wav", "ogg", "aiff", "asf"}
FORBIDDEN_DEMUXERS = {"dash", "imf", "hls", "applehttp", "image2", "svg_pipe", "tty", "concat", "ffconcat", "lavfi", "rtsp", "sdp"}


def _settings(full_decode=True):
    return SimpleNamespace(ffprobe="ffprobe-bin", ffmpeg="ffmpeg-bin", full_decode=full_decode, decode_timeout=60)


def _option(cmd, name):
    assert cmd.count(name) == 1, f"{name} must appear exactly once in {cmd}"
    return cmd[cmd.index(name) + 1]


@pytest.fixture
def calls(monkeypatch):
    recorded = []
    info = {"format": {"duration": "12.5"}, "streams": [{"codec_type": "video", "codec_name": "h264"}]}

    def fake_run(cmd, **kwargs):
        recorded.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(info), stderr="")

    monkeypatch.setattr(files.subprocess, "run", fake_run)
    return recorded


def test_demuxer_list_is_pinned():
    assert set(files.DEMUXERS.split(",")) == EXPECTED_DEMUXERS
    assert not EXPECTED_DEMUXERS & FORBIDDEN_DEMUXERS


@pytest.mark.parametrize("full_decode", [True, False])
def test_probe_restricts_every_ffmpeg_call(calls, tmp_path, full_decode):
    media = tmp_path / "a.mkv"
    media.write_bytes(b"x")
    files.probe(media, _settings(full_decode))

    assert [c[0] for c in calls] == (["ffprobe-bin", "ffmpeg-bin"] if full_decode else ["ffprobe-bin"])
    for cmd in calls:
        assert _option(cmd, "-protocol_whitelist") == "file"
        assert _option(cmd, "-format_whitelist") == files.DEMUXERS
        # Restrictions are input options and must precede the input.
        input_index = cmd.index("-i") if "-i" in cmd else len(cmd) - 1
        assert cmd.index("-protocol_whitelist") < input_index
        assert cmd.index("-format_whitelist") < input_index


@pytest.mark.skipif(not hasattr(files.os, "pipe") or files.os.name != "posix", reason="descriptor input is POSIX-only")
def test_probe_descriptor_input_keeps_restrictions(calls, tmp_path):
    media = tmp_path / "a.mkv"
    media.write_bytes(b"x")
    with media.open("rb") as handle:
        files.probe(media, _settings(True), descriptor=handle.fileno())
    for cmd in calls:
        assert _option(cmd, "-protocol_whitelist") == "file"
        assert _option(cmd, "-format_whitelist") == files.DEMUXERS
        assert cmd[-1].startswith("/proc/self/fd/") or _option(cmd, "-i").startswith("/proc/self/fd/")


SPAWN_FUNCS = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}


def _spawn_calls(tree):
    """Yield every call that can spawn a process, however subprocess is imported or aliased."""
    modules, funcs = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {a.asname or a.name for a in node.names if a.name == "subprocess"}
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            funcs |= {a.asname or a.name for a in node.names if a.name in SPAWN_FUNCS or a.name == "*"}
            assert not any(a.name == "*" for a in node.names), "star-import of subprocess is not allowed"
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and (
                (fn.value.id in modules and fn.attr in SPAWN_FUNCS) or (fn.value.id == "os" and fn.attr in {"system", "popen", "execv", "execvp", "execl", "execlp", "spawnv", "spawnvp"})):
            yield node
        elif isinstance(fn, ast.Name) and fn.id in funcs:
            yield node


def test_no_unrestricted_ffmpeg_call_sites_in_media_app():
    """Every process spawn in apps/media/app must use a literal argv list; ffmpeg/ffprobe ones carry both whitelists."""
    found = 0
    for source in sorted(APP_DIR.rglob("*.py")):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for call in _spawn_calls(tree):
            where = f"{source.name}:{call.lineno}"
            # A literal argv keeps the restriction reviewable; a variable argv could hide a missing whitelist.
            assert call.args and isinstance(call.args[0], ast.List), f"{where}: spawn must use a literal argv list"
            segment = ast.unparse(call)
            if "ffmpeg" not in segment and "ffprobe" not in segment:
                continue
            found += 1
            assert "'-protocol_whitelist', 'file'" in segment, where
            assert "'-format_whitelist', DEMUXERS" in segment, where
    assert found == 2, "expected exactly the ffprobe and ffmpeg call sites in files.probe"


def _violations(source):
    out = []
    for call in _spawn_calls(ast.parse(source)):
        segment = ast.unparse(call)
        literal = bool(call.args) and isinstance(call.args[0], ast.List)
        if not literal or (("ffmpeg" in segment or "ffprobe" in segment) and (
                "'-protocol_whitelist', 'file'" not in segment or "'-format_whitelist', DEMUXERS" not in segment)):
            out.append(call.lineno)
    return out


@pytest.mark.parametrize("snippet", [
    "import subprocess\nsubprocess.run(['ffmpeg', '-i', x])",
    "import subprocess as sp\nsp.run(['ffmpeg', '-i', x])",
    "from subprocess import run\nrun(['ffprobe', x])",
    "from subprocess import Popen as P\nP(['ffmpeg', x])",
    "import subprocess\ncmd = ['ffmpeg', '-i', x]\nsubprocess.run(cmd)",
    "import subprocess\nsubprocess.check_output(['ffprobe', '-format_whitelist', DEMUXERS, x])",
    "import os\nos.system('ffmpeg -i x')",
])
def test_guard_detects_bypass_forms(snippet):
    assert _violations(snippet)


def test_guard_accepts_restricted_call():
    ok = "from subprocess import run\nrun(['ffprobe', '-protocol_whitelist', 'file', '-format_whitelist', DEMUXERS, x])"
    assert not _violations(ok)
