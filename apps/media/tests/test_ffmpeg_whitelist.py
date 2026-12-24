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


def _subprocess_calls(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) \
                and node.func.value.id == "subprocess":
            yield node


def test_no_unrestricted_ffmpeg_call_sites_in_media_app():
    """Any subprocess call in apps/media/app naming FFmpeg/ffprobe must carry both whitelists."""
    found = 0
    for source in sorted(APP_DIR.rglob("*.py")):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for call in _subprocess_calls(tree):
            segment = ast.unparse(call)
            if "ffmpeg" not in segment and "ffprobe" not in segment:
                continue
            found += 1
            where = f"{source.name}:{call.lineno}"
            assert "'-protocol_whitelist', 'file'" in segment, where
            assert "'-format_whitelist', DEMUXERS" in segment, where
    assert found == 2, "expected exactly the ffprobe and ffmpeg call sites in files.probe"
