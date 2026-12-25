from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from foxden_music import audio as audio_module
from foxden_music.audio import AudioInspectionError, _validate_audio_format, inspect_audio


@pytest.mark.parametrize(
    ("filename", "container", "codec"),
    [
        ("track.flac", "flac", "flac"),
        ("track.mp3", "mp3", "mp3"),
        ("track.m4a", "mov,mp4,m4a,3gp,3g2,mj2", "aac"),
        ("track.m4a", "mov,mp4,m4a,3gp,3g2,mj2", "alac"),
        ("track.aac", "aac", "aac"),
        ("track.opus", "ogg", "opus"),
        ("track.ogg", "ogg", "vorbis"),
        ("track.oga", "ogg", "opus"),
    ],
)
def test_supported_extensions_match_ffprobe_container_and_codec(
    filename: str,
    container: str,
    codec: str,
) -> None:
    _validate_audio_format(Path(filename), container, codec)


def test_inspection_rejects_audio_renamed_to_misleading_extension(
    settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "renamed.flac"
    source.write_bytes(b"synthetic-mp3-payload")
    payload = {
        "streams": [
            {
                "codec_name": "mp3",
                "codec_type": "audio",
                "duration": "1.0",
                "sample_rate": "44100",
                "channels": 2,
            }
        ],
        "format": {"format_name": "mp3", "duration": "1.0", "bit_rate": "128000"},
    }
    monkeypatch.setattr(
        audio_module.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps(payload),
            stderr="",
        ),
    )

    with pytest.raises(AudioInspectionError, match=r"does not match the \.flac"):
        inspect_audio(source, settings)


@pytest.mark.parametrize(
    "extra_streams",
    [
        [{"codec_name": "h264", "codec_type": "video", "disposition": {"attached_pic": 0}}],
        [{"codec_name": "aac", "codec_type": "audio"}],
        [{"codec_name": "bin_data", "codec_type": "data"}],
    ],
)
def test_inspection_rejects_extra_active_streams(
    settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra_streams: list[dict[str, object]],
) -> None:
    source = tmp_path / "track.m4a"
    source.write_bytes(b"synthetic-m4a")
    payload = {
        "streams": [
            {
                "codec_name": "aac",
                "codec_type": "audio",
                "duration": "1.0",
                "sample_rate": "44100",
                "channels": 2,
            },
            *extra_streams,
        ],
        "format": {
            "format_name": "mov,mp4,m4a,3gp,3g2,mj2",
            "duration": "1.0",
            "bit_rate": "128000",
        },
    }
    monkeypatch.setattr(
        audio_module.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr=""),
    )
    with pytest.raises(AudioInspectionError, match="stream"):
        inspect_audio(source, settings)


def test_inspection_allows_embedded_cover_stream(
    settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "track.mp3"
    source.write_bytes(b"synthetic-mp3")
    payload = {
        "streams": [
            {
                "codec_name": "mp3",
                "codec_type": "audio",
                "duration": "1.0",
                "sample_rate": "44100",
                "channels": 2,
            },
            {
                "codec_name": "mjpeg",
                "codec_type": "video",
                "disposition": {"attached_pic": 1},
            },
        ],
        "format": {"format_name": "mp3", "duration": "1.0", "bit_rate": "128000"},
    }
    monkeypatch.setattr(
        audio_module.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr=""),
    )
    assert inspect_audio(source, settings).codec == "mp3"


def test_ffprobe_failure_does_not_expose_the_input_path(
    settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "private-location.flac"
    source.write_bytes(b"not audio")
    monkeypatch.setattr(
        audio_module.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1,
            stdout="",
            stderr=f"{source}: Invalid data found when processing input",
        ),
    )

    with pytest.raises(AudioInspectionError) as caught:
        inspect_audio(source, settings)
    assert str(source) not in str(caught.value)
    assert str(caught.value) == "ffprobe rejected the audio content"


def test_ffprobe_is_restricted_to_local_files_and_audio_demuxers(
    settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "track.flac"
    source.write_bytes(b"synthetic")
    captured: list[list[str]] = []

    def fake_run(command, *args, **kwargs):
        captured.append(list(command))
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(audio_module.subprocess, "run", fake_run)
    with pytest.raises(AudioInspectionError):
        inspect_audio(source, settings)
    command = captured[0]
    index = command.index("-protocol_whitelist")
    assert command[index : index + 4] == ["-protocol_whitelist", "file", "-format_whitelist", "flac,mp3,aac,ogg,mov"]
    assert index < command.index("-i")
    # XML-based demuxers (DASH is parsed by libxml2) must never be probe candidates.
    allowed = set(command[index + 3].split(","))
    assert allowed == {"flac", "mp3", "aac", "ogg", "mov"}
    assert not allowed & {"dash", "hls", "webm_dash_manifest", "ttml", "concat", "image2"}


def test_dash_manifest_disguised_as_audio_is_not_probed(
    settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise the real production ffprobe call (only the log level is raised) on a manifest named .mp3."""

    import shutil
    import subprocess

    if shutil.which(settings.ffprobe_path) is None:
        pytest.skip("ffprobe is not installed")
    source = tmp_path / "disguised.mp3"
    source.write_text(
        '<?xml version="1.0"?><MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" '
        'mediaPresentationDuration="PT1S" minBufferTime="PT1S" '
        'profiles="urn:mpeg:dash:profile:isoff-on-demand:2011"><Period><AdaptationSet mimeType="audio/mp4">'
        '<Representation id="1" bandwidth="1000"><BaseURL>seg.mp4</BaseURL></Representation>'
        "</AdaptationSet></Period></MPD>"
    )
    real_run = subprocess.run
    logs: list[str] = []

    def debug_run(command, *args, **kwargs):
        command = ["debug" if part == "error" else part for part in command]
        result = real_run(command, *args, **kwargs)
        logs.append(result.stderr)
        return result

    monkeypatch.setattr(audio_module.subprocess, "run", debug_run)
    with pytest.raises(AudioInspectionError) as caught:
        inspect_audio(source, settings)
    assert str(caught.value) == "ffprobe rejected the audio content"
    debug = "".join(logs)
    # With a DASH-capable FFmpeg the whitelist is what refuses the manifest. The production images build FFmpeg
    # without libxml2 (Issue #76), so there is no DASH demuxer at all and the probe fails as invalid data instead.
    # Either way the manifest is never parsed as DASH, which is what the two assertions below pin.
    assert "Format not on whitelist" in debug or "Invalid data found when processing input" in debug
    assert "DASH request" not in debug and "Error when loading first fragment" not in debug
