"""Static checks that Music and Media keep the librist/libxml2-free FFmpeg build and its fail-closed guards (Issues #150, #76)."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FILES = ("apps/music/backend/Dockerfile", "apps/media/Dockerfile")


def builder(text):
    start = text.index("FROM python:3.12.16-slim-trixie@sha256:")
    return text[start:text.index("\n\nFROM ", start)]


@pytest.mark.parametrize("path", FILES)
def test_runtime_installs_only_the_locally_built_ffmpeg(path):
    text = (ROOT / path).read_text()
    assert "--mount=type=bind,from=ffmpeg-builder,source=/out,target=/ffmpeg-debs" in text
    assert "/ffmpeg-debs/*.deb" in text
    runtime = text.rsplit("\n\nFROM ", 1)[1]
    assert "ca-certificates /ffmpeg-debs/*.deb" in runtime
    # The Debian ffmpeg package must not be installed by name any more (it would reinstate librist).
    assert not re.search(r"apt-get [^\n]*install[^\n]*\bffmpeg\b", runtime.replace("/ffmpeg-debs", ""))


@pytest.mark.parametrize("path", FILES)
def test_runtime_guards_fail_closed(path):
    text = (ROOT / path).read_text()
    assert "ge '7:7.1.6-0+deb13u1+fdm2'" in text
    assert "grep -c -- '+fdm2$')\" = 3" in text
    assert "'librist*' 'libmbed*' 'libcjson*'" in text
    assert "'libxml2*' 'libbluray*' 'librsvg*' 'libsdl2*' 'libllvm*'" in text
    assert "&& ! { dpkg-query" in text


@pytest.mark.parametrize("path", FILES)
def test_builder_changes_only_librist(path):
    stage = builder((ROOT / path).read_text())
    assert "apt-get -o Acquire::Retries=0 source ffmpeg" in stage
    assert "sed -i -e '/--enable-librist/d' -e 's/--enable-\\(libxml2\\|libbluray\\|librsvg\\|sdl2\\|opengl\\)\\b/--disable-\\1/' debian/rules" in stage
    assert "-e '/^ librist-dev/d' -e '/^ libxml2-dev/d' -e '/^ libbluray-dev/d' -e '/^ librsvg2-dev/d' -e '/^ libsdl2-dev/d' -e '/^ libgl-dev/d' debian/control" in stage
    assert "! grep -n -i -E 'enable-(librist|libxml2|libbluray|librsvg|sdl2|opengl)' debian/rules" in stage
    assert "ge '7:7.1.6-0+deb13u1'" in stage
    assert "+fdm2" in stage
    assert "--allow-unauthenticated" not in stage and "--allow-insecure" not in stage
    # Only the two reviewed edits (configure flags in rules, build dependencies in control) modify the Debian packaging.
    assert len(re.findall(r"\bsed -i\b", stage)) == 2


def test_music_and_media_builder_stages_are_identical():
    stages = [builder((ROOT / p).read_text()) for p in FILES]
    assert stages[0] == stages[1]
