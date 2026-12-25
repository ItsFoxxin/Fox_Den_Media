"""Static checks that Music and Media keep the reduced-dependency FFmpeg build and its fail-closed guards (Issues #150, #76)."""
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
    assert "ge '7:7.1.6-0+deb13u1+fdm1'" in text
    assert "grep -c -- '+fdm1$')\" = 3" in text
    assert "'librist*' 'libmbed*' 'libcjson*'" in text
    assert "'libxml2*' 'libbluray*' 'librsvg*' 'libsdl2*' 'libllvm*'" in text
    # Issue #76: the libssh/libpulse/librabbitmq/openjpeg/libass/libzmq/vdpau/pocketsphinx closures must also stay out of the runtime image.
    assert "'libssh-*' 'libssh2*' 'libpulse*' 'librabbitmq*' 'libopenjp2*' 'libass[0-9]*' 'libzmq*' 'libvdpau*' 'libsphinxbase*' 'libpocketsphinx*'" in text
    # Issue #76 (0.18.0): libtheora and the cairo/X11/expat closure it pulled in stay out, the setts BSF and the libtheora encoder are absent, the native Theora decoder remains.
    assert "'libkrb5*' 'libgssapi-krb5*' 'libk5crypto*' 'libtheora*' 'libcairo*'" in text
    assert "! ffmpeg -hide_banner -bsfs | grep -qx setts" in text
    assert "! ffmpeg -hide_banner -encoders | grep -qw libtheora" in text
    assert "ffmpeg -hide_banner -decoders | grep -qw theora" in text
    assert "&& ! { dpkg-query" in text


@pytest.mark.parametrize("path", FILES)
def test_builder_only_drops_reviewed_dependencies(path):
    stage = builder((ROOT / path).read_text())
    assert "apt-get -o Acquire::Retries=3 source ffmpeg" in stage
    # Issue #170: every builder download retries transient mirror errors, a bounded number of times.
    assert re.findall(r"apt-get (?:-o Acquire::Retries=(\d+) )?(?:update|install|build-dep|source)\b", stage) == ["3"] * 4
    # CVE-2026-109518: retries are only safe on the fixed APT, so the stage must assert it before the first download.
    for package in ("apt", "libapt-pkg7.0"):
        guard = f"""dpkg --compare-versions "$(dpkg-query -W -f='${{Version}}' {package})" ge '3.0.4'; \\"""
        assert stage.index(guard) < stage.index("apt-get ")
    assert "sed -i -e '/--enable-librist/d' -e 's/--enable-\\(libtheora\\|libxml2\\|libbluray\\|librsvg\\|sdl2\\|opengl\\|libssh\\|libpulse\\|librabbitmq\\|libfontconfig\\|libopenjpeg\\|libass\\|libzmq\\|pocketsphinx\\)\\b/--disable-\\1/' -e 's/^CONFIG += --disable-sndio$/& --disable-xlib --disable-libxcb --disable-vdpau --disable-bsf=setts/' debian/rules" in stage
    assert "-e '/^ librist-dev/d' -e '/^ libtheora-dev/d' -e '/^ libxml2-dev/d' -e '/^ libbluray-dev/d' -e '/^ librsvg2-dev/d' -e '/^ libsdl2-dev/d' -e '/^ libgl-dev/d' -e '/^ libssh-dev/d' -e '/^ libpulse-dev/d' -e '/^ librabbitmq-dev/d' -e '/^ libfontconfig-dev/d' -e '/^ libopenjp2-7-dev/d' -e '/^ libxcb[a-z0-9-]*-dev/d' -e '/^ libxv-dev/d' -e '/^ libass-dev/d' -e '/^ libzmq3-dev/d' -e '/^ libpocketsphinx-dev/d' -e '/^ libvdpau-dev/d' debian/control" in stage
    assert "! grep -n -i -E 'enable-(librist|libtheora|libxml2|libbluray|librsvg|sdl2|opengl|libssh|libpulse|librabbitmq|libfontconfig|libopenjpeg|libass|libzmq|pocketsphinx)' debian/rules" in stage
    assert "ge '7:7.1.6-0+deb13u1'" in stage
    assert "DPKG_GENSYMBOLS_CHECK_LEVEL" not in stage
    assert "sed -i -e '/ av_vdpau_/d' -e '/ av_alloc_vdpaucontext@/d' debian/libavcodec61.symbols.in" in stage
    assert "grep -q -- '--disable-xlib --disable-libxcb --disable-vdpau --disable-bsf=setts' debian/rules" in stage
    # Issue #76 (0.18.0): libtheora (encoder only; FFmpeg's native Theora decoder stays) and the setts bitstream filter are off, and asserted off.
    assert "grep -q -- '--disable-libtheora' debian/rules" in stage
    assert 'DEB_BUILD_OPTIONS="nocheck nodoc noautodbgsym' in stage
    assert "+fdm1" in stage
    assert "--allow-unauthenticated" not in stage and "--allow-insecure" not in stage
    # Only the reviewed edits (configure flags in rules, build dependencies in control, vdpau symbols, filter allowlist) modify the Debian packaging.
    assert len(re.findall(r"\bsed -i\b", stage)) == 4


def test_music_and_media_builder_stages_are_identical():
    stages = [builder((ROOT / p).read_text()) for p in FILES]
    assert stages[0] == stages[1]
