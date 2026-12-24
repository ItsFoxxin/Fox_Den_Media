"""Static checks for the FFmpeg filter allowlist in the Music and Media images (Issue #76).

The builder stage compiles FFmpeg with ``--disable-filters`` plus an explicit allowlist, and the runtime stage fails closed
if ``ffmpeg -filters`` ever differs from ``security/ffmpeg-filter-allowlist.txt``. The real-binary behaviour is exercised by
``scripts/ffmpeg_filter_regression.py`` (see docs/ffmpeg-filter-allowlist.md).
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FILES = ("apps/music/backend/Dockerfile", "apps/media/Dockerfile")
# Filters libavfilter always builds (sources/sinks) and filters FFmpeg's configure forces on; neither can be disabled.
ALWAYS_BUILT = {"abuffer", "abuffersink", "buffer", "buffersink", "atrim", "trim"}
# Everything ffmpeg itself instantiates for the applications' commands (fftools/ffmpeg_filter.c, libavfilter auto-insertion).
REQUIRED = {"aformat", "anull", "aresample", "crop", "format", "hflip", "null", "rotate", "scale", "transpose", "vflip"} | ALWAYS_BUILT
# Filters kept only so the in-image smoke test and Music's real-audio test can generate media with `-f lavfi`.
TEST_SOURCES = {"color", "sine"}
# Filters named by the 45 filter-only High/Unknown findings must never be allowlisted by accident.
FORBIDDEN = {"aecho", "tremolo", "vibrato", "flanger", "mcompand", "afir", "crossfeed", "headphone", "v360", "removelogo",
             "smartblur", "removegrain", "swapuv", "histogram", "movie", "amovie", "siti", "varblur", "asoftclip", "deshake",
             "asegment", "morpho", "paletteuse", "blurdetect", "avsynctest", "vaguedenoiser", "ladspa", "nlmeans_opencl",
             "remap_opencl", "overlay", "drawtext", "subtitles", "ass", "lavfi", "amix", "concat", "movie"}


def allowlist():
    lines = (ROOT / "security/ffmpeg-filter-allowlist.txt").read_text().splitlines()
    return [line for line in lines if line and not line.startswith("#")]


def test_allowlist_file_is_sorted_unique_and_minimal():
    names = allowlist()
    assert names == sorted(set(names))
    assert set(names) == REQUIRED | TEST_SOURCES
    assert not set(names) & FORBIDDEN
    assert all(re.fullmatch(r"[a-z0-9_]+", name) for name in names)


@pytest.mark.parametrize("path", FILES)
def test_builder_configures_exactly_the_allowlist(path):
    text = (ROOT / path).read_text()
    configured = sorted(set(allowlist()) - {"abuffer", "abuffersink", "buffer", "buffersink"})
    flag = "--disable-filters --enable-filter=" + ",".join(configured)
    assert f"CONFIG += {flag}' debian/rules" in text
    assert f"grep -q -- '{flag}$' debian/rules" in text, "the edit must be asserted, not assumed (fail-closed)"
    # --disable-filters must come before --enable-filter, and OpenCL/glslang go away with the OpenCL/Vulkan filters (glslang objects would otherwise be built but never linked).
    assert "--enable-\\(opencl\\|libglslang\\)\\b/--disable-\\1/" in text
    assert "! grep -n -E -- '--enable-(opencl|libglslang)' debian/rules" in text


@pytest.mark.parametrize("path", FILES)
def test_runtime_guard_compares_the_real_filter_list(path):
    text = (ROOT / path).read_text()
    expected = " ".join(allowlist()) + " "
    assert "ffmpeg -hide_banner -filters" in text
    assert f'= "{expected}"' in text
    assert text.index("ffmpeg -hide_banner -filters") > text.index("ge '7:7.1.6-0+deb13u1+fdm1'")


def test_applications_only_use_commands_that_need_no_user_filters():
    """No application code may ask ffmpeg/ffprobe for a user-specified filter or bitstream filter; if one starts to, revisit the allowlist."""
    pattern = re.compile(r"""["'`](?:-(?:vf|af|lavfi|filter_complex|filter_complex_script|filter_script|bsf|absf|vbsf)(?::[\w:]+)?|-filter(?::[\w:]+)?)["'`]|lavfi""")
    offenders = []
    for base in ("apps/media/app", "apps/music/backend/src"):
        for path in (ROOT / base).rglob("*.py"):
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if pattern.search(line):
                    offenders.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()}")
    assert not offenders, offenders


@pytest.mark.parametrize("flag", ['"-vf"', '"-af"', "'-filter:a'", '"-bsf:a"', '"-filter:v:0"', '"-filter_complex"', '"-lavfi"', '"-f", "lavfi"'])
def test_tripwire_pattern_matches_flag_variants(flag):
    pattern = re.compile(r"""["'`](?:-(?:vf|af|lavfi|filter_complex|filter_complex_script|filter_script|bsf|absf|vbsf)(?::[\w:]+)?|-filter(?::[\w:]+)?)["'`]|lavfi""")
    assert pattern.search(f"cmd = [{flag}, x]")
