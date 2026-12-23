"""Offline checks for immutable base-image build prerequisites."""
import pytest
from scripts.check_release_base_images import BaseImageError, DOCKERFILES, verify_base_images

DIGEST = "a" * 64

def seed(tmp_path, digest=DIGEST):
    base = f"FROM python:3.12.16-slim-trixie@sha256:{digest}"
    for path in DOCKERFILES:
        file = tmp_path / path
        file.parent.mkdir(parents=True, exist_ok=True)
        # Music and Media carry the reviewed librist-free FFmpeg builder stage (Issue #150).
        text = f"{base} AS ffmpeg-builder\n{base}\n" if "portal" not in path else f"{base}\n"
        file.write_text(text)

def test_same_reviewed_digest_for_all_three(tmp_path):
    seed(tmp_path)
    assert verify_base_images(tmp_path) == DIGEST

@pytest.mark.parametrize("bad", [
    "FROM python:3.12.16-slim-trixie\n",
    "FROM python:3.12.16-slim-trixie:latest\n",
    "FROM python:latest@sha256:" + "a" * 64 + "\n",
    "FROM python:3.12.16-slim-trixie@sha256:bad\n",
    "FROM ubuntu:24.04@sha256:" + "a" * 64 + "\n",
    "ARG TAG=python:3.12.16-slim-trixie\nFROM $TAG\n",
    "FROM python:3.12.16-slim-trixie@sha256:" + "a" * 64 +
      "\nFROM alpine:3.22\n",
    # Retired base: Bookworm must now be rejected even when digest pinned.
    "FROM python:3.12.15-slim-bookworm@sha256:" + "a" * 64 + "\n",
    "FROM python:3.12.16-slim-bookworm@sha256:" + "a" * 64 + "\n",
    # Unapproved Python version or Debian variant.
    "FROM python:3.12.15-slim-trixie@sha256:" + "a" * 64 + "\n",
    "FROM python:3.13.1-slim-trixie@sha256:" + "a" * 64 + "\n",
    "FROM python:3.12.16-trixie@sha256:" + "a" * 64 + "\n",
    "FROM python:3.12.16-alpine@sha256:" + "a" * 64 + "\n",
    "FROM python:3.12.16-slim-trixie-extra@sha256:" + "a" * 64 + "\n",
    # Malformed digests: short, long, non-hex, wrong algorithm, empty.
    "FROM python:3.12.16-slim-trixie@sha256:" + "a" * 63 + "\n",
    "FROM python:3.12.16-slim-trixie@sha256:" + "a" * 65 + "\n",
    "FROM python:3.12.16-slim-trixie@sha256:" + "g" * 64 + "\n",
    "FROM python:3.12.16-slim-trixie@sha512:" + "a" * 64 + "\n",
    "FROM python:3.12.16-slim-trixie@sha256:\n",
    # Tag plus digest suffix tricks and platform overrides.
    "FROM python:3.12.16-slim-trixie:latest@sha256:" + "a" * 64 + "\n",
    "FROM --platform=linux/arm64 python:3.12.16-slim-trixie@sha256:" + "a" * 64 + "\n",
    "FROM docker.io/library/python:3.12.16-slim-trixie@sha256:" + "a" * 64 + "\n",
    "",
])
def test_mutable_or_unapproved_base_fails(tmp_path, bad):
    seed(tmp_path)
    (tmp_path / DOCKERFILES[0]).write_text(bad)
    with pytest.raises(BaseImageError):
        verify_base_images(tmp_path)

def test_different_digests_fail(tmp_path):
    seed(tmp_path)
    other = "FROM python:3.12.16-slim-trixie@sha256:" + "f" * 64
    (tmp_path / DOCKERFILES[1]).write_text(f"{other} AS ffmpeg-builder\n{other}\n")
    with pytest.raises(BaseImageError, match="share"):
        verify_base_images(tmp_path)


BASE_LINE = "FROM python:3.12.16-slim-trixie@sha256:" + DIGEST

@pytest.mark.parametrize("text", [
    f"{BASE_LINE}\n",  # builder stage missing
    f"{BASE_LINE}\n{BASE_LINE}\n",  # first stage not named ffmpeg-builder
    f"{BASE_LINE} AS other\n{BASE_LINE}\n",
    f"{BASE_LINE} AS ffmpeg-builder\nFROM alpine:3.22\n",
    f"{BASE_LINE} AS ffmpeg-builder\nFROM ubuntu:24.04 AS x\n{BASE_LINE}\n",
    f"{BASE_LINE} AS ffmpeg-builder\n{BASE_LINE}\nCOPY --from=docker.io/library/debian:trixie /x /x\n",
    f"{BASE_LINE} AS ffmpeg-builder\n{BASE_LINE}\nRUN --mount=type=bind,from=evil,source=/o,target=/t true\n",
])
@pytest.mark.parametrize("target", [DOCKERFILES[1], DOCKERFILES[2]])
def test_music_and_media_stage_layout_is_exact(tmp_path, target, text):
    seed(tmp_path)
    (tmp_path / target).write_text(text)
    with pytest.raises(BaseImageError):
        verify_base_images(tmp_path)

@pytest.mark.parametrize("target", [DOCKERFILES[1], DOCKERFILES[2]])
def test_builder_stage_may_be_referenced(tmp_path, target):
    seed(tmp_path)
    (tmp_path / target).write_text(
        f"{BASE_LINE} AS ffmpeg-builder\n{BASE_LINE}\n"
        "RUN --mount=type=bind,from=ffmpeg-builder,source=/out,target=/d true\nCOPY --from=ffmpeg-builder /a /b\n")
    assert verify_base_images(tmp_path) == DIGEST

def test_portal_has_no_builder_stage(tmp_path):
    seed(tmp_path)
    (tmp_path / DOCKERFILES[0]).write_text(f"{BASE_LINE} AS ffmpeg-builder\n{BASE_LINE}\n")
    with pytest.raises(BaseImageError):
        verify_base_images(tmp_path)

def test_missing_dockerfile_fails(tmp_path):
    seed(tmp_path)
    (tmp_path / DOCKERFILES[2]).unlink()
    with pytest.raises(OSError):
        verify_base_images(tmp_path)

def test_stage_alias_is_still_pinned(tmp_path):
    seed(tmp_path)
    (tmp_path / DOCKERFILES[0]).write_text(f"FROM python:3.12.16-slim-trixie@sha256:{DIGEST} AS runtime\n")
    assert verify_base_images(tmp_path) == DIGEST

def test_committed_dockerfiles_satisfy_the_preflight():
    from pathlib import Path
    digest = verify_base_images(Path(__file__).resolve().parents[2])
    assert len(digest) == 64

def test_committed_dockerfiles_never_use_the_retired_bookworm_base():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    for path in DOCKERFILES:
        assert "bookworm" not in (root / path).read_text(encoding="utf-8").lower()
