#!/usr/bin/env bash
set -euo pipefail

# Versioned release mirror of John Van Sickle's GPL static build. The SHA-256
# is also recorded by GitHub for release asset 439590537, independently of the
# download used by this installer. See docs/ci.md for provenance and updates.
readonly FFMPEG_ARCHIVE_URL='https://github.com/publicala/ffmpeg-static/releases/download/v7.0.2/ffmpeg-7.0.2-amd64-static.tar.xz'
readonly FFMPEG_ARCHIVE_SHA256='abda8d77ce8309141f83ab8edf0596834087c52467f6badf376a6a2a4c87cf67'
readonly FFMPEG_ARCHIVE_ROOT='ffmpeg-7.0.2-amd64-static'

: "${RUNNER_TEMP:?This installer requires a GitHub Actions runner}"
: "${GITHUB_PATH:?This installer requires a GitHub Actions runner}"

test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64
work_dir="$(mktemp -d "$RUNNER_TEMP/foxden-ci-ffmpeg.XXXXXXXX")"
archive="$work_dir/archive.tar.xz"
extract_dir="$work_dir/extract"
bin_dir="$work_dir/bin"
success=0
cleanup() {
  if (( success == 0 )); then rm -rf -- "$work_dir"; else rm -f -- "$archive"; rm -rf -- "$extract_dir"; fi
}
trap cleanup EXIT

mkdir -p "$extract_dir" "$bin_dir"
curl --fail --location --retry 2 --retry-delay 2 \
  --retry-max-time 360 --connect-timeout 15 --max-time 240 \
  "$FFMPEG_ARCHIVE_URL" --output "$archive"
printf '%s  %s\n' "$FFMPEG_ARCHIVE_SHA256" "$archive" | sha256sum --check -
tar -xJf "$archive" -C "$extract_dir" --no-same-owner --no-same-permissions \
  "$FFMPEG_ARCHIVE_ROOT/ffmpeg" "$FFMPEG_ARCHIVE_ROOT/ffprobe"

ffmpeg_bin="$extract_dir/$FFMPEG_ARCHIVE_ROOT/ffmpeg"
ffprobe_bin="$extract_dir/$FFMPEG_ARCHIVE_ROOT/ffprobe"
test -f "$ffmpeg_bin" && test ! -L "$ffmpeg_bin"
test -f "$ffprobe_bin" && test ! -L "$ffprobe_bin"

install -m 0755 "$ffmpeg_bin" "$bin_dir/ffmpeg"
install -m 0755 "$ffprobe_bin" "$bin_dir/ffprobe"
[[ "$("$bin_dir/ffmpeg" -version)" == 'ffmpeg version 7.0.2-static'* ]]
[[ "$("$bin_dir/ffprobe" -version)" == 'ffprobe version 7.0.2-static'* ]]
printf '%s\n' "$bin_dir" >> "$GITHUB_PATH"
success=1
