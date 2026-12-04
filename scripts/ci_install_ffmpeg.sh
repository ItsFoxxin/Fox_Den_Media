#!/usr/bin/env bash
set -euo pipefail

# Ubuntu 24.04 Noble's signed universe repository. Apt validates the signed
# package index and dependency hashes; independently pin the ffmpeg .deb too.
readonly FFMPEG_VERSION='7:6.1.1-3ubuntu5'
readonly FFMPEG_DEB_SHA256='1a23baace5f2688a47e28119aedae6993cd638e6279a7227dfc52d9a337a1c17'
readonly FFMPEG_DEB_NAME='ffmpeg_7%3a6.1.1-3ubuntu5_amd64.deb'

: "${RUNNER_TEMP:?This installer requires a GitHub Actions runner}"
: "${GITHUB_PATH:?This installer requires a GitHub Actions runner}"

test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64
. /etc/os-release
test "${ID:-}" = ubuntu && test "${VERSION_ID:-}" = 24.04
work_dir="$(mktemp -d "$RUNNER_TEMP/foxden-ci-ffmpeg.XXXXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT

sudo apt-get -o Acquire::Retries=2 update
(
  cd "$work_dir"
  apt-get -o Acquire::Retries=2 download "ffmpeg=$FFMPEG_VERSION"
)
archive="$work_dir/$FFMPEG_DEB_NAME"
test -f "$archive" && test ! -L "$archive"
printf '%s  %s\n' "$FFMPEG_DEB_SHA256" "$archive" | sha256sum --check -
sudo apt-get -o Acquire::Retries=2 install -y --no-install-recommends "$archive"

test "$(dpkg-query -W -f='${Version}' ffmpeg)" = "$FFMPEG_VERSION"
test "$(dpkg-query -S /usr/bin/ffmpeg)" = 'ffmpeg: /usr/bin/ffmpeg'
test "$(dpkg-query -S /usr/bin/ffprobe)" = 'ffmpeg: /usr/bin/ffprobe'
[[ "$(/usr/bin/ffmpeg -version)" == 'ffmpeg version 6.1.1-3ubuntu5'* ]]
[[ "$(/usr/bin/ffprobe -version)" == 'ffprobe version 6.1.1-3ubuntu5'* ]]
encoders="$(/usr/bin/ffmpeg -hide_banner -encoders)"
for codec in mpeg4 aac flac; do
  grep -Eq "^[[:space:]]*[VA][.A-Z]+[[:space:]]+$codec[[:space:]]" <<< "$encoders"
done
printf 'Verified Ubuntu CI FFmpeg package %s; binaries: ffmpeg and ffprobe; encoders: mpeg4, aac, flac\n' \
  "$FFMPEG_VERSION"
