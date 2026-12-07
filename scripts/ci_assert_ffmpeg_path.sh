#!/usr/bin/env bash
set -euo pipefail

: "${FOX_DEN_CI_FFMPEG_BIN_DIR:?CI FFmpeg installation is missing}"
for binary in ffmpeg ffprobe; do
  expected="$FOX_DEN_CI_FFMPEG_BIN_DIR/$binary"
  actual="$(command -v "$binary")"
  target="$(readlink -f "$actual")"
  printf 'CI %s executable: %s -> %s\n' "$binary" "$actual" "$target"
  if [[ "$actual" != "$expected" || "$target" != "/usr/bin/$binary" ]]; then
    echo "CI $binary did not resolve to the verified Ubuntu package binary" >&2
    exit 1
  fi
done
