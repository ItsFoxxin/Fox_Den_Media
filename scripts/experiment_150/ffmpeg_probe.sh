#!/usr/bin/env bash
# EXPERIMENT #150 (DO NOT MERGE): print FFmpeg capability and librist/mbedTLS identity evidence for the
# image it runs in. Read-only; writes only under /tmp. Output is intended for CI logs.
set -uo pipefail
section() { printf '\n##### %s\n' "$1"; }
. /etc/os-release; section "os"; echo "${PRETTY_NAME}"
section "ffmpeg-family packages (dpkg)"
dpkg-query -W -f='${Package} ${Version} ${Status}\n' 'ffmpeg' 'libav*' 'libsw*' 'libpostproc*' 'librist*' 'libmbed*' 2>/dev/null | grep 'installed' | sort
section "librist/mbedTLS packages present"
dpkg-query -W -f='${Package} ${Version}\n' 'librist*' 'libmbed*' 'rist-tools' 2>/dev/null | grep -v '^$' || true
echo "(none above means absent)"
section "files named librist*/libmbed* anywhere on disk"
find / -xdev \( -name 'librist*' -o -name 'libmbed*' \) 2>/dev/null | sort
echo "(none above means absent)"
section "dynamic linkage of ffmpeg/ffprobe/libav* referencing rist/mbed"
for f in /usr/bin/ffmpeg /usr/bin/ffprobe /usr/lib/*-linux-gnu/libav*.so.* ; do
  [ -f "$f" ] || continue
  ldd "$f" 2>&1 | grep -Ei 'rist|mbed' | sed "s|^|$f: |"
done
echo "(none above means no dynamic reference)"
section "unresolved shared libraries for ffmpeg/ffprobe (must be none)"
ldd /usr/bin/ffmpeg /usr/bin/ffprobe | grep 'not found' || echo "none"
section "embedded mbedTLS/librist strings in ELF files of the ffmpeg closure"
for f in /usr/bin/ffmpeg /usr/bin/ffprobe /usr/lib/*-linux-gnu/libav*.so.*; do
  [ -f "$f" ] && strings -a "$f" 2>/dev/null | grep -Ei 'mbed ?tls|mbedtls_|librist|rist_' | head -3 | sed "s|^|$f: |"
done
echo "(none above means no embedded strings)"
section "ffmpeg -version / configuration"
ffmpeg -hide_banner -version
section "protocols"
ffmpeg -hide_banner -protocols 2>&1 | tr '\n' ' '; echo
section "codec/format/filter lists (count + sha256 of sorted names)"
d=$(mktemp -d)
for k in decoders encoders demuxers muxers filters bsfs; do
  ffmpeg -hide_banner -$k 2>/dev/null | awk 'f{print $2} /^ *------/{f=1}' | sort > "$d/$k"
  echo "$k count=$(wc -l < $d/$k) sha256=$(sha256sum < $d/$k | cut -d' ' -f1)"
  [ -n "${FFMPEG_LIST_DIR:-}" ] && cp "$d/$k" "$FFMPEG_LIST_DIR/$k.txt"
done
section "TLS-capable protocols present"
ffmpeg -hide_banner -protocols 2>&1 | tr ' ' '\n' | grep -Ex 'https|tls|rtmps|srt|rist' | sort | tr '\n' ' '; echo
section "rist protocol/demuxer lookup (expected unknown on candidate)"
ffmpeg -hide_banner -h protocol=rist 2>&1 | head -2
