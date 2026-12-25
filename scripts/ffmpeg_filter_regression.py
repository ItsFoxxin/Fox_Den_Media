#!/usr/bin/env python3
"""Real-binary regression for the FFmpeg filter allowlist (Issue #76).

Runs the exact ffmpeg/ffprobe command forms the applications use (Media probe + full decode, Music probe + AAC remux)
against generated fixtures, plus malformed input, protocol/format whitelist and removed-capability checks, and writes a
JSON result. Run it once per binary (baseline and allowlisted) and then ``compare`` the two results:

    ffmpeg_filter_regression.py fixtures --ffmpeg ffmpeg --out DIR            # needs a full-filter ffmpeg
    ffmpeg_filter_regression.py run --ffmpeg F --ffprobe P --fixtures DIR --label NAME --out NAME.json [--uid 10001]
    ffmpeg_filter_regression.py compare BASELINE.json CANDIDATE.json --allowlist security/ffmpeg-filter-allowlist.txt

Only the standard library is used. The script never touches the network and writes only below --out/--fixtures.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

MEDIA_DEMUXERS = "mov,matroska,webm,avi,mpegts,mp3,flac,aac,wav,ogg,aiff,asf"  # apps/media/app/files.py DEMUXERS
MUSIC_DEMUXERS = "flac,mp3,aac,ogg,mov"  # apps/music/backend/src/foxden_music/audio.py FFMPEG_INPUT_RESTRICTIONS
CRASH = {-4, -6, -7, -8, -11, 132, 134, 135, 136, 139}

# name -> (extension, ffmpeg arguments after the lavfi inputs, kind)
SRC_A = ["-f", "lavfi", "-i", "sine=frequency=440:duration=1.5:sample_rate=44100"]
SRC_V = ["-f", "lavfi", "-i", "testsrc2=size=320x240:rate=25:duration=1.5"]
AUDIO = {
    "flac": ("flac", ["-c:a", "flac"]),
    "mp3": ("mp3", ["-c:a", "libmp3lame"]),
    "aac_adts": ("aac", ["-c:a", "aac"]),
    "m4a_aac": ("m4a", ["-c:a", "aac"]),
    "m4a_alac": ("m4a", ["-c:a", "alac"]),
    "ogg_vorbis": ("ogg", ["-c:a", "libvorbis"]),
    "ogg_opus": ("opus", ["-c:a", "libopus"]),
    "ogg_flac": ("oga", ["-c:a", "flac"]),
    "wav": ("wav", ["-c:a", "pcm_s16le"]),
    "wav_24bit_stereo": ("wav", ["-c:a", "pcm_s24le", "-ac", "2"]),
    "aiff": ("aiff", ["-c:a", "pcm_s16be"]),
    "wma": ("wma", ["-c:a", "wmav2"]),
    "mka_opus": ("mka", ["-c:a", "libopus"]),
    "mp2": ("mp2", ["-c:a", "mp2"]),
    "ac3_6ch": ("ac3", ["-c:a", "ac3", "-ac", "6", "-channel_layout", "5.1"]),
    "flac_48k_mono": ("flac", ["-c:a", "flac", "-ar", "48000", "-ac", "1"]),
    "flac_192k_s32": ("flac", ["-c:a", "flac", "-ar", "192000", "-sample_fmt", "s32"]),
    "wavpack": ("wv", ["-c:a", "wavpack"]),
}
VIDEO = {
    "mp4_mpeg4_aac": ("mp4", ["-c:v", "mpeg4", "-c:a", "aac"]),
    "ogv_theora_vorbis": ("ogv", ["-c:v", "libtheora", "-q:v", "5", "-c:a", "libvorbis"]),  # Theora video must keep decoding after --disable-libtheora (native decoder)
    "mkv_vp9_opus": ("mkv", ["-c:v", "libvpx-vp9", "-c:a", "libopus", "-deadline", "realtime"]),
    "webm_vp8_vorbis": ("webm", ["-c:v", "libvpx", "-c:a", "libvorbis", "-deadline", "realtime"]),
    "avi_mpeg4_mp3": ("avi", ["-c:v", "mpeg4", "-c:a", "libmp3lame"]),
    "ts_mpeg2_mp2": ("ts", ["-c:v", "mpeg2video", "-c:a", "mp2"]),
    "mp4_hevc_crop": ("mp4", ["-vf", "scale=1920:1080", "-c:v", "libx265", "-preset", "ultrafast", "-c:a", "aac"]),
    "mkv_av1": ("mkv", ["-c:v", "libaom-av1", "-cpu-used", "8", "-c:a", "flac"]),
    "mp4_yuv444": ("mp4", ["-vf", "format=yuv444p", "-c:v", "libx265", "-preset", "ultrafast", "-c:a", "aac"]),
    "mkv_10bit": ("mkv", ["-vf", "format=yuv420p10le", "-c:v", "libx265", "-preset", "ultrafast", "-c:a", "aac"]),
    "asf_wmv": ("asf", ["-c:v", "msmpeg4v3", "-c:a", "wmav2"]),
    "mp4_video_only": ("mp4", ["-an", "-c:v", "mpeg4"]),
    "mkv_two_audio": ("mkv", ["-c:v", "mpeg4", "-c:a", "flac"]),
    "mp4_subs_attached_pic": ("mp4", ["-c:v", "mjpeg", "-c:a", "aac"]),
}
# Display-matrix rotations that ffmpeg turns into transpose/hflip/vflip/rotate filters (applied to a stream copy).
ROTATIONS = {"rot90": 90, "rot180": 180, "rot270": 270, "rot33": 33, "rot0_vflip": 0}


def run(argv, *, uid=None, timeout=300, env=None):
    cmd = list(argv)
    if uid is not None:
        cmd = ["setpriv", "--reuid", str(uid), "--regid", str(uid), "--clear-groups", "--"] + cmd
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return {"rc": "timeout", "out": b"", "err": b""}
    return {"rc": proc.returncode, "out": proc.stdout, "err": proc.stderr}


def make_fixtures(ffmpeg: str, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    base = [ffmpeg, "-hide_banner", "-loglevel", "error", "-y", "-nostdin"]
    for name, (ext, args) in AUDIO.items():
        ok = run(base + SRC_A + args + [str(out / f"a_{name}.{ext}")])
        assert ok["rc"] == 0, (name, ok["err"][-300:])
    # Raw ADTS also as the Music remux source; plus a tagged cover-art style file.
    for name, (ext, args) in VIDEO.items():
        inputs = SRC_V + SRC_A
        if name == "mkv_two_audio":
            inputs += SRC_A + ["-map", "0:v", "-map", "1:a", "-map", "2:a"]
        elif name == "mp4_subs_attached_pic":
            inputs = SRC_V + SRC_A
        ok = run(base + inputs + args + ["-t", "1.5", str(out / f"v_{name}.{ext}")])
        assert ok["rc"] == 0, (name, ok["err"][-300:])
    for name, angle in ROTATIONS.items():
        src = out / "v_mp4_mpeg4_aac.mp4"
        cmd = base + ["-display_rotation", str(angle)] + ["-i", str(src), "-c", "copy", str(out / f"v_{name}.mp4")]
        if name == "rot0_vflip":
            cmd = base + ["-display_vflip", "-i", str(src), "-c", "copy", str(out / f"v_{name}.mp4")]
        ok = run(cmd)
        assert ok["rc"] == 0, (name, ok["err"][-300:])
    # Malformed input: truncations and corruption of real files, plus junk.
    for src_name in ("a_flac.flac", "a_mp3.mp3", "a_aac_adts.aac", "a_m4a_aac.m4a", "a_ogg_vorbis.ogg", "v_mp4_mpeg4_aac.mp4",
                     "v_mkv_vp9_opus.mkv", "v_avi_mpeg4_mp3.avi", "v_ts_mpeg2_mp2.ts", "v_rot90.mp4"):
        data = (out / src_name).read_bytes()
        stem, _, ext = src_name.rpartition(".")
        (out / f"bad_trunc_{stem}.{ext}").write_bytes(data[: len(data) // 2])
        flipped = bytearray(data)
        for index in range(len(flipped) // 3, len(flipped) // 3 + 4096, 17):
            flipped[index % len(flipped)] ^= 0xFF
        (out / f"bad_corrupt_{stem}.{ext}").write_bytes(bytes(flipped))
        (out / f"bad_header_{stem}.{ext}").write_bytes(bytes(256) + data[256:])
    (out / "bad_empty.mp4").write_bytes(b"")
    (out / "bad_junk.mkv").write_bytes(hashlib.sha256(b"seed").digest() * 4096)
    (out / "bad_text.mp3").write_text("not audio at all\n" * 100)
    (out / "bad_hls.m3u8").write_text("#EXTM3U\n#EXTINF:1,\nfile:///etc/passwd\n")
    (out / "bad_concat.ffconcat").write_text("ffconcat version 1.0\nfile /etc/passwd\n")
    (out / "bad_dash.mpd").write_text('<?xml version="1.0"?><MPD xmlns="urn:mpeg:dash:schema:mpd:2011"></MPD>')
    (out / "bad_dash_disguised.mp4").write_text('<?xml version="1.0"?><MPD xmlns="urn:mpeg:dash:schema:mpd:2011"></MPD>')
    (out / "bad_sdp.sdp").write_text("v=0\no=- 0 0 IN IP4 127.0.0.1\ns=x\nc=IN IP4 127.0.0.1\nm=audio 5004 RTP/AVP 0\n")


def media_probe(ffprobe, path):
    return [ffprobe, "-v", "error", "-protocol_whitelist", "file", "-format_whitelist", MEDIA_DEMUXERS, "-show_format",
            "-show_streams", "-of", "json", str(path)]


NOAUTOROTATE = False  # set by `run --noautorotate`: the Media full decode then passes -noautorotate (it only feeds a null sink)


def _rot():
    return ["-noautorotate"] if NOAUTOROTATE else []


def media_decode(ffmpeg, path):  # apps/media/app/files.py full decode
    return [ffmpeg, "-nostdin", "-v", "error", "-xerror", "-protocol_whitelist", "file", "-format_whitelist", MEDIA_DEMUXERS,
            *_rot(), "-i", str(path), "-map", "0:v?", "-map", "0:a?", "-f", "null", "-"]


def media_decode_hash(ffmpeg, path):  # same graph, but with a content hash so the two binaries can be compared bit for bit
    return [ffmpeg, "-nostdin", "-v", "error", "-xerror", "-protocol_whitelist", "file", "-format_whitelist", MEDIA_DEMUXERS,
            *_rot(), "-i", str(path), "-map", "0:v?", "-map", "0:a?", "-f", "streamhash", "-hash", "sha256", "-"]


def music_probe(ffprobe, path):  # apps/music/backend/src/foxden_music/audio.py
    return [ffprobe, "-v", "error", "-show_entries",
            "format=format_name,duration,bit_rate,size:stream=codec_name,duration,bit_rate,sample_rate,bits_per_sample,"
            "bits_per_raw_sample,channels,codec_type:stream_disposition=attached_pic", "-of", "json", "-protocol_whitelist", "file",
            "-format_whitelist", MUSIC_DEMUXERS, "-i", str(path)]


def music_remux(ffmpeg, path, dest):  # apps/music/backend/src/foxden_music/pipeline.py _remux_raw_aac
    return [ffmpeg, "-nostdin", "-v", "error", "-n", "-protocol_whitelist", "file", "-format_whitelist", "aac", "-i", str(path),
            "-map", "0:a:0", "-map_metadata", "-1", "-c:a", "copy", "-movflags", "+faststart", str(dest)]


def norm(text: bytes) -> str:
    return re.sub(r"(/[\w./-]+)", "<path>", re.sub(r"0x[0-9a-f]+", "0x?", text.decode("utf-8", "replace")))[-300:]


def main_run(args) -> int:
    fixtures, work = Path(args.fixtures), Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    uid = args.uid
    global NOAUTOROTATE
    NOAUTOROTATE = args.noautorotate
    os.chmod(work, 0o700)
    if uid is not None:
        os.chown(work, uid, uid)  # only the non-root test user (and root) may write here
    results = {"label": args.label, "uid": uid, "noautorotate": bool(args.noautorotate), "checks": {}}
    ffmpeg, ffprobe = args.ffmpeg, args.ffprobe

    def record(name, ok, detail=""):
        results["checks"][name] = {"ok": bool(ok), "detail": detail}

    names = sorted(p.name for p in fixtures.iterdir() if p.is_file())
    for name in names:
        good = not name.startswith("bad_")
        path = fixtures / name
        for label, cmd in (("media_probe", media_probe(ffprobe, path)), ("media_decode", media_decode(ffmpeg, path)),
                           ("music_probe", music_probe(ffprobe, path))):
            r = run(cmd, uid=uid)
            crashed = r["rc"] in CRASH or r["rc"] == "timeout"
            results["checks"][f"{label}:{name}"] = {"ok": not crashed, "rc": r["rc"], "stderr": norm(r["err"]),
                                                     "stdout_sha": hashlib.sha256(r["out"]).hexdigest()[:16]}
        h = run(media_decode_hash(ffmpeg, path), uid=uid)
        results["checks"][f"decode_hash:{name}"] = {"ok": h["rc"] != "timeout" and h["rc"] not in CRASH, "rc": h["rc"],
                                                     "hash": hashlib.sha256(h["out"]).hexdigest()[:32], "stderr": norm(h["err"])}
    # Music lossless AAC wrap, the only stream-copy path.
    for name in names:
        if name == "a_aac_adts.aac" or name.startswith("bad_") and name.endswith(".aac"):
            dest = work / f"remux_{name}.m4a"
            dest.unlink(missing_ok=True)
            r = run(music_remux(ffmpeg, fixtures / name, dest), uid=uid)
            size = dest.stat().st_size if dest.exists() else 0
            probe = run(music_probe(ffprobe, dest), uid=uid) if size else {"out": b""}
            results["checks"][f"music_remux:{name}"] = {"ok": r["rc"] not in CRASH, "rc": r["rc"], "size": size,
                                                         "probe_sha": hashlib.sha256(probe["out"]).hexdigest()[:16]}
    # Whitelist enforcement (must refuse regardless of the build).
    for label, cmd in {
        "protocol_http": [ffprobe, "-v", "error", "-protocol_whitelist", "file", "-i", "http://127.0.0.1:1/x.mp4"],
        "protocol_concat": media_probe(ffprobe, "concat:/etc/hostname|/etc/hostname"),
        "protocol_subfile": media_probe(ffprobe, "subfile,,start,0,end,100,,:/etc/hostname"),
        "format_concat_demuxer": media_probe(ffprobe, fixtures / "bad_concat.ffconcat"),
        "format_hls": media_probe(ffprobe, fixtures / "bad_hls.m3u8"),
        "format_sdp": media_probe(ffprobe, fixtures / "bad_sdp.sdp"),
        "format_dash_disguised": media_probe(ffprobe, fixtures / "bad_dash_disguised.mp4"),
    }.items():
        r = run(cmd, uid=uid)
        results["checks"][f"whitelist:{label}"] = {"ok": r["rc"] not in (0,) + tuple(CRASH) and r["rc"] != "timeout", "rc": r["rc"],
                                                    "stderr": norm(r["err"])}
    # Reported capability facts (differ by design between builds; compare() interprets them).
    flt = run([ffmpeg, "-hide_banner", "-filters"], uid=uid)
    listed = sorted(set(re.findall(r"^\s[TSC.]{3}\s(\S+)\s", flt["out"].decode(), re.M)))
    results["filters"] = listed
    probes = {}
    for label, extra in {
        "vf_hflip": ["-vf", "hflip"], "vf_scale_user": ["-vf", "scale=160:120"], "af_aecho": ["-af", "aecho=0.8:0.9:1000:0.3"],
        "af_volume": ["-af", "volume=0.5"], "vf_overlay_lavfi": ["-filter_complex", "[0:v][0:v]overlay"],
        "lavfi_source_testsrc": None, "lavfi_source_sine": None, "lavfi_source_color": None, "lavfi_anullsrc": None,
    }.items():
        if extra is None:
            spec = {"lavfi_source_testsrc": "testsrc=d=0.2", "lavfi_source_sine": "sine=d=0.2", "lavfi_source_color": "color=c=red:d=0.2",
                    "lavfi_anullsrc": "anullsrc=d=0.2"}[label]
            cmd = [ffmpeg, "-nostdin", "-v", "error", "-f", "lavfi", "-i", spec, "-f", "null", "-"]
        else:
            cmd = [ffmpeg, "-nostdin", "-v", "error", "-i", str(fixtures / "v_mp4_mpeg4_aac.mp4"), *extra, "-f", "null", "-"]
        r = run(cmd, uid=uid)
        probes[label] = {"rc": r["rc"], "stderr": norm(r["err"])}
    results["capabilities"] = probes
    sec = {}
    for flag in ("-bsfs", "-codecs", "-demuxers", "-muxers", "-protocols", "-devices"):
        r = run([ffmpeg, "-hide_banner", flag], uid=uid)
        sec[flag] = hashlib.sha256(r["out"]).hexdigest()[:16] + f":{len(r['out'].splitlines())}"
    results["inventories"] = sec
    names_by_flag = {}
    for flag in ("-bsfs", "-encoders", "-decoders", "-demuxers", "-muxers", "-protocols"):
        r = run([ffmpeg, "-hide_banner", flag], uid=uid)
        text = r["out"].decode(errors="replace")
        if flag == "-bsfs":
            names = [line.strip() for line in text.split("Bitstream filters:", 1)[-1].splitlines() if line.strip()]
        elif flag == "-protocols":
            names = [line.strip() for line in text.splitlines() if line.startswith("  ")]
        else:
            names = re.findall(r"^\s[A-Z.]{6}\s(\S+)\s", text, re.M) or re.findall(r"^\s[A-Z. ]{2,3}\s(\S+)\s", text, re.M)
        names_by_flag[flag] = sorted(set(names))
    results["names"] = names_by_flag
    Path(args.out).write_text(json.dumps(results, indent=1, sort_keys=True))
    bad = [k for k, v in results["checks"].items() if not v["ok"]]
    print(f"{args.label}: {len(results['checks'])} checks, {len(bad)} crash/timeout/whitelist failures, {len(listed)} filters")
    for key in bad:
        print("  FAIL", key, results["checks"][key].get("rc"))
    return 1 if bad else 0


def main_compare(args) -> int:
    base, cand = (json.loads(Path(p).read_text()) for p in (args.baseline, args.candidate))
    allow = {line.strip() for line in Path(args.allowlist).read_text().splitlines() if line.strip() and not line.startswith("#")}
    problems = []
    if set(cand["filters"]) != allow:
        problems.append(f"candidate filter list differs from allowlist: extra={sorted(set(cand['filters']) - allow)} missing={sorted(allow - set(cand['filters']))}")
    drift = 0
    for key, b in base["checks"].items():
        c = cand["checks"].get(key)
        if c is None:
            problems.append(f"missing check {key}")
            continue
        for field in ("rc", "hash", "stdout_sha", "size", "probe_sha"):
            if b.get(field) != c.get(field):
                drift += 1
                problems.append(f"{key}: {field} baseline={b.get(field)} candidate={c.get(field)}")
        if b.get("stderr") != c.get("stderr") and b.get("rc") == c.get("rc"):
            problems.append(f"{key}: stderr differs (same rc)")
    removed = {k: (base["capabilities"][k]["rc"], cand["capabilities"][k]["rc"]) for k in base["capabilities"]
               if base["capabilities"][k]["rc"] != cand["capabilities"][k]["rc"]}
    print(f"compared {len(base['checks'])} checks; behavioural drift items: {drift}")
    print(f"baseline filters: {len(base['filters'])}; candidate filters: {len(cand['filters'])}")
    print("capability probes that changed (baseline rc, candidate rc):", json.dumps(removed, sort_keys=True))
    print("inventories identical (codecs/demuxers/muxers/protocols/bsfs/devices):",
          {k: base["inventories"][k] == cand["inventories"][k] for k in base["inventories"]})
    expected = {tuple(item.split(":", 1)) for item in args.expect_removed}
    for flag in sorted(base.get("names", {})):
        gone = set(base["names"][flag]) - set(cand.get("names", {}).get(flag, []))
        new = set(cand.get("names", {}).get(flag, [])) - set(base["names"][flag])
        want = {name for f, name in expected if f == flag}
        print(f"inventory {flag}: removed={sorted(gone)} added={sorted(new)}")
        if gone != want or new:
            problems.append(f"inventory {flag}: removed={sorted(gone)} (expected {sorted(want)}) added={sorted(new)}")
    for flag, name in expected:
        if name not in base.get("names", {}).get(flag, []):
            problems.append(f"expected removal {flag}:{name} was not present in the baseline")
    for item in problems:
        print("PROBLEM", item)
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("fixtures")
    p.add_argument("--ffmpeg", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("run")
    p.add_argument("--ffmpeg", required=True)
    p.add_argument("--ffprobe", required=True)
    p.add_argument("--fixtures", required=True)
    p.add_argument("--label", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--work", default="/tmp/ffmpeg-regression-work")
    p.add_argument("--uid", type=int, default=None, help="run every command as this non-root uid via setpriv")
    p.add_argument("--noautorotate", action="store_true", help="pass -noautorotate on the Media full-decode commands")
    p = sub.add_parser("compare")
    p.add_argument("baseline")
    p.add_argument("candidate")
    p.add_argument("--allowlist", required=True)
    p.add_argument("--expect-removed", action="append", default=[], metavar="FLAG:NAME",
                   help="inventory entry that must be absent in the candidate and present in the baseline, e.g. -bsfs:setts or -encoders:libtheora")
    args = parser.parse_args()
    if args.cmd == "fixtures":
        make_fixtures(args.ffmpeg, Path(args.out))
        return 0
    return main_run(args) if args.cmd == "run" else main_compare(args)


if __name__ == "__main__":
    sys.exit(main())
