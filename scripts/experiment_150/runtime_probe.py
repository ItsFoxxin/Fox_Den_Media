#!/usr/bin/env python3
"""EXPERIMENT #150 (DO NOT MERGE): exercise real Music/Media FFmpeg code paths.

usage: experiment_150_runtime_probe.py {music|media|tls}
music/media need the matching application's dependencies on PYTHONPATH (src dir / app parent).
Synthetic inputs only; everything is written under a temporary directory.
"""
from __future__ import annotations

import http.server
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

FF = "ffmpeg"
RESULTS: list[tuple[str, bool, str]] = []


def gen(out: Path, *args: str, src: str = "sine=frequency=440:duration=2") -> Path:
    cmd = [FF, "-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi", "-i", src, *args, str(out)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise RuntimeError(f"sample generation failed: {r.stderr[-300:]}")
    return out


def check(name: str, fn) -> None:
    try:
        detail = fn()
        RESULTS.append((name, True, str(detail or "")))
    except Exception as exc:  # noqa: BLE001 - report every failure
        RESULTS.append((name, False, f"{type(exc).__name__}: {str(exc)[:300]}"))


def audio_samples(tmp: Path) -> dict[str, Path]:
    s = {}
    s["flac"] = gen(tmp / "a.flac", "-c:a", "flac")
    s["mp3"] = gen(tmp / "a.mp3", "-c:a", "libmp3lame", "-b:a", "192k")
    s["m4a-aac"] = gen(tmp / "a-aac.m4a", "-c:a", "aac", "-b:a", "128k")
    s["m4a-alac"] = gen(tmp / "a-alac.m4a", "-c:a", "alac")
    s["ogg-vorbis"] = gen(tmp / "a.ogg", "-c:a", "libvorbis")
    s["opus"] = gen(tmp / "a.opus", "-c:a", "libopus")
    s["wav"] = gen(tmp / "a.wav", "-c:a", "pcm_s16le")
    s["aiff"] = gen(tmp / "a.aiff", "-c:a", "pcm_s16be")
    s["aac-adts"] = gen(tmp / "a.aac", "-c:a", "aac", "-f", "adts")
    return s


def run_music() -> None:
    from foxden_music.audio import inspect_audio
    from foxden_music.config import Settings
    from foxden_music.metadata import NormalizedTrackMetadata, read_tag_hints, write_tags
    from foxden_music.pipeline import _remux_raw_aac

    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        settings = Settings(_env_file=None, app_environment="test", config_dir=tmp / "c", staging_dir=tmp / "s",
                            music_dir=tmp / "m", database_url=f"sqlite:///{tmp / 'x.db'}",
                            csrf_secret="x" * 40)
        samples = audio_samples(tmp)
        for name, path in samples.items():
            if name in {"aac-adts", "wav", "aiff"}:  # raw ADTS is covered by the remux check; WAV/AIFF are not Music import formats
                continue
            check(f"music inspect_audio {name}", lambda p=path: (lambda r: f"{r.container} {r.codec} {r.duration_seconds:.2f}s")(inspect_audio(p, settings)))
        out = tmp / "wrapped.m4a"
        check("music _remux_raw_aac ADTS->M4A", lambda: (_remux_raw_aac(settings, samples["aac-adts"], out), out.stat().st_size)[1])
        check("music inspect remuxed M4A", lambda: inspect_audio(out, settings).codec if out.exists() else "missing")
        for name in ("flac", "mp3", "m4a-aac"):
            def tag(p=samples[name]):
                write_tags(p, NormalizedTrackMetadata(title="Probe Café 여우별", artist="CI", album_artist="CI", album="A",
                                                      track_number=1, track_total=1, disc_number=1, disc_total=1,
                                                      release_date="2026-10-14", year=2026), None)
                hints = read_tag_hints(p)
                assert "Probe" in str(hints), hints
                return "tag round-trip ok"
            check(f"music metadata write/read {name}", tag)


def run_media() -> None:
    from app.config import Settings
    from app.files import probe

    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        settings = Settings()
        settings.full_decode = True
        video = "testsrc=size=320x240:rate=15:duration=2"
        cases = {
            "mp4 h264+aac": ("v.mp4", ["-f", "lavfi", "-i", "sine=duration=2", "-c:v", "libx264", "-c:a", "aac", "-shortest"]),
            "mkv vp9+opus": ("v.mkv", ["-f", "lavfi", "-i", "sine=duration=2", "-c:v", "libvpx-vp9", "-c:a", "libopus", "-shortest"]),
            "webm vp8+vorbis": ("v.webm", ["-f", "lavfi", "-i", "sine=duration=2", "-c:v", "libvpx", "-c:a", "libvorbis", "-shortest"]),
            "avi mpeg4+mp3": ("v.avi", ["-f", "lavfi", "-i", "sine=duration=2", "-c:v", "mpeg4", "-c:a", "libmp3lame", "-shortest"]),
            "ts h264+aac": ("v.ts", ["-f", "lavfi", "-i", "sine=duration=2", "-c:v", "libx264", "-c:a", "aac", "-shortest"]),
            "mp4 hevc": ("h.mp4", ["-c:v", "libx265", "-x265-params", "log-level=none"]),
            "mkv av1 (svt)": ("av1.mkv", ["-c:v", "libsvtav1"]),
            "asf wmv2+wma": ("v.wmv", ["-f", "lavfi", "-i", "sine=duration=2", "-c:v", "wmv2", "-c:a", "wmav2", "-shortest"]),
        }
        for name, (fname, args) in cases.items():
            def one(fname=fname, args=args):
                path = tmp / fname
                gen(path, *args, src=video)
                info = probe(path, settings)
                return f"{info['codecs']} {info['duration']:.1f}s {info['validation']}"
            check(f"media probe+full decode {name}", one)
        for name, (fname, _a) in {"audio flac": ("a.flac", 0), "audio mp3": ("a.mp3", 0)}.items():
            check(f"media probe+full decode {name}", lambda fname=fname: (
                gen(tmp / fname, "-c:a", "flac" if fname.endswith("flac") else "libmp3lame"),
                probe(tmp / fname, settings)["codecs"])[1])


def run_tls() -> None:
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp / "k.pem"),
                        "-out", str(tmp / "c.pem"), "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (tmp / "www").mkdir()
        gen(tmp / "www" / "x.flac", "-c:a", "flac")
        class H(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k): super().__init__(*a, directory=str(tmp / "www"), **k)
            def log_message(self, *a): pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(tmp / "c.pem", tmp / "k.pem")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"https://localhost:{srv.server_address[1]}/x.flac"
        def probe_url(extra):
            r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=format_name,duration", "-of", "json", *extra, url],
                               capture_output=True, text=True, timeout=60)
            return r
        def ok():
            r = probe_url(["-tls_verify", "1", "-ca_file", str(tmp / "c.pem")])
            assert r.returncode == 0, r.stderr[-300:]
            return json.loads(r.stdout)["format"]["format_name"]
        def untrusted_rejected():
            r = probe_url(["-tls_verify", "1"])
            assert r.returncode != 0, "self-signed certificate was accepted without a CA file"
            return "rejected as expected"
        check("ffprobe https with trusted CA (TLS via gnutls)", ok)
        check("ffprobe https rejects untrusted self-signed cert", untrusted_rejected)
        srv.shutdown()


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    {"music": run_music, "media": run_media, "tls": run_tls}[mode]()
    width = max(len(n) for n, *_ in RESULTS)
    for name, passed, detail in RESULTS:
        print(f"{'PASS' if passed else 'FAIL'}  {name:<{width}}  {detail}")
    failed = [n for n, p, _ in RESULTS if not p]
    print(f"SUMMARY mode={mode} passed={len(RESULTS) - len(failed)} failed={len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
