#!/usr/bin/env python3
"""Experimental (Issue #76): synthetic runtime/codec probe run INSIDE a candidate image.

Usage: trixie_runtime_probe.py generate DIR | probe DIR OUT.json
Everything is synthetic; no network. Prints and writes a normalised JSON document so a
Bookworm and a Trixie image can be compared byte-for-byte on the same input files.
"""
from __future__ import annotations

import datetime
import json
import os
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

TAGS = ["-metadata", "title=Synthetic Title é中", "-metadata", "artist=Fox Test", "-metadata", "album=Album",
        "-metadata", "date=2026", "-metadata", "track=3/12"]
FILES = {  # name: ffmpeg args
    "t.flac": ["-c:a", "flac"], "t.mp3": ["-c:a", "libmp3lame", "-b:a", "128k"],
    "t.ogg": ["-c:a", "libvorbis"], "t.opus": ["-c:a", "libopus"], "t.wav": ["-c:a", "pcm_s16le"],
    "t.m4a": ["-c:a", "aac", "-movflags", "+faststart"], "t.alac.m4a": ["-c:a", "alac"],
    "t.mka": ["-c:a", "flac"],
}


def run(*cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def generate(d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    for name, args in FILES.items():
        run("ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
            *args, *TAGS, str(d / name))
    run("ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10",
        "-f", "lavfi", "-i", "sine=duration=1", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", "-shortest", str(d / "t.mp4"))
    run("ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10",
        "-f", "lavfi", "-i", "sine=duration=1", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "flac", "-shortest", str(d / "t.mkv"))
    print("generated", sorted(p.name for p in d.iterdir()))


def probe_file(path: Path) -> dict:
    out: dict = {}
    pr = run("ffprobe", "-v", "error", "-protocol_whitelist", "file", "-show_format", "-show_streams", "-of", "json", str(path))
    j = json.loads(pr.stdout)
    fmt = j["format"]
    out["format"] = {k: fmt.get(k) for k in ("format_name", "nb_streams", "probe_score")}
    out["format_tags"] = {k.lower(): v for k, v in sorted((fmt.get("tags") or {}).items())}
    out["duration_s"] = round(float(fmt.get("duration", 0)), 1)
    out["streams"] = [{k: s.get(k) for k in ("codec_name", "codec_type", "sample_rate", "channels", "width", "height", "pix_fmt")}
                      for s in j["streams"]]
    out["json_top_level_keys"] = sorted(j)
    dec = run("ffmpeg", "-nostdin", "-v", "error", "-xerror", "-protocol_whitelist", "file", "-i", str(path), "-f", "null", "-", check=False)
    out["full_decode_rc"] = dec.returncode
    out["full_decode_stderr"] = dec.stderr.strip()[:200]
    try:
        import mutagen
        m = mutagen.File(str(path), easy=True)
        out["mutagen"] = None if m is None else {"type": type(m).__name__, "length": round(m.info.length, 1),
                                                   "tags": {k: [str(x) for x in v] for k, v in sorted((m.tags or {}).items())
                                                            if k in ("title", "artist", "album", "date", "tracknumber")}}
    except Exception as exc:  # recorded as evidence, not hidden
        out["mutagen"] = f"ERR {type(exc).__name__}: {exc}"
    return out


def tls_probe() -> dict:
    """Loopback TLS using a throwaway self-signed certificate (cryptography is in the app requirements)."""
    import socket
    import threading
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    tmp = Path(tempfile.mkdtemp())
    (tmp / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    res: dict = {"openssl": ssl.OPENSSL_VERSION}

    def serve(min_v=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tmp / "c.pem", tmp / "k.pem")
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        def loop():
            try:
                c, _ = srv.accept()
                with ctx.wrap_socket(c, server_side=True) as s:
                    s.recv(1); s.sendall(b"k")
            except Exception:
                pass
        t = threading.Thread(target=loop, daemon=True); t.start()
        return srv, t

    def client(version=None, verify=True):
        srv, t = serve()
        ctx = ssl.create_default_context(cafile=str(tmp / "c.pem")) if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if not verify:
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        if version:
            ctx.minimum_version = ctx.maximum_version = version
        try:
            with socket.create_connection(srv.getsockname(), timeout=5) as raw, ctx.wrap_socket(raw, server_hostname="localhost") as s:
                s.send(b"x"); s.recv(1)
                return f"ok {s.version()} {s.cipher()[0]}"
        except Exception as exc:
            return f"fail {type(exc).__name__}"
        finally:
            srv.close()
    res["default_verified"] = client()
    res["tls1_3_only"] = client(ssl.TLSVersion.TLSv1_3)
    res["tls1_2_only"] = client(ssl.TLSVersion.TLSv1_2)
    try:
        res["tls1_1_only"] = client(ssl.TLSVersion.TLSv1_1, verify=False)
    except Exception as exc:
        res["tls1_1_only"] = f"unsupported {type(exc).__name__}"
    shutil.rmtree(tmp, ignore_errors=True)
    return res


def runtime() -> dict:
    out: dict = {"python": sys.version.split()[0], "uid": os.getuid(), "gid": os.getgid()}
    out["os_release"] = dict(l.rstrip().split("=", 1) for l in open("/etc/os-release") if "=" in l and l.startswith(("PRETTY_NAME", "VERSION_ID")))
    out["libc"] = run("ldd", "--version").stdout.splitlines()[0]
    out["ffmpeg"] = run("ffmpeg", "-version").stdout.splitlines()[0]
    con = sqlite3.connect(":memory:")
    out["sqlite_version"] = sqlite3.sqlite_version
    cur = con.cursor()
    cur.execute("create table t(id integer primary key, j text)")
    cur.execute("insert into t(j) values (?)", ('{"a":[1,2,3]}',))
    out["sqlite_json"] = cur.execute("select json_extract(j,'$.a[1]') from t").fetchone()[0]
    try:
        cur.execute("create virtual table f using fts5(x)"); cur.execute("insert into f values('hello world')")
        out["sqlite_fts5"] = cur.execute("select count(*) from f where f match 'hello'").fetchone()[0]
    except Exception as exc:
        out["sqlite_fts5"] = f"ERR {exc}"
    wal = Path(tempfile.mkdtemp()) / "w.db"
    c2 = sqlite3.connect(wal); out["sqlite_wal_mode"] = c2.execute("pragma journal_mode=wal").fetchone()[0]; c2.close()
    out["sqlite_compile_options_count"] = len(con.execute("pragma compile_options").fetchall())
    out["tls"] = tls_probe()
    return out


def main() -> int:
    if sys.argv[1] == "generate":
        generate(Path(sys.argv[2])); return 0
    d, outp = Path(sys.argv[2]), Path(sys.argv[3])
    res = {"runtime": runtime(), "files": {p.name: probe_file(p) for p in sorted(d.iterdir())}}
    outp.write_text(json.dumps(res, indent=1, sort_keys=True))
    print(json.dumps(res["runtime"], indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
