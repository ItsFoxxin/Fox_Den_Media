# Experiment #150: removing librist/mbedTLS from the Music and Media images

**Status: EXPERIMENT, DO NOT MERGE. No adoption, base change, custom-FFmpeg adoption, publication or vulnerability disposition is authorized.**
Issue #150, parent #76, related PR #146 (Trixie), #121, #127. Base: `dev` 3eb69e33eae8d60cac8b5298a3e72573057a83a3. `VERSION` and `CHANGELOG.md` are untouched.

## Result in one paragraph

On both Bookworm and Trixie the dependency chain is `ffmpeg -> libavformat -> librist4 -> libmbedcrypto` (and `libcjson1`), and `libavformat` itself declares the `librist4` dependency, so **no supported Debian package selection removes it** (NO-GO). Rebuilding Debian's own ffmpeg source package with only `--enable-librist` removed produces a dpkg-tracked, scanner-visible package set with no librist, mbedTLS or cJSON anywhere. Music and Media functionality probed here is unchanged, and the same-DB scan shows only removals. It is a **CONDITIONAL GO as an experiment only**, because it needs a self-maintained rebuild of ffmpeg for every future Debian ffmpeg security update.

## 1. Dependency graph (verified in images built from the repo's own apt layer)

| Fact | Bookworm (ffmpeg 7:5.1.9-0+deb12u1) | Trixie (7:7.1.6-0+deb13u1) |
|---|---|---|
| Reverse deps of `librist4` | `libavformat59` only | `libavformat61` (hard Depends) |
| Reverse deps of `libmbedcrypto` | `librist4` only (`libmbedcrypto7` 2.28.3-1) | `librist4` (`libmbedcrypto16` 3.6.6-0.1~deb13u1) |
| ffmpeg/ffprobe/libavformat/libavfilter/libavdevice link | `librist.so.4`, `libmbedcrypto.so.7` | same pattern |
| TLS used for `https`/`tls`/`rtmps` | GnuTLS (libgnutls30), not mbedTLS | GnuTLS |
| Why mbedTLS is present | only as librist's crypto backend | same |

Other checked alternatives: `libavformat-extra59` does not drop the dependency; no bookworm-backports ffmpeg was found (backports index may not have loaded, UNVERIFIED); Ubuntu 24.04 `libavformat60` also depends on `librist4`; Alpine and static-build vendors could not be reached from the session (egress), so they are UNVERIFIED desk options only.

Application usage (source review): Music runs `ffprobe` (`audio.py`) and `ffmpeg -c:a copy` ADTS-to-M4A remux (`pipeline.py`); Media runs `ffprobe` and a full `ffmpeg -f null` decode with `-protocol_whitelist file` and a demuxer whitelist (`files.py`). Neither uses RIST, SRT, RTMP, network inputs or mbedTLS. The Python side imports no FFmpeg bindings. This is code review plus the runtime results below; it does not prove no operator ever passes a network URL through other tooling.

## 2. Candidates and recommendation

| Candidate | Verdict | Why |
|---|---|---|
| A. Debian package selection or dependency reduction | **NO-GO** | `libavformat` hard-depends on `librist4` on Bookworm and Trixie. Force-removing it breaks the dynamic link. |
| B. Drop application-level FFmpeg | **NO-GO** | Media needs full audio/video decoding; Music needs ffprobe and AAC remux. Nothing safe to drop. |
| C. Alternative distributions (jellyfin-ffmpeg, static builds, Alpine) | **UNVERIFIED / not recommended** | Hosts not reachable; different provenance, trust and patch model; static builds would bundle their own libraries, risking exactly the scanner-hiding problem. |
| D. Debian-source rebuild without librist (`scripts/experiment_150/`) | **CONDITIONAL GO (experimental only)** | Works on both suites, 0 added findings, removes the 5 mbedTLS criticals on Bookworm and the 2 on Trixie. Maintenance burden below. |

## 3. How candidate D is built and why it is not scanner suppression

`build_ffmpeg_without_librist.sh` runs `apt-get source ffmpeg` from the suite's signed Debian repositories, deletes the `--enable-librist` configure flag and the `librist-dev` build dependency, appends `+fdm1` to the version, and runs `dpkg-buildpackage -b` (build deps from `apt-get build-dep`). Nothing else changes. The packages keep their names, are installed with dpkg, and Trivy still reports their ffmpeg CVEs (253 package rows unchanged on Bookworm, including critical CVE-2026-135736). Packages and files named `librist*`/`libmbed*`/`libcjson*` are absent from the image, no installed ELF in the ffmpeg closure links or embeds them, and `ldd` shows no unresolved library.

## 4. Results (local run, Trivy 0.76.2, one DB: UpdatedAt 2026-12-16T19:08:46Z for every comparison)

Image layers are the first-party apt layer only (Bookworm: the media Dockerfile's apt step on `python:3.12.15-slim-bookworm`; Trixie: PR #146 head 532bff5's apt step on digest sha256:5b5fe805...15016). The Python layer adds no OS findings.

| | Bookworm baseline | Bookworm candidate | Trixie baseline | Trixie candidate |
|---|---|---|---|---|
| CRITICAL / HIGH rows | 19 / 538 | 14 / 529 | 3 / 81 | 1 / 76 |
| Rows removed / added | | 69 / 0 | | 49 / 0 |
| Removed criticals | | CVE-2025-47917, -34873, -34875, CVE-2026-115490, -116375 (libmbedcrypto7) | | CVE-2026-115490, -116375 (libmbedcrypto16) |
| Other removed HIGH | | 4 mbedTLS + 5 libcjson1 | | 5 libcjson1 |
| Remaining criticals | | zlib 45853, libaom 6879, sqlite 7458, glib 58016, libxml2 6653, ffmpeg 135736 | | libxml2 6653 |

No severity changes and no new rows. The codec, encoder, demuxer, muxer, filter and bsf lists are byte-identical between baseline and candidate on both suites. The only capability change is the `rist` protocol. `https`, `tls`, `rtmps`, `srt` remain.

Runtime proof inside each image: the Music suite (319 passed, 2 Windows-only skips, including real-ffmpeg/ffprobe/Mutagen integration) on Bookworm baseline, Bookworm candidate and Trixie candidate; the runtime probe on all four images (11/11 Music inspect, ADTS remux, FLAC/MP3/M4A tag round trips; 10/10 Media probe plus full decode for mp4 H.264, mkv VP9/Opus, webm VP8/Vorbis, avi MPEG-4, ts, HEVC, AV1, WMV, FLAC, MP3; 2/2 HTTPS-with-trusted-CA works and an untrusted certificate is rejected). Filesystem size (`du /usr`) is unchanged (556 MB Bookworm, 543 MB Trixie).

**Not tested:** the full first-party Docker builds (pip layers), container startup and effective identity of the real Music/Media services (the apt layer is identical to dev, but only the probes and tests above ran against the candidate FFmpeg), Portal, a Trixie-baseline Music pytest run, RIST/SRT/RTMP streaming (intentionally excluded), other architectures, and bit-for-bit reproducibility of the `.deb` files.

## 5. Costs and risks

- **Patch burden:** every Debian ffmpeg update (new DSA/point release) must be rebuilt and re-verified by us. The `+fdm1` suffix sorts above the same upstream revision, but a *newer* Debian ffmpeg version would sort above our package, so a plain `apt-get upgrade` or `--only-upgrade` would silently reinstate librist. Any adoption would need an apt pin or a version guard that fails the build.
- **Provenance:** source comes from the signed Debian archive; the binaries are ours and unsigned. Release provenance (R3/R4) would have to attest the build.
- **Build time:** about 8 minutes on a 4-core machine per suite plus build dependencies; it would be added to each image build unless debs are cached.
- **Scanner remains honest:** ffmpeg's own critical CVE-2026-135736 and the ~250 other FFmpeg rows are not addressed by this change.
- **Licensing:** configuration unchanged apart from librist (GPL build already); no new components.
- **Supply-chain:** replaces a vendor-maintained package with a locally rebuilt one; needs owner policy approval, which this experiment does not request.

## 6. Reproduction

`scripts/experiment_150/run_evidence.sh <bookworm|trixie> <base image> <workdir>` and the `Experiment 150` workflow (workflow_dispatch or PR path filter) print all of the above to the job log. The workflow's Trixie job uses the generic layer (no #146 only-upgrade guards), so its absolute counts can differ from the table by a few unrelated rows; the baseline-to-candidate delta is the evidence.
