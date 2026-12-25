# FFmpeg filter allowlist (Issue #76, 0.17.0; follow-ups evaluated in 0.18.0)

Status: **DRAFT, capability-removing, needs explicit owner approval before it is merged or activated.** Evidence below was
produced on 2026-12-24 against Debian trixie `ffmpeg 7:7.1.6-0+deb13u1`, rebuilt as `+fdm1`, stacked on PR #189 (head `68db3cc`).

## What changes

The shared `ffmpeg-builder` stage (identical in `apps/media/Dockerfile` and `apps/music/backend/Dockerfile`) adds to Debian's
`debian/rules`: `--disable-filters --enable-filter=<allowlist>` (the `CONFIG +=` line is inserted after the existing
`--disable-sndio` line and **asserted with `grep -q`**, so a changed Debian packaging layout fails the build instead of
silently shipping every filter), `--disable-opencl` and `--disable-libglslang` (they exist only for filters; glslang objects
would otherwise be built but never linked). Codecs, demuxers, muxers, protocols, devices and bitstream filters are unchanged
(checked: identical `-codecs/-demuxers/-muxers/-protocols/-bsfs/-devices` listings). The runtime stage fails closed unless
`ffmpeg -filters` equals `security/ffmpeg-filter-allowlist.txt` exactly.

## The allowlist (19 filters, down from 550) and why each is there

Derived from `fftools/ffmpeg_filter.c` and libavfilter format negotiation in the 7.1.6 source, then confirmed by the real-binary matrix:

| Filter | Why it is needed |
|---|---|
| `buffer`, `buffersink`, `abuffer`, `abuffersink` | Source/sink of every ffmpeg filtergraph (always built; not removable) |
| `null`, `anull` | The empty graph ffmpeg builds when no `-vf/-af` is given |
| `format`, `aformat` | Output pixel/sample format constraints for the `-f null`/`streamhash` encoders |
| `scale` | Auto-inserted by negotiation for pixel format conversion (`auto_scale_*`) |
| `aresample` | Auto-inserted for sample format / rate / channel layout conversion (`auto_aresample_*`; seen on AAC and AC-3 input) |
| `crop` | Container/bitstream cropping (e.g. 1920x1088 coded HEVC/H.264 shown as 1080) is applied as a `crop` filter in ffmpeg 7.1 |
| `transpose`, `hflip`, `vflip`, `rotate` | Auto-rotation from a display matrix (phone video: 90/270 = transpose, 180 = hflip+vflip, other angles = rotate) |
| `trim`, `atrim` | Forced on by FFmpeg's configure; ffmpeg inserts them only for `-ss/-t`, which the applications do not use |
| `color`, `sine` | Only so `scripts/smoke_containers.py` (strict) and tests can synthesize media with `-f lavfi`. **Optional**: drop both if the smoke test is moved to a checked-in fixture |

The Music pipeline needs no filter at all (`ffprobe`, and `-c:a copy` M4A remux builds no filtergraph); Media's full decode
(`-map 0:v? -map 0:a? -f null -`) is the only user, through the auto-inserted set above.

## Removed capabilities (explicit)

Everything not listed above is gone from the shipped `ffmpeg`/`ffprobe`/libavfilter. `-vf`/`-af`/`-filter_complex`/`-lavfi` still parse, but only the 19
allowlisted filters can be named in them (e.g. `-vf scale`, `-vf hflip`, `-af aresample` still work); every other filter is gone, including audio effects (volume, loudnorm, aecho, equalizer, ...), video effects (overlay, drawtext,
subtitles, fps, eq, thumbnail, ...), `movie`/`amovie`, `amix`, `concat`, `showwaves`/`showspectrum`, test sources (`testsrc`,
`anullsrc`, `nullsrc`, ...), and every OpenCL/CUDA/Vulkan/VAAPI/QSV/libplacebo/zscale/vidstab/LADSPA/LV2/frei0r/rubberband
filter. OpenCL and glslang support is gone. No application command uses any of it (`tests/platform/test_ffmpeg_filter_allowlist.py`
fails if application code ever passes `-vf/-af/-filter_complex/-lavfi/-bsf`). A rotated-video or cropped-stream decode still works
(covered by the matrix). OpenCL/GPU filter support cannot be added later without a new allowlist decision. Runtime packages no longer installed because libavfilter no longer links them: libglib2.0-0t64,
libharfbuzz0b, libfribidi0, libgraphite2-3, libplacebo349, libvulkan1, ocl-icd-libopencl1, libvidstab1.1, libzimg2, librubberband2,
libmysofa1, libflite1, libbs2b0, liblilv/serd/sord/sratom/zix, libfftw3-double3, libatomic1 (20 packages; image 554 -> 460 MB Media, 660 -> 567 MB Music).

## Vulnerability reduction

**Scanner findings do not disappear.** This change removes vulnerable *functionality* (code that is no longer built), not scanner rows: the High/Unknown FFmpeg findings still appear in every scan because Trivy matches on package version. What changes is that the vulnerable implementation is provably absent for 38 of them, which is evidence the verifier can accept after per-finding records are produced.

* **Scanner rows are version based**: the same-DB Trivy 0.76.2 scan (identical DB, `--skip-db-update`) of the #189 images
  versus these images shows **no change in High/Unknown rows** (Media 61 H / 442 U both; Music the same). Only 13 rows disappear
  (libglib2.0-0t64 and libatomic1, MEDIUM 11 / LOW 2, because the packages are no longer installed). Do not expect Trivy alone to clear FFmpeg findings.
* **What does change is provable absence** (the verifier accepts `vulnerable-implementation-absent`). Of the 47 FFmpeg ids in
  `research/issue-76/per-finding-research-dev-ed4cac02-2026-12-24.csv`, the vulnerable object is compiled into the baseline
  `libavfilter`/`libavcodec`/`libswscale` build for 38 of them and is **not built** after this change (per-CVE object table in the
  report). 4 more were already absent (CVE-2026-150003, -151027, -156395 not in the 7.1.6 source; -156408 lensfun not built).
  5 remain built: CVE-2026-150646 (libswscale core), -154765 (H.263 encoder; upstream range excludes 7.1.6, needs a range proof),
  -154768 (big-endian only, h274), -155675 (setts bitstream filter), -151033 (hflip, kept for auto-rotation).
* Follow-ups evaluated in 0.18.0 (see "0.18.0 follow-up evaluation" below): `--disable-bsf=setts` and `--disable-libtheora` are done (owner approval pending);
  `-noautorotate` is **not** a build-level reduction (FFmpeg's `configure` forces `hflip`, `rotate`, `transpose` and `vflip` on for the `ffmpeg` binary) and is not adopted.
* The per-CVE `vulnerable-implementation-absent` evidence records and signed dispositions still have to be produced against the real
  release digests (R4); this change makes them *possible*, it does not create them.

## Maintenance implications

* One reviewed list (`security/ffmpeg-filter-allowlist.txt`), mirrored in both Dockerfiles (builder flag + runtime guard); the test suite
  fails if any of the three copies diverge. Future filter CVEs of the same kind need no work; a *new* needed filter means: owner approval,
  edit the three places, rerun the matrix.
* A Debian FFmpeg update that changes `debian/rules` makes the builder `grep` assertions fail (intended); one that makes ffmpeg auto-insert
  another filter shows up as a failing decode in the matrix and the image smoke test, not in production.
* Applications must not start using filters (e.g. loudness normalisation, thumbnails, waveform images) without extending the allowlist.
* CI note (not wired in): the regression script needs a full-filter baseline ffmpeg to generate fixtures, so it is a documented **pre-release/pre-activation step**, not a CI job. In CI the allowlist is enforced by the static tests, the builder `grep` asserts and the runtime `ffmpeg -filters` guard. The Python app suites use the Debian FFmpeg from `scripts/ci_install_ffmpeg.sh`, not the image build; the image-level checks are the runtime guard and `scripts/smoke_containers.py`.

## Reproducing the regression

```
# fixtures need a full-filter ffmpeg (the baseline build); runs as uid 10001 via setpriv
python scripts/ffmpeg_filter_regression.py fixtures --ffmpeg ffmpeg --out /fx
python scripts/ffmpeg_filter_regression.py run --ffmpeg ffmpeg --ffprobe ffprobe --fixtures /fx --label baseline --out baseline.json --uid 10001   # baseline binary
python scripts/ffmpeg_filter_regression.py run --ffmpeg ffmpeg --ffprobe ffprobe --fixtures /fx --label candidate --out candidate.json --uid 10001  # allowlisted binary
python scripts/ffmpeg_filter_regression.py compare baseline.json candidate.json --allowlist security/ffmpeg-filter-allowlist.txt
```
The matrix (75 fixtures, 311 checks): 18 audio formats, 13 video containers/codecs, 5 rotation cases, HEVC with cropping, 10-bit and 4:4:4, malformed input
(truncated, corrupted, zeroed header, empty, junk, text), Media probe + full decode + content hash, Music probe, Music AAC remux, protocol/format
whitelists (`http`, `concat`, `subfile`, concat/HLS/SDP/DASH-disguised) and removed-capability probes. Result 2026-12-24: **0 drift** in return code, stderr,
ffprobe JSON, decode hashes or remux output; no crash or timeout; codec/demuxer/muxer/protocol/bsf/device inventories identical; only the five removed-capability probes change.

## 0.18.0 follow-up evaluation (Issue #76, owner approval required)

Same Debian source and the same builder; isolated experimental builds; same Trivy 0.76.2 database (`--skip-db-update`) for every comparison;
the 311-check real-binary matrix above, run as uid 10001 inside the exact full Media images built from `dev` (baseline) and from this change (candidate), once with the application's decode command and once with `-noautorotate`.
The matrix includes a Theora/Vorbis `.ogv` fixture: probe, full decode and decode hash are identical before and after (native decoder), and every rotation fixture decodes with identical results in both builds with the default autorotate command.

| Follow-up | Result | Decision |
|---|---|---|
| `--disable-bsf=setts` | `ffmpeg -bsfs` loses only `setts`; no application command uses a bitstream filter; 0 drift. Makes CVE-2026-155675 (UNKNOWN) provably absent. No scanner row changes. | included (drafted, owner approval needed) |
| `--disable-libtheora` | `libtheora` *encoder* is removed (the applications never encode); FFmpeg's native `theora` decoder stays, so Theora input is still probed and decoded identically (0 drift). Removes `libtheoradec1`, `libtheoraenc1` and with them `libcairo2`, `libexpat1`, `libfontconfig1`, `libfreetype6`, `libpixman-1-0`, `libx11-6`, `libx11-data`, `libxrender1` and the other X11/font packages (19 packages). Same-DB scan: **HIGH 61 -> 53, MEDIUM 362 -> 348, LOW 141 -> 135, UNKNOWN unchanged, 0 rows added.** | included (drafted, owner approval needed) |
| `-noautorotate` + drop `transpose/hflip/vflip/rotate` from the allowlist | Not possible with configure flags: `ffmpeg_select` in FFmpeg's `configure` forces `aformat anull atrim crop format hflip null rotate transpose trim vflip`, so `--disable-filters` cannot remove them (this corrects the 0.17.0 assumption above). A throwaway build that also patched `configure` did remove the four filters and passed the matrix with `-noautorotate` (0 drift), but without the flag every rotated input fails to decode (rc 190, "Error reinitializing filters"). Trivy rows do not change (same package) and the only finding served is CVE-2026-151033 (UNKNOWN, which the verifier cannot clear anyway). | **not adopted**: it would need a source patch to Debian's FFmpeg beyond configure flags, a hard dependency on a command-line flag in every ffmpeg call, and buys one UNKNOWN row of evidence |

`scripts/ffmpeg_filter_regression.py` gained `run --noautorotate` and `compare --expect-removed FLAG:NAME` (for example `-bsfs:setts`,
`-encoders:libtheora`): the compare step now fails on any inventory (bsfs, encoders, decoders, demuxers, muxers, protocols) entry that is
removed or added without being declared.
