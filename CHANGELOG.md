# Changelog

## Unreleased

### Documentation

- Refs #18: fixed a literal `\n` that merged two README bullets, and refreshed the `docs/README.md` index (it still announced 0.9.2): it now points to the release-chain, image-security, recovery and attended-NAS documents that were missing from it and labels historical files as such. Documentation only; no behavior change, VERSION unchanged.

### Fixed

- Refs #18: `test_real_acl_and_xattr_on_the_source_are_reported_not_recorded` (a real POSIX ACL and user xattr on the backup source must be reported as not recorded) was skipped in CI because the runner lacked `setfacl`/`setfattr`. The migration CI step now installs `acl` and `attr` and sets `FOXDEN_REQUIRE_ACL_TOOLS=1`, under which a missing tool or an xattr-less filesystem fails the test instead of skipping it (still a skip locally). No check removed or weakened, VERSION unchanged.
- Refs #18: privileged tests that could never run in CI. `test_migration.py` has two real-`chown` ownership tests (restored ownership applied and re-read) and `test_rehearsal_isolation.py` has the real bind-mount alias test; the only CI step that ran those files is unprivileged, so all three always skipped. A new root step runs both files with `FOXDEN_REQUIRE_PRIVILEGED=1`, and the three tests now fail instead of skipping when the capability is missing under that flag (still a skip locally). No existing step or check changed, VERSION unchanged.
- Refs #113, #18: `migration.py backup --execute` now builds the archive under a `.partial` name and renames it only when complete, refuses to overwrite an existing archive, and removes everything that run created if it fails or is interrupted; refuses to start if the archive, its `.sha256`/`.manifest.json` sidecars or a `.partial` already exist, and never deletes a file it did not create; `restore-rehearsal` and `rollback-rehearsal` mark the destination with `.foxden-restore-incomplete` until every file verified, and a later run refuses a destination that still carries it. `prepare-rehearsal` uses the same marker only for its restore stage; a failure after that stage (environment generation) leaves an unmarked, partially prepared destination that `docs/interrupted-operations.md` says to discard. Adds `docs/interrupted-operations.md` (manual procedures for interrupted backup, restore, Restic, deploy and teardown). Source and docs only; no NAS operation, no operational acceptance.
- Refs #18: `test_json_schema_agrees_with_validator` (release-lock, baseline, initialization and receipt JSON Schemas versus the Python validator) was skipped silently in CI because `jsonschema` was never installed. The platform CI step now installs pinned `jsonschema==4.26.0`, and the test fails (instead of skipping) when `jsonschema` is missing under `CI=true` or `FOXDEN_REQUIRE_JSONSCHEMA=1`. Test and CI-dependency change only, no check removed or weakened, so VERSION is unchanged.
- Fixes #178: seven platform tests failed when the suite ran as root. The ingress fixtures used the running uid/gid (0 under root, which `render_gateway` correctly refuses), so they now pin 10001 under root and keep the invoking ids otherwise; the two root-only R2 restic-binary tests built a real Restic repository without the `real` marker, so a host without Restic failed with an opaque `PermissionError` instead of an explicit skip (still a failure under `FOXDEN_REQUIRE_RESTIC=1`). Tests only: no runtime, workflow or check change, so VERSION is unchanged.
- Refs #76: `test_dash_manifest_disguised_as_audio_is_not_probed` asserted FFmpeg's `Format not on whitelist` message, which exists only when a DASH demuxer is built in. The production Music/Media FFmpeg is built without libxml2 (#183), so the same disguised manifest is rejected as `Invalid data found` and the test failed inside the real image (found by running the Music suite in the built image). The test now accepts either message and still asserts that no DASH request or fragment load happens. Test only: no runtime change, so VERSION is unchanged.
- Fixes #186: R4 (`ghcr-verify.yml`) read Dependabot and secret-scanning alerts with `github.token`, which cannot work (Dependabot alerts need the `vulnerability-alerts: read` scope; secret-scanning alerts cannot be read with `GITHUB_TOKEN` at all), so R4 could never complete. The job now grants `vulnerability-alerts: read` and reads secret-scanning alerts with a step-level `SECRET_SCANNING_ALERTS_READ_TOKEN` environment secret (new owner prerequisite, documented in the setup package); it still fails closed when the secret or any alert query is unavailable. `.github/actionlint.yaml` ignores only the unknown-scope message for that one workflow because the pinned actionlint v1.7.12 predates the scope. Workflow and docs only; VERSION is unchanged.
- Fixes #177: `release-publish.yml` ran `scripts.release_publication` before installing the pinned `cryptography`, which the module imports at load time (since #159), so both the preflight and publish jobs failed at their first publication step (fail closed). The pinned install now runs right after `setup-python` in each job, in a step with no secrets or step-level environment (job-level tokens are also unset), so `RELEASE_PROTECTION_CHECK_TOKEN` stays confined to the protection-check and publish steps. Workflow and test only: no runtime image, tag, release or NAS change, so VERSION is unchanged.
- Refs #176: `release-acceptance.yml` now installs the pinned `cryptography==50.0.2` before running `scripts.release_acceptance`, which has imported it at module level since #159. Workflow-only and fail-closed before (no receipt was produced), so VERSION is unchanged; the install step carries no secret or token. A regression test checks every `scripts.*` module invoked by the workflow against its module-level imports.

### Added

- Refs #76: tests only. The residual-risk wiring tests now execute the stage C and R4 workflow fragments in a throwaway git repository (default passes no flag, authorization without a pinned policy blocks, R4 flag only for residual records, policy read from the committed object), and the signing helper tests cover the post-sign verifier re-check, all CI tripwires on render and sign, non-verifier error text, key type and reviewer-key rule. The execution tests fail instead of skipping when bash or jq is missing under CI. Mutation-checked; no runtime, workflow or policy change, so VERSION is unchanged.
- Refs #76: inactive residual-risk signing helper and wiring. `scripts/owner_residual_sign.py` (offline `render`/`sign`/`check`, typed confirmation, hash and key-role checks, create-only output) reuses the verifier through two small behavior-neutral extractions (`validate_document_header`, `validate_records`). The review, stage C and R4 workflows now pass the residual-risk flags only when `security/residual-risk-policy.json` exists at the source commit (none does), R4 gains an optional `--residual-policy-path`, and the review artifact also carries the authorization file. Adds inactive policy and proof templates under `docs/templates/` and proposed CODEOWNERS coverage (effective only if code-owner review is enabled). No key, policy or acceptance is created; VERSION unchanged.
- Refs #76: inactive, owner-gated residual-risk path in `scripts/verify_security_dispositions.py` for HIGH/UNKNOWN findings with no upstream fix: per-finding `RESIDUAL_RISK` proofs, an owner-signed per-finding authorization with expiry and mandatory reassessment, never CRITICAL, no blanket exception. Off unless a policy file is passed (none ships), downstream consumers still reject the new status, so behavior is unchanged. Also carried through producer C, R4, R5 bundle checks and SEC-SUB, with schemas; no workflow passes the new flags, no policy is pinned, so it cannot activate. Scripts, schemas and tests only; VERSION unchanged. Adds `.github/CODEOWNERS` for the future `security/residual-risk-policy.json` only (effective only if the owner enables code-owner review; no ruleset change). Draft for owner approval.
- Refs #76: the advisory Trivy workflow now runs `scripts/trivy_removed_dependency_guard.py` per image. It fails if CVE-2026-115490, CVE-2026-116375 or CVE-2026-6653 is reported, or if a librist/libmbed/libcjson/libxml2/libbluray/librsvg/libsdl2/libllvm package appears in the Music or Media findings or SBOM, and it prints the CRITICAL/HIGH/UNKNOWN inventory to the job log. Advisory CI tooling only: no thresholds, exceptions, runtime image or NAS change, so VERSION is unchanged.
- Refs #171, #76: R4 stage A now records, per first-party image digest, the Debian FFmpeg source version, the installed `ffmpeg`/`libavformat61`/`libavcodec61` versions and any installed `librist*`/`libmbed*`/`libcjson*` package in an attested `ffmpeg-packages.json`, and fails closed unless Music and Media carry the librist-free `+fdm1` rebuild. Release evidence tooling only: no runtime image, publication or NAS change, so VERSION is unchanged.
- Refs #143: `scripts/release_lock_producer.py` produces the schema-2 candidate release lock (typed `initial-operational-baseline` or `authenticated-release` rollback target) from R3 candidate evidence and owner-reviewed upstream pins, verifies the exact bytes with the shared FR-01 dispatcher and writes them once, privately. Tooling and tests only: no workflow, runtime image, tag, release or NAS change, so VERSION is unchanged.

### Changed

- Refs #170: the `ffmpeg-builder` stage of the Music and Media images now retries a failed Debian download up to three times (`Acquire::Retries=3`), so one connection reset no longer fails CI. The stage first prints the `apt` and `libapt-pkg7.0` versions and fails the build unless both are at least `3.0.4`, the CVE-2026-109518 fix that made retries unsafe before (#87). Signed-APT verification, version guards and the runtime stage are unchanged. CI/build hardening only, so VERSION is unchanged.

## 0.17.0 - 2026-12-24

### Changed

- Refs #76: DRAFT, capability-removing, owner approval required. The shared `ffmpeg-builder` stage now builds Debian's FFmpeg with `--disable-filters` plus an allowlist of 19 filters (`security/ffmpeg-filter-allowlist.txt`: the filters ffmpeg itself inserts for the applications' commands, plus `color`/`sine` for the in-image smoke test), `--disable-opencl` and `--disable-libglslang`; the runtime stage fails unless `ffmpeg -filters` equals the allowlist. Removed: all user-specified filters (`-vf`, `-af`, `-filter_complex`, `-lavfi` graphs) and OpenCL/CUDA/Vulkan/libplacebo/zscale/vidstab/LADSPA/LV2/frei0r filters; codecs, demuxers, muxers, protocols and devices are unchanged. 20 filter-only runtime packages (libglib2.0-0t64, libharfbuzz0b, libplacebo349, libvulkan1, ocl-icd-libopencl1, ...) are no longer installed. See `docs/ffmpeg-filter-allowlist.md`.

### Added

- Refs #76: `scripts/ffmpeg_filter_regression.py` (real-binary baseline-vs-candidate matrix) and `tests/platform/test_ffmpeg_filter_allowlist.py`.

## 0.16.0 - 2026-12-24

### Changed

- Refs #76: the `ffmpeg-builder` stage of the Music and Media Dockerfiles now also configures Debian's FFmpeg source with `--disable-libssh`, `--disable-libpulse`, `--disable-xlib`, `--disable-libxcb`, `--disable-vdpau`, `--disable-librabbitmq`, `--disable-libfontconfig`, `--disable-libopenjpeg`, `--disable-libass`, `--disable-libzmq` and `--disable-pocketsphinx` (and drops their `-dev` build dependencies), the same class of change as the librist and libxml2 removals; version suffix `+fdm1` unchanged. `--disable-libzmq`, `--disable-libass` and `--disable-pocketsphinx` are needed to remove the `krb5`, `libpulse`, `libsndfile` and `dbus` packages, which Debian's `libzmq5` and `libsphinxbase3t64` pull in. The X11, fontconfig and expat packages still remain in the image: `libavcodec61` reaches them through `libtheoradec1` -> `libcairo2`, so the xlib/xcb/vdpau/fontconfig flags only remove FFmpeg's own use of them. `--disable-vdpau` removes six public VDPAU symbols (`av_vdpau_*`, `av_alloc_vdpaucontext`) from `libavcodec` (no application links against them); the builder deletes exactly those lines from the libavcodec symbols template so `dpkg-gensymbols` remains a hard check for every other symbol. The runtime stage now also fails the build if any `libssh*`, `libpulse*`, `librabbitmq*`, `libopenjp2*`, `libass[0-9]*`, `libzmq*`, `libvdpau*`, `libsphinxbase*`, `libpocketsphinx*` or Kerberos (`libkrb5*`, `libgssapi-krb5*`, `libk5crypto*`) package (besides the existing guards) is installed. No filter allowlist or other capability reduction is included.
- Refs #76: the advisory Trivy removed-dependency guard (`scripts/trivy_removed_dependency_guard.py`) now also fails Music/Media scans that list a `libssh`, `libpulse`, `librabbitmq`, `libopenjp2`, `libass`, `libzmq`, `libvdpau`, `libsphinxbase`, `libpocketsphinx` or Kerberos package, so the removals cannot silently return.
- Functionality removed from FFmpeg (unused by the applications, which allow only the `file` protocol): the `sftp`, `amqp` and `zmq` protocols, PulseAudio input (and the pocketsphinx speech filter dependency), X11 grab devices, VDPAU hardware decoding, the `subtitles`/`ass` filters (libass), `drawtext` font lookup via fontconfig, the `asr` filter and the libopenjpeg JPEG 2000 wrapper (the native JPEG 2000 codec remains).

## 0.15.0 - 2026-12-24

### Changed

- Refs #76 (CVE-2026-6653): the `ffmpeg-builder` stage of the Music and Media Dockerfiles now also configures Debian's FFmpeg source with `--disable-libxml2`, `--disable-libbluray`, `--disable-librsvg`, `--disable-sdl2` and `--disable-opengl` (and drops their `-dev` build dependencies), version suffix `+fdm1` unchanged (the package set differs, so the image digest identifies the build). The runtime images no longer contain `libxml2`, `libbluray2`, `librsvg2-2`, `libsdl2-2.0-0`, `libllvm19`, `mesa-libgallium`, `gdk-pixbuf` or `shared-mime-info` (55 fewer packages). Package names, signed-archive source verification and all other configure options are unchanged. The runtime stage fails the build if any `libxml2*`, `libbluray*`, `librsvg*`, `libsdl2*` or `libllvm*` package (besides the existing librist/mbed/cjson guard) is installed, and requires `+fdm1` on `ffmpeg`, `libavformat61` and `libavcodec61`.

### Security impact

- Same-database Trivy comparison of the Media image's apt layer (before this change vs after): CRITICAL 1 -> 0 (CVE-2026-6653 gone), HIGH 84 -> 75, 0 added, 0 fixable either way. No suppression, exception or disposition is involved.
- Functionality removed from FFmpeg (unused by the applications): DASH and IMF demuxers (the DASH muxer remains), the SVG decoder, the `bluray:` protocol, and the SDL/OpenGL output devices. Audio and video decoders, encoders, demuxers, muxers and protocols are otherwise identical (full `-codecs`, `-formats`, `-protocols`, `-filters` lists diffed).

## 0.14.1 - 2026-12-23

### Fixed

- Fixes #166: Music ran `ffprobe` and `ffmpeg` on user-supplied files with no demuxer or protocol restriction, so FFmpeg probed every demuxer for attacker-chosen content, including the libxml2-backed DASH demuxer (exposure path for CVE-2026-6653, parent #76). Audio inspection and the ADTS-to-M4A remux now pass `-protocol_whitelist file` and a demuxer whitelist (`flac,mp3,aac,ogg,mov` for inspection, `aac` for the remux), matching Media's existing restriction.

### Security impact

- Verified on the 0.14.0 Music image: a minimal DASH manifest saved as `.mp3` was probed as `dash` and started requesting its segment; with the whitelist it is rejected before the demuxer opens anything. All supported formats (FLAC, MP3 with ID3, M4A AAC and ALAC, ADTS AAC, Ogg Vorbis and Opus) still inspect with the whitelist. This does not patch libxml2 and is not a risk acceptance; CVE-2026-6653 stays open under #76 pending an owner disposition.

### Validation and rollback

- Music suite in the built image: 321 passed, 2 Windows-only skips, plus new regression tests (restriction arguments and order for inspection and remux, disguised-manifest rejection with the real ffprobe). Roll back by reverting this change.

## 0.14.0 - 2026-12-23

### Changed

- Refs #150, #76 (owner decision 2026-12-22): The Music and Media images now install Debian's own `ffmpeg` source package rebuilt without `--enable-librist` (version `7:7.1.6-0+deb13u1+fdm1`) instead of the distribution binary packages. A new `ffmpeg-builder` stage uses the same digest-pinned Trixie base, `apt-get source` from the signed Debian archive, removes only the `--enable-librist` configure flag and the `librist-dev` build dependency, and builds `ffmpeg` plus the nine `libav*`/`libsw*`/`libpostproc` binary packages with the same names. This removes `librist4`, `libmbedcrypto16` and `libcjson1` from the images. Portal is unchanged.
- The runtime stage installs the locally built packages through a BuildKit bind mount (no extra image layer) and fails the build unless `ffmpeg` is at least `7:7.1.6-0+deb13u1+fdm1`, `ffmpeg`, `libavformat61` and `libavcodec61` all carry the `+fdm1` suffix, and no `librist*`, `libmbed*` or `libcjson*` package is installed. The builder also fails unless the Debian source version is at least `7:7.1.6-0+deb13u1`, so a stale mirror cannot lower the FFmpeg security level.
- `scripts/check_release_base_images.py` (R3 preflight) now allows exactly one extra stage named `ffmpeg-builder` in the Music and Media Dockerfiles, requires every `FROM` to use the same reviewed digest, and rejects `COPY`/`RUN --from` or `--mount from=` references to anything but `ffmpeg-builder`. Portal keeps exactly one stage.

### Security impact

- Same-database comparison (Trivy 0.76.2, DB 2026-12-22 19:13:42Z, apt layer of the previous and new Dockerfiles): CRITICAL 3 to 1 and HIGH 85 to 80 per image, 49 rows removed and 0 added, no severity changes. Removed: CVE-2026-115490 and CVE-2026-116375 (`libmbedcrypto16`) and five HIGH `libcjson1` findings. The only remaining critical is CVE-2026-6653 (`libxml2`), which has no Debian fix and needs an owner disposition. No finding is suppressed or excepted.
- All FFmpeg package rows and ffmpeg's own findings remain visible to the scanner because the packages keep their names and are installed with dpkg. The only functional change is the `rist` protocol; decoders, encoders, demuxers, muxers and protocols other than `rist` are unchanged; `https`, `tls`, `rtmps` and `srt` (GnuTLS) remain.

### Validation and rollback

- Local: Dockerfile apt layers built and probed (identity, capability lists, unresolved libraries, embedded strings), release-verifier and Dockerfile guard tests; CI image builds, in-image application suites and the monorepo gate on the PR. Real NAS media, external TLS peers and Jellyfin/qBittorrent compatibility remain owner-assisted acceptance items.
- Maintenance: each build recompiles the current Debian FFmpeg source (about 12 minutes on a 4-core machine). A newer Debian FFmpeg security release is picked up automatically at the next build; nothing in this repository pins an FFmpeg version above the minimum.
- Roll back by reverting this change (restores the distribution `ffmpeg` packages and the single-stage verifier).
## 0.13.1 - 2026-12-22

### Fixed

- Fixes #136: the overlap check behind `restore-rehearsal`, `rollback-rehearsal` and the rehearsal environment compared resolved path strings only, so a bind mount (or any same-inode alias) of a production path was not recognised. `compute_overlaps` now also compares kernel identity (`st_dev`, `st_ino`) of every existing ancestor-or-self component, so an alias of a production, restore, rollback, archive or rehearsal path is refused as equal, ancestor or descendant, including for paths that do not exist yet. A component that exists but cannot be identified (permission error, zero inode) is refused, never ignored. Remaining capability limit: aliases that are not visible from this host's filesystem namespace (for example a mount made inside another container or on another host) cannot be detected here and remain an operational check. Identity is sampled only at preflight, so a mount made after the check, or a directory swapped between check and use, is not caught; filesystems with unstable or non-unique inodes (some FUSE or NFS setups) can give false negatives because only inode 0 is rejected.

### Validation and rollback

- Synthetic tests in `tests/platform/test_rehearsal_isolation.py` cover a real bind mount (skipped where mount privilege is absent), a portable fake-identity alias, and the fail-closed unidentifiable-path case. They are not operational NAS acceptance.
- Roll back by reverting this change; no runtime image, NAS state or production service changes.

## 0.13.0 - 2026-12-16

### Changed

- Refs #152 (parent #76): Adopt Debian 13 Trixie as the base of the Portal, Music and Media images: `python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` (one reviewed digest, replacing the unpinned `python:3.12.15-slim-bookworm`). The signed-APT fail-closed `--only-upgrade` guards are re-expressed for Trixie package names and versions (OpenSSL 3.5.10-1~deb13u1, libzstd1 1.5.7+dfsg-1+deb13u1, zlib1g, PAM, glibc 2.41-12+deb13u6 for CVE-2026-136270, shadow `login.defs`/`passwd` 1:4.17.5-0+deb13u1 for CVE-2026-150246, util-linux 2.41.5, apt 3.0.4); a stale mirror fails the build. Non-root UID/GID 10001, filesystem permissions and entrypoints are unchanged. FFmpeg moves from 5.1.9 to 7.1.6, SQLite from 3.40.1 to 3.46.1 and OpenSSL from 3.0.22 to 3.5.10.
- `scripts/check_release_base_images.py` (R3 preflight) now requires the exact `python:3.12.16-slim-trixie@sha256:<digest>` form in all three Dockerfiles and rejects Bookworm, other Python versions or Debian variants, mutable tags, malformed or differing digests, platform overrides and extra stages; regression tests and the three docs that named Bookworm are updated.

### Security impact

- Same-database comparison (Trivy 0.76.2, DB 2026-12-16 19:08:46Z) on the experimental evidence PR #146: Portal critical/high 2/77 to 0/49; Music and Media 19/538 to 3/77, measured on these final Dockerfiles (run 49927239075 of PR #146). Three critical identities remain without a fixed version (CVE-2026-115490 and CVE-2026-116375 under `libmbedcrypto16`, CVE-2026-6653 libxml2) and require formal disposition; Bookworm dispositions and digests do not transfer. This change grants no exception and publishes nothing.

### Validation and rollback

- CI image builds, in-image application suites, the monorepo gate and the release-verifier tests on the PR; see PR for exact-head results. Real NAS media, external TLS peers and Jellyfin/qBittorrent compatibility remain owner-assisted acceptance items.
- Roll back by reverting this change (restores the previous Dockerfiles, verifier and docs). PR #151 (0.12.1, Bookworm shadow guard) should not merge first; its Bookworm guard is superseded by the Trixie `login.defs`/`passwd` guard only after this change has been reviewed and integrated.

## 0.12.0 - 2026-12-11

### Added

- Refs #113 (WP-B04-3): Effective service UID/GID access verification of a restored tree. New `scripts/recovery_access_probe.py` derives its contract from `host_permissions.py` and, per declared service identity, forks a child that drops privilege irreversibly and performs read-only `open`/`access` checks on the restored leaf inodes (no writes, repairs or command execution). `restic_recovery.py restore --privileged-restore --env FILE --verify-service-access` records the result as `effective_access` evidence: `mismatch` and `over-permissive` fail the restore with the evidence and destination preserved; undeclared identities, unrestored datasets, collisions and missing privilege are reported `unverified`, `not-applicable` or `not-exercised` and never count as verified. The flag is off by default, requires root and `--env`, and the new modules are part of the root-protected code set. In-tree ancestor traversal is recorded as information only and supplementary groups are modelled as empty. The result never grants operational or NAS acceptance.

### Validation and rollback

- Synthetic tests (`tests/platform/test_recovery_access_probe.py`, `tests/platform/test_recovery_access_integration.py`) run as root in the migration job against disposable data and genuine Restic; they are not NAS acceptance, and UGOS/Samba layers, a real `group_add` deployment and Restic versions beyond the CI runner's are unexercised.
- Roll back through a separately reviewed source revision; without the flag a restore is unchanged and no runtime image, NAS state or production service changes.

## 0.11.3 - 2026-12-10

### Fixed

- Fixes #136: `restore-rehearsal` and `rollback-rehearsal` checked only that the destination was empty. They now refuse symlinked path components and destinations that equal, contain or sit inside production role paths, the backup directory or the report path. `--execute` requires `--production-env` (the production env file, read-only use) and refuses a production env that declares no role paths; a dry run only warns. Reports gain an `isolation` block that never claims `isolation_verified` or operational acceptance. The NAS acceptance documents now show `--production-env` on the restore and rollback commands.

### Validation and rollback

- Synthetic tests in `tests/platform/test_rehearsal_isolation_restore.py` cover the overlap, symlink, missing-declaration and CLI cases. They are not operational NAS acceptance.
- Roll back through a separately reviewed source revision; no runtime image, NAS state or production service changes.

## 0.11.2 - 2026-12-10

### Fixed

- Fixes #135: `prepare-rehearsal` built the rehearsal environment by copying the production environment, kept a restored production WireGuard key under the rehearsal root, and always used one Compose project name. It now builds the environment from an allow-list, replaces external-network credentials with synthetic values (with a leak check that must be able to run), uses a unique validated project name, and checks destination, archive directory, environment output and report paths against production before writing. New flags: `--project-name`, `--operation-id`. Behaviour changes: secrets-directory entries whose names are not on the classified list are refused (including in older archives), `--execute` is refused when the production secrets directory is unavailable so the leak check cannot run, an existing output environment file is no longer overwritten, and any symlink in the destination path is refused.

### Validation and rollback

- Synthetic integration tests replay the reproduction cases (13 of the original 14 fail against the previous implementation); no Docker, NAS or real credentials were used. `isolation_verified` stays false until the effective Compose model verifier exists; operational acceptance is not granted.
- Roll back through a separately reviewed source revision; no runtime image, NAS state or production service changes.

## 0.11.1 - 2026-12-09

### Fixed

- Fixes #131: Upgrade `libc6`, `libc-bin`, `bsdutils`, `libblkid1`, `libmount1`, `libsmartcols1`, `libuuid1`, `mount`, `util-linux` and `util-linux-extra` in the Portal, Media and Music Bookworm images to the Debian-fixed versions (glibc 2.36-9+deb12u15 for CVE-2026-136270; util-linux 2.38.1-5+deb12u4, bsdutils 1:2.38.1-5+deb12u4, for CVE-2026-53613) by extending the existing explicitly scoped `--only-upgrade` step, failing the build when a fixed version is unavailable. These are the ten fixable HIGH Trivy rows per image recorded under Issue #76 as existing exposure in the #120 reconciliation; no base-image migration and no unrelated package upgrade is made. Issue #76 remains open as the vulnerability-disposition gate.

### Validation and rollback

- Hosted CI builds the real images; a same-database comparison of the dev baseline against this change is produced by the evidence-only workflow and reported on the pull request. No finding is accepted, excepted or disposed of by this change.
- Roll back through a separately reviewed source revision to the previous Dockerfiles; no data, NAS state or production service changes.

## 0.11.0 - 2026-12-09

### Added

- Native Restic recovery (#113, B-04) now records and verifies file metadata. New backups write manifest `foxden-restic-manifest/2` with a canonical per-dataset metadata record (type, mode, uid/gid, exact nanosecond mtime, hard-link groups, directories including empty ones, POSIX ACLs and user/trusted/security extended attributes); the snapshot headers and the restored tree are compared against it and every difference is a named-field mismatch that fails the restore. Historical `/1` manifests still restore unchanged and report `metadata_fidelity: not-recorded`.
- Restore takes an explicit privilege contract: `--privileged-restore` (root, root-owned `0700` destination, root-trusted Restic binary and code checked before execution) or `--accept-unprivileged-restore` (no ownership applied; result is limited and never full acceptance). The destination capability probe runs before Restic writes, and names that collide under casefold/Unicode normalization are refused.
- Restore evidence records `metadata_fidelity` and `metadata_acceptance`. Declared limits are labels, not waivers: they cannot conceal integrity failures, real mismatches, missing required capabilities or required evidence, and a limited result is never `verified` or operational acceptance.

### Changed

- The 64 MiB manifest cap is unchanged but is now enforced before any snapshot exists: backup runs the built manifest through the restore parser and refuses an oversize or unrestorable manifest with size, cap and per-dataset entry diagnostics; nothing is truncated.
- Protected-name exclusion matching is case- and Unicode-normalization-insensitive. Layer-1 snapshot times accept any explicit UTC offset.

### Validation and rollback

- Genuine-Restic (distro 0.16.4) tests run in CI as an unprivileged user, and the metadata module runs as root with the privileged gate. NOT EXERCISED: Restic 0.20.0 and other versions, filesystems without ACL/xattr/case-sensitivity support (simulated only), UGOS/Samba/NFS share ACL layers, and any NAS. No operational acceptance is granted; B-04 acceptance stays open.
- Roll back through a separately reviewed source revision; existing `/2` snapshots would then be unreadable by the older restore, `/1` snapshots are unaffected. No runtime image, NAS state or production service changes.

## 0.10.4 - 2026-12-09

### Fixed

- Fixes #119: A passing legacy restore only proved file size and SHA-256, and its report gave no indication that the legacy archive does not record ACLs, extended attributes, file capabilities, nested or empty directory metadata, hard-link identity or special files. The restore report now carries an additive `metadata_fidelity` block that keeps content verification separate from metadata, re-reads and compares file mode, mtime, role-root directory mode and (with `--apply-ownership`) uid/gid, and reports every unrecorded class as `not-recorded`; `verified` is used only when at least one item was compared and `complete` is always false for legacy archives. Archive formats, commands, `result` semantics and historical archive readability are unchanged, and the 0.10.1 ownership/mode and 0.10.2 hard-link behavior are preserved.

### Validation and rollback

- Regression tests are labelled: a PRIVILEGED root test verifies real uid/gid in the report; mode-drift and hash-failure cases are SIMULATED; the real ACL/xattr test runs only where `setfacl`/`setfattr` exist and is otherwise skipped with a label. Historical pre-coverage and schema-1 archives are asserted to restore with the block and no new manifest field. No NAS, real backup or restore is involved.
- Roll back through a separately reviewed source revision; no runtime image, NAS state or production service changes.

## 0.10.3 - 2026-12-09

### Fixed

- Fixes #76: Upgrade `libpam0g`, `libpam-modules`, `libpam-modules-bin`, `libpam-runtime`, `libzstd1` and `zlib1g` in the Portal, Media and Music Bookworm images to the Debian-fixed versions (PAM 1.5.2-6+deb12u3, libzstd 1.5.4+dfsg2-5+deb12u1, zlib 1:1.2.13.dfsg-1+deb12u1), failing the build on stale mirrors. This removes the six Debian-fixable HIGH Trivy rows per image; Issue #76 remains open as the vulnerability-disposition gate.

### Validation and rollback

- Hosted CI builds the real images and runs the advisory Trivy scan on the exact head. A same-database reconciliation of the dev baseline against this change (Trivy 0.76.2, one vulnerability DB updated 2026-12-09T13:20Z, both images scanned back to back) shows exactly six HIGH findings removed per image (four PAM, one zstd, one zlib), no critical or high finding added, and the remaining counts of Portal 2 critical / 80 high and Music and Media 19 critical / 541 high. Ten of the remaining HIGH rows per image (glibc CVE-2026-136270 on libc6 and libc-bin, util-linux CVE-2026-53613 on eight packages) have Debian fixes and are present identically in the baseline; they were newly reported by the database refresh, are not introduced by this change and are tracked under Issue #76. No finding is accepted, excepted or disposed of by this change.
- Roll back through a separately reviewed source revision to the previous Dockerfiles; no data, NAS state or production service changes.

## 0.10.2 - 2026-12-08

### Fixed

- Fixes #118: A legacy backup of a source containing hard-linked files failed only after the archive, checksum and manifest had been written (the late verification rejected the tar link member with a generic error), leaving an apparently complete but unverified archive set, and the archive format records no link relationships that a restore could reproduce. Backup now refuses before anything is written when any file has more than one hard link (including links whose other name is outside the backup set), naming the affected groups; verification and restore refuse any hard-link member with a specific error and never write to the destination. Independent files with identical content are unaffected. No hard-link metadata is invented and the archive format is unchanged.

### Validation and rollback

- Regression tests use real filesystem hard links (`os.link`, no privilege required) and synthetic archives, including forged archives containing link members, ordinary identical-content files and the historical schema tests. The PRIVILEGED (root) ownership test from 0.10.1 is unchanged and still passes; no simulated test is presented as privileged. No NAS, real backup or restore is involved.
- Roll back through a separately reviewed source revision; no runtime image, NAS state or production service changes.

## 0.10.1 - 2026-12-08

### Fixed

- Fixes #117: Legacy restore with `--apply-ownership` applied the recorded mode before changing ownership, and Linux `chown(2)` clears setuid/setgid on regular files, so recorded special permission bits were silently discarded. Ownership is now applied first and the recorded mode afterwards, and restore fails closed if a recorded special bit is not present on a restored path. Archive formats, commands and the non-ownership restore path are unchanged.

### Validation and rollback

- Regression tests use synthetic archives only and are labelled: one PRIVILEGED test performs a real `chown` and runs only as root in a disposable identity; the others SIMULATE the kernel behaviour and run unprivileged. No NAS, real backup, restore or credential is involved.
- Roll back through a separately reviewed source revision; no runtime image, NAS state or production service changes.

## 0.10.0 - 2026-12-05

### Added

- Host-side Restic recovery integration for Issue #111 (B-06; part of the recovery program tracked by #18): new `scripts/restic_recovery.py` with `backup` and `restore` commands that write application recovery data into a native, operator-created Restic repository (format 2) using the existing deployment declaration, required-dataset coverage and exact source identity. It is an independently invoked utility only: no daemon, container, Portal interface, Docker access, scheduling, retention, pruning, binary installation or repository initialization. Large media stays separately protected and requires declared recovery references.
- Preflight (identical for dry run and execution) refuses missing or ambiguous datasets, unsupported Restic versions or repository formats, wrong repository identity, invalid or permissive credential files, unsafe overlaps, insufficient capacity (no deduplication or compression benefit assumed), missing or stale writer-quiescence evidence, invalid image or large-data declarations and unsafe exclusions. Restic runs without a shell, with an empty inherited environment and a password-file credential reference; output and evidence are redacted.
- Private per-operation evidence records separate dispositions (preflight, snapshot created, snapshot identity verified, integrity verified, restoration verified) and never grant operational acceptance. Failed, interrupted or incomplete runs are never accepted and existing snapshots are preserved. Restore requires the full snapshot id and repository identity, a passing integrity check and an empty isolated destination, verifies restored content, mode and directory structure against the embedded manifest, and never overwrites production state or starts Compose.

### Validation and rollback

- Security-review corrections before merge (same 0.10.0 entry): restore treats every repository-supplied path and record as untrusted (canonical path validation, strict manifest schema, binding of recorded dataset paths to the operator's declaration or an explicit `--recovery-mapping`, and no dependence on production datasets still existing); backup verifies source byte-stability (SHA-256 before and after the snapshot) and verifies the bytes Restic stored against the manifest; restore reconciles Restic's complete node inventory with the manifest before any plan or execution, including for selected roles; exclusions can no longer remove, or contain, qBittorrent resume/torrent, Music staging/download or database state; credential, executable, repository, evidence and destination identities are bound and re-validated and evidence is written through a held directory descriptor after overlap validation.
- Genuine-Restic tests (real snapshots, integrity checks and restores on disposable local repositories with synthetic data, including SQLite WAL, Music and qBittorrent pending state, empty directories, deduplication and corruption) run in the migration CI job (`test_restic_recovery.py` and the adversarial `test_restic_recovery_security.py`), which installs Ubuntu's Restic package only for those tests; wrapper-script tests for failure injection are separate and labelled. Legacy archive backup, verification and restore are unchanged and B-01/B-02/B-03 regression tests pass.
- NAS-specific metadata fidelity (B-04), full Compose rehearsal isolation (B-05) and all operational execution remain separately owner-authorized and are not established by CI. Roll back through a separately reviewed source revision; no runtime image, NAS state or production service changes.

## 0.9.13 - 2026-12-05

### Fixed

- Fixes #109: Cover persistent browser configuration in recovery backups. `BROWSER_CONFIG_PATH` (the optional browser profile's `/config`) was missing from the migration utility's role tables, so a browser-enabled deployment could be backed up without its browser state. The deployment declaration now includes `--with-browser` (matching `foxden.py --browser`; Music modes only) for `backup`, `host-inventory`, `readiness` and the rehearsal preparation checks, and a new `browser-config` recovery role becomes a required dataset when it is declared. Missing, blank, placeholder, relative, nonexistent, inaccessible, invalid, symlinked, root or overlapping browser paths are refused before any archive is created, in dry run and execution alike. Browser state configured without the declaration is refused as ambiguous, and an empty valid directory is covered.

### Validation and rollback

- New backups record coverage schema 2 (adds `with_browser` and `browser`). Pre-B-02 archives still report `coverage: not-recorded` and schema 1 (0.9.12) archives are validated against their own historical role definitions and report browser coverage as `not-recorded`; checksum and integrity checks are unchanged. `prepare-rehearsal` always uses an isolated browser configuration path (the restored copy when archived, never the production value) and `--require-browser` refuses recovery points that did not record browser coverage.
- Readiness with `--with-browser` now validates the full declared browser role (including an absent or blank variable, invalid, overlapping and unsupported-mode cases) and can reach `CUTOVER_READY` only with it, the verified source identity and every evidence gate; `host-inventory --with-browser` reports validated browser recoverability separately from role presence.
- Also fixes an uncaught `RuntimeError` for a `~user` path whose home directory cannot be resolved; it is now a controlled `not-absolute` refusal.
- Regression tests use synthetic browser data only; permission cases run as an unprivileged uid. No NAS, real backup, restore or Restic is involved. The CI synthetic CLI rehearsal now also covers a browser-enabled backup, verification and `prepare-rehearsal --require-browser`.
- Roll back through a separately reviewed source revision; no runtime image, NAS state or production service changes.

## 0.9.12 - 2026-12-04

### Fixed

- Fixes #107: Enforce required backup dataset coverage. `backup_sources()` silently dropped blank, absent or missing application state, so an incomplete archive could be represented as a complete recovery point. `migration.py backup` now requires a declared `--mode` (and `--with-jellyfin` for the optional profile), derives the required recovery datasets from the supported deployment modes, and refuses in both dry-run and execution, before any archive is created, when a required dataset is missing, blank, non-directory, inaccessible, unreadable, symlinked or ambiguously configured.

### Validation and rollback

- Empty valid directories remain covered, large-data roles stay separate, diagnostics name roles and variables without paths or values, new manifests record an additive `coverage` object, and pre-existing archives still verify and restore but are reported as `coverage: not-recorded` rather than complete. B-01 exact source identity, checksum/integrity, overlap and unsafe-path protections are unchanged.
- Regression tests use disposable synthetic fixtures only (permission cases run as an unprivileged uid); no NAS, real backup or restore is involved. The CI synthetic CLI rehearsal now declares `--mode full-managed` with every required role.
- Roll back through a separately reviewed source revision; no runtime image, NAS state or production service changes.

## 0.9.11 - 2026-12-04

### Fixed

- Fixes #105: Bind recovery metadata to the actual reviewed source. Backup manifests and readiness reports no longer record the stale hard-coded platform version 0.9.1 or default to an unknown commit; the version comes from the source tree VERSION and the commit from the clean Git checkout HEAD, and a supplied SHA that does not match is rejected.

### Validation and rollback

- Add `--require-exact-source` for acceptance-grade backup and readiness: it rejects unknown, malformed, mismatched, dirty, untracked/ignored-source (outside a narrow inert-operational policy), hidden-tracked-state, Git-inspection-failure and unverifiable (exported or packaged) identities. Readiness returns `CUTOVER_READY` only for a verified source identity and evidence bound to its exact version and commit; otherwise it is `grade: diagnostic` and `BLOCKED`. Existing schema 2 manifests, including historical 0.9.1/unknown ones, still verify and restore unchanged, and restore reports now separate the historical backup source from the current restore utility version.
- Regression tests use disposable synthetic Git repositories and fixtures only; no NAS, real backup or restore is involved.
- Roll back through a separately reviewed source revision; no runtime image, NAS state or production service changes.

## 0.9.10 - 2026-12-04

### Fixed

- Fixes #102: Restore the shared CI FFmpeg/FFprobe installer using Ubuntu's signed, versioned and checksum-verified package instead of short-lived autobuilds.

### Validation and rollback

- Verify the package hash, both binary versions and required codecs; route downstream tests to the verified executables and reject unsupported platforms or invalid packages without a system-binary fallback.
- Validate synthetic installer failure cases, real audio, Portal/Media and downstream container CI at the corrected draft PR head.
- Roll back through a separately reviewed source revision; no application runtime image, NAS state or production service is changed by this CI tooling patch.

## 0.9.9 - 2026-11-11

### Fixed

- Fixes #94: Accept finite CVSS decimal metadata in authenticated original Trivy vulnerability reports while keeping signed/control JSON strict and preserving raw-byte evidence and complete-finding identity validation.

### Validation and rollback

- Limit finite binary64 decoding to original vulnerability reports; reject duplicate keys, nonfinite numbers, invalid JSON and inappropriate numeric identities in signed/control documents.
- Preserve original Trivy/SPDX SHA-256 evidence, canonical finding hashes, separate Ed25519 reviewer and owner authorization, source/run/OCI bindings, review expiry/revocation and the R4 v2-only contract.
- Exercise signed synthetic HIGH dispositions and negative regression tests, and require fresh Monorepo, CodeQL, Dependency Review and advisory Trivy checks before owner merge consideration.
- Roll back only through a separately reviewed source revision; this patch provides no real CVE disposition, artifact publication, NAS deployment or release authorization.

## 0.9.8 - 2026-11-10

### Fixed

- Fixes #85: Upgrade OpenSSL and libssl3 in all three first-party Bookworm images to Debian's security-fixed 3.0.22-1~deb12u2 or later, rejecting builds with vulnerable package versions.

### Validation and rollback

- Check both installed OpenSSL packages against the Debian security minimum during every first-party image build, after the already integrated APT security bootstrap.
- Validate the three real image builds with Trivy JSON/CycloneDX evidence, security contracts, normal application and integration regressions, actionlint, CodeQL and Dependency Review; CI does not approve publication or NAS deployment.
- Roll back only to separately reviewed source and immutable image digests following owner approval; do not change live services or data as part of this patch.

## 0.9.7 - 2026-11-08

### Fixed

- Fixes #87: Replace retry-enabled, vulnerable Bookworm APT package verification in first-party image builds by upgrading `apt` and `libapt-pkg6.0` to Debian's fixed 2.6.2 security packages before later dependency installation.

### Validation and rollback

- Disable APT HTTP download retries during its initial self-upgrade to eliminate the vulnerable retry precondition. Fail the image build unless both APT packages meet the Debian-fixed version.
- Validate Portal/Music/Media image builds and real Trivy/SBOM evidence, existing full tests, actionlint, CodeQL and Dependency Review. These CI images are not release artifacts.
- Rollback requires a separate reviewed prior source and digest; no NAS or production mutation or publishing is performed.

## 0.9.6 - 2026-11-07

### Fixed

- Fixes #62: Prevent active Firefox/noVNC WebSocket access from surviving Portal logout, session expiration, account disablement or administrator-role revocation.

### Validation

- Preserve handshake authorization and normal Firefox HTTP routing. Enforce exact public Origin, a live Portal authorization check every 15 seconds, and a one-hour maximum WebSocket lifetime.
- Cover authorized noVNC text/binary traffic, denial of unauthorized or wrong-Origin connections, invalidated roles and sessions, OIDC verified-login demotion, database errors and bounded connection duration.
- Full CI and an approved new disposable NAS rehearsal with exact pinned Firefox/noVNC remain mandatory. Upstream Authentik changes without a trusted event or verified new login are not immediately detected. No merge or deployment is authorized.

## 0.9.5 - 2026-11-07

### Fixed

- Fixes #37: Suppress Music's server-browser actions when Firefox is disabled, unavailable or unauthorized and block watched-download handoff before state mutation when browser is unavailable.

### Validation

- Add bounded internal HTTP readiness checks, Portal admin and unauthorized regression tests, disabled/available/unavailable scenarios, and explicit Compose/controller browser-profile behavior.
- Real pinned Firefox/noVNC tests and copied-state NAS acceptance remain pending. No production deployment or cutover is authorized.

## 0.9.4 - 2026-11-07

### Fixed

- Fixes #57: Synchronize linked Authentik OIDC administrator roles on verified login and revoke old Portal sessions when privileges change or allowed-group membership is lost.

### Validation

- Add simulated verified-claims regression coverage for promotion, demotion, missing/invalid groups, allowlist removal, disabled Portal accounts, upstream outages, existing sessions, local emergency administrator isolation and protected routes.
- A separate upstream Authentik change signal is still required for automatic mid-session revocation; new approved disposable NAS runtime acceptance remains mandatory.
- This proposed patch version conflicts with the independently drafted #37 patch in PR #41; whichever lands second must be rebased and versioned as the next sequential patch.

## 0.9.3 - 2026-11-06

### Fixed

- Fixes #27: Make the Music Downloader Home button target Firefox's configured `BROWSER_HOME_URL`, with strict HTTPS validation, explicit noVNC connection and keyboard-state feedback, and a manual address-bar fallback.

### Validation

- Added HTTP/configuration and mocked noVNC keyboard-navigation regressions.
- Actual pinned Firefox image acceptance in a new isolated NAS deployment is still required; no production deployment or cutover is authorized.

## 0.9.2 - 2026-11-06

### Fixed

- Keep the selected inbox file separate from the SQLAlchemy MusicBrainz release candidate during automatic browser-download handoff. The persisted import reference and job event now retain the original relative filename when a resolved release manifest is present.
- Preserve the original database/transaction exception if staging-file recovery independently raises an `OSError`; log the recovery error separately so a stranded staged file can be inspected instead of losing the first failure traceback.
- Add regression tests for populated release manifests, transaction rollback, byte-preserving file recovery, repeated worker polling, successful retry, failed restoration, and initial staging permission failure.
- Prevent repeated recoveries from accumulating filename prefixes or exceeding the filesystem's filename-byte limit. Include safe numeric filesystem error codes in worker JSON logs without emitting sensitive paths.

### Release boundary

- This is a **candidate patch milestone**, not a deployed or approved 1.0.0 release. It changes no database schema and requires passing the existing strict CI and CodeQL gates plus copied-state acceptance, with the subsequent NAS `OSError` independently diagnosed from its errno/traceback.
- No NAS state, Test57, Test51, production deployment, protected branch, or upstream Music Search UX PR was changed.

## 0.9.1 - 2026-11-04

- Updated Portal authentication to Authlib 1.9.4 and added OIDC/JWT security regressions.
- Added Portal dependency auditing, Bandit, CodeQL, and expanded full-history secret scanning.
- Bound Movies/TV staging validation and import to no-follow file descriptors on Linux.
- Strengthened standalone cookie CSRF checks and restricted host-path status details to administrators.
- Added adversarial authentication and staging race tests plus a release security assessment.

## 0.9.0 - 2026-11-03

### Added

- NAS-evidence-driven compatibility controls for the Ugreen N100 deployment,
  including independent Music, Media, qBittorrent and Jellyfin numeric identities.
- Fail-closed inventory completeness checks so Docker metadata cannot be mistaken
  for a complete application-storage inventory.
- Offline qBittorrent `.torrent`/`.fastresume` pair discovery with bencode
  validation, checksums and stored path/category/tag reporting.
- Immutable, read-only SQLite structure discovery for copied Music and Jellyfin
  state; application schema compatibility still requires isolated execution.
- A production compatibility report, risk-ranked blocker register, exact
  read-only follow-up checks and a Ugreen copied-state rehearsal template.

### Preserved boundaries

- Jellyfin 10.11 and Gluetun 3.41.1 are pinned for the first copied-state
  rehearsal; upgrades remain separate compatibility decisions.
- No NAS service, production state, VPN setting, route, identity provider or
  repository protection was changed.

## 0.8.0 - 2026-11-03

### Added

- Sanitized, read-only Docker/NAS inventory for containers, images and digests,
  Compose projects, ports, networks, volumes, mounts, UID/GID, permissions,
  capacity, health metadata, restart policy, proxy dependencies, and GPU maps.
- Application-aware, writer-quiesced state archives with embedded and external
  per-file SHA-256 manifests, safe-member validation, and verified isolated restore.
- Disposable rehearsal preparation that restores copied state, assigns a unique
  Compose project, uses synthetic media/torrent roots, and leaves network
  credentials deliberately blocked pending separate staging authorization.
- Provenance-bearing migration evidence schema, human-readable readiness report,
  rollback rehearsal report, and a fail-closed `CUTOVER_READY` decision.
- Read-only Intel N100 device/VA-API/QSV discovery that explicitly does not claim
  successful hardware transcoding.
- Product roadmap through 3.0.0 and production cutover/recovery documentation.

### Boundary

- CI and synthetic fixtures cannot satisfy the required NAS, real-client,
  real-playback, VPN, Authentik, or operator-approval gates.
- No production service, repository, routing, identity provider, or data was changed.

## 0.7.0 - 2026-11-03

### Added

- Fox Den Watch & Listen at `/watch/` with real per-user Jellyfin libraries,
  recent video and music, continue watching, search, details, and artwork.
- Versioned `/api/watch/v1` adapter and language-neutral response schema for
  future web and Android clients.
- Encrypted per-user Jellyfin token links in a backward-compatible Portal
  SQLite schema migration; passwords and administrator API keys are not stored.
- Android/Media3 and Wear OS/MediaSession roadmap plus an Authentik, AD, LDAP,
  Jellyfin SSO, native-client, and recovery architecture.
- Machine-readable migration evidence gates that keep cutover closed until
  inventory, consistent backup, isolated restore, playback/client checks, and
  rollback have all been confirmed.

### Boundary

- Browser playback remains a safe handoff to Jellyfin until user-scoped stream
  negotiation and progress reporting are reviewed.
- No Android or Wear OS application, live SSO plugin, production NAS change, or
  deployment is included.

## 0.6.0 - 2026-11-01

### Added

- Optional official Jellyfin 12.4 Compose profile with persistent config/cache,
  read-only media, dedicated-host ingress, WebSockets, resource limits, and an
  explicit Intel `/dev/dri` hardware-acceleration override.
- Maintainable Jellyfin Web Fox Den Midnight theme served by ingress without
  modifying the official image.
- Existing-instance inventory, copied-state rehearsal, cutover, backup, and
  rollback documentation.

### Security

- Music, Movies/TV, and contained-browser ingress now require an administrator
  Portal session; general users receive only their media-server link.
- Jellyfin retains native authentication for client compatibility and is never
  placed in Gluetun's network namespace.
- Portal roles never imply Jellyfin administrator privileges.

### Boundary

- No live Jellyfin state, NAS path, Caddy configuration, Authentik provider, or
  production container was inspected or modified.

## 0.5.0 - 2026-10-30

### Added

- Canonical modular monorepo preserving Music lineage and filtered Media history.
- Validated Music, Movies/TV, full-external, and full-managed deployment modes.
- Environment preflight, secret initialization, dry-run deployment control, and
  non-destructive migration inventory/backup/restore rehearsal tooling.
- Managed qBittorrent/Gluetun topology with qBittorrent sharing only Gluetun's
  network namespace and no independent published ports.

### Security

- Upgraded Pillow to 13.0.0 after the strict release audit identified 37
  advisories in 12.3.0; no vulnerability suppression was added.

## 0.4.1 - 2026-10-27

### Added

- Ed25519-signed, audience-bound internal identities with Portal-only private
  keys, module public-key verification, replay protection, and documented
  zero-downtime key rotation.
- Separate service-scoped Portal activity aggregation with a sanitized
  Movies/TV activity contract; restricted users remain read-only while
  Portal-originated writes require administrator role.
- Real Movies/TV module-summary endpoint implementing Portal contract v1 with
  sanitized health and capabilities. Activity remains withheld until trusted
  Portal-to-module authentication is implemented.
- Cross-component contract tests that validate the real Movies/TV response with
  the Portal's strict contract model.
- Accepted and implemented the review configuration for the existing Nginx
  gateway to become the sole ingress, with Portal as an independent session
  authority and optional-module failure isolation.
- Container regression coverage for Portal availability with Music, Movies/TV,
  and the contained browser absent, plus client identity-header stripping.
- Phase 1A Portal foundation with a responsive platform dashboard, isolated
  module status aggregation, and versioned module contracts.
- Portal-owned local authentication, protected first-run administrator setup,
  optional OIDC/hybrid authentication, and mocked Music and Movies/TV adapters.
- Portal threat model, Authentik/Caddy integration plan, mocked demonstration,
  and non-root read-only container validation in layered CI.

### Boundary

- Portal remains isolated from production Compose, real module databases,
  production gateway routing, and NAS state until Phase 1B is reviewed.
- No Music source consolidation or production deployment is included.

## 0.4.0 - 2026-10-15

### Added

- Request-specific guided browser for Movie/TV requests using the existing
  authenticated Firefox/noVNC service.
- One-click request copying, configurable HTTPS discovery home, direct
  qBittorrent access, and return-to-request navigation.
- Authenticated single-request API and browser handoff tests.

### Security

- The browser retains its existing isolated mounts and receives no Movie/TV
  library, torrent-staging, qBittorrent credentials, or application secrets.
- Discovery-home configuration requires HTTPS without embedded credentials.
- Login, CAPTCHA, result selection, and qBittorrent attachment remain visible
  user actions.

## 0.3.0 - 2026-10-15

### Added

- Durable Movie/TV request inbox for names, HTTP(S) metadata links, and magnets.
- Request tracking from qBittorrent acquisition through automatic validation,
  reviewed import, and completion.
- Existing-torrent attachment for title/link requests and dashboard state views.
- Tests for the request lifecycle, private magnet redaction, and unsafe schemes.

### Security

- Magnet and tracker parameters remain server-side and are excluded from request
  and activity API responses.
- HTTP(S) request-link query strings and fragments are discarded before storage.

### Boundary

- Fox Den does not automatically select a torrent from a title in this release.
  Selection remains visible; validation and import safeguards remain unchanged.

## 0.2.1 - 2026-10-14

### Fixed

- Pass the existing CSRF and optional Jellyfin secrets directly from `.env` to
  Music containers. Environment-backed Compose secrets cannot be mounted into
  read-only services; the first container CI run caught this startup failure.
- Keep the WireGuard private key as a file-backed secret scoped to Gluetun.
- Stable CI permits only the two explicitly identified Windows-only test skips
  on Linux; all unexpected skips still fail the release gate.

## 0.2.0 - 2026-10-14

### Added

- Gluetun VPN and qBittorrent start with the main Docker Compose project.
- Central `VERSION` file supplies the authenticated status API and dashboard.
- Automated Compose checks cover VPN routing, health dependency, ports, secrets,
  capabilities, and shared staging mounts.
- Fresh-client login and existing-stack migration instructions.
- Layered CI for development and stable branches, with version consistency,
  test reports, container smoke tests, and stricter pre-merge release checks.

### Changed

- The bundled qBittorrent API is the default connection.
- Web UI port changes also update the client listener, firewall, and forwarding hooks.
- Fresh installs default Proton port forwarding to off until localhost hooks are
  configured. Existing explicit `.env` values remain effective.
- `compose.vpn.yaml` is now an empty compatibility shim.

### Upgrade

Configure VPN peer settings, private key file, and pre-created bind paths before
starting the main Compose file. Stop and back up an old torrent stack before
reusing its appdata. Set the qBittorrent password through its Web UI, then provide
it to Fox Den through `.env`. See [VPN setup](docs/torrent-vpn.md).

Local configuration checks passed; live VPN/NAS behavior is not yet verified.

## 0.1.0 - 2026-10-05

- Initial unified development build with shared login and navigation for Music
  2.3.4 and the movie/TV dashboard.
- qBittorrent controls, read-only staging, FFmpeg validation, reviewed verified
  copies, import receipts, recovery, and library checksum audits.
- Optional VPN Compose extension, environment configuration, and Linux CI.
