# Consolidated NAS acceptance campaign (three attended sessions)

**Status:** preparation only, written 2026-12-22 against `dev` `259431e` (`VERSION` 0.13.0, Trixie base for Portal, Music and Media). **Nothing here has been run.** No NAS, Test51, Test57, production service, credential, registry or GitHub environment was touched. Every case below is **NOT TESTED**. Operational acceptance (A4) belongs to the repository owner alone; AI review and synthetic CI do not substitute for it. 1.0.0 remains **NO-GO**.

Exact commands, evidence collection, stop conditions and rollback per case are in the [attended execution plan](nas-attended-execution-plan.md) (dev `087459f`, 0.14.0), which supersedes the SHA and version cited in this status line.

This document only *orders and groups* cases that are already defined elsewhere, so that the owner needs as few attended sessions as possible. It adds no new tool and creates no new gate. Case IDs are the IDs of the [acceptance evidence map](release-1.0-acceptance-evidence-map.md); campaign-only steps use the `S1-` prefix and cite the map cases they support; step detail lives in [NAS current-dev acceptance](nas-current-dev-acceptance.md), [recovery acceptance sequence](recovery-acceptance-sequence.md), [production migration rehearsal](production-migration-rehearsal.md), [Restic recovery](restic-recovery.md) and the per-topic documents linked below. If a command in those documents is absent from `--help` at the frozen SHA, that step is **BLOCKED**, not improvised.

Authorization levels follow the evidence map: A0 read-only inventory, A1 copied state / quiescence / backup, A2 isolated startup, A3 disruptive rehearsal, A4 owner acceptance. Nothing in this document is pre-approved; each session needs its own written approval at the stated level.

## 1. Campaign shape

| Session | Purpose | Max level | Attendance |
|---|---|---|---|
| **S0 (remote, no NAS)** | Freeze SHA and digests, CI evidence, scripts reviewed, evidence index created | none | REMOTE |
| **S1 — Baseline and recovery** | Read-only inventory, Liquidsoap drift check, quiescence, backup, independent recovery coverage, runtime identities, restore into empty roots, copied-state rehearsal start-up | A0, A1, A2 | ONSITE operator |
| **S2 — Function and exposure** | Authentication, Music/Media workflows, browser, real Trixie media processing, proxy, external TLS, clients, optional N100 | A2 (limited A3 for #62 revocation and #23 fault injection on a sacrificial copy) | ONSITE operator plus desktop and mobile clients |
| **S3 — Disruption and cut-over rehearsal** | VPN fault injection, deployment rollback, readiness and evidence sign-off | A3, A4 | ONSITE with out-of-band recovery |

S2 starts only if S1 produced a PASS for restore and runtime identities. S3 starts only if S2 has no unresolved STOP. Independent branches inside a session may continue if the owner allows it in writing.

## 2. Prerequisites (all sessions)

1. **Frozen source (S0).** Owner-approved commit SHA and matching `VERSION`; required checks green on that exact SHA (*Monorepo strict gate*, CodeQL python, CodeQL js-ts); clean dedicated checkout; run with `python -B`. If `dev` advances, evidence collected earlier keeps its old SHA label and is not reused.
2. **Image identities (S0).** Exact digests for Portal, Music, Media and the pinned Firefox image (`jlesage/firefox:v26.09.1@sha256:302aa068…13eb65` unless the default changed), Gluetun, qBittorrent, Jellyfin and ingress, recorded before the session. Tag-only references are not acceptable.
3. **Isolation.** A unique Compose project, loopback-only ports, a rehearsal root and empty `restore`, `rollback` and `rehearsal` roots outside every production, Test51, Test57 and backup path; test-only OIDC and WireGuard credentials; Restic binary and repository pre-created by the operator (tools never initialize one).
4. **Out-of-band access** to the NAS and a named backup/rollback owner.
5. **Owner decisions** that cases depend on (record in the evidence index): restore identity (root versus declared unprivileged), required metadata classes, large-data protection minimum, N100 transcoding scope, evidence retention period, written position on any failed #62 case, and the external hostname that S2 may probe for TLS.
6. **Evidence rules.** Each case writes a private record (`case_id`, UTC times, SHA/version, operator and reviewer, approval reference, project name, ports, profiles, image digests, numeric uid:gid, fixture hashes, expected/observed, `NOT_TESTED|PASS|FAIL|BLOCKED`, artifact checksum, rollback result). A case that did not run is BLOCKED, never PASS. Public GitHub receives only sanitized status, numeric ids and checksums.

## 3. Global STOP conditions

Unknown or overlapping writable mount; reused project, container or port; unverified backup; an unaccounted active writer; unhealthy or leaking VPN; unauthenticated module access; lost or duplicated media bytes; authentication lockout; database or plugin incompatibility; any secret in a log; no out-of-band recovery; any command that would need `docker compose down -v`, prune, recursive `chown`/`chmod`, or a firewall bypass. **Action:** stop only the rehearsal writers (qBittorrent before Gluetun), close rehearsal ingress, preserve logs, run that case's rollback, record BLOCKED, and do not start dependent cases.

## 4. Session S1 — baseline and recovery (A0, A1, A2)

| Case | What is verified | Evidence | Stop / fail condition |
|---|---|---|---|
| **A01** inventory | `migration.py host-inventory` and `hardware-inventory` with exact-source flags; every storage role, filesystem type, ACL/xattr support, `/dev/dri` gids. `--allow-partial` output is not evidence | Both JSON reports plus hashes | Missing role, unknown filesystem, insufficient free space |
| **Liquidsoap drift** (read-only, new) | Fox Den Radio (Liquidsoap/Icecast) remains external for 1.0.0 ([production compatibility](production-compatibility-0.9.md)). Record image digest and `sha256` of the running Liquidsoap and Icecast configuration, and the radio's read-only view of the Music path, then compare against the baseline in the previous acceptance record. The baseline file is **UNVERIFIED** until the owner supplies it | Digest, config hashes, mount list (read-only `docker inspect`, `sha256sum`) | No baseline supplied: this case is BLOCKED, not PASS. Any difference from baseline: stop, report to the owner as drift; **never** edit or restart radio services |
| **Quiescence** | Writers listed, stopped on the *rehearsal copy* only, and independently observed (`docker ps`, open-file check on SQLite/WAL/SHM, qBittorrent resume pair, Jellyfin config, browser profile, Gluetun data). Includes the share and scheduler: scheduled jobs and share clients that could write to the source are paused or proven idle. The `--writers-stopped` flag is an operator assertion, so the independent observation is the evidence | Writer table, `ps` output, pre/post source-tree hashes | A writer appears, or the source hash changes between before/after |
| **A02** backup | `migration.py backup` (dry run then `--execute`) plus `verify`; Restic `backup` dry run then `--execute` when separately authorized; `restic check` independent of the tool; the snapshot reports `snapshot_identity_verified`, `snapshot_content_verified`, `operational_acceptance: not-granted` | Archive and snapshot ids, hashes, `restic check` output | Incomplete or interrupted snapshots (exit 3) are never accepted |
| **Independent recovery coverage** | Required dataset roles (and `jellyfin-cache`, `browser-config` when deployed) all appear in the coverage record; metadata (owner, mode, ACL, xattr, mtime, hard links) is compared against *manual lists captured on the source copy*, and `metadata_fidelity` must be `verified` to satisfy the metadata gate; `verified-with-declared-limits` and `not-recorded` cannot. Large data (music, media, torrent payload) is covered by the separate Track G plan and is recorded by reference only | Source lists with hashes, fidelity report, list of unsupported namespaces | Any L1/L2 mismatch, unreadable `trusted.*` without root, missing role |
| **A03** restore | `restore-rehearsal` and Restic `restore --verify-service-access` into **empty, isolated** roots with `--production-env`; SQLite `integrity_check` and row counts equal; byte hashes equal | Restore reports, hash and count comparison | Non-empty destination, overlap with production paths, missing WAL or secret |
| **S1-ID** candidate runtime identities (new campaign step; supports map cases B01 and A03) | Numeric uid:gid of every candidate container process (Portal, Music worker, Media, ingress, qBittorrent, Jellyfin, Gluetun) from `docker inspect` and `docker exec id`, compared with the env-declared identities and with the owners of the restored tree; `foxden.py validate --check-service-owners`; kernel-evaluated read/write/traverse matrix per service, including **negative** cross-service secret reads | Service × path × access matrix, `stat` numerics | Any 644/777 workaround, cross-service secret read, or identity differing from env without owner acceptance |
| **S1-REH** copied-state rehearsal start-up (new campaign step; supports map cases A03 and E03) | `prepare-rehearsal` followed by `rehearsal_compose.py` effective-model verification and a private line-by-line review: unique project name, loopback binds, every mount inside the rehearsal root, no production credential or network, test-only WireGuard and OIDC material. Then the isolated stack from the restored copy is started and left running for S2 | Sanitized services/ports/mounts, reviewed config hash, credential-difference statement | Any production path, non-loopback bind, identical production credential or shared network |

S1 rollback: stop the rehearsal project (no `-v`), abandon the restored roots, keep backups. Production is never in the rollback path.

## 5. Session S2 — function and exposure (A2; limited A3 on a sacrificial copy)

Run against the stack left by S1, in this order:

| Case | What is verified | Evidence |
|---|---|---|
| **E01 / #57** Portal and OIDC | Anonymous denial; local login and logout; OIDC admin promotion and demotion on a fresh verified login; allow-list removal; missing or malformed groups; invalid state/nonce; disabled account; IdP outage fails closed; local emergency admin works; two parallel browser sessions. **Do not claim detection of upstream changes without a new login** ([OIDC role synchronization](oidc-role-synchronization-1.0.md)) | Role/session matrix, 401/403 table, IdP version and claim shape, secret-in-logs count of 0 |
| **C01** pinned Firefox | Image inspect equals the pinned digest and architecture; no host listener on 5800/5900 | `image inspect`, `ss` output |
| **C03 / #37** optional browser | Profile off, on and healthy, stopped, restarted; admin, non-admin, anonymous; watched-download POST returns 409 with no state change; manual provider link, upload, inbox import and name search always work ([RB-04](browser-availability-0.9.5.md)) | Status/URL matrix, before/after acquisition ids |
| **C02 / #27** Downloader Home | `BROWSER_HOME_URL` differs from `MUSIC_REQUEST_PROVIDER_URL`; Home returns to it without restart, new RFB session or lost download; disconnected, view-only and unsupported viewer show a truthful message plus address-bar fallback; desktop and mobile ([Home](browser-home-0.9.2.md)) | Session continuity timestamps, sanitized screenshots |
| **D01 / #23** Music handoff | One synthetic request to import; double poll; exactly one import; on a **sacrificial copy** inject `EACCES` and, if mounts differ, `EXDEV`, then retry. If an `OSError` appears, capture only `exception_errno`, `exception_type`, `handoff_operation`, UTC time and request UUID. **#23 stays open until a real cause is proven**; do not assert `ENAMETOOLONG` ([diagnostics](music-inbox-oserror-diagnostics.md)) | Hashes, DB counts before/after, redacted trace |
| **E03** Movies/TV | Request, approval, staging validation, reviewed import; negative cases for symlink, traversal, duplicate, overwrite and non-admin approval | Fixture hashes, role matrix |
| **Real Trixie media processing** | In the exact Trixie images under test (not host CI FFmpeg): Music audio probe/transcode/tag read on a synthetic clip, Media ffprobe on a synthetic video, Jellyfin playback and (if in scope) hardware transcode. Record FFmpeg and library versions from inside each container and compare output hashes or stream properties with the fixture. CI FFmpeg is not image evidence | Per-container version output, fixture/output checksums |
| **G01 / G03** Jellyfin and clients | Copied users, libraries and history counts equal the source; direct play, seek, subtitles, resume; desktop and mobile layouts (~1440×900, ~390×844) on real browsers and devices | Count tables, client/version pass-fail table |
| **G02** (only if in scope) N100 | `/dev/dri` visible without privileged mode, QSV/VA-API in FFmpeg logs, GPU activity, lower CPU than software. `vainfo` alone never passes | Logs, CPU/GPU numbers |
| **B02 / E03 proxy** | `validate` and dry runs do not change `nginx.conf` (hash, inode); authorized render yields a 0600 file with unchanged inode on repeat; `nginx -t`; routing matrix; WebSocket works only through the Portal relay; no module port published directly | Before/after `stat` and hash, routing matrix |
| **External TLS** (read-only) | From a host outside the NAS network, against the owner-approved hostname: certificate chain, expiry, hostname match, protocol/cipher summary, redirect from HTTP, HSTS and cookie `Secure`/`HttpOnly`/`SameSite` flags, WebSocket upgrade over `wss`. Only `openssl s_client`, `curl -sI` and equivalent read-only probes; no certificate or DNS change | Probe output with expiry date; sanitized headers |
| **E02 / #62** WebSocket revocation (A3, sacrificial session) | With an active noVNC connection: logout, expiry, Portal disable, role downgrade and linked-OIDC revocation each disconnect within 15 s plus margin; a connection held past the one-hour lifetime is closed; wrong Origin and unknown upgrade paths are rejected; Portal outage fails closed ([session security](browser-session-security-1.0.md)) | UTC revoke, last-frame and disconnect timestamps |

S2 rollback: omit `--browser` or clear `REMOTE_BROWSER_URL`, recreate only the rehearsal Music, and verify the manual fallback and admin gates; restore state from the S1 backup into a new empty root, never in place. Reverting the WebSocket relay reinstates the unbounded-socket risk, so disable the browser or record the owner's explicit risk position first.

## 6. Session S3 — disruption, rollback and readiness (A3, A4)

| Case | What is verified | Evidence |
|---|---|---|
| **F01** VPN fail-closed | Dedicated test WireGuard credential only, never the production `torrent-vpn`. Healthy `tun0`, egress IP differs from host; invalidate only the rehearsal tunnel; DNS, HTTPS, IPv6, LAN and synthetic tracker probes all fail from the client namespace; qBittorrent is unavailable while Gluetun is unhealthy; recovery over VPN only | Time-stamped probe table, route/firewall summary |
| **F02** qBittorrent resume | `qbit-discovery` on a *copy*; `.torrent`/`.fastresume` pairs unchanged; path mapping reviewed, no automatic rewrite; resume without recheck or peer contact | Discovery JSON, before/after hashes, state table |
| **Deployment acceptance** | Deploy the frozen SHA's images to the rehearsal project with `foxden.py deploy … --execute` (new project only), repeat the Portal, Music and Media smoke checks, confirm no writer is shared with the radio stack | Smoke-check record |
| **H01 rollback** | Preserve failed logs, stop writers, `rollback-rehearsal` into a third empty root, start the **prior compatible images** against it only (never an older image against a newer database), repeat the smoke checks; measure RTO and RPO | Rollback report, hashes, user and library counts, signed RTO/RPO |
| **H02 readiness** | `migration.py readiness` with `--require-exact-source` and the immutable evidence index. The report is `CUTOVER_READY` only with all evidence **and** human sign-off; otherwise `BLOCKED` | `H02-readiness.json` and `.md` |
| **A4 owner review** | Fox reviews the index and records acceptance, rejection, or an explicit risk position per case. Nothing is accepted implicitly | Owner acceptance references |

S3 rollback: stop qBittorrent, then Gluetun, then the other rehearsal writers; restore the test key and verify; backups and the source copy are never modified.

## 7. What this campaign does not cover

Packages 4–6 stay NO-GO. The S3 deployment and rollback cases (including H01) run **only against the disposable rehearsal project**; approving or passing them is not approval of, and does not execute or unblock, Packages 4–6, production deployment or cut-over. Nothing here authorizes production deployment or cut-over, `dev` → `main` promotion, image publication, tags or releases, GitHub environment, credential or secret changes, changes to Test51/Test57, or live Liquidsoap/Icecast changes. Python runtime migration ([#66](https://github.com/ItsFoxxin/Fox_Den_Media/issues/66)) is outside the 1.0.0 campaign and would need its own rehearsal. Passing synthetic tests never closes #18 items by itself.

## 8. Mapping to open items

| Open item | Closed by (only with real evidence) |
|---|---|
| [#23](https://github.com/ItsFoxxin/Fox_Den_Media/issues/23) Music handoff `OSError` | S2 D01: proven errno and failing operation plus a regression for it |
| [#27](https://github.com/ItsFoxxin/Fox_Den_Media/issues/27) Downloader Home | S2 C02 on the real pinned image |
| [#37](https://github.com/ItsFoxxin/Fox_Den_Media/issues/37) optional browser | S2 C03 |
| [#57](https://github.com/ItsFoxxin/Fox_Den_Media/issues/57) OIDC role sync | S2 E01 with a real IdP |
| [#62](https://github.com/ItsFoxxin/Fox_Den_Media/issues/62) WebSocket lifetime | S2 E02 |
| Recovery, isolation and metadata | S1 A02, A03 and the campaign steps S1-ID and S1-REH (which feed map cases B01, A03, E03), then S3 H01 |
| Deployment and rollback acceptance, VPN | S3 |
| External TLS, proxy, clients | S2 |
