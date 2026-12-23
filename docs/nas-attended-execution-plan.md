# Attended NAS execution plan (rehearsal only)

**Status:** preparation only, written 2026-12-23 against `dev` `087459f` (`VERSION` 0.14.0; Trixie base for Portal, Music and Media; FFmpeg rebuilt `+fdm1` without librist). **Nothing here has been run.** No NAS, Test51, Test57, production service, credential, registry, Restic repository or GitHub environment was touched. Every case is **NOT TESTED**; 1.0.0 stays **NO-GO**. Operational acceptance (A4) belongs to the repository owner alone. CI, synthetic fixtures and AI review never substitute for it.

This is the single runbook for the attended session. It *executes* the campaign defined in [consolidated NAS campaign](nas-consolidated-campaign.md) (which owns case ordering, case IDs and the S1/S2/S3 split) by giving exact commands, evidence collection, stop conditions and rollback for each case. It adds no tool and no gate. Detail that already lives elsewhere is linked, not copied: [recovery acceptance sequence](recovery-acceptance-sequence.md), [Restic recovery](restic-recovery.md), [rehearsal Compose verification](rehearsal-compose-verification.md), [evidence map](release-1.0-acceptance-evidence-map.md), [NAS current-dev acceptance](nas-current-dev-acceptance.md).

**Not authorized by this document, and not unblocked by passing it:** production deployment or cut-over, the owner's NAS Packages 4–6 (the term is the owner's; no repository document defines them, so they stay **NO-GO** and must be scoped separately), `dev` → `main` promotion, image publication, tags or releases, GitHub environment/credential/ruleset changes, changes to Test51/Test57, and any Liquidsoap/Icecast change. Each session below needs its own written approval at the stated level (A0 read-only, A1 copied state/backup, A2 isolated start-up, A3 disruptive rehearsal, A4 owner acceptance).

**Command provenance.** Every `migration.py`, `restic_recovery.py`, `foxden.py` and `rehearsal_compose.py` flag below was checked against `--help` at `dev` `087459f`. `docker`, `restic`, `openssl`, `curl`, `stat`, `sha256sum` lines are generic and marked `[P]`: review before use. If a flag is absent at the frozen SHA, that step is **BLOCKED**, never improvised. `recovery_access_probe.py` and `recovery_metadata.py` are libraries reached through `restic_recovery.py restore`; they have no CLI.

---

## 0. Remote preparation (S0, no NAS)

| # | Action | Evidence |
|---|---|---|
| 0.1 | Owner freezes a commit **SHA** (not a branch) and its `VERSION`. Required checks green on that exact SHA: *Monorepo strict gate*, CodeQL python, CodeQL js-ts. If `dev` advances, earlier evidence keeps its old SHA label and is not reused. | SHA, check-run links |
| 0.2 | Record digests for every image under test: Portal, Music, Media, ingress, Gluetun, qBittorrent, Jellyfin and the pinned Firefox (`jlesage/firefox:v26.09.1@sha256:302aa068dcfa46a2d248771c998f67377383554df8940252caef42b99c13eb65` unless the default changed). Tag-only references are not acceptable. | `IMAGES.json` + hash |
| 0.3 | Owner decisions recorded before S1: restore identity (root vs declared unprivileged; unprivileged can never satisfy the metadata gate); required metadata classes; large-data protection minimum (the Track G plan is held outside the repository); N100 transcoding in or out of scope; evidence retention period; written position if any #62 case fails; external hostname S2 may probe for TLS; supplier of the Liquidsoap baseline file (**UNVERIFIED** until supplied). | Decision record |
| 0.4 | Operator pre-creates the Restic binary (pinned, version and `sha256` recorded) and an empty local repository outside every state root. The tools never install Restic or initialize a repository. | Restic version, repository id |
| 0.5 | Out-of-band NAS access and a named backup/rollback owner confirmed. | Names, method |
| 0.6 | Clean dedicated checkout of the frozen SHA; every Python command below uses `python -B`. | `git rev-parse HEAD` |

## 1. Shared variables (operator sets once; keep real values private)

```sh
export APPROVED_SHA=<frozen SHA, NOT SET>            # git rev-parse HEAD of the clean checkout
export APPROVED_VERSION=<matching VERSION>
export ACC=/ABS/PRIVATE/acceptance                   # outside ALL NAS state and application mounts
export PRODENV=/ABS/PRIVATE/production.env           # production env file: read-only; used ONLY for prepare-rehearsal, restore-rehearsal and rollback-rehearsal overlap checks
export SRCENV=/ABS/PRIVATE/source.env                # env whose role paths are the quiesced backup source (copy or owner-quiesced production, see S1.3); used for host-inventory, backup, Restic and Restic restore --verify-service-access
export REHEARSAL_ENV=$ACC/rehearsal.env              # produced by prepare-rehearsal, mode 0600
export PROJ=foxden-rehearsal-<suffix>                # unique; never foxden-media, Test51 or Test57 names
export OPID=<8-64 lowercase hex>                     # operation id for prepare-rehearsal and teardown-plan
export BK=/ABS/PRIVATE/backups RST=/ABS/EMPTY/restore RBK=/ABS/EMPTY/rollback RHS=/ABS/EMPTY/rehearsal
export REPO=/ABS/EXISTING/REPO REPO_ID=<64 hex> PW=/ABS/PRIVATE/repo.pw RESTIC=/ABS/restic
export MODE=full-managed                             # match the deployment
export PROFILES="--profile music --profile media --profile managed --profile browser --profile jellyfin"  # only those deployed
export DC="docker compose -p $PROJ --env-file $REHEARSAL_ENV -f deploy/compose.yaml $PROFILES"
mkdir -p "$ACC" && chmod 700 "$ACC"
export SRC=/ABS/SOURCE/STATE/COPY                    # the quiesced source tree being backed up (see S1.3)
export MEDIA_UID=<numeric> MEDIA_GID=<numeric>       # numeric service identities from the env; repeat per service
# --with-browser applies to host-inventory, readiness, backup and Restic commands; --with-jellyfin applies only to backup and Restic commands. Add each only when that profile is deployed.
# $REHEARSAL_ENV does not exist until S1.6. Before then no $DC command is valid; --env uses $SRCENV (inventory, backup, Restic) or $PRODENV (overlap checks) as marked.
```

**Per-case record.** Write a private `$ACC/<case>.json`: `case_id`, UTC start/end, SHA/version, operator and reviewer, approval reference (A0–A3), project name, ports, profiles, image digests and architecture, numeric uid:gid, fixture hashes, expected/observed, `NOT_TESTED|PASS|FAIL|BLOCKED`, artifact `sha256` and storage reference, rollback trigger/outcome, owner acceptance reference (empty until A4). Keep one index tying every artifact checksum to one SHA. A case that did not run is BLOCKED, never PASS. Public GitHub receives only sanitized status, numeric ids and checksums; never values, hosts, library names, tokens or raw `docker inspect` environments.

## 2. Global STOP conditions

Unknown or overlapping writable mount; reused project, container or port; unverified backup; an unaccounted active writer; unhealthy or leaking VPN; unauthenticated module access; lost or duplicated media bytes; authentication lockout; database or plugin incompatibility; any secret in a log; no out-of-band recovery; any need for `docker compose down -v`, `prune`, recursive `chown`/`chmod`, a firewall bypass, or an older image against a newer database. **Action:** stop only rehearsal writers (qBittorrent before Gluetun), close rehearsal ingress, preserve logs, run that case's rollback, record BLOCKED, start no dependent case. The owner decides the next step, not the operator.

---

## 3. Session S1: baseline and recovery (A0, A1, A2; ONSITE)

**Prerequisites:** §0 complete; S1 written approval; rehearsal root, restore and rollback roots empty and outside production, Test51, Test57 and backup paths; ports free (`ss -ltn` `[P]`).

### S1.1 A01 inventory (A0, read-only)
```sh
git rev-parse HEAD; cat VERSION; python -B scripts/check_release.py
python -B scripts/migration.py host-inventory --env "$SRCENV" --expected-mode $MODE [--with-browser] --output $ACC/A01-host-inventory.json
python -B scripts/migration.py hardware-inventory --output $ACC/A01-hardware-inventory.json
docker version; docker compose version; id; uname -r; df -h <approved paths>; stat -f -c '%T' <path>      # [P]
```
Pass: every storage role, capacity, writer inventory, filesystem type and numeric `/dev/dri` gids present. `--allow-partial` output is not evidence. Fail/BLOCKED: missing role, unknown filesystem, insufficient space. Rollback: none (read-only; if any command created state, stop and record).

### S1.2 Liquidsoap drift (A0, read-only)
Fox Den Radio stays external. Record the image digest and `sha256` of the running Liquidsoap and Icecast configuration and the radio's read-only mounts, and compare with the baseline the owner supplies.
```sh
docker inspect --format '{{.Image}} {{json .Mounts}}' <liquidsoap-container> > $ACC/radio-inspect.json   # [P] read-only; review before sharing
sha256sum <liquidsoap config> <icecast config>                                                         # [P]
```
No baseline supplied: **BLOCKED**. Any difference: stop and report as drift. **Never edit, restart or reload radio services.**

### S1.3 Quiescence and A02 backup (A1)
**Source of the backup.** This plan never stops, restarts or modifies production writers. Choose one, recorded in the evidence index:
- **(a) Quiesced copy (preferred).** Under a written A1 approval for copied state, the owner makes the copy; `$SRC` is that copy and `$SRCENV` points at it.
- **(b) Owner stops production writers.** This is a **production-affecting act** and is **not** covered by "A1 copied state". It needs its own written approval from Fox that names it explicitly, with the service list (qBittorrent before Gluetun, Music and its worker, Media, Portal, Jellyfin, browser, scheduled jobs, share clients), the window and the restart plan. **Fox personally performs the stops and restarts**; neither this plan nor an AI session does. `$SRCENV` then points at production paths, read-only.
- If neither is approved, S1.3 is **BLOCKED**. `--writers-stopped` and `QUIESCENCE.json` are operator assertions: make them only after the independent observation below.
```sh
docker ps --format '{{.Names}} {{.Status}}'          # [P] independent proof that no writer of $SRC is running (list, do not stop)
fuser -v <sqlite db> <db>-wal <db>-shm 2>&1         # [P] no open handles
find $SRC -xdev -type f -print0 | sort -z | xargs -0 sha256sum > $ACC/A02-src-before.sha   # [P]
```
Archive path:
```sh
python -B scripts/migration.py backup --mode $MODE --env "$SRCENV" --destination $BK                      # dry run
python -B scripts/migration.py backup --mode $MODE --env "$SRCENV" --destination $BK \
  --source-commit $APPROVED_SHA --require-exact-source --writers-stopped --execute
python -B scripts/migration.py verify $BK/foxden-state-<TIMESTAMP>.tar.gz
```
Restic path (only if separately authorized):
```sh
python -B scripts/restic_recovery.py backup --env "$SRCENV" --mode $MODE --restic-binary $RESTIC --repository $REPO \
  --expected-repository-id $REPO_ID --password-file $PW --evidence-dir $ACC/restic-evidence --source-commit $APPROVED_SHA \
  --images-file IMAGES.json --quiescence-file QUIESCENCE.json \
  --large-data-reference music-library=LABEL --large-data-reference media-library=LABEL --large-data-reference torrent-data=LABEL   # preflight, no write
# IMAGES.json and QUIESCENCE.json are operator-written; schemas are in docs/restic-recovery.md (images.json / quiescence.json). Neither exists in the repository.
# repeat with --execute [--read-data] after reading the preflight
$RESTIC -r $REPO check --password-file $PW [--read-data]          # [P] independent of the tool
sha256sum $RESTIC; $RESTIC version                                # [P]
```
Pass: archive/snapshot id, hashes, `snapshot_identity_verified`, `snapshot_content_verified`, `operational_acceptance: not-granted`; exit 3 or interrupted snapshots are never accepted. Fail: source hash changed between before/after, quiescence file older than 120 min, wrong password/repository id, hard-link source failure (record BLOCKED; do not delete links). Rollback: restart the isolated project from the unchanged copy; backups are immutable.

### S1.4 Independent metadata baseline (A1, read-only, of `$SRC` before restore)
```sh
find $SRC -xdev \( -type f -o -type d \) -printf '%y %m %U:%G %T@ %i %n %p\0' | sort -z > $ACC/A03-M-src.lst   # [P]
getfacl -R -p -n $SRC > $ACC/A03-M-src.acl
getfattr -R -d -m - --absolute-names $SRC > $ACC/A03-M-src.xattr 2> $ACC/A03-M-src.xattr.err
```
`metadata_fidelity` must read `verified` (privileged restore, zero L1/L2 mismatches, empty unsupported list) to satisfy the metadata gate; `verified-with-declared-limits` and `not-recorded` cannot. Large data is recorded by reference only.

### S1.5 A03 restore into empty isolated roots (A1/A3)
```sh
find $RST -mindepth 1 | head -1                       # [P] must print nothing
python -B scripts/migration.py restore-rehearsal $BK/foxden-state-<TIMESTAMP>.tar.gz --destination $RST \
  --production-env "$PRODENV" --report $ACC/A03-restore.json                                           # dry run; add --execute after reading it
# Restic, as root, owner-approved; plan first, then --execute last:
python -B scripts/restic_recovery.py restore --env "$SRCENV" --mode $MODE --restic-binary $RESTIC --repository $REPO \
  --expected-repository-id $REPO_ID --password-file $PW --evidence-dir $ACC/restic-evidence \
  --snapshot-id <FULL_64_HEX> --destination $RST --privileged-restore --verify-service-access [--execute]
```
`--apply-ownership` on the archive path needs root and review. Compare with `diff <(cd $SRC && find . -type f -print0 | sort -z | xargs -0 sha256sum) <(cd $RST && find . -type f -print0 | sort -z | xargs -0 sha256sum)` `[P]` (adapt the path layout to the restore mapping), run SQLite `PRAGMA integrity_check` and row counts on restored copies. Fail/BLOCKED: non-empty destination, overlap with production, missing WAL or secret. Rollback: abandon `$RST`; make a **new** empty root; the owner removes failed roots by hand.

### S1.6 S1-REH isolated stack from the restored copy (A2)
```sh
python -B scripts/migration.py prepare-rehearsal $BK/foxden-state-<TIMESTAMP>.tar.gz --env "$PRODENV" --destination $RHS \
  --output-env $REHEARSAL_ENV --report $ACC/layout.json --project-name $PROJ --operation-id $OPID [--require-browser]   # dry run; then --execute
python -B scripts/rehearsal_compose.py --project-name $PROJ --env-file $REHEARSAL_ENV --compose-file deploy/compose.yaml \
  [--profile music --profile media ...] --rehearsal-root $RHS --production-json /ABS/PRIVATE/production.json > $ACC/compose.json   # exit 0 required
python -B scripts/rehearsal_compose.py combine-evidence --prepare-report $ACC/layout.json --compose-report $ACC/compose.json
```
`production.json` has only `{paths, ports, project_names}`. Exit 3 = **not verified**, 4 = model not rendered: stop. Review the generated env privately line by line (unique project, loopback `FOXDEN_BIND_IP`/`QBIT_BIND_IP`, unique ports, every `*_PATH` under `$RHS`, test-only OIDC and WireGuard, no production credential: compare `sha256sum` of each external credential against production, differences expected). `outbound_isolation_established: false` always: egress isolation is proved only by S3 F01. Only after exit 0 and review:
```sh
python -B scripts/foxden.py deploy $MODE --env $REHEARSAL_ENV [--browser] [--jellyfin]            # dry run
python -B scripts/foxden.py deploy $MODE --env $REHEARSAL_ENV [--browser] [--jellyfin] --execute  # mutating, new project only
```
Rollback: `$DC down` (never `-v`; the rehearsal project only), abandon roots, keep backups.

### S1.7 S1-ID runtime identities (A2)
```sh
python -B scripts/foxden.py validate $MODE --env $REHEARSAL_ENV --check-service-owners [--browser] [--jellyfin]
stat -c '%u:%g %a %n' <each secret/config leaf>        # [P]
setpriv --reuid=$MEDIA_UID --regid=$MEDIA_GID --clear-groups cat $RST/<secrets>/portal-secret >/dev/null && echo LEAK   # [P] must fail
```
Build the matrix `service × path × (read|write|traverse) × observed` including negative cross-service secret reads; attach the `--verify-service-access` disposition. `foxden.py init --create-paths --apply-permissions` is **mutating**: only on isolated empty paths, never on populated data, no key rotation. Fail: any 644/777 workaround, cross-service secret read, identity differing from env without owner acceptance.

**Gate to S2:** S2 starts only when restore (S1.5) and runtime identities (S1.7) are both PASS. S1.7 runs after S1.6 because it needs `$REHEARSAL_ENV`; the rehearsal stack mounts the roots under `$RHS`.

---

## 4. Session S2: function, real Trixie media and exposure (A2; limited A3 on a sacrificial copy)

**Prerequisites:** S1 PASS; stack from S1.6 running; test OIDC provider and groups; admin and non-admin accounts; desktop and mobile clients; owner-approved external hostname. Case detail: [evidence map](release-1.0-acceptance-evidence-map.md) and [campaign §5](nas-consolidated-campaign.md).

### S2.1 Proxy immutability and render (B02)
```sh
sha256sum <runtime>/nginx.conf; stat -c '%a %u:%g %i %n' <runtime>/nginx.conf       # [P] before
python -B scripts/foxden.py validate $MODE --env $REHEARSAL_ENV --check-service-owners
python -B scripts/foxden.py deploy $MODE --env $REHEARSAL_ENV; python -B scripts/foxden.py stop $MODE --env $REHEARSAL_ENV   # dry runs
stat -c '%a %u:%g %i %n' <runtime>/nginx.conf                                       # unchanged hash and inode
python -B scripts/foxden.py config $MODE --env $REHEARSAL_ENV                       # authorized render, host root: 0600, inode stable on repeat
$DC exec ingress nginx -t
```
Fail: config write by validate/dry run, wrong owner, 5xx after render. Rollback: previous `nginx.conf` from the rehearsal copy plus `$DC up -d --force-recreate --no-deps ingress`; no stateful writer recreated.

### S2.2 Authentication (E01 / #57)
Anonymous `/`, `/music/`, `/media/`, `/server-browser/` denied (`curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:$FOXDEN_PORT/<route>` `[P]`); local login/logout/expiry; OIDC promotion and demotion on a fresh verified login; allow-list removal; missing or malformed groups; invalid state/nonce; disabled account; IdP outage fails closed; local emergency admin works; two parallel sessions. Do not claim detection of upstream changes without a new login ([OIDC role synchronization](oidc-role-synchronization-1.0.md)). Evidence: role/session matrix, 401/403 table, IdP version and claim shape, `$DC logs --since=30m | grep -ci <secret marker>` equals 0. Stop: stale admin, lockout, unexpected 200.

### S2.3 Browser cases (C01, C03 / #37, C02 / #27)
```sh
docker image inspect '<pinned ref>' --format '{{.Id}} {{.Os}}/{{.Architecture}} {{json .RepoDigests}}'   # [P]
ss -ltn | grep -E ':580[0-9]'                                                                          # must show none
$DC stop download-browser; $DC start download-browser                                                  # [P] RB-04 toggle
```
Profile off/on/stopped/restarted for admin, non-admin and anonymous; watched-download POST returns 409 with no state change; manual provider link, upload, inbox import and name search always work; `BROWSER_HOME_URL` ≠ `MUSIC_REQUEST_PROVIDER_URL` and Home returns to it with no restart, lost download or new RFB session; truthful message plus address-bar fallback; desktop and mobile. Rollback: omit `--browser` or clear `REMOTE_BROWSER_URL`, recreate only rehearsal Music, verify fallback and admin gates.

### S2.4 Music handoff (D01 / #23) and Movies/TV (E03)
```sh
$DC ps music music-worker; $DC logs --since=30m --tail=150 --no-color music-worker
python -B scripts/migration.py sqlite-discovery --state-root <copied Music state> --output $ACC/D01-sqlite.json
```
One synthetic request to approval to exactly one import; poll twice. On a **sacrificial copy** inject `EACCES` and, if mounts differ, `EXDEV`, then retry; if an `OSError` appears capture only `exception_errno`, `exception_type`, `handoff_operation`, UTC and request UUID. **#23 stays open until a real cause is proven; do not assert `ENAMETOOLONG`.** Media: request, approval, staging validation, reviewed import; negative cases for symlink, traversal, duplicate, overwrite and non-admin approval. Rollback: restore copied state from the S1 backup into a new empty root; never delete `/staging/jobs` recursively.

### S2.5 Real Trixie media processing (new campaign step; supports #76/#150, D01, E03)
Run inside the **exact images under test**, not host CI FFmpeg. Expected: Trixie base, FFmpeg `7:7.1.6-0+deb13u1+fdm1` or newer with `+fdm1`, no librist.
```sh
for s in music music-worker media; do
  echo "== $s"; $DC exec -T $s sh -c '. /etc/os-release; echo $PRETTY_NAME; ffmpeg -version | head -1; dpkg-query -W -f="${Package} ${Version}\n" ffmpeg libavformat61 libavcodec61'
  $DC exec -T $s sh -c 'ffmpeg -hide_banner -protocols 2>/dev/null | grep -ci rist; dpkg -l | grep -ciE "librist|libmbedcrypto"'   # expect 0 and 0
done > $ACC/trixie-versions.txt
$DC exec -T media ffmpeg -v error -f lavfi -i color=c=blue:s=64x48:r=10 -f lavfi -i sine=frequency=440 -t 0.5 -c:v mpeg4 -c:a aac /tmp/acc-sample.mp4
$DC exec -T media ffprobe -v error -show_entries stream=codec_name,width,height,duration -of json /tmp/acc-sample.mp4 > $ACC/trixie-ffprobe.json
$DC exec -T media sha256sum /tmp/acc-sample.mp4                                                          # [P] record
$DC exec -T media rm -f /tmp/acc-sample.mp4                                                              # tmpfs only; no host path touched
```
Also run a synthetic audio clip through the Music probe/tag-read and transcode path (via the S2.4 import) and Jellyfin playback of the synthetic video; compare stream properties and checksums with the fixture, and record versions from inside each container. A non-zero librist count, a non-Trixie base or a version below the pin is **FAIL**. These checks confirm image content; they do not accept or dispose any #76 CVE.

### S2.6 Jellyfin, clients, N100 (G01, G03; G02 only if in scope)
```sh
python -B scripts/migration.py sqlite-discovery --state-root <copied Jellyfin state> --output $ACC/G01-sqlite.json
python -B scripts/foxden.py validate $MODE --env $REHEARSAL_ENV --jellyfin-hwaccel      # only if N100 in scope
$DC exec jellyfin ls -l /dev/dri; $DC logs --since=10m jellyfin | grep -iE 'qsv|vaapi'    # [P]
```
User/library/history counts equal the source copy; direct play, seek, subtitles, resume; ~1440×900 and ~390×844 on real browsers and devices. N100 passes only on QSV/VA-API in FFmpeg logs plus GPU activity and lower CPU than software; `vainfo` alone never passes. Never start a second Jellyfin on the same config; never an older image on an upgraded DB.

### S2.7 External TLS (read-only)
Run **from a host outside the NAS network** against the owner-approved hostname only. Allowed: `openssl s_client`, `curl -sI`, equivalent read-only probes. No certificate, DNS, proxy or firewall change.
```sh
HOST=<approved hostname>
echo | openssl s_client -connect $HOST:443 -servername $HOST -verify_hostname $HOST 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName                                       # [P] chain, expiry, SAN
echo | openssl s_client -connect $HOST:443 -servername $HOST 2>&1 | grep -E 'Verify return code|Protocol|Cipher'   # [P]
for p in tls1_2 tls1_3; do echo | openssl s_client -connect $HOST:443 -servername $HOST -$p >/dev/null 2>&1 && echo "$p ok"; done
openssl s_client -connect $HOST:443 -servername $HOST -tls1_1 -cipher 'ALL:@SECLEVEL=0' </dev/null >/dev/null 2>&1 && echo "tls1_1 ACCEPTED (finding)"
curl -sI --max-time 15 http://$HOST/ | head -5                                                           # [P] redirect to https
curl -sI --max-time 15 https://$HOST/ | grep -iE 'strict-transport|set-cookie|location'                  # HSTS; cookie Secure/HttpOnly/SameSite
```
Verify `PORTAL_COOKIE_SECURE=true` in the rehearsal env and the WebSocket upgrade over `wss` through the Portal relay (E02). Evidence: expiry date, chain, protocol/cipher summary, sanitized headers. Probes are single read-only requests, not rate-heavy, and only against the hostname the owner named (it may front the production ingress; use no authenticated or state-changing request). Backend exposure is checked from the NAS side, not by scanning: `docker ps --format '{{.Names}} {{.Ports}}'` and `ss -ltn` `[P]` must show only loopback binds for the rehearsal project. Fail: hostname mismatch, expiry under 14 days, weak protocol, cookie without `Secure`, any non-loopback backend bind. Rollback: none (read-only); anything needing a change is an owner action outside this plan.

### S2.8 WebSocket revocation (E02 / #62; A3 on a sacrificial session)
With an active noVNC connection: logout, session expiry, Portal disable, role downgrade and linked-OIDC revocation each disconnect within 15 s plus margin; hold one connection past the one-hour lifetime; wrong Origin and unknown upgrade paths rejected; Portal outage fails closed ([session security](browser-session-security-1.0.md)). Evidence: UTC revoke, last-frame and disconnect timestamps. NGINX idle timeout is not a lifetime bound. Reverting the relay reinstates the unbounded-socket risk: disable the browser or record the owner's written risk position first.

---

## 5. Session S3: disruption, rollback and readiness (A3, A4; ONSITE with out-of-band recovery)

**Prerequisites:** S2 has no unresolved STOP; dedicated **test** WireGuard credential; pre-upgrade archive immutable; prior compatible image digests recorded. Never touch the production `torrent-vpn`. **Before any fault injection** confirm `$DC ps -q gluetun` resolves only to a `$PROJ` container, its network is the rehearsal project's, and the key file being replaced lives under `$RHS`; otherwise STOP.

### S3.1 VPN fail-closed (F01)
```sh
$DC up -d gluetun; $DC ps gluetun; $DC exec gluetun /gluetun-entrypoint healthcheck   # [P]
$DC exec gluetun sh -c 'ip addr show tun0; ip route'                                        # [P]
docker inspect --format '{{.HostConfig.NetworkMode}}' "$($DC ps -q qbittorrent)"          # container:<gluetun id>
```
Healthy `tun0`, egress IP differs from host. Invalidate **only** the rehearsal tunnel (replace the rehearsal test key with an invalid synthetic one, restart Gluetun only); from the client namespace DNS, HTTPS, IPv6, LAN and a synthetic tracker probe must all fail; qBittorrent unavailable while Gluetun is unhealthy; recovery over VPN only. Healthy Gluetun alone proves nothing. Fail: any leak, lost operator access. Rollback: stop qBittorrent, then Gluetun; restore the test key; verify.

### S3.2 qBittorrent resume (F02)
```sh
python -B scripts/migration.py qbit-discovery --config-root <COPIED qBittorrent appdata> --output $ACC/F02-qbit-discovery.json
find <copy> -type f -print0 | sort -z | xargs -0 sha256sum > $ACC/F02-before.sha          # [P] and again after
```
`.torrent`/`.fastresume` pairs unchanged, path mapping reviewed (no automatic rewrite), resume without recheck or peer contact. Rollback: re-copy appdata from backup; stop qBittorrent before Gluetun.

### S3.3 Deployment acceptance and rollback (H01, disposable project only)
```sh
$DC logs --no-color > $ACC/H01-failed-logs.txt
$DC stop qbittorrent; $DC stop gluetun; $DC stop music-worker music media portal [download-browser] [jellyfin]   # only the deployed services
python -B scripts/migration.py rollback-rehearsal $BK/foxden-state-<PRE-UPGRADE-TS>.tar.gz --destination $RBK \
  --production-env "$PRODENV" --report $ACC/H01-rollback.json [--execute]
```
Then build a separate env for the rollback copy, with a **new** project name and operation id, and verify it exactly as in S1.6:
```sh
export RB_PROJ=foxden-rehearsal-<new-suffix> RB_OPID=<new 8-64 hex> RB_ENV=$ACC/rollback.env RBH=/ABS/EMPTY/rollback-stack
python -B scripts/migration.py prepare-rehearsal $BK/foxden-state-<PRE-UPGRADE-TS>.tar.gz --env "$PRODENV" --destination $RBH \
  --output-env $RB_ENV --report $ACC/H01-layout.json --project-name $RB_PROJ --operation-id $RB_OPID    # dry run; then --execute
python -B scripts/rehearsal_compose.py --project-name $RB_PROJ --env-file $RB_ENV --compose-file deploy/compose.yaml \
  --rehearsal-root $RBH --production-json /ABS/PRIVATE/production.json > $ACC/H01-compose.json         # exit 0 required
```
In `$RB_ENV` the owner pins the **prior compatible image digests** (private review). Start only that project, never the S1.6 project at the same time or an older image against a newer database, repeat the Portal, Music, Media and Jellyfin smoke checks, measure RTO and RPO. If the prior images or this env cannot be produced, the smoke step is **BLOCKED**. This is rehearsal-project rollback, not production rollback, and does not unblock Packages 4–6 or cut-over.

### S3.4 Teardown plan, readiness and owner review (H02, A4)
**Evidence file format** (checked by `migration.py readiness`, template `deploy/examples/migration-evidence.example.json`): `{"schema": 2, "records": [...]}`. Each record needs `test_name`, `timestamp` (ISO-8601), `environment` (`ci`, `isolated-staging` or `nas`), `source_version`, `source_commit`, `artifact_id`, `result` (`pass`, `fail` or `pending`), `checksums` (name to SHA-256), `operator_approval_required`, `operator_approved`, `failure_details` and `critical`. `test_name` must be one of: `hosted_ci_passed`, `inventory_reviewed`, `writers_stopped`, `final_backup_verified`, `restore_rehearsal_passed`, `portal_rehearsal_passed`, `music_rehearsal_passed`, `media_rehearsal_passed`, `torrent_vpn_rehearsal_passed`, `jellyfin_rehearsal_passed`, `client_validation_passed`, `rollback_confirmed`, `cutover_approved`. Only real, reviewed results go in; `cutover_approved` stays the owner's and is not set by this plan.
```sh
python -B scripts/rehearsal_compose.py teardown-plan --root $RHS --project-name $PROJ --operation-id $OPID \
  --env-file $REHEARSAL_ENV --compose-file deploy/compose.yaml [--profile ...] --production-json /ABS/PRIVATE/production.json   # prints only
python -B scripts/migration.py readiness --env $REHEARSAL_ENV --mode $MODE --source-version $APPROVED_VERSION \
  --source-commit $APPROVED_SHA --require-exact-source --evidence $ACC/evidence-index.json \
  --output $ACC/H02-readiness.json --human-output $ACC/H02-readiness.md [--with-browser]
```
Carrying out the teardown plan is a manual owner step: run only the printed `down` command (no `-v`, `--rmi` or prune) and remove only the marker-matched rehearsal root. `CUTOVER_READY` requires all evidence **and** human sign-off; otherwise `BLOCKED`. The owner then records acceptance, rejection or an explicit risk position per case in writing; nothing is accepted implicitly.

---

## 6. Rollback summary

| Session | Rollback | Never |
|---|---|---|
| S1 | Stop the rehearsal project (no `-v`), abandon restored roots, keep backups | Touch production, Test51 or Test57; reuse a failed restore root |
| S2 | Disable browser profile, recreate only rehearsal Music, restore state from S1 backup into a new empty root; restore previous `nginx.conf` and recreate ingress only | Edit radio services; run TLS probes that change anything |
| S3 | qBittorrent then Gluetun stop; restore test key; `rollback-rehearsal` into a third root; prior compatible images only | Older image on a newer DB; `down -v`; prune |

Evidence stays in restricted private storage for the retention period the owner chose; if `dev` advances, relabel earlier evidence with its old SHA and do not reuse it.

## 7. Mapping to open items

| Item | Closed only by |
|---|---|
| #23 | S2.4 with a proven errno and failing operation plus a regression |
| #27, #37, #57, #62 | S2.3, S2.3, S2.2, S2.8 on the real pinned image and a real IdP |
| Recovery, isolation, metadata | S1.3 to S1.7 then S3.3 |
| Trixie media (#76/#150 runtime) | S2.5 (image content only; CVE dispositions remain owner decisions) |
| External TLS, proxy, clients | S2.1, S2.6, S2.7 |
| VPN, deployment/rollback | S3.1 to S3.3 |
| #18 | Remains open as the release blocker register |
