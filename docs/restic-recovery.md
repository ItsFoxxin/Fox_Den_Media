# Restic host-side recovery (B-06)

`scripts/restic_recovery.py` adds an **independently invoked, host-side** recovery utility that writes
application recovery data into a **native Restic repository** (encrypted, deduplicated, lossless snapshots).
It is source implementation plus synthetic validation only. It grants **no** authority to access the NAS,
install software, initialize a real repository, provision credentials or run a production backup/restore;
those remain separately owner-authorized operational steps (see
[NAS acceptance](nas-current-dev-acceptance.md) and the [evidence map](release-1.0-acceptance-evidence-map.md)).

## What it is and is not

| It is | It is not |
|---|---|
| A command run by an operator on the host, one operation at a time | A daemon, scheduler, container or Portal feature |
| A wrapper around an operator-installed, version-checked `restic` | An installer or downloader of binaries |
| Built on `migration.py` deployment declaration, required-dataset coverage and exact source identity | A second dataset-selection system |
| Native Restic snapshots (not the legacy tar archive wrapped in Restic) | A custom encryption, deduplication or repository format |
| Cold-backup only: it requires explicit writer-quiescence evidence | Something that stops or starts services or touches Docker |

The legacy `migration.py backup`/`verify`/`restore-rehearsal` archive path is unchanged and remains fully
supported, including historical archives.

## Prerequisites (operator-supplied; nothing is installed or created for you)

1. An installed Restic, version `>= 0.16.0` and `< 1.0.0`, passed as an **absolute** `--restic-binary` (never
   found on `PATH`, never downloaded; it must not be group- or world-writable). Reviewed with 0.16.4 (Ubuntu 24.04)
   and 0.20.0.
2. An **existing local** repository directory created by the owner as **format 2** (`restic init
   --repository-version 2`). The tool never runs `init`, never upgrades a repository and rejects remote backends
   (sftp/rest/s3) as out of scope. Its 64-hex repository id (`restic cat config`) is passed as
   `--expected-repository-id` and compared on every operation.
3. A credential file (`--password-file`, mode `0600`, owned by the invoking user, not a symlink, outside every
   dataset, the repository and the evidence directory). It is only a *reference*: Restic reads it via
   `RESTIC_PASSWORD_FILE`.
4. A private evidence directory (`--evidence-dir`, mode `0700`, outside datasets/repository).
5. A clean checkout of the exact approved source commit (`--source-commit`; same exactness rules as
   `migration.py --require-exact-source`, always enforced here, run with `python -B`).
6. Declaration files: image identities, writer-quiescence evidence, optional exclusions, large-data references
   (formats below).

## Dataset model

Coverage is derived by `migration.py` (`backup_coverage_plan`), unchanged: the operator declares `--mode`,
`--with-jellyfin`, `--with-browser`; every required backup role must exist, be readable, free of symlinks and
unambiguous, or the tool refuses before touching the repository.

1. **Required application and database recovery data** (snapshotted): the backup roles of the declared deployment
   (secrets, Portal, Music config/staging/downloads, media config, qBittorrent, Gluetun, Jellyfin config/cache,
   optional browser). Staging, downloads and qBittorrent `BT_backup` hold pending work and **can never be
   excluded**. Caches and everything else are included unless explicitly excluded.
2. **Deployment definitions** (snapshotted): the `--env` file plus any `--deployment-file` (for example Compose
   overrides). Files inside a dataset are refused as ambiguous. The snapshot also embeds a manifest (per-file size,
   mode and SHA-256, directories including empty ones, declared images, source identity, exclusions, references).
3. **Separately protected large data** (never in the repository): `music-library`, `media-library`, `torrent-data`,
   `jellyfin-media` as applicable. One `--large-data-reference ROLE=REFERENCE` per applicable role is required (an
   opaque label of the independent protection, not a path). The reference is recorded as **declared, not verified**.
   A large-data path overlapping an application dataset is refused so the repository cannot silently absorb media.
   Large media remains byte-for-byte recoverable because it is never transcoded or compressed by this tool.
4. **Approved exclusions**: `--exclusions-file` `{"schema":1,"exclusions":[{"role","path","reason","approved_by"}]}`;
   exact relative paths, no patterns, must exist, recorded in the manifest and evidence.
5. **Inapplicable datasets**: reported by role in evidence (`datasets.inapplicable`).

Operator declarations are labelled `operator-declared` / `independently_observed: false` in the evidence.

## Commands

```sh
# Planning / dry run (default): preflight only; no snapshot, no init, no prune; repository opened with --no-lock
python -B scripts/restic_recovery.py backup --env PRIVATE_ENV --mode full-managed [--with-jellyfin] [--with-browser] \
  --restic-binary /ABS/restic --repository /ABS/EXISTING/REPO --expected-repository-id REPO_ID_64HEX \
  --password-file /ABS/PRIVATE/repo.pw --evidence-dir /ABS/PRIVATE/evidence \
  --source-commit EXACT_APPROVED_SHA --images-file IMAGES.json --quiescence-file QUIESCENCE.json \
  --large-data-reference music-library=LABEL --large-data-reference media-library=LABEL \
  --large-data-reference torrent-data=LABEL
# Execution (after independently approved writer quiescence): add --execute  [--read-data for full pack verification]

# Restore planning, then scoped restore into an EMPTY isolated destination
python -B scripts/restic_recovery.py restore ...same repository flags... --snapshot-id FULL_64HEX \
  --destination /ABS/EMPTY/ISOLATED [--roles media-config ...] [--execute]
```

`images.json`: `{"schema":1,"images":{"<group>":"repo/name@sha256:<digest>"}}` for each applicable group
(`portal`, `music`, `media`, `qbittorrent`, `gluetun`, `jellyfin`, `browser`). The tool does not query Docker.

`quiescence.json`: `{"schema":1,"declared_by":"…","declared_at":"<explicit UTC timestamp>","mode":…,
"with_jellyfin":…,"with_browser":…,"quiescent":[<groups>, "external-writers", "scheduled-writers"]}`. It must match
the deployment, be no older than `--quiescence-max-age-minutes` (default 120) and cover every applicable writer
group plus external and scheduled writers. **It is an operator assertion; the tool cannot observe containers or
databases.** A successful backup does not independently establish application consistency.

## Preflight and fail-closed behaviour

Both the dry run and `--execute` refuse, before any snapshot, on: missing/ambiguous/unsupported datasets or
deployment declarations; unavailable or unsupported Restic; missing, remote, v1 or wrong-identity repository;
missing/invalid/permissive credentials or a wrong password; unsafe overlap between repository, credential,
evidence, datasets and deployment files; insufficient capacity; missing, stale, future or mismatched quiescence
evidence; invalid image or large-data declarations; unsafe exclusions; an inexact source commit.

**Capacity** assumes no deduplication or compression benefit: free space minus the full source size must be at
least `--capacity-reserve-bytes` (default 2 GiB). Estimates remain provisional until the real dataset manifest exists.

## Backup, integrity and restore evidence

Evidence is one private `0600` JSON file per operation (`restic-<op>-<id>.json`, atomically rewritten) holding the
operation id, UTC timestamps, source version/commit, mode, declared image identities, repository id and format
(location only as a hash), snapshot id, covered/inapplicable datasets, exclusions, writer-consistency declaration,
integrity result, a hashed credential reference (never the secret), metadata limitations, restore status and
large-data references. Dispositions are distinct and individually recorded:
`preflight` → `snapshot_created` → `snapshot_identity_verified` (tags, host, paths, stored manifest and file listing
match the manifest exactly) → `integrity_verified` (`restic check`, optionally `--read-data`) →
`restoration_verified` (restore operation only: content, size, mode and directory structure match the manifest) →
`operational_acceptance` (**always `not-granted`**: owner-controlled, never set by the tool).

Never accepted: a failed, interrupted (exit 130) or incomplete (Restic exit 3, which still stores a snapshot) run, or
a dataset that changed while the snapshot was taken. The outcome is `failed`, `failure.accepted` is `false`, and the
unaccepted snapshot id is noted. Existing snapshots are never deleted, retagged or pruned.

## Restore safeguards

Requires the full 64-hex snapshot id, the expected repository id and the same declaration used to back up. The
snapshot must carry the Fox Den tag/host and an embedded manifest belonging to it whose datasets equal the required
set. `restic check` must pass first. The destination must be absolute, symlink-free, and **empty or absent**, and must
not overlap the repository, evidence, credential, any configured production path (including large data) or any
recorded production dataset. Restore uses `restic restore --verify --include <role paths>`; files land under
`<destination>/<original absolute path>`; nothing is moved, overwritten or started, and no Compose stack is launched.
File restoration is **not** application acceptance.

## Credential handling

Restic runs with `shell=False`, an **empty inherited environment** (only `PATH`, `HOME`/`TMPDIR` in a private temp
directory, `LANG`, `RESTIC_PASSWORD_FILE`), `--no-cache`, no password on the command line and stdin closed. Restic's
stderr is redacted (the secret and key/token patterns) and truncated before being shown or recorded, and evidence
writing is refused if it would contain the secret. No secret, VPN material or file contents appear in logs, evidence,
PR text or test artifacts. **Keep an independent off-NAS custody copy of the repository password and repository
identity**: without it the repository is unrecoverable, and a password stored only on the NAS is lost with it.

## Locks and mutation

Restic encryption protects confidentiality only. A repository on the same NAS chassis is **not** immutable,
ransomware-proof or offsite, and anyone with access to it can delete snapshots. Operations differ:

- `backup` writes data, a snapshot and a lock (the only mutating command used).
- `check`, `snapshots`, `ls`, `dump` and `restore` take a shared **lock file inside the repository** when run with
  `--execute`, so they are **not strictly read-only**; stale locks can need operator attention.
- Dry-run and restore-plan operations pass `--no-lock` and create nothing in the repository (covered by a test that
  hashes the repository before and after).
- The tool never runs `init`, `forget`, `prune`, `unlock`, `rebuild-index`, `tag` or `key`.

## Limitations and deferred work

NAS ACL/xattr/effective-access fidelity (B-04), comprehensive Compose rehearsal isolation (B-05), retention/pruning,
online database backup, filesystem snapshots, offsite sync, media repository provisioning, multi-host administration,
monitoring and scheduling are **out of scope**. Special files (sockets, FIFOs, symlinks) inside a dataset are refused.
Restoring numeric ownership needs root and is not verified. Genuine-Restic CI/unit tests prove the mechanism on
synthetic data only; they do not prove NAS behaviour, capacity, ownership or application recovery.
