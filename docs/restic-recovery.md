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

## Trust model

| Trusted (operator declarations) | Untrusted (read back from the repository) |
|---|---|
| The environment file (or `--recovery-mapping`), the deployment mode flags, `--expected-repository-id`, the credential file, the Restic executable, the evidence directory | The embedded manifest, snapshot tags, paths and the node inventory |

Repository-supplied metadata never becomes authority over a filesystem path. Every restore binds each recorded
dataset path to the trusted declaration and refuses a mismatch (**role remapping**). Disaster recovery does
**not** depend on the original production datasets still existing: the environment file is only read for the
declared path strings. For a relocated or lost deployment, give a validated `--recovery-mapping` instead:
`{"schema":1,"roles":{"<every required dataset>":"/original/absolute/path"},"deployment_files":["/original/env"]}`
(paths exactly as they were at backup time; `deployment_files` optional but verified when present). The mapping
names the *original* locations, because Restic stores absolute paths. Files are always restored under
`<destination>/<original path>`, never to the original location.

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
4. **Approved exclusions**: `--exclusions-file` `{"schema":1,"exclusions":[{"role","path","reason","approved_by"}]}`.
   Exact, canonical relative paths only (no patterns, `.`/`..`, trailing or doubled slashes or edge whitespace); the
   path must exist; nested or duplicate entries are refused as ambiguous. Protected state can never be excluded
   **directly or through a parent directory**: everything in Music staging/downloads, any path with a `BT_backup`
   component or a `.fastresume`/`.torrent` file, and SQLite/database state (`.db`, `.sqlite*`, `-wal`, `-shm`,
   `-journal`). Conservative refusal is used where a precise safe subtree cannot be established. There are no default
   exclusions and caches are never silently dropped. After the backup the snapshot inventory is compared with the
   manifest (which was computed with the intended exclusions only), so a mismatch with Restic's pattern semantics
   fails the backup.
5. **Inapplicable datasets**: reported by role in evidence (`datasets.inapplicable`).

Operator declarations are labelled `operator-declared` / `independently_observed: false` in the evidence.

## What each verification establishes

These are distinct and are reported separately in the evidence; none implies another.

| Guarantee | Established by | Does **not** establish |
|---|---|---|
| Source byte-stability | SHA-256 of every dataset and deployment file before and after the snapshot (`source_stability`) | An atomic multi-file snapshot, or that writers were quiescent (a change reverted in between is invisible) |
| Snapshot/manifest content agreement | `snapshot_identity_verified` (tags, host, paths, stored manifest bytes and a complete node-inventory comparison) and `snapshot_content_verified` (SHA-256 of the bytes Restic stored, streamed from `restic dump`) | That the original application data was complete or consistent |
| Repository structural integrity | `restic check` (`integrity.level: structure`) | That every pack's data is readable |
| Full pack-data verification | `restic check --read-data` (`--read-data`, `integrity.level: read-data`) | Application consistency |
| Operator-declared application consistency | The quiescence, image and large-data declarations | Anything observed: recorded as `operator-declared`, `independently_observed: false` |
| File restoration verification | `restoration_verified`: restored content, size, mode and directory structure equal the manifest; nothing extra is present | Application acceptance |
| Metadata fidelity (manifest /2) | `metadata_fidelity`: snapshot metadata equals the recorded metadata (layer 1) and the restored tree's metadata equals it (layer 2); see [Metadata fidelity](#metadata-fidelity-b-04) | Effective access of the real services (separate probe), NAS share-level ACL layers, application acceptance |
| Operational application acceptance | Owner action outside this tool; always `not-granted` here | |

Ordinary `restic check` is **not** equivalent to `restic check --read-data`.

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
  --destination /ABS/EMPTY/ISOLATED [--roles media-config ...] [--execute] \
  (--privileged-restore | --accept-unprivileged-restore) [--verify-service-access]
```

The privilege mode of a restore is always explicit. As root, `--privileged-restore` is required; as another user,
`--accept-unprivileged-restore` is required. Anything else is refused (see Metadata fidelity).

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

Requires the full 64-hex snapshot id, the expected repository id and the same declaration used to back up. Before a
restore is planned **or** executed (and whatever `--roles` scope is requested) the tool:

1. checks the snapshot carries the Fox Den tag/host and one canonical manifest location, and that its recorded paths equal the manifest's;
2. validates the manifest against a strict schema (types, canonical forms, hashes, bounds, duplicates and conflicting
   file/directory records, deployment-file records, images, references, repository association, exact source identity);
3. binds every recorded dataset path (and optional deployment-file list) to the trusted declaration;
4. retrieves Restic's node inventory and requires it to equal the manifest exactly (files, sizes, directories, supported
   node types only, no extra or duplicate entries) apart from Restic's own ancestor directory entries;
5. runs `restic check` (and `--read-data` when requested).

The destination must be absolute, symlink-free, and **empty or absent**, and must not overlap the repository,
evidence, credential, any configured production path (including large data) or any recorded production dataset. Its
identity, emptiness and isolation are re-validated immediately before Restic runs. Restore uses `restic restore
--verify --include <validated role paths>`; files land under `<destination>/<original absolute path>`; afterwards
the whole destination tree is compared with the manifest and nothing unexpected may exist. Nothing is moved,
overwritten or started, and no Compose stack is launched. File restoration is **not** application acceptance.

## Metadata fidelity (B-04)

Restic stores mode, timestamps, numeric ownership, ACLs and extended attributes, but restores ownership and
`trusted.*`/`security.*` attributes only as root, and exits 0 without them otherwise. Exit status therefore cannot
prove fidelity, so the tool records and verifies metadata itself (`scripts/recovery_metadata.py`).

| Attribute | Captured at backup (manifest `/2`) | Verified in the snapshot (layer 1) | Verified after restore (layer 2) |
|---|---|---|---|
| File type, size, regular files and directories only | yes | yes | yes |
| Mode including setuid/setgid/sticky (files and directories) | yes | yes | yes |
| Numeric uid/gid | yes | yes | privileged restore only |
| Modification time, exact nanoseconds (files and directories) | yes | yes (`restic ls --json --long`; any explicit UTC offset, since Restic stores the backup host's local zone) | yes (exact; no implicit tolerance) |
| POSIX ACL access and default (raw `system.posix_acl_*`) | yes | yes | yes |
| `user.*` extended attributes, including empty values | yes | yes | yes |
| `trusted.*` / `security.*` | privileged backup only | privileged backup only | privileged restore only |
| Hard-link groups | yes | not representable in the tar stream | yes |
| Empty directories | yes | yes | yes |

* **Manifest schema.** New backups write `foxden-restic-manifest/2`, which adds a canonical `metadata` record per
  dataset (strictly validated and required to agree with the file records). `/1` snapshots still restore unchanged;
  their `metadata_fidelity` is `not-recorded` and the restore prints a loud line saying so. Fidelity is never inferred.
* **Backup refusals.** A hard-linked file with names outside the dataset (or under an excluded path), a pre-1970
  timestamp, an unknown extended-attribute namespace, symlinks and special files, and a manifest over the size cap are
  refused before anything is written (never truncated). A non-root backup records that `trusted.*`/`security.*`
  could not be read; such a snapshot can reach at most `verified-with-declared-limits`.
* **Privilege (O-1/O-2).** `--privileged-restore` requires euid 0 and root is refused without it. Under root (backup and
  restore alike) the Restic binary is checked before it is ever executed and this code before anything runs: each
  file and every parent directory must be root-owned and not group/world-writable (the interpreter and its
  site-packages are not covered: residual risk), the destination must
  be a root-owned `0700` directory (checked before and after), and `umask 077` applies. An unprivileged restore needs
  `--accept-unprivileged-restore`, applies no ownership, is reported as `verified-with-declared-limits` with
  `ownership_applied: false` and a named `unsupported_metadata` list, and **can never satisfy NAS acceptance**.
  No daemon, sudoers entry or setuid bit is provided.
* **Capability probe.** Before Restic writes anything, a temporary subdirectory of the destination is used to probe
  chown, user/trusted xattrs (including empty values), ACLs, hard links, special bits, timestamp granularity,
  case sensitivity and Unicode normalization; the probe is removed and the destination re-checked. A capability the
  recorded metadata needs that is missing or was not exercised refuses the restore; names that collide under
  casefold/NFC are refused unless the destination is proven case-sensitive and normalization-preserving.
* **Dispositions.** `metadata_fidelity` is `verified`, `verified-with-declared-limits`, `mismatch`, `not-run` or
  `not-recorded`. Any mismatch fails the restore (`restoration_verified: failed`, exit status 2), names only the
  differing fields (never ACL or xattr values) and preserves the evidence and the destination. `operational_acceptance`
  stays `not-granted`.
* **Declared limits are labels, not waivers.** A declared limit (for example unprivileged ownership or
  `trusted.*`/`security.*`) only lets the restore finish as limited; it never waives an integrity failure, a content,
  mode, size, timestamp, user-xattr or structure mismatch, a missing entry, a capability the data needs, or any
  required evidence. A limit that the recorded manifest did not declare is a mismatch. The evidence field
  `metadata_acceptance` is `full-metadata-verification` only for a privileged restore with zero mismatches and no
  limits; `limited-not-full-acceptance` for anything with declared limits (always for an unprivileged restore);
  `failed` for a mismatch; `not-established` otherwise. A limited result is never `verified` and never operational
  acceptance.
* **Manifest size and practical limits.** The manifest cap stays 64 MiB (entry cap 2,000,000, deployment files 256).
  Because `/2` carries per-entry metadata, a dataset with several hundred thousand entries approaches the cap. The
  backup runs the built manifest through the same strict parser restore uses and refuses, before any snapshot exists,
  a manifest that is over the cap or would not be accepted by restore. Required metadata is never truncated. The
  refusal names the manifest size, the cap and the entry count per dataset; remedies are splitting the dataset,
  excluding regenerable trees, or backing up fewer files per snapshot. A dry run does not build the manifest, so the
  size is only known at `--execute`, which still writes nothing on refusal.
* **Protected exclusions** are matched case- and Unicode-normalization-insensitively (`X.DB`, `BT_BACKUP/`).
* **Not covered (UNVERIFIED until owner-run NAS tests):** UGOS/Samba/NFS share-level ACL layers and mappings, SELinux,
  file capabilities, `chattr` attributes, sparse files, and filesystems that lack ACL or xattr support (simulated only in
  tests), and Restic versions other than those the CI installs.

## Credential handling

Restic runs with `shell=False`, an **empty inherited environment** (only `PATH`, `HOME`/`TMPDIR` in a private temp
directory, `LANG`, `RESTIC_PASSWORD_FILE`), `--no-cache`, no password on the command line and stdin closed. Restic's
stderr is redacted (the secret and key/token patterns) and truncated before being shown or recorded, and evidence
writing is refused if it would contain the secret. Failure handling, including malformed manifests and subprocess
records, converts every unexpected condition into a controlled non-accepting error without a traceback. No secret, VPN material or file contents appear in logs, evidence,
PR text or test artifacts. **Keep an independent off-NAS custody copy of the repository password and repository
identity**: without it the repository is unrecoverable, and a password stored only on the NAS is lost with it.

## Filesystem races and trusted-host assumptions

Validated objects are bound to filesystem identities and re-validated before use: the credential file is opened with
`O_NOFOLLOW`, checked through its descriptor and re-checked (identity and content digest) before every Restic call;
the executable and repository (directory and `config`) identities are re-checked before every call; the evidence
directory is held open and files are written with `dir_fd`, `O_EXCL` and an atomic rename, refusing a replaced
directory; the restore destination identity is re-checked immediately before restoration. Evidence, repository,
credential and datasets are overlap-checked **before** any evidence directory or file is created.

This reduces, but does not eliminate, time-of-check/time-of-use races: Restic itself consumes paths, so an attacker
who can already modify the credential, repository, executable or destination directories between a check and
Restic's own open is outside what this tool can exclude. The tool assumes a trusted host with no hostile local
user, credential and evidence directories owned by the invoking user (credential parent directories must not be
group/world-writable), and no concurrent writer to the repository other than Restic itself. A detected replacement
is a controlled, non-accepting failure without unsafe writes.

## Locks and mutation

Restic encryption protects confidentiality only. A repository on the same NAS chassis is **not** immutable,
ransomware-proof or offsite, and anyone with access to it can delete snapshots. Operations differ:

- `backup` writes data, a snapshot and a lock (the only mutating command used).
- `check`, `snapshots`, `ls`, `dump` and `restore` take a shared **lock file inside the repository** when run with
  `--execute`, so they are **not strictly read-only**; stale locks can need operator attention.
- Dry-run and restore-plan operations pass `--no-lock` and create nothing in the repository (covered by a test that
  hashes the repository before and after).
- The tool never runs `init`, `forget`, `prune`, `unlock`, `rebuild-index`, `tag` or `key`.

## Effective service access (B-04-3)

`restore --privileged-restore --env FILE --verify-service-access` adds a **read-only** probe of the restored copy after
the metadata comparison. For each declared service identity a forked child drops privilege (`setgroups`, `setresgid`,
`setresuid`), proves it cannot regain root, and then only calls `open(2)`/`access(2)` on the restored objects; nothing is
written, created, renamed, repaired or executed, and file contents are never read. The contract is derived from
`scripts/host_permissions.py` (`DIRECTORY_ROLES`, `SECRET_ROLES`, `PUBLIC_FILES`): the owning identity can use what it
consumes (secret readable, directory `R|W|X`) and every other declared non-root identity cannot read a secret it does
not consume. The module and `host_permissions.py` are part of the root-protected code set checked before anything runs.

* **Identities** come only from the `--env` declaration: `FOXDEN_PUID/PGID` and, for each of `MUSIC`, `MEDIA`, `QBIT`,
  `JELLYFIN`, both `<ROLE>_PUID` and `<ROLE>_PGID`. Repository defaults and the Compose fallback to the FOXDEN identity are
  not accepted as verified: an undeclared identity makes its rows `unverified`. Identities that share uid/gid/groups
  are listed under `collisions` and their mutual negative rows are `not-applicable`, never `verified`.
* **Dispositions** (evidence `effective_access.disposition`): `verified` only when every applicable row was exercised and
  matched; `mismatch` (a required access is missing) and `over-permissive` (a forbidden read succeeded) **fail the restore**
  with the evidence and destination preserved; `unverified` (undeclared identity, dataset not restored, missing or
  non-regular target, child timeout or failure) and `not-exercised` (no root, `setresuid` or `/proc`) never count as
  verified. Without the flag nothing is probed and the limitation below stays in force.
* **Ancestors.** Docker resolves host bind-mount sources as root and `host_permissions.py` keeps the secrets directory
  private to the operator, so only the leaf inode (mode, owner, ACL) is a gate. Positive rows additionally record
  `ancestors_traversable` for the in-tree ancestor directories (below the restored root) as information; restore evidence
  carries the summary `effective_access.ancestor_traversal` (rows recorded, count and first names of rows whose ancestors
  are not traversable), and it never changes a disposition.
* **Supplementary groups.** Compose declares no `group_add`, so children run with an empty group list (a test pins
  this); a group-only grant (for example `0640` with a group the restoring process holds) is correctly refused. If a
  `group_add` is ever introduced the contract must model it first.
* **Not established:** UGOS/Samba/share layers, real NAS ACL behaviour, file capabilities, SELinux, effective access
  under the real container runtime, and `JELLYFIN`/`BROWSER` rows when those datasets were not restored (reported
  `unverified`). The result is evidence about a restored copy only: it never grants operational or NAS acceptance
  (`acceptance: not-established`), and `--verify-service-access` is Linux-only and requires euid 0.
* **Tests.** `tests/platform/test_recovery_access_probe.py` (synthetic trees, CI runs it as root with the privileged gate)
  and `tests/platform/test_recovery_access_integration.py` (genuine Restic, privileged; skipped as not-exercised
  without root). Neither touches a NAS or production data.

## Limitations and deferred work

NAS share-level ACL fidelity and effective access under the real runtime (the `--verify-service-access` probe covers a restored copy only), comprehensive Compose rehearsal isolation (B-05), retention/pruning,
online database backup, filesystem snapshots, offsite sync, media repository provisioning, multi-host administration,
monitoring and scheduling are **out of scope**. Special files (sockets, FIFOs, symlinks) inside a dataset are refused.
Restoring numeric ownership needs root; see Metadata fidelity. Genuine-Restic CI/unit tests prove the mechanism on
synthetic data only; they do not prove NAS behaviour, capacity, ownership or application recovery.
