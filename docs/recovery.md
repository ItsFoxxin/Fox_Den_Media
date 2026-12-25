# Recovery and rollback

Rollback always begins by stopping **every new writer**. Preserve the failed
state for diagnosis, then restore only from the immutable verified pre-migration
backup and storage snapshot. Never use `docker compose down -v`, prune volumes,
or point an older image at a database modified by an incompatible newer version.

## Tested fixture boundary

`scripts/migration.py rollback-rehearsal` verifies the archive, restores it only
to an empty isolated target and validates every file checksum. CI proves this
mechanism using synthetic state. It does not prove NAS paths, ownership, plugins,
torrents, VPN routing, clients, or prior images until an authorized rehearsal.

## Failure matrix

| Failure | Immediate action | Recovery validation |
|---|---|---|
| Container startup | Stop new project; preserve logs/config | Start prior Compose against restored copy; check health and mounts |
| Database migration | Stop that application and all related workers | Restore pre-migration DB plus WAL/SHM/config; use prior image only |
| Authentik/OIDC | Keep Portal local emergency access; stop routing changes | Validate issuer/client/redirect/groups and local recovery before retry |
| Jellyfin plugin/provider | Stop new Jellyfin; do not let another instance use config | Restore config/database/plugins, prior image and exact media paths; test users/history |
| Jellyfin library/history | Stop writes immediately | Restore database/metadata snapshot; validate counts, progress, artwork and clients |
| qBittorrent resume/seeding | Stop qBittorrent, then Gluetun | Restore appdata/BT_backup, exact save paths and prior versions; compare torrent states |
| VPN tunnel/firewall | Stop qBittorrent first | Start prior Gluetun, verify tunnel/DNS/kill switch, then prior qBittorrent |
| Media permissions | Stop publishers/importers | Re-apply the recorded numeric UID/GID and mode only through a root-run, reviewed restore (`--apply-ownership` or `--privileged-restore`); ACLs, extended attributes and file capabilities are not restored by the legacy archive path and must be reviewed by hand. Validate synthetic write/rename before reopening |
| Reverse proxy | Revert routing while direct services remain private | Validate prior Caddy config, TLS, WebSockets, cookies and module routes |

Interrupted or failed operations (backup, restore, Restic, deploy, teardown) have their own manual
procedures in [interrupted operations](interrupted-operations.md).

## Rollback order

1. Close ingress to state-changing operations.
2. Stop new Music/Movies workers, qBittorrent, Jellyfin, Portal and related writers.
3. Confirm no new process holds the affected state roots.
4. Preserve the failed deployment and logs separately.
5. Verify the immutable pre-migration archive and snapshot checksums.
6. Restore into the approved prior paths. Numeric ownership is applied only by an explicit privileged restore; modes are checked, and ACL/xattr/capability state is reported but not restored (see Metadata fidelity).
7. Start prior Gluetun and validate it before prior qBittorrent.
8. Start prior databases/applications only after their exact state is restored.
9. Start prior Jellyfin against its restored config and unchanged internal media paths.
10. Validate authentication, counts, history, queues, seeding, VPN and clients.

## Required backup dataset coverage

`scripts/migration.py backup` no longer decides coverage from whichever configured paths happen to
exist. The operator **declares the deployment** with a required `--mode`
(`music`, `media`, `jellyfin`, `full-external`, `full-managed`) and, if the optional Jellyfin Compose
profile also runs, `--with-jellyfin`, and, if the optional **browser** Compose profile runs, `--with-browser` (the same convention as `foxden.py --browser`; it requires a Music mode). Both the dry run and `--execute` evaluate the same rules and
refuse, before creating any archive, checksum or manifest, unless every required dataset is covered.
There is no option to skip, relax or partially accept coverage.

**Required datasets** are the backup roles of the declared deployment, using the same role table as
`host-inventory --expected-mode` (which tracks the Compose profiles and `foxden validate`):

| Mode | Required recovery datasets (variable) |
|---|---|
| all modes | `foxden-secrets` (`FOXDEN_SECRETS_DIR`), `portal-config` (`PORTAL_CONFIG_PATH`) |
| `music`, `full-*` | `music-config`, `music-staging`, `music-downloads` |
| `media`, `full-*` | `media-config` |
| `full-managed` | `qbittorrent-config`, `gluetun-config` |
| `jellyfin`, or `--with-jellyfin` | `jellyfin-config`, `jellyfin-cache` |
| `--with-browser` (Music modes only) | `browser-config` (`BROWSER_CONFIG_PATH`, the browser container's `/config`) |

The browser role is **never implied by a mode**: it is required only when `--with-browser` declares the
profile, and it is a dataset of its own, distinct from `music-downloads` and `music-staging`. Its
directory must not equal, contain or sit inside any other required dataset (`overlapping-role`).
Browser-enabled coverage failures (missing, blank, placeholder, relative, nonexistent, not a directory, inaccessible,
unreadable entries, symlinked root or ancestor, broken link, contained symlink, filesystem root, non-text value) are
refused in both the dry run and `--execute` before any archive is created. An empty valid directory is covered.

Each required path must be set (not missing, blank or a `CHANGE_ME` placeholder), absolute, an
existing **directory** (the path and every parent component must be a real directory, never a symlink, and symlinks are never followed to decide coverage), readable and traversable by the backup user, contain no symlink, and have every
entry readable. An **empty but valid** directory is covered (reported as a note, archived as an empty
role). A path that does not exist is a **failure**, never evidence that a service is disabled.

**Disabled and inapplicable roles.** A service is disabled only by not being declared. A backup role
outside the declared deployment must be **unconfigured**; if its variable is set the configuration is
ambiguous and is refused (declare it with `--with-jellyfin`/`--with-browser`/the right `--mode`, or unset the variable).
A browser path that is set without `--with-browser` is refused as `inapplicable-configured`; a blank or
unset `BROWSER_CONFIG_PATH` means the browser profile is not declared, and a declared browser is never
considered disabled because its directory is absent. `--with-browser` with a mode that has no Music module is rejected.
If `PORTAL_MODULES_JSON` is set it must also agree with `--mode`.
`deploy/examples/full-managed.env.example` sets managed Jellyfin paths: to back up that complete
declared configuration use `--mode full-managed --with-jellyfin`. If Jellyfin is not part of the
managed deployment, remove or unset the inapplicable `JELLYFIN_*` path variables. Configured
application state is never silently excluded.

**Large-data roles** (`music-library`, `media-library`, `torrent-data`, `jellyfin-media`) are never
copied into this archive and need separate snapshots or backups. They are not required to exist for the
backup, are printed as "NOT in this archive", and are recorded under
`coverage.large_data_roles_excluded`.

A required path that is the filesystem root in any spelling (`/`, `//`, `/.`, `/..`, `/a/..`) is refused as
`filesystem-root` before any filesystem access; a non-text configured value is `invalid-value`.
`PORTAL_MODULES_JSON`, when set, must be a JSON list of objects with unique string `id` values; anything
else is `ambiguous-service-configuration`.

**Diagnostics** list each failed role, its variable and a reason code (`missing-key`, `blank`,
`placeholder`, `not-absolute`, `invalid-value`, `filesystem-root`, `symlinked-path`, `nonexistent`, `not-directory`, `inaccessible`, `unreadable-entry`,
`contains-symlink`, `overlapping-role`, `inapplicable-configured`, `ambiguous-service-configuration`) with the fix. They
never print paths, file names or values.

**Operator response.** Fix every listed item and re-run the dry run until it reports
"Required coverage complete"; do not treat any earlier archive as a substitute. Do not weaken the
declared mode to make a failure disappear. If the declared mode truly does not match the deployment,
correct the mode and re-review the plan.

**Archives record the decision.** New manifests carry an additive `coverage` object (`schema`, `status`,
`mode`, `with_jellyfin`, `with_browser`, `browser` = `required` or `inapplicable`, required/covered/inapplicable
roles, excluded large-data roles).
**Schema compatibility.** New archives use coverage schema **2** (0.9.13). Schema 1 (0.9.12) archives remain valid:
a record is always validated against the role definitions of **its own** schema (schema 1 uses the frozen
role set without `browser-config` and has no browser declaration), so adding the browser role never makes a valid
historical archive unverifiable. Schema 1 and pre-coverage archives are never retroactively described as
containing browser state: `verify` reports their browser coverage as `not-recorded`. Unknown schemas
(including booleans and strings), schema-1 records that contain schema-2 fields or a browser role, and
declarations that disagree with the archived roles are rejected with a controlled error.
`verify` requires an exact integer schema, a valid mode and Jellyfin flag, all four role lists (required, covered, inapplicable, large-data excluded) to equal the canonical classification of that deployment with no duplicates or extras, and the archived role and file records to agree; malformed records are rejected with a controlled error.

**Historical archive limitations.** Archives created before this check have no `coverage` record. They
still verify and restore unchanged, but verify and the restore report state
`coverage: not-recorded`: passing integrity checks does not show those archives were complete. Verification
also never re-checks a recorded decision against a live deployment. Archives that did not record browser coverage
cannot satisfy `prepare-rehearsal --require-browser`. This does not cover metadata fidelity (B-04), rehearsal isolation (B-05), or NAS permissions/contents.

**Hard links.** The legacy archive format records no hard-link relationships, so it cannot restore them. `backup --execute`
refuses (before writing any archive, checksum or manifest) when a source file has more than one hard link, and
`verify`/`restore` refuse any archive containing a hard-link member without writing to the destination. Resolve links explicitly
(replace each extra link with an independent copy after review) and repeat the backup.

**Metadata fidelity reporting (legacy archives).** A passing legacy restore (`result: pass`) means only that file size and SHA-256
match the manifest. The restore report now carries an additive `metadata_fidelity` block (archive format, commands and
historical archives are unchanged and need no new field). `content_verified` is separate from metadata, and `complete` is always
`false` for legacy archives. Each class has a disposition: `verified` (re-read after restore: content, file mode, file mtime, and
file uid/gid when `--apply-ownership` was used, and the role-root directory mode and ownership), `mismatch`, `recorded-not-applied`
(ownership without `--apply-ownership`; role-root directory mtime), `not-applicable` (nothing to check) or `not-recorded` (nothing
recorded to compare, for example ownership requested but no uid/gid in the manifest, and ACLs, extended attributes, file capabilities, nested and empty directories, hard-link
identity, atime/ctime, special files). `not-recorded` is never upgraded to verified from successful content restoration. `verified` is used only when at least
one item was actually re-read and compared. A content
failure keeps the block in the preserved report. Full metadata fidelity is the separate B-04 recovery-metadata work.

**Known limitation.**

Coverage is validated, then the files are read moments later. A path swapped in between (a
validation-to-use race) is a documented filesystem-architecture limitation; it is why backups require
stopped writers and a quiescent host, and why the manifest checksums every file actually archived.

## Browser configuration recovery

The optional browser profile (`download-browser`, Firefox) persists its state at `BROWSER_CONFIG_PATH`
(`/config`). That directory can hold **cookies, authenticated sessions, browser history and other sensitive data**.
Treat the archive, its checksum and manifest as private; the archive format provides **integrity checks only, not
encryption**. Tooling never prints browser file names or contents, and tests and evidence must use synthetic data only.

Operator configuration:

- Browser **enabled**: set `BROWSER_CONFIG_PATH` to the real, absolute, non-symlinked host directory and pass
  `--with-browser` to `backup` (and `host-inventory` / `readiness` where applicable). Stop the browser container
  (a writer) before `--execute`.
- Browser **disabled**: leave `BROWSER_CONFIG_PATH` unset or blank (compose then uses an inert placeholder) and omit
  `--with-browser`. The archive records `browser: inapplicable`.
- `readiness --with-browser` passes the declaration to deployment validation and adds a `browser-recovery` check
  (set, absolute, real non-symlinked directory, readable, not overlapping another storage role). An absent, blank,
  invalid, overlapping or unsupported-mode browser configuration blocks `CUTOVER_READY` even with all evidence.
  Without the declaration the browser is never required or judged.
- `host-inventory --with-browser` reports `complete` as **role presence** (`complete_scope: role-presence`) and adds a
  `browser` block with validated recoverability; a non-recoverable declared browser makes the report incomplete (it
  fails unless `--allow-partial`). It stays read-only and names only the role, variable and reason code.
- `prepare-rehearsal` always writes an isolated `BROWSER_CONFIG_PATH` and never reuses the production value: the
  restored copy (`<destination>/browser-config`) when the archive carries it, otherwise a fresh empty directory.
  Add `--require-browser` to refuse (dry run included, before anything is written) any archive that did not record browser
  configuration as required covered data. The destination must be empty; nothing is overwritten.
  Broader rehearsal isolation remains B-05: `prepare-rehearsal` now builds an allow-listed, uniquely named, credential-safe
  environment (see `docs/production-migration-rehearsal.md`); `restore-rehearsal` and `rollback-rehearsal` now refuse destinations that overlap production paths, the backup directory or the report path (`--production-env`).

## Restic snapshot recovery (0.10.0)

An alternative, host-side recovery path uses native Restic snapshots instead of the tar archive:
`scripts/restic_recovery.py backup|restore`, documented in [Restic recovery](restic-recovery.md). It reuses the same
required-dataset coverage, restores metadata under an explicit `--privileged-restore` (root) or limited `--accept-unprivileged-restore` contract, browser declaration and exact source identity, requires explicit writer-quiescence evidence,
keeps large media separately protected, restores only into an empty isolated destination and never grants operational
acceptance. The archive commands above, including historical archive verification and restore, are unchanged.

## Recovery metadata source identity

`scripts/migration.py` binds backup manifests (`platform_version`, `source_commit`) and
readiness reports to the source actually executing, never to a typed-in value.

- **Version** is read from the source tree's root `VERSION` file.
- **Commit** is `verified` only when it is `HEAD` of a Git checkout whose top level is exactly the
  source tree **and** the tree is unambiguous: no tracked modification, no assume-unchanged or
  skip-worktree tracked files, and no untracked or ignored file outside the inert-operational
  policy below. A supplied `--source-commit` must be a full 40-character lowercase SHA and must
  equal `HEAD`; any other SHA is rejected. Detached checkouts are supported. Any Git inspection
  failure counts as ambiguous.
- **Inert-operational policy.** Untracked or ignored files are tolerated only at `reports/`,
  `private-reports/`, `.pytest_cache/` and the root files `.env`, `.env.*`, `rehearsal.env`
  and `migration-evidence.json`, and only if each is a regular, non-executable file with no
  executable suffix (`.py`, `.pyc`, `.pth`, `.so`, `.sh`, …) and no script or binary magic. File
  contents are not read beyond four bytes. Everything else, including `__pycache__`, virtualenvs,
  `sitecustomize.py` or a shadowing module, is ambiguous because it could change what executes.
  Run acceptance-grade commands from a clean dedicated checkout with `python -B` (or
  `PYTHONDONTWRITEBYTECODE=1`) so no bytecode is written first.
- **Exported source trees** (`git archive`) and **packaged execution** cannot verify a commit. Backups
  record the version, `source_commit: unknown` (or the supplied SHA) and
  `source_identity.commit_verified: false`; a supplied SHA is only an unverified assertion.
- **Dirty or ambiguous checkouts** in non-strict mode record `origin: git-ambiguous`, `commit_verified: false`
  and `ambiguity` reason codes (never file names or contents).
- `--require-exact-source` (backup and readiness) is for acceptance-grade evidence. It rejects unknown,
  malformed, mismatched, ambiguous and unverifiable identities, including in dry runs, and rejects a
  `foxden` module imported from outside the tree.
- **Readiness.** `CUTOVER_READY` is returned only with a verified source identity, and every evidence
  record must then carry the checkout's exact version and commit; an omitted `--source-commit` never
  relaxes this. Without verification the report is `grade: diagnostic` and always `BLOCKED`.
  Evidence environments, manual approvals, artifact and checksum requirements are unchanged.

### What this does not establish

- A local Git checkout identity is not upstream-origin attestation; the local repository may differ from
  the reviewed remote.
- `commit_verified` is not owner approval of that commit.
- Inspection happens when the command starts. It is not a cryptographic measurement of the executing
  process, and the source tree must remain unchanged during acceptance execution.
- A pull request head SHA and GitHub's synthetic PR merge-checkout SHA (`GITHUB_SHA` on `pull_request`
  runs) are different identities. Acceptance records must name the commit actually checked out and used.

The manifest stays `schema: 2`; `source_identity` (`origin`, `commit_verified`, `ambiguity`) is an additive
optional field. Older archives (for example `platform_version: 0.9.1`, `source_commit: unknown`) are still
verified and restored unchanged. Verification and restoration never compare a manifest's historical source
against the current tool; restore reports show `backup_source` (historical) and `restore_utility_version`
(the running tool).
