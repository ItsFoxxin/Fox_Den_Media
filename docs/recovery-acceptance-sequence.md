# Recovery acceptance sequence (owner-run, documentation only)

**Status:** prepared 2026-12-10 against observed `dev` `a43caa1f8e5ca399b2d6acfc7825f7bbd12da97a` (0.11.1). **Nothing here has been run.**
No NAS, credential, backup, Restic repository or production service was touched in preparing it. Operational acceptance is
**not granted** by this document or by any tool report it mentions.

This sequence only orders **existing, separately documented commands**. It adds no orchestration: each step is run by a
person, emits its own report, and the next step starts only after the owner reads that report. If a command below is not in
the frozen source, the step is **BLOCKED**, not improvised.

## 0. Prerequisites (verify against the frozen SHA at A01 of [NAS acceptance](nas-current-dev-acceptance.md))

The commands in steps 4-8 exist only after these changes are merged into the frozen source. At the time of writing all but #134 were
open pull requests, so their flags were checked against those branches, not against `dev`:

| Needed for | Change | State when written |
|---|---|---|
| `prepare-rehearsal` isolation (allow-listed env, unique project name, no inherited production values) | #134 (B05-2 PATCH-A) | merged to `dev` (0.11.2) |
| `--production-env` overlap refusal on `restore-rehearsal` / `rollback-rehearsal` | #138 (B05-2 PATCH-B) | open |
| `--verify-service-access` effective-access probe on Restic `restore` | #137 (WP-B04-3) | open |
| Effective Compose model verification and plan-only `teardown-plan` (`scripts/rehearsal_compose.py`) | #139 (B05-3) | open draft |

Re-read each flag with `--help` on the frozen checkout before use. A flag absent from `--help` means that package is not in the
source and the step is blocked.

## 1. Approvals and freeze (A0-A3)

Follow A01-A04 of [NAS acceptance](nas-current-dev-acceptance.md). Record the exact SHA, `VERSION`, required CI for that SHA,
the unique rehearsal Compose project name, the isolated rehearsal root, loopback-only ports and the backup/rollback owner.
Production, Test51 and Test57 roots are never mounted read-write.

## 2. Read-only preflight (no writes)

`migration.py host-inventory`/`readiness` with the exact-source flags, as listed in [production migration rehearsal](production-migration-rehearsal.md).
Stop on an unknown writer, overlapping mount, reused project name or port, or an unverified backup.

## 3. Backup and verify

`migration.py backup` (dry run first, then `--execute` with `--writers-stopped`) and `migration.py verify ARCHIVE`; or, only if
separately authorized, the Restic `backup` described in [Restic recovery](restic-recovery.md). Verify before any restore.

## 4. Restore into an empty isolated root

Archive path (requires #138):

```bash
python -B scripts/migration.py restore-rehearsal ARCHIVE --destination /ABS/EMPTY/restore \
  --production-env /ABS/PRIVATE/production.env --report /ABS/PRIVATE/reports/restore.json        # dry run
# add --execute only after reading the dry-run report
```

`--production-env` is required with `--execute` (a dry run only warns): without it the destination cannot be checked against
production paths and the command refuses. Add `--apply-ownership` only as root and after review; it applies recorded numeric
UID/GID. The archive path does not restore ACLs, extended attributes or file capabilities (`metadata_fidelity` says so).

Restic path (requires #137 for `--verify-service-access`; root-run, owner-approved):

```bash
python -B scripts/restic_recovery.py restore ...repository flags... --snapshot-id FULL_64HEX \
  --destination /ABS/EMPTY/ISOLATED --privileged-restore [--verify-service-access --env PRIVATE.env]   # add --execute last
```

As root `--privileged-restore` is required; as another user `--accept-unprivileged-restore` is required and the result is
`limited-not-full-acceptance` and never satisfies a full-metadata gate.

## 5. Prepare the rehearsal environment (requires #134)

```bash
python -B scripts/migration.py prepare-rehearsal ARCHIVE --env /ABS/PRIVATE/production.env \
  --destination /ABS/EMPTY/rehearsal --output-env /ABS/PRIVATE/rehearsal.env \
  [--project-name foxden-rehearsal-SUFFIX] [--require-browser]        # dry run, then --execute
```

Here `--env` is the **production** environment file: it names the paths, project name and ports the rehearsal must stay away
from; values are not inherited. Review the generated `rehearsal.env` and report (project name, operation id, dropped keys,
credential classification, overlap result) before continuing.

## 6. Verify the effective Compose model (requires #139)

```bash
python -B scripts/rehearsal_compose.py --project-name foxden-rehearsal-SUFFIX --env-file /ABS/PRIVATE/rehearsal.env \
  --compose-file deploy/compose.yaml [--profile PROFILE ...] --rehearsal-root /ABS/EMPTY/rehearsal \
  --production-json /ABS/PRIVATE/production.json
```

`--production-json` has only `paths`, `ports` and `project_names`. A non-zero exit, or `result` other than `pass`, stops the
sequence. Do not start any container before a `pass`.

**Limit:** the report states `outbound_isolation_established: false`. Loopback binding limits *inbound* exposure only; this
verification does not prove egress isolation, and the Gluetun/qBittorrent kill-switch must be validated separately on the NAS.
The current hardware-device refusal stays in force; no hardware-access exception is part of this sequence.

## 7. Start prior/compatible images on the restored copy only; validate

Use the A2-onward cases in [NAS acceptance](nas-current-dev-acceptance.md) (G03 restore, G04 rollback, G05 Restic). Record counts,
history, queues, seeding, VPN behavior and client access. Rollback uses `rollback-rehearsal` with `--production-env` into a
third empty root from the pre-upgrade archive; never point an older version at a database a newer version has changed.

## 8. Teardown (plan only; requires #139)

```bash
python -B scripts/rehearsal_compose.py teardown-plan --root /ABS/EMPTY/rehearsal \
  --project-name foxden-rehearsal-SUFFIX --operation-id HEX_OPERATION_ID [--production-json /ABS/PRIVATE/production.json]
```

This command **only prints a plan**; it removes and executes nothing. It refuses symlinks, mount points and roots whose marker
does not match the project name and operation id, and its Compose step never includes volume removal or prune. Exit status is
non-zero when the plan is refused, and incomplete when no production declaration was supplied. Carrying out the plan is a manual
owner step limited to the rehearsal project: `docker compose -p PROJECT down` **without** `-v`, no `prune`, no recursive
`chown`/`chmod`, and removal only of the unique rehearsal root after reading its marker. If #139 is not in the frozen source,
this step is **BLOCKED** (the library function `teardown_plan` exists in `scripts/rehearsal_isolation.py` but has no CLI there).

## 9. Evidence record (one per rehearsal, private)

Frozen SHA and version; rehearsal project name and operation id; roots, ports and bind IPs; image digests; dropped env keys and
credential classes; overlap results from steps 4-5; Compose verifier output (step 6); privilege mode and `metadata_fidelity`
(step 4); access-probe disposition if run; approvals A0-A3; teardown result. Final line, always: **operational acceptance:
not granted** until the owner records it. CI results and synthetic fixtures never satisfy a NAS gate.
