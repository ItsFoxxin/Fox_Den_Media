# Recovery acceptance sequence (owner-run, documentation only)

**Status:** prepared 2026-12-10, reconciled 2026-12-16 against observed `dev` `8f4078e8a891c27b956ea79bd6e9ca997eab0f48` (0.12.0), which contains #134, #138, #137 and #139. **Nothing here has been run.**
No NAS, credential, backup, Restic repository or production service was touched in preparing it. Operational acceptance is
**not granted** by this document or by any tool report it mentions.

This sequence only orders **existing, separately documented commands**. It adds no orchestration: each step is run by a
person, emits its own report, and the next step starts only after the owner reads that report. If a command below is not in
the frozen source, the step is **BLOCKED**, not improvised.

## 0. Prerequisites (verify against the frozen SHA at A01 of [NAS acceptance](nas-current-dev-acceptance.md))

The commands in steps 4-8 exist only after these changes are merged into the frozen source. At the time of writing all four were merged into `dev`, and the flags below were checked against the merged `scripts/` argparse. Re-check against the frozen SHA:

| Needed for | Change | State when written |
|---|---|---|
| `prepare-rehearsal` isolation (allow-listed env, unique project name, no inherited production values) | #134 (B05-2 PATCH-A) | merged to `dev` (0.11.2) |
| `--production-env` overlap refusal on `restore-rehearsal` / `rollback-rehearsal` | #138 (B05-2 PATCH-B) | merged to `dev` |
| `--verify-service-access` effective-access probe on Restic `restore` | #137 (WP-B04-3) | merged to `dev` (0.12.0) |
| Effective Compose model verification, `combine-evidence` and plan-only `teardown-plan` (`scripts/rehearsal_compose.py`) | #139 (B05-3) | merged to `dev` (0.12.0); a step using it is BLOCKED if it is absent from the frozen source |

Re-read each flag with `--help` on the frozen checkout before use. A flag absent from `--help` means that package is not in the
source and the step is blocked.

All commands in this document, including `rehearsal_compose.py` verify, `combine-evidence` and `teardown-plan`, are **run by hand,
one at a time, by the owner or the approved operator**; no step triggers the next, and none is scheduled.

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

Archive path (#138):

```bash
python -B scripts/migration.py restore-rehearsal ARCHIVE --destination /ABS/EMPTY/restore \
  --production-env /ABS/PRIVATE/production.env --report /ABS/PRIVATE/reports/restore.json        # dry run
# add --execute only after reading the dry-run report
```

`--production-env` is required with `--execute` (a dry run only warns): without it the destination cannot be checked against
production paths and the command refuses. Add `--apply-ownership` only as root and after review; it applies recorded numeric
UID/GID. The archive path does not restore ACLs, extended attributes or file capabilities (`metadata_fidelity` says so).

Restic path (#137 adds `--verify-service-access`; root-run, owner-approved):

```bash
python -B scripts/restic_recovery.py restore ...repository flags... --snapshot-id FULL_64HEX \
  --destination /ABS/EMPTY/ISOLATED --privileged-restore [--verify-service-access]   # add --execute last; --env PRIVATE.env is required with --verify-service-access
```

As root `--privileged-restore` is required; as another user `--accept-unprivileged-restore` is required and the result is
`limited-not-full-acceptance` and never satisfies a full-metadata gate.

## 5. Prepare the rehearsal environment (#134)

```bash
python -B scripts/migration.py prepare-rehearsal ARCHIVE --env /ABS/PRIVATE/production.env \
  --destination /ABS/EMPTY/rehearsal --output-env /ABS/PRIVATE/rehearsal.env \
  [--project-name foxden-rehearsal-SUFFIX] [--require-browser]        # dry run, then --execute
```

Here `--env` is the **production** environment file: it names the paths, project name and ports the rehearsal must stay away
from; values are not inherited. Review the generated `rehearsal.env` and report (project name, operation id, dropped keys,
credential classification, overlap result) before continuing.

## 6. Verify the effective Compose model (#139)

```bash
python -B scripts/rehearsal_compose.py --project-name foxden-rehearsal-SUFFIX --env-file /ABS/PRIVATE/rehearsal.env \
  --compose-file deploy/compose.yaml [--profile PROFILE ...] --rehearsal-root /ABS/EMPTY/rehearsal \
  --production-json /ABS/PRIVATE/production.json
```

`--production-json` has only `paths`, `ports` and `project_names`. Exit codes: 0 model checks passed and a production
declaration was supplied; 1 violations; 2 usage/input error; 3 no violations but the production declaration is missing or empty
(**not verified**); 4 the effective model could not be rendered (no fallback to source YAML). Anything other than 0 stops the
sequence. Do not start any container before exit 0. Save the printed JSON, then combine it with the prepare report:

```bash
python -B scripts/rehearsal_compose.py combine-evidence --prepare-report /ABS/PRIVATE/reports/layout.json \
  --compose-report /ABS/PRIVATE/reports/compose.json
```

`isolation_verified` is true only when the prepare record is clean and the Compose report passed for the **same project** with a
declared production input (exit 0 verified; 3 not verified, with reasons listed). Its scope is path overlap plus effective
Compose model.

**Limit:** every report states `outbound_isolation_established: false`. Loopback binding limits *inbound* exposure only; this
verification does not prove egress isolation, and the Gluetun/qBittorrent kill-switch must be validated separately on the NAS.
The current hardware-device refusal stays in force; no hardware-access exception is part of this sequence.

## 7. Start prior/compatible images on the restored copy only; validate

Use the A2-onward cases in [NAS acceptance](nas-current-dev-acceptance.md) (G03 restore, G04 rollback, G05 Restic). Record counts,
history, queues, seeding, VPN behavior and client access. Rollback uses `rollback-rehearsal` with `--production-env` into a
third empty root from the pre-upgrade archive; never point an older version at a database a newer version has changed.

## 8. Teardown (plan only; #139)

```bash
python -B scripts/rehearsal_compose.py teardown-plan --root /ABS/EMPTY/rehearsal \
  --project-name foxden-rehearsal-SUFFIX --operation-id HEX_OPERATION_ID --env-file /ABS/PRIVATE/rehearsal.env \
  --compose-file deploy/compose.yaml [--profile PROFILE ...] [--production-json /ABS/PRIVATE/production.json]
```

This command **only prints a plan**; it removes and executes nothing. It refuses symlinks, mount points and roots whose marker
does not match the project name and operation id, and its Compose step never includes volume removal or prune. It also prints `compose_down_command_full`
(`docker compose -p PROJECT --env-file ENV -f FILE [--profile P] down`, no `-v`, `--rmi` or prune) so that `down` sees the same
model as `up`. Exit 0 plan ready; 1 refused; 2 input error; 3 ready but no production declaration. Carrying out the plan is a manual
owner step limited to the rehearsal project: run the printed `down` command only, no `prune`, no recursive
`chown`/`chmod`, and remove only the unique rehearsal root after reading its marker. If `teardown-plan` is absent from the frozen source,
this step is **BLOCKED**.

## 9. Evidence record (one per rehearsal, private)

Frozen SHA and version; rehearsal project name and operation id; roots, ports and bind IPs; image digests; dropped env keys and
credential classes; overlap results from steps 4-5; Compose verifier and `combine-evidence` output (step 6); privilege mode and `metadata_fidelity`
(step 4); access-probe disposition if run; approvals A0-A3; teardown result. Final line, always: **operational acceptance:
not granted** until the owner records it. CI results and synthetic fixtures never satisfy a NAS gate.
