# Interrupted operations: manual recovery procedures

Status: documentation of existing behavior plus the markers added with it. Nothing here was run on a NAS. Operational acceptance is **not** granted by this document.

General rule: after any interrupted, failed or ambiguous operation, **stop**, preserve evidence (reports, logs, the partial output), and decide with the owner. Never retry into the same destination, never delete production state, never use `docker compose down -v`, volume prune or a database that a newer image has already upgraded (see [recovery](recovery.md)).

| Interrupted operation | What the tooling guarantees | What you do |
|---|---|---|
| `migration.py backup --execute` | The archive is built as `foxden-state-<stamp>.tar.gz.partial` and renamed only when complete; on any failure, including Ctrl-C, files created by that run are removed. An existing archive is never overwritten. | If a `*.partial` file or an archive without its `.sha256` and `.manifest.json` remains (power loss, kill -9), it is **not a backup**. Keep it only as evidence, then run `backup` again. `verify` always refuses an archive missing either sidecar. |
| `migration.py restore-rehearsal` / `rollback-rehearsal --execute` | The destination holds `.foxden-restore-incomplete` from the start until every file passed verification. A later run refuses a destination that contains it. | Do not reuse or repair the destination. Review the report, discard the destination by hand (it is an isolated rehearsal root, never production), and restore into a new empty directory. A destination without the marker and with a `pass` report is complete. |
| `migration.py prepare-rehearsal --execute` | Refuses a non-empty destination or an existing output env file. | Treat a partial destination or env file as unverified. Discard both and rerun with a new destination and a new project name. |
| Restic `backup` | A failed, interrupted (exit 130) or incomplete (Restic exit 3) run is never accepted as evidence, even though Restic may have stored a snapshot ([Restic recovery](restic-recovery.md)). | Do not use that snapshot for acceptance. Run `backup` again, then verify the new snapshot id. |
| Restic `restore` | Refuses a non-empty destination; the report is only a pass after content and metadata verification. | Discard the isolated destination and restore into a new empty directory. |
| `foxden.py deploy MODE --execute` | Compose applies services individually; a failed or interrupted run can leave a mix of old and new containers. Nothing is rolled back automatically. | Stop all new writers first. Record `docker compose ps` and the running image digests. Do not point an old image at a database the new image already upgraded. If any state may have been modified, follow the rollback order in [recovery](recovery.md) from the verified pre-upgrade backup. If no writer started, repeat the reviewed `deploy --execute` for the same reviewed ref. |
| Rehearsal teardown | `rehearsal_compose.py teardown-plan` only prints a plan; nothing deletes automatically. | Run the plan's commands by hand, one at a time, only for the rehearsal project name and root. Never include `-v`, `--rmi`, `--remove-orphans` or prune. |

## Evidence to keep

For every interruption record: the command line, exact SHA and `VERSION`, the time, the partial output paths (not their contents if they hold secrets), the last report written, and which operator decided the next step.

## Stop conditions

Stop and escalate to the owner if the partial output is on or under a production path, if a writer might have been running during a backup, if a restore destination is not provably isolated, or if any step would need a deletion you cannot tie to the rehearsal root.
