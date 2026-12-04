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
| Media permissions | Stop publishers/importers | Restore recorded UID/GID/mode/ACL and validate synthetic write/rename before reopening |
| Reverse proxy | Revert routing while direct services remain private | Validate prior Caddy config, TLS, WebSockets, cookies and module routes |

## Rollback order

1. Close ingress to state-changing operations.
2. Stop new Music/Movies workers, qBittorrent, Jellyfin, Portal and related writers.
3. Confirm no new process holds the affected state roots.
4. Preserve the failed deployment and logs separately.
5. Verify the immutable pre-migration archive and snapshot checksums.
6. Restore into the approved prior paths with recorded numeric ownership/modes.
7. Start prior Gluetun and validate it before prior qBittorrent.
8. Start prior databases/applications only after their exact state is restored.
9. Start prior Jellyfin against its restored config and unchanged internal media paths.
10. Validate authentication, counts, history, queues, seeding, VPN and clients.

## Recovery metadata source identity

`scripts/migration.py` binds backup manifests (`platform_version`, `source_commit`) and
readiness reports to the source actually executing, never to a typed-in value:

- **Version** is read from the source tree's root `VERSION` file (not a hard-coded constant).
- **Commit** is the `HEAD` of a Git checkout whose top level is exactly the source tree and
  whose tracked files are unmodified. A supplied `--source-commit` must be a full 40-character
  lowercase SHA and must equal that `HEAD`; any other well-formed SHA is rejected.
- **Exported source trees** (for example `git archive`) have a `VERSION` but no verifiable commit.
  Backups record the version, `source_commit: unknown` (or the supplied SHA) and
  `source_identity.commit_verified: false`.
- **Packaged execution** without a `VERSION` file records `unknown` for both.
- `--require-exact-source` (backup and readiness) is for acceptance-grade evidence. It requires a
  clean Git checkout and rejects unknown, malformed, mismatched, dirty and unverifiable identities,
  including exported or packaged trees. It also applies to dry runs. Use it with real acceptance runs.

The manifest stays `schema: 2`; `source_identity` (`origin`, `commit_verified`) is an additive
optional field. Older archives (for example `platform_version: 0.9.1`, `source_commit: unknown`)
are still verified and restored unchanged. Verification and restoration never compare a manifest's
historical source against the current tool; restore reports show both `backup_source` (historical)
and `restore_utility_version` (the running tool).
