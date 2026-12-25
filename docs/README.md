# Fox Den Media documentation

This index is the maintained entry point for the current `dev` source (see the root `VERSION` and `CHANGELOG.md`), a copied-state rehearsal candidate. **1.0.0 remains NO-GO**: nothing here records NAS acceptance, source promotion, publication or production approval. See the [1.0.0 release sequence](release-1.0-sequence.md) and the [readiness assessment](production-readiness.md) (written at 0.9.x; its blocker list is historical context, not the current status).

Document status: unless a file says otherwise, guides below describe current source. Files with a version or date in the name or header (for example `*-0.9.*`, `phase-*`, `adr/`) are historical evidence and are not rewritten.

## Start and operate

| Need | Guide |
| --- | --- |
| Get started, choose a mode, install, update, view logs | [Deployment](deployment.md) |
| Environment variables, persistent mounts, secrets | [Configuration](configuration.md) |
| Ugreen UGOS Docker project or CLI | [Ugreen NAS](ugreen-nas.md) |
| Keep production alongside a test stack | [Side-by-side migration](side-by-side-migration.md) |
| Diagnose startup, login, media and VPN issues | [Troubleshooting](troubleshooting.md) |
| Restore previous service state | [Recovery and rollback](recovery.md) |

## Architecture and security

- [Runtime architecture](architecture.md), [permissions and role boundaries](permissions.md), [security controls and gaps](security.md)
- [Bundled qBittorrent/Gluetun](torrent-vpn.md), [Gluetun validation](gluetun-validation.md), [qBittorrent recovery](qbittorrent-recovery.md)
- [Music file permissions / CodeQL alerts #11–15](security/media-file-permissions.md)
- [Jellyfin architecture](jellyfin.md), [Jellyfin copied-state migration](jellyfin-migration.md), [Authentik/AD/Jellyfin identity](authentik-jellyfin-auth.md)
- [Movie/TV request lifecycle](requests.md), [Watch & Listen](watch-listen.md), [versioned contracts](../contracts/v1/README.md)
- [Architecture decision records](adr/0002-modular-monorepo-and-portal.md) (with [superseded ADR 0001](adr/0001-versioned-modular-architecture.md)), [ingress ADR](adr/0003-nginx-ingress-and-independent-portal.md), [Jellyfin ADR](adr/0004-optional-jellyfin-native-client-boundary.md)

## Validation, development and releases

- [Versioning and bug tracking](versioning-and-bug-tracking.md), [GitHub labels and milestones](github-labels-and-milestones.md), [CI and development workflow](ci.md), [validation evidence](validation.md), [documentation audit](documentation-audit.md)
- [Production-readiness decision](production-readiness.md), [0.9.0 compatibility report](production-compatibility-0.9.md), [0.9.1 security review](security-0.9.1.md)
- [NAS inventory checklist](nas-inventory-checklist.md), [production rehearsal](production-migration-rehearsal.md), [cutover runbook](migration-runbook.md), [N100 hardware validation](n100-hardware-validation.md)
- [0.9.0 release-candidate checklist](release-0.9-checklist.md), [1.0.0 acceptance checklist](release-1.0-checklist.md)
- [Product roadmap](ROADMAP_TO_3.0.0.md), [mobile roadmap](mobile-media-roadmap.md), [remaining work](../next-steps.md)

## Release chain and publication (1.0.0 candidate)

- Sequence and gates: [1.0.0 release sequence](release-1.0-sequence.md), [acceptance evidence map](release-1.0-acceptance-evidence-map.md), [publishing design](release-publishing-1.0-design.md), [release notes template](release-notes-1.0-template.md), [R6 production boundary (future design)](production-publication-boundary.md)
- GHCR and lock: [GHCR release lock R1/R2](ghcr-release-lock.md), [candidate publisher R3/R4](ghcr-publisher.md), [R4 digest-security producer](ghcr-digest-security-producer.md), [R5 controlled publication](release-publication-r5.md), [acceptance producer FR-04](release-acceptance-producer.md)
- Contracts: [rollback contracts v2](release-rollback-contracts-v2.md), [FR-01 consumer plan](release-rollback-v2-consumer-plan.md), [FR-02 baseline reconciliation](release-baseline-fr02-reconciliation.md), [FR-03 consumer interfaces](release-contract-fr03-consumer-interfaces.md), [first-release initialization consumers](first-release-initialization-consumers.md), [owner lifecycle v2](security/owner-lifecycle-v2.md)
- Owner prerequisites: [owner release-infrastructure setup](owner-release-infrastructure-setup.md), [host secret and state ownership](secret-ownership-1.0.md), [GitHub security readiness](security/github-security-readiness-1.0.md)

## Image security and supply chain

- [CI container security contract](security-contract.md), [Trivy scanning and SBOMs](trivy.md), [FFmpeg filter allowlist](ffmpeg-filter-allowlist.md)
- Dispositions: [R4 disposition interface](security-disposition-review.md), [SEC-SUB submission transport](security-disposition-submission.md)
- Dependencies: [Dependabot maintenance](dependabot.md), [Dependency Review rollout](dependency-review.md), [CI execution design](ci-execution-redesign.md)

## Recovery and attended NAS acceptance (owner-run; nothing here has been run)

- [Restic host-side recovery](restic-recovery.md), [rehearsal Compose verification](rehearsal-compose-verification.md), [recovery acceptance sequence](recovery-acceptance-sequence.md)
- [Consolidated NAS campaign](nas-consolidated-campaign.md), [attended execution plan](nas-attended-execution-plan.md), [consolidated acceptance checklist](nas-current-dev-acceptance.md)

## Application notes (1.0.0 candidate)

- [Browser image review](browser-image-1.0-review.md), [Ingress regeneration](nginx-regeneration-1.0.md), [OIDC administrator-role synchronization](oidc-role-synchronization-1.0.md), [Music inbox read-only diagnostics (#23)](music-inbox-oserror-diagnostics.md)
- Historical version notes: [browser Home control 0.9.3](browser-home-0.9.2.md), [Music inbox handoff 0.9.2](music-inbox-handoff-0.9.2.md)

## Design and historical records

- [Fox Den Midnight / DenKit](denkit-v0.1.md); [approved future branding spec](MEDIA_BRANDING_SPEC.md) (implementation deferred)
- [Consolidation/provenance](consolidation/README.md), [historical migration checklist](github-migration-checklist.md)
- [Phase 0 plans](phase-0/README.md), [Phase 1A planning](phase-1a/README.md), [Phase 1B integration notes](phase-1b/README.md)
- [Music component docs](../apps/music/README.md), [Music backend docs](../apps/music/backend/README.md), [Portal docs](../apps/portal/README.md)

Older phase documents, component version notes and ADRs are retained as evidence of *when* decisions were made. They are **not** current deployment instructions. Start with [deployment](deployment.md) and the actual CLI/Compose files for operational work.

- [MusicBrainz name search and selection](music-search.md) — track, album, and artist discovery; reviewed edition selection.
