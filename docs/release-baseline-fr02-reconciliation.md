# FR-02: operational-baseline field reconciliation against real recovery reports

Issue #143 / PR #148. Non-release preparatory work. Identifiers below are pinned by
`tests/platform/test_fr02_report_schema_pins.py`, so a change in a producer fails CI and forces this table to be revisited.
This supersedes section 4 of [release-rollback-v2-consumer-plan.md](release-rollback-v2-consumer-plan.md).

**Commitment rule (proposed, for independent review).** Every `*_sha256` commitment in the baseline is the SHA-256 of the
**exact bytes** of one private evidence file that stays outside the repository. No evidence file is embedded. A commitment
proves only that a specific file existed when the baseline was finalized; acceptance still requires the independent
reviewer and the owner (`independent_review`, `owner_acceptance`). Every real report states `operational_acceptance:
not-granted`; none of them grants acceptance, and the baseline does not claim it on their behalf.

## Field-by-field

| Baseline field | Real source | Acceptance condition the producer must show | Status |
| --- | --- | --- | --- |
| `deployment.profiles` | Restic manifest `deployment{mode, with_jellyfin, with_browser}` (`restic_safety.parse_manifest`) mapped to profiles | manifest validated by `parse_manifest` for the declared mode | Mapping defined; mode-to-profile table must be written by the producer |
| `deployment.identity_commitment_sha256` | Owner-assisted inventory (A0), `docs/nas-inventory-checklist.md` | one private inventory file | **No schema exists** (manual evidence) |
| `source.state/source_sha/provenance_commitment_sha256` | Manifest `source{version, commit, commit_verified, origin}`; `origin` is only `git` | `commit_verified is True` and commit not `unknown` -> `known`; otherwise `unknown` | Covered; legacy deployments are usually `unknown` |
| `images[*].recovery` (registry-digest) | Manifest `images`: `name -> repo@sha256:<digest>` (`IMAGE_RE`) | digest-qualified reference only | Covered (manifest refs, never config IDs) |
| `images[*].recovery` (local-archive) | `docker save` archive + load check | archive digest and verified load | **No tool or schema exists** |
| `images[*].config_id` | `docker image inspect` image ID (`sha256:` configuration ID) | recorded separately from the manifest ref | **GAP G1: no repository tool records config IDs** |
| `effective_configuration.compose_effective_sha256` | `rehearsal_compose` report (`foxden-rehearsal-compose/1`, `result == pass`) | commit over the report file bytes (the report has no effective-model digest field) | **GAP G2: no dedicated effective-model digest** |
| `effective_configuration.environment_shape_sha256` | `rehearsal_isolation` evidence `passed_through_keys`, `dropped_keys`, `rejected_value_keys` | commit over the evidence file bytes | Covered by file commitment |
| `datasets[*].name` | Backup coverage roles (`migration.MODE_INVENTORY_ROLES`); names fit the baseline token pattern (tested) | name from the required role set for the mode | Covered |
| `datasets[*].protection` | Manifest `large_data_references` -> `independent-reference`; manifest `roles` -> `in-backup` | coverage `status == complete` for the mode | Covered |
| `datasets[*].backup_commitment_sha256` | Manifest `roles[name]` file records (size, mode, sha256) | commit over the canonical dataset record | Covered; producer defines record bytes |
| `evidence.b04_metadata` | Restic evidence `metadata_fidelity` (`verified`) plus `foxden-recovery-metadata/1` records in manifest `metadata` | fidelity `verified`, **privileged capture** (`verified-with-declared-limits` is not accepted here) | Covered |
| `evidence.b05_isolation` | `rehearsal_compose.combine_evidence` output | `isolation_verified is True` and `isolation_scope == path-overlap-and-effective-compose-model`; `outbound_isolation_established` stays `False` and the baseline must not claim outbound isolation | Covered with stated limit |
| `evidence.effective_access` | `foxden-recovery-access-probe/1` | `disposition == verified`, which requires a **privileged** run (`not-exercised` is the unprivileged outcome and never qualifies) | Covered |
| `evidence.isolated_restore_runtime` | Restic evidence `dispositions` (`snapshot_content_verified`, `integrity_verified`, `restoration_verified` all passed) plus A2 runtime rehearsal | all three phases passed; runtime rehearsal file | **GAP G3: no runtime-rehearsal schema** |
| `independent_review`, `owner_acceptance` | Owner-assisted acceptance pack (A4) | reviewer differs from owner, review precedes acceptance (validator-enforced) | Manual by design |

## Gaps and how each is closed without dropping the requirement

- **G1 (config IDs):** the owner-assisted inventory records `docker image inspect` output as private evidence; the baseline commits the ID. A future producer script is optional automation and deferred.
- **G2 (effective-model digest):** commit over the exact `foxden-rehearsal-compose/1` report bytes; no new digest field is required.
- **G3 (runtime rehearsal):** a single owner-attested A2 evidence file, committed by digest. Deferred schema work; the commitment cannot be fabricated because `independent_review` must cover it.
- **Local-archive images:** acceptable only with `load_verified: true`; no repository tool produces it, so such images need the manual path.
- **Distinctness:** the validator rejects reused commitments, so one file cannot stand in for several layers.

## Producer boundary

No script emits the baseline. The #144 workflow validates a reviewed baseline JSON through
`python -m scripts.release_contracts_v2 baseline <file>` (prints the canonical digest, exits 1 on any defect) and attests it.
Baseline assembly stays owner-assisted for 1.0.0; automation is explicitly deferred.
