# 1.0.0 release sequence

**Status:** explanatory, written against `dev` `ed4cac0` (0.15.0). It authorizes nothing and adds no gate. It puts the existing gates in the order the workflows and verifiers require. Where it disagrees with a workflow or verifier, the source wins. Every step that changes GitHub settings, `main`, a registry, a Release or the NAS needs the owner's separate approval. 1.0.0 is **NO-GO**.

Companion documents: [release checklist](release-1.0-checklist.md), [owner setup](owner-release-infrastructure-setup.md), [NAS campaign](nas-consolidated-campaign.md), [attended execution plan](nas-attended-execution-plan.md), [R5 publication](release-publication-r5.md).

## NAS terminology

| Term | Meaning | State |
| --- | --- | --- |
| **S0 to S3** | The current NAS acceptance campaign: remote preparation, baseline and recovery, function and exposure, disruption and readiness | Defined; nothing run |
| **Packages 4 to 6** | The owner's earlier label. No repository document defines their contents, so they cannot be mapped case by case | NO-GO. S0 to S3 do not replace, execute or unblock them |
| **P1 to P6** in older private test matrices | Preconditions (freeze, restore privilege, image disposition, clean checkout), not sessions | Covered by the campaign's prerequisites; use S0 to S3 from now on |
| Production cut-over | Release checklist sections 3 and 4 | Separate approval, after publication |

## Sequence

### 1. Before promotion (on `dev`)

1. Finish engineering, including every source change the release chain needs: the pinned keys in `security/disposition-owner-keys.json`, the disposition signing helper (the submission workflow, PR #147, is on `dev`; it must also reach `main`). Set `VERSION=1.0.0` and the matching README, Compose, Media version and changelog. Any later source change produces a new SHA.
2. Freeze an exact SHA with required checks green (S0).
3. Run NAS sessions S1, S2 and S3 against that SHA with locally built test images. Final GHCR digests do not exist yet and are not required here.
4. Prepare the operational baseline evidence and have it independently reviewed. The owner acceptance is dated later (stage 3).
5. Set up what later stages need outside the source: environments, tag rulesets, immutable releases, read-only tokens.
6. Sign the source-bound readiness report.

### 2. Source promotion

1. Owner approves `dev` to `main`. Review the exact diff and preserve `main`-only changes.
2. Verify required checks on the resulting `main` SHA. If it differs materially from the tested SHA, repeat the affected NAS cases.
3. Workflows can be dispatched only from `main`, so every later stage needs them there.

### 3. Candidates and authenticated evidence (all on the same `main` SHA)

| Order | Step | Needs |
| --- | --- | --- |
| R3 | `ghcr-candidates.yml` builds and attests Portal, Music and Media once | Approval issue with `GHCR-CANDIDATE-GO <sha>` |
| Baseline acceptance | Owner accepts the reviewed baseline, which fixes its digest | Done right before the lock. The lock through the acceptance run must fit in 24 h |
| Lock | Owner runs `scripts.release_lock_producer` offline (schema 2) | R3 evidence, reviewed upstream pins, baseline digest, rendered Compose |
| A | `trivy-digest-security.yml`, `stage=collect`. Also attests `ffmpeg-packages.json` (Debian source version, `+fdm1` suffix, installed `ffmpeg`/`libavformat61`/`libavcodec61` per image digest); an inventory only, not part of the signed security contract | R3 run ID, lock and rendered Compose variables |
| Review | Reviewer prepares and signs dispositions offline | Reviewer identity and a signing helper (none exists yet) |
| SEC-SUB | `security-disposition-submission.yml` (merged to `dev` via #147; must be on `main`) | Lifecycle record, R3 and A run IDs, the reviewer-signed bundle (commit and SHA-256) and a dispatcher other than A's |
| B | `security-disposition-review.yml` | A and SEC-SUB |
| C | `trivy-digest-security.yml`, `stage=finalize` | A and B run IDs |
| Acceptance | `release-acceptance.yml` with `disposition=accepted` | Baseline owner acceptance at most 24 h old |
| Owner comments | On the approval issue: `FOX_DEN_SOURCE_PROMOTION_CONFIRMED <sha>`, `FOX_DEN_ROLLBACK_VERIFIED <sha> <baseline digest> <receipt sha256>`, and the signed first-release initialization comment | The acceptance receipt. All three must exist **before** R4 |
| R4 | `ghcr-verify.yml` | Publisher, scan, review, security and acceptance run IDs; no undispositioned native security alerts |

**Disposition limit.** A signed disposition status is only `FIXED` or `NOT_AFFECTED`, the exception ledger must be empty, and every HIGH and CRITICAL occurrence needs a record, and any `UNKNOWN`-severity finding fails the review outright. There is no accepted-risk status. `NOT_AFFECTED` needs conclusive proof that the code is absent or cannot be reached; a compensating control or "no observed call" is refused. A disposition is bound to the candidate digests, so it can only be signed after R3 and A, and lasts at most 30 days.

### 4. Publication

1. Close issue #18 and every other open `release-blocker` issue. Some (for example #83) can only be closed on evidence from stage 3. The approval issue must stay open and must not carry that label.
2. R5 `release-publish.yml` with `publish=false` (preflight).
3. R5 with `publish=true`: the `release-publication` environment approval and the run-bound `APPROVE_FOXDEN_RELEASE_V2` comment. The signed initialization document must still be within its 24 h window.
4. Disarm variables and revoke the temporary tokens.

### 5. Production cut-over

Rollback is checked twice. R4 verifies the acceptance receipt against the lock's rollback target (`initial-operational-baseline` for 1.0.0) and the owner's `FOX_DEN_ROLLBACK_VERIFIED` comment. Production rollback itself is the rehearsed procedure (S3 H01) run during the maintenance window, and failing it means stop and restore, not continue.

A new independent production GO bound to the release-lock digest, NAS target, operator and maintenance window, then release checklist sections 3 and 4. Publication grants no NAS access.

## Time limits

| Item | Limit |
| --- | --- |
| Lifecycle record | 24 h; the stages that verify dispositions re-check it |
| Baseline owner acceptance to acceptance run | 24 h. Re-dating it changes the baseline digest, so the lock, A, review, SEC-SUB, B and C must all be redone |
| Signed initialization document | 24 h, covering both R4 and R5 |
| Signed disposition review | 30 days |
