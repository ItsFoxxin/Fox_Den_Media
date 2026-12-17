# FR-01 final interface, authorization equivalence and consolidated plan

Companion to [release-rollback-contracts-v2.md](release-rollback-contracts-v2.md) (Issue #143, PR #148).
Non-release preparatory documentation. Nothing here authorizes a merge, publication, credential,
live approval or NAS change.

## 1. Finalized FR-01 interface (freeze candidate)

| Object | Identifier | Reference validator |
| --- | --- | --- |
| Release lock | integer `schema_version` 2; `rollback.target_type` is the **single** discriminator | `verify_lock_bytes`, `validate_lock_v2` |
| Operational baseline | `foxden.operational-baseline.v1`, digest over `foxden-canonical-json-v1` | `validate_baseline`, `baseline_digest` |
| Rollback receipt | `foxden.rollback-receipt.v2` (exact bytes attested externally) | `validate_receipt` |
| Initialization authorization | `foxden.first-release-initialization.v1`, purpose `first-release-initialization`, max 24 h | `validate_initialization` (no optional bindings) |

Dispatcher rules: schema 1 -> unchanged v1 verifier but **never for 1.0.0**; schema 2 -> v2 only; no fallback.
All parsing goes through `parse_document` (bounded, duplicate-key rejecting); failures are `ContractError` codes only.

## 2. Independent-review findings and corrections (PR #148 head 862fcaf)

Source: `research/review/independent-review-pr148-head-862fcaf-2026-12-17.md`.

| # | Finding | Correction | Regression tests |
| --- | --- | --- | --- |
| C1 | `validate_initialization` did not close the init -> lock -> baseline chain and had optional bindings (fail-open) | All bindings are required keywords; it parses the lock (v2, initial target equal to the authorization's baseline, same version/source), validates the receipt against that lock and baseline, requires `accepted` | `test_c1_*`, `test_initialization_api_is_fail_closed_on_missing_bindings` |
| C2 | Owner identity only pattern-checked | Owner pinned (case-insensitive) to the repository owner in the authorization and in the baseline's owner acceptance (schemas pin the same) | `test_c2_*` |
| C3 | Malformed input escaped as bare `TypeError`/`ValueError`; impossible dates accepted | Type guards, calendar-valid timestamps, `_safe` net; mutation test over every field of all four fixtures with 11 wrong-typed values | `test_c3_*` |
| C4 | `verify_lock_bytes` accepted a schema-1 lock for 1.0.0 (typed-target bypass) | Dispatcher rejects schema 1 when `version == "1.0.0"`; the v1 verifier itself is unchanged | `test_v1_lock_for_1_0_0_is_rejected_by_dispatcher_only` |

## 3. Authorization equivalence matrix (owner_decision reuse)

Traced: `owner_decision` in `scripts/r4_release_ready.py` (definition L81-106; used at L475-481 for
`FOX_DEN_SOURCE_PROMOTION_CONFIRMED <src>` and `FOX_DEN_ROLLBACK_VERIFIED <src> <prev-lock> <report-sha>`),
and F-03's `validate_authorization_v2` in `scripts/release_publication.py` (L1301-1368, `MAX_APPROVAL_LIFETIME` L1207).
`owner_decision` accepts the **latest owner comment on an open non-PR issue whose whole body equals the expected
command**. Characterization tests: `test_owner_decision_*` in `tests/platform/test_release_contracts_v2.py`.

| # | Required guarantee | Existing `owner_decision` as-is | Evidence |
| --- | --- | --- | --- |
| 1 | Authenticated owner | **Yes**: login `ItsFoxxin` and `author_association == OWNER` | r4 L96-99; wrong-owner test |
| 2 | Initialization purpose | **Yes, by token prefix** (a new `FOX_DEN_FIRST_RELEASE_INIT_CONFIRMED` prefix would be exact-matched) | wrong-purpose test |
| 3 | Repository and version | **Partial**: repository by issue lookup, version only because r4 hard-codes `1.0.0` (L451); put `1.0.0` in the token | r4 L451 |
| 4 | Source SHA | **Yes if in token** (exact body match) | changed-source test |
| 5 | Baseline commitment | **Yes if in token** | changed-baseline test |
| 6 | Lock digest | **Yes if in token** | changed-lock test |
| 7 | Accepted receipt digest | **Yes if in token** (precedent: rollback token embeds the report hash) | changed-receipt test |
| 8 | Issued after independent acceptance | **NO**: `approved_at` is returned (L106) but never compared with receipt/acceptance time | `known_gaps` test |
| 9 | Max 24-hour validity | **NO**: no expiry; a 2020 comment is accepted | `known_gaps` test |
| 10 | Replay protection equivalent to the consumed nonce | **NO**: no run/attempt or context binding, no edit detection (`updated_at` unchecked), no observed-deletion check; latest-wins | `known_gaps` test |
| 11 | Separation from F-03 publication approval | **Yes**: exact-match only, and F-03 ignores comments lacking `FOXDEN_RELEASE_V2`; the init token must not contain that marker | cross-context test |

**Decision: equivalence is NOT established for the existing mechanism as-is, so the stronger contract is preserved**
(schema, validator, fixtures and tests unchanged in intent). Precise remaining gaps: **8, 9, 10** (plus the minor
version-binding point in 3).

Conditional path the owner approved: the separate signed document and consumed nonce may be dropped by the consumer
PR (FR-06) **only if** it extends `owner_decision` for the init token with checks that already exist in F-03's
`validate_authorization_v2` (reuse, not a new subsystem), and proves them with tests:

- token `FOX_DEN_FIRST_RELEASE_INIT_CONFIRMED 1.0.0 <source> <baseline> <lock> <receipt> run=<r4_run>.<attempt> expires=<UTC>`;
- reject edited comments (`updated_at == created_at`) and detect deleted/changed previously observed tokens (F-03 `observed` pattern);
- `created_at` strictly after the acceptance run completion and after the accepted receipt's `issued_at` (gap 8);
- `created < expires <= created + 24h`, `created <= now < expires` (gap 9);
- bound to one R4 run and attempt, so a token cannot be reused in another run or context (gap 10). Global single use
  is replaced by run binding plus expiry plus exact lock/receipt digests plus the immutable 1.0.0 tag, as the reviewer noted;
- the existing exact-match, owner and OWNER-association checks; the token must not contain `FOXDEN_RELEASE_V2`.

Until that is demonstrated, `first-release-initialization-v1` stays the normative field set and test oracle for
the token's content. F-03 publication approval remains separate, mandatory, fresh and run-bound.

## 4. FR-02 coverage reconciliation (baseline commitments)

No script emits the baseline manifest; it is authored by the owner-assisted acceptance process and checked by
`validate_baseline`. Sources below are my reading of existing tooling and are **UNVERIFIED against real reports**; field
mapping is for independent review. Commitments are SHA-256 over private evidence that stays outside the repository.

| Baseline field | Satisfied by (existing functionality) |
| --- | --- |
| `deployment.identity_commitment_sha256`, `profiles` | Read-only inventory in `docs/nas-inventory-checklist.md` / owner-assisted NAS acceptance pack (A0); profiles from the inventory |
| `source` (known/unknown) | Owner statement in the acceptance pack; `unknown` is allowed and explicit |
| `images[*].config_id` / `recovery` | `docker image inspect` IDs from A0; `registry-digest` via registry manifest reference, or `local-archive` via archive digest plus a verified load (`load_verified`) |
| `effective_configuration` | `scripts/rehearsal_compose.py` effective-Compose verification (B05-3) and environment shape |
| `datasets[*]` | Required set from B-02 coverage (`scripts/migration.py`); `backup_commitment_sha256` from the Restic manifest (`scripts/restic_recovery.py`/`restic_safety.py`); large data `independent-reference` |
| `evidence.b04_metadata` | `scripts/recovery_metadata.py` report |
| `evidence.b05_isolation` | `scripts/rehearsal_isolation.py` report |
| `evidence.effective_access` | `scripts/recovery_access_probe.py` report |
| `evidence.isolated_restore_runtime` | Isolated restore and runtime rehearsal (A1/A2) |
| `independent_review`, `owner_acceptance` | Reviewer and owner acceptance recorded in A4; validator enforces independence and order |

Deferred (does not drop a requirement): automated baseline assembly and evidence collection. The validator run is a
20-30 line CLI step inside the #144 workflow. Low-entropy private values (hostnames, paths) must not be committed
directly; commit over a high-entropy evidence file or a salted value.

## 5. Consolidated consumer PR (Issue #143), requirements

One PR: FR-03, FR-05, FR-06, FR-07 plus SEC-SUB lock-v2 compatibility. Not in PR #148.
Touch points verified by the independent review (all currently schema 1 and the `{version, lock_sha256}` rollback shape):

- `scripts/r4_release_ready.py` (L19 import, L109-126 `validate_rollback`, L450 `validate_lock`, L470-481 rollback report and owner token);
- `scripts/release_publication.py` (L423-426, L470-478);
- `scripts/verify_security_dispositions.py` (L578-581 `validate_lock_coverage`; SEC-SUB #147 compatibility lives here, not in #147);
- the `scripts/release_lock.py` CLI calls in `trivy-digest-security.yml`, `release-publish.yml`, `ghcr-verify.yml`: switch to one shared dispatcher helper, no copied validators;
- let `acceptance/rollback-report.json` carry the v2 receipt (dispatch on `schema_version`) so the attested download loop is unchanged; for the initial target the owner rollback token's second field is the baseline digest;
- FR-06 init authorization per section 3; FR-07 tests extend `test_r4_integrated_v2_consumer.py` / `test_r4_workflow_integration.py` with a v2 initial-target bundle and negatives (v1 for 1.0.0, mismatched baseline, non-accepted disposition, stale or foreign owner, replay, cross-context).
- Deferred post-1.0: predecessor liveness for `authenticated-release`, receipt tooling, nonce ledger.

## 6. Independent acceptance producer (Issue #144) dependencies

Built last, against the reviewed consumer contract. `release-acceptance.yml` is referenced by consumers
(`ghcr-verify.yml`, `r4_release_ready.py`) but does not exist yet. It must: run on `main` at the source SHA via
`workflow_dispatch`; take the reviewed baseline JSON, release notes and disposition as inputs; call the FR-01
validators; emit the receipt and attest exact bytes (`gh attestation verify --signer-workflow`). No evidence collection,
no signing keys in CI.
