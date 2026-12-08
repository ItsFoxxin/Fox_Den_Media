# Fox Den Media v1.0.0 — R5 controlled publication

**Status: implementation proposal, not release authorization.** The artifact-first order was adopted in PR #63. Source promotion, release publication and NAS production remain independent, explicitly recorded approvals. This R5 PR changes no production system. **Issue #100 source change (F-03):** publication authorization is now run-bound and publication is resumable; see [F-03 run-bound publication authorization v2](#f-03-run-bound-publication-authorization-v2-issue-100). Source implemented is **not** operational acceptance.

## Audited prerequisites

At the 2026-11-11 source integration, protected `dev` is `b99afa978f2a214501311d0a11538b4c652045fe`, root `VERSION=0.9.9`; `main` remains `0.9.1` at the latest read. PRs #81 (R3/R4 v2), #84 (A/C producer), #93 (independent B verifier), and #95 (finite-decimal verifier) are **merged into dev**. The existing R5 draft #80 has been synchronized by a two-parent commit, preserving its nine-file scope and no-release VERSION policy. These are source and synthetic test facts, **not** real R3 candidates or a signed live R4 acceptance artifact. Issue #18 operational acceptance and Issue #76 security disposition remain open release gates; advisory scans are not production security approval.

R5 is deliberately **fail closed** until approved R3 image publication and approved R4 security/evidence verification are available.

**Cross-PR contract audit (2026-11-08):** Against PR #81 head `2ab274dc60c68eea292171da4c96f0ceaae1e45d`, its `scripts/r4_release_ready.py` constructs the `foxden-r4-release-ready-v1.0.0` artifact and the `foxden.r4.release-ready.v1` root `release-ready.json` with source SHA, R3/R4 run IDs, and raw SHA-256 hashes covering every other file. `.github/workflows/ghcr-verify.yml` signs the exact root bytes with `actions/attest` **after** the R4 checks, then uploads the artifact. R5 consumes the merged PR #79 component-keyed R2 lock, revalidates sanitized rendered Compose, and checks signed root signer/source/subject/file hashes. PR #81 also implements an independently attested SPDX v2.3 predicate for each R3 first-party OCI digest. This is **source-level/synthetic fixture compatibility only**, not real signed R4/R5 interoperability or release authorization.

## Included

- `.github/workflows/release-publish.yml`: manually dispatched, main-only R5 workflow. No automatic push, tag, registry or Release triggers.
- `scripts/release_publication.py`: current main/CI/blocker/R4/asset/registry validations, run-bound owner approval v2, release-content and authorization identities, the resumable remote-state reconciler, environment self-verification and digest-based release assets.
- `tests/platform/test_release_publication.py`: offline failure fixtures, included in existing monorepo platform CI.
- `docs/release-notes-1.0-template.md`: professional editable release-notes outline.
- `docs/production-publication-boundary.md`: future R6 architecture without production credentials or deploy jobs.

**Workflow-dispatch prerequisite:** GitHub normally requires a workflow to exist on the **default branch (`main`)** to offer manual dispatch. Merging this R5 infrastructure into `dev` allows review and tests; executing it later requires a **separately approved selective infrastructure promotion to `main`**. That is not a promotion of 1.0 application code or permission to publish.

## Conditions for actual publication (all mandatory)

1. PR #63's adopted checklist remains authoritative. Resolve issue #18 and **all** open `release-blocker` issues with redacted real copied-state NAS, restore, VPN/auth/browser/Jellyfin and rollback evidence. No fixture can replace these.
2. Approve application source promotion independently, review the exact `dev`→`main` diff and preserve main-only security changes. The promoted SHA must carry synchronized `VERSION=1.0.0`, README, Compose, Media version and changelog.
3. Include the **already merged PR #79 R1/R2** validators in the approved main release source and validate the immutable lock against sanitized rendered Compose. Synthetic tests are not a substitute for 1.0 candidate images.
4. Authorize R3 `.github/workflows/ghcr-candidates.yml` to build first-party Portal, Music (shared web/worker) and Media exactly once from the approved main SHA and publish **commit-identified candidate digests**, not a release tag.
5. Implement/approve R4 `.github/workflows/ghcr-verify.yml` using the **shared** Trivy/SBOM/vulnerability policy. It must verify real published digests, upstream images, SBOM, trusted provenance, security findings, expiring exceptions, and no-rebuild integration. An R4 workflow-dispatch run against exact main SHA must complete `success`.
6. Configure GitHub environment `release-publication` separately, restricting to `main` and requiring human reviewer(s), and set **environment-only** secret `RELEASE_PUBLICATION_ARMED` to `enabled`. Never set this secret at repository scope. **GitHub environment protections depend on repository visibility/plan; if required reviewers are unsupported, do not arm publication** until an equivalent separately reviewed control is available. This PR does not configure any repository settings.
7. **After R4 success and after this run's preflight completes**, the owner posts a run-bound approval on the dedicated release approval issue for the exact workflow run and attempt (see the F-03 section below). The legacy reusable `APPROVE_FOXDEN_RELEASE v1.0.0 main=… lock_sha256=… r4_run_id=…` comment is **no longer accepted** and has no fallback. Every new run or rerun attempt needs a new approval.

   Owner approval does **not** replace environment required-reviewer approval, nor does it authorize NAS production.

## R4 → R5 evidence contract (required producer handoff)

**R5 now consumes the authoritative R2 versioned, component-keyed release lock**, not the former list-shaped draft. Both the read-only preflight and separately protected publication job invoke `scripts/release_lock.py` against the actual source Compose after R5 checks the R4 bundle. That authoritative R2 validator must be present in the approved `main` tree before R5 can run. A fixture-only R2 pass does not authorize publication.

A trusted R4 run must belong to `ItsFoxxin/Fox_Den_Media`, path `.github/workflows/ghcr-verify.yml`, manual dispatch on `main`, exact approved source SHA, and `conclusion=success`. The R4 run itself must be authenticated independently through the GitHub Actions API; an attestation signed by another run is not permission to skip the run check. A green run **without** the required immutable `foxden-r4-release-ready-v1.0.0` artifact is a failure. The artifact must contain exactly the files listed in the signed root manifest, with no symlinks or extra files:

- **`release-ready.json` (canonical v1 manifest):** conforming to [r4-r5-release-ready-v1.schema.json](r4-r5-release-ready-v1.schema.json), with exactly `schema_version=foxden.r4.release-ready.v1`, `version=1.0.0`, `repository=ItsFoxxin/Fox_Den_Media`, `workflow=.github/workflows/ghcr-verify.yml`, exact `source_sha`, integer `r3_run_id`, integer `r4_run_id`, and `files` mapping every other artifact-relative path to the lowercase SHA-256 of its **raw bytes**. It includes `verification.json` but excludes itself, avoiding a self-referential hash. R4 must attest the **raw manifest bytes** with GitHub/Sigstore SLSA provenance from its approved workflow, `refs/heads/main`, exact source SHA. R5 calls `gh attestation verify --format json` with all three identity constraints, rejects missing/empty/malformed verification or wrong subject hash, and requires gh CLI >= 2.102.0. Neither an unsigned checksum map nor a status flag substitutes for this signature.
- **`release-lock.json`:** strict R2 v1 root keys `schema_version`, `version`, `source_sha`, `compose_sha256`, `platform`, `profiles`, `images`, `services`, `rollback`, `publisher`. Its `images` is a **component-keyed object**, each entry containing only `ref=name@sha256:<digest>`, `platform=linux/amd64`, `platform_digest` (64-hex), and `source_sha` (approved commit for first party, null for upstream). The `publisher` must identify `ghcr-candidates.yml`, R3 run ID and matching source SHA; Music web and worker map to the same component. `rollback` contains the previous version and lock hash. Do **not** add inline vulnerability/attestation fields to this strict schema.
- **`security-contract.json`, `scanner.json`, `rendered-release-compose.json`:** the **unchanged raw, separately attested inputs** from the trusted PR #84 security producer, already authenticated and policy-checked in R4. R5 carries their SHA-256 in the signed manifest; it does not re-run Trivy. The sanitized rendered Compose must be verified against the authoritative R2 validator in both R5 jobs using `--rendered release-evidence/rendered-release-compose.json`.
- **`verification.json`:** separate schema-versioned R4 evidence bound to exact `source_sha`, `r3_run_id`, and `r4_run_id`, with `decision=pass`, `security_policy_result=pass`, `no_rebuild_integration=passed`, `rollback_verified=true`, nonempty `security_policy_version`, `high_critical_unaccepted=0`, independently approved source-promotion record, `github_security_review=pass`, `unapproved_security_findings=0`, `exceptions=[]` (strict v1 disallows all exceptions), component-keyed `image_evidence`, and a `files` path-to-SHA256 map matching the signed root manifest except for `verification.json`. `security_policy_version` must be `v1:<64-char reviewed policy hash>`. Every declared claim must be backed by real verified evidence, never a synthetic or self-approved report.
- **`image_evidence`:** one entry for every enabled R2 image: all require `ref` exactly equal to the locked image URI, exact `platform_digest`, `security_decision=pass`, `sbom`, `vulnerability_report`, and `provenance` file paths (including separately verified upstream provenance). Each first-party entry also requires `candidate_tag=sha-<full-approved-SHA>`; each upstream image requires `approved_upstream=true`. Each reference must be included in the checksum map and be public-safe. The Music web/worker must share the same locked image reference.
- **`release-notes.md`:** all final required sections, immutable image name@digest references, exact approved main SHA and SHA-256 checksum of the finalized release lock. Unfilled editorial placeholders or private information fail.
- The **actual** checksum-bound `reports/<component>.sbom.spdx.json`, `reports/<component>.vuln.json`, `provenance/<component>.json` for each enabled first-party and upstream component, plus any verified `integration/*.json` reports. Reports must retain raw PR #84 bytes and exact digests, not rewritten or sanitized to create a pass. The signed root and `verification.files` must cover them.
- The **actual** checksum-bound SPDX SBOMs, trusted provenance and vulnerability reports for all enabled first-party and upstream images (plus supported synthetic no-rebuild evidence). No symlinks, hidden extra files, secrets or private NAS paths.

R5 validates the complete evidence set and its subject hashes, verifies each first-party GHCR manifest and SHA-tag resolve to the same immutable digest, and verifies trusted provenance/SPDX attestations using `gh` **2.102.0 or newer** with exact `ghcr-candidates.yml` signing identity. R4 owns genuine security verification, signed policy disposition, actual source-to-digest linkage and full enabled-profile coverage; R5 must not reinvent Trivy or claim a green advisory scan is sufficient.

**Current hard blockers:** The R2/R3/R4 v2 and B-verifier implementations are now merged into `dev` but not independently promoted to `main` as an approved 1.0.0 source. The reviewed upstream signer allowlist remains empty and no authorized R3 digest set, signed A/B/C/R4 chain, operational acceptance artifact or R5 publication approval exists. Security disposition #76, operational #18, independently anchored lifecycle continuity and required environment protections remain outstanding. R5 remains fail-closed.

## R5 publication-time disposition safety — PR #93 interface (2026-11-10)

**Mandatory condition; R5 remains an implementation draft.** The independent review contract originates in [merged PR #93](https://github.com/ItsFoxxin/Fox_Den_Media/pull/93); the finite-decimal compatibility fix in [merged PR #95](https://github.com/ItsFoxxin/Fox_Den_Media/pull/95) is also present at the new `dev` baseline. The merged A/C producer, B verifier and R4 acceptance code implement the v2 route. No real vulnerability has been dispositioned and no signed live R4 acceptance has been tested. R5 is strictly a consumer: it may not create reviews, suppress findings, change the exception ledger, grant production GO or reinterpret scanner results.

**Signed R4 boundary:** The original outer `foxden.r4.release-ready.v1` still has exactly eight root fields and `foxden-r4-release-ready-v1.0.0` remains the artifact name. The existing signed root and `verification.files` maps must include original, raw SHA-256-bound `integration/disposition-verification.json`, `integration/security-dispositions.json`, `integration/security-disposition-signatures.json`, and each original `integration/disposition-proof-<slug>.json`. Each proof corresponds to `proofs/<slug>.json` in the signed disposition document, and extra, duplicated, missing or tampered proofs are rejected. `verification.json.disposition_review` must have exact v1 fields: `schema_version`, `artifact_name`, `verification_file`, `verification_sha256`, `dispositions_sha256`, `review_workflow`, `review_run_id`, `verified_at`. The separate scanner `security-contract.json` must be strict schema **v2** with an identically bound `disposition_review`, except its review artifact's original root `verification_file=disposition-verification.json`. V1 scanner contract fallback is prohibited. The original signed file-map paths and v1 outer envelope cannot be changed to fake compatibility.

**Independent current revalidation, twice:** R5's `dispositions` command authenticates the separate `.github/workflows/security-disposition-review.yml` success run, GitHub OIDC signer/source and exact SLSA run invocation for the raw `disposition-verification.json` bytes. It separately authenticates the originating `.github/workflows/trivy-digest-security.yml` scan-input run and its signed `context.json`, then downloads the original `ghcr-security-contract-v2-inputs` artifact. Original lock, scanner and all enabled report/SPDX **raw bytes** must match the signed R4 bundle; the exception ledger must match the authorized `main` file. No invented security result or unsigned sidecar can repair a mismatch.

R5 reconstructs the flattened original proofs in a private temporary directory, obtains **current owner-controlled reviewer public keys, owner key, lifecycle and detached owner signature**, then invokes `python -m scripts.verify_security_dispositions verify` (PR #93) with the authenticated source/R3/scan actor/run/lock/scanner/unsuppressed evidence. That independent verifier checks Ed25519 reviewer and required owner concurrence, every canonical CRITICAL/HIGH occurrence, UNKNOWN rejection, exact original proof subjects, scanner freshness, review creation/review/expiry and owner-signed revoked/superseded document hashes. R5 compares the new passing result with R4's signed original review identity, except that the **current** owner lifecycle digest can legitimately change. An earlier R4 decision alone never suffices.

**Owner configuration (not applied by this PR):** Repository variables `SECURITY_DISPOSITION_TRUST_B64`, `SECURITY_DISPOSITION_LIFECYCLE_B64`, `SECURITY_DISPOSITION_LIFECYCLE_SIG_B64`, `SECURITY_DISPOSITION_LIFECYCLE_SHA256` must be managed by the repository owner. The base64 fields are the exact trusted JSON and detached signature bytes; `SECURITY_DISPOSITION_LIFECYCLE_SHA256` is `sha256:<64-lowercase-hex>` of the original decoded lifecycle JSON. No review artifact may supply the keys or current lifecycle. The read-only *preview* job consumes its own freshly resolved GitHub Variables values; it cannot publish. **Immediately before the tag**, the required protected `release-publication` job re-reads all four variables from GitHub's live Variables API using **environment-only** secret `SECURITY_DISPOSITION_STATE_READ_TOKEN` with minimum necessary repository **Variables: read** access. It refuses missing permissions, changes since job-start variables, nonmatching lifecycle SHA, expired or revoked review and changes during verification. Never put that token in a repository-level secret, an artifact, a CLI flag or public logs. Owner must confirm the live variable API is accessible in its chosen GitHub plan/permissions; if not, keep publication disabled until a separately approved equivalent *live, owner-authenticated, anti-rollback* source exists.

**New read-only CLI preflight:** `python -m scripts.release_publication dispositions --source-sha <sha> --r4-run-id <id>` runs after cryptographically verified R4 `bundle` and R2 validation. **Final protected publication check:** `python -m scripts.release_publication dispositions --source-sha <sha> --r4-run-id <id> --approval-issue <n> --final` runs after immutable release assets are staged and immediately before any tag/Release write. It re-reads the live owner state. Required checks, blockers and R4 are re-verified by `live_check`; the run-bound owner approval and remote tag/Release state are handled by the `publish` reconciler (F-03 section), not by this command. Missing PR #93 verifier, R4 v2 evidence, review submission workflow, cryptographic signatures, owner trust/latest revocation source, or protected reviewer settings must **fail closed**; no R5 bypass mode exists.

**Integration status:** The independent A/B/C and R4 v2 source is merged into `dev`. R5 now checks the authenticated R3 → collection A → independent B → finalized C → R4 dispatch chain and binds each signed root/review/scan/C subject to its exact run attempt and raw original bytes. Synthetic tests exercise real merged verifier/producer handoff functions, including CRITICAL, HIGH and zero-record cases, but cannot certify live GitHub OIDC, signer custody, actual upstream vulnerability clearance or the complete real workflow. Future R5 publication and NAS/R6 production authorizations remain separate.

## Unresolved independent security-review limitations: F-03 and F-04

**F-03 — reusable-GO: source corrected by Issue #100.** The legacy exact-text, SHA-scoped, reusable approval and the absence-only replay barrier have been removed; see the next section. **Operational acceptance is still pending:** the tag ruleset, immutable releases, environment protections and an independent review remain owner or reviewer actions, so F-03 is **implemented in source, not closed**.

**F-04 — lifecycle anti-rollback:** Even an authentic, owner-signed, unexpired lifecycle can be replayed within its allowed window unless a separate independently anchored, monotonic latest-state channel is established. The protected publisher's Variables API re-read only *narrows stale-state exposure*. **Issue #99 source change:** lifecycle v2 is now verified against pinned owner lifecycle-signing keys read from the authenticated source commit and against the append-only `refs/tags/lifecycle/v2/` ledger head at B, C, R4 and both R5 `dispositions` modes; the variables are delivery copies only, and the final R5 check re-reads the ledger and rejects any change during verification. See [owner lifecycle v2](security/owner-lifecycle-v2.md). **F-04 remains open/NO-GO operationally** until the owner provisions the pinned key, genesis record, ledger rulesets and delivery variables and an independent review completes. The committed key policy is intentionally empty, so every lifecycle acceptance point fails closed until then.

**No action has been authorized to waive F-03/F-04.** They are neither passed checks nor reasons to weaken signature, expiry, revocation, source or environment controls.

## R5-01/R5-02 — Security corrections pending renewed independent review (2026-11-12)

**R5-01 HIGH — required checks must have authentic publishers:** R5 no longer accepts check names and green status alone. Both the initial `live` preflight and the protected final approval path call the *same* `fetch_all_check_runs(source_sha)` and `validate_checks()` implementation. GitHub checks are fetched with `filter=all&per_page=100&page=N` until the API's exact declared `total_count` is satisfied; inconsistent totals, truncated pages, repeated/malformed/nonpositive check-run IDs, absent checks, stale source SHAs and invalid newest results stop publication. R5 delegates authenticating the **newest ID** per required context to the already-merged `scripts.verify_publisher_checks.verify_checks()` rather than copying its older, weaker duplicate. The protected-main ruleset `26667058` currently requires `Monorepo strict gate` → GitHub Actions App ID `15368`, `CodeQL (python)` → `15368`, `CodeQL (javascript-typescript)` → `15368`, and aggregate `CodeQL` → GitHub CodeQL App ID `57789`. Any policy mapping drift is a hard stop requiring review. Older success does not override a newer failure, cancelled/skipped result, pending check or impersonated App. No missing aggregate check is waived.

**R5-02 MEDIUM — patched CLI before untrusted extraction:** Both workflow jobs require `gh >= 2.102.0` *before* their respective first `gh run download`. The version check is the merged R3 `python scripts/ghcr_digest_security.py check-gh-version "$gh_version"` gate: older, unknown and malformed versions fail. Each job downloads only into its own fresh `mktemp -d "${RUNNER_TEMP}/r5-*.XXXXXXXX"` private staging directory; `python -m scripts.release_publication extracted --evidence-dir "$staging" ...` rejects absent release-root, unexpected/unsafe paths, symlinks, nonregular files and path escapes **before** moving evidence to `release-evidence/`. The existing signed v1 root, file-map raw-byte SHA-256, original R2/OCI evidence, independent B/C provenance and disposition verification remain mandatory after extraction. This is a preparation-stage extraction safeguard, not authorization to run either release workflow.

**Regression scope:** Synthetic tests exercise authentic four-App check records, wrong/missing publisher App IDs, duplicate/invalid IDs, stale SHA, newest failed/pending/cancelled/skipped results, `total_count` mismatches, >100 check-run pagination, truncated/changed/duplicated pages and both read-only/final approval API paths. Version tests exercise the actual merged GH CLI safety command, and static workflow-order tests ensure **every** `gh run download` in both jobs has the `gh` safety gate earlier in the same job. Synthetic extraction tests reject symlinks/hidden entries/missing signed root. Green CI is **not** an independent security approval, GHCR artifact signature, owner publication GO or NAS acceptance.

**Still unresolved:** **F-03 reusable owner publication GO** (approval is not single-use) and **F-04 owner lifecycle anti-rollback** (snapshot/current-variable consistency is not independently anchored monotonic historical continuity). Both are **real release blockers**, not closed by R5-01 or R5-02. Separate source promotion to main, genuine signed R3/A/B/C/R4 release inputs, Issue #76 dispositions, Issue #18 operational acceptance, protected environment/trust setup and separately recorded R5 approval remain **NO-GO** until independently authorized.

## R5-03 — Clean-checkout CLI import compatibility (2026-11-12)

**Source correction:** The R5 publisher imports the merged shared check validator via `from scripts.verify_publisher_checks import ...`. The earlier direct-file GitHub Actions form (`python <script-path>`) made the repository root unavailable as a guaranteed Python package search path and could raise `ModuleNotFoundError: No module named 'scripts'` before argument handling. All **11** invocations in the existing R5 `release-publish.yml` now use the supported `python -m scripts.release_publication` entrypoint, from repository root, in both read-only preflight and protected publication jobs. All commands, positional and optional arguments, return semantics, security gates and workflow permissions are preserved. No `PYTHONPATH` injection, new dependency or `scripts/__init__.py` is needed (Python 3 namespace-package resolution from repository root).

**Clean-interpreter regression:** `tests/platform/test_release_publication.py::R5CleanEnvironmentCliTests` invokes `[sys.executable, "-m", "scripts.release_publication", ...]` with `cwd=ROOT`, `PYTHONPATH` removed and user-site packages disabled. It requires successful `--help`, the supported CLI arguments and `extracted` option, a successful read-only `extracted` dispatch over an isolated structurally valid fixture, and a rejected missing-manifest fixture with `R5 BLOCKED`, without import errors. A separate workflow-source regression enumerates **all 11** R5 entrypoints, verifies expected command distribution across both jobs and forbids the legacy direct-file invocation. The extraction-only fixture is **not** a signed R4/GHCR acceptance, publication or NAS execution.

**Security preservation:** R5-01 authenticated GitHub App check provenance, complete `filter=all` pagination and newest-run binding remain unchanged. R5-02 patched `gh >= 2.102.0` gate **before** each download, fresh isolated extraction, unsafe-path rejection and signed raw-byte R4/R5 verification remain unchanged. The existing F-03 **reusable publication GO** and F-04 **lifecycle anti-rollback** risks are **UNRESOLVED** and block real release authorization. Root `VERSION=0.9.9` remains unchanged. No protected merge, source promotion, release workflow dispatch, tag, GitHub Release, GHCR publication or NAS operation is authorized.

## Owner/operator pre-dispatch contract (preparation only; no execution)

**Environment requirements:** The owner must independently verify that the GitHub environment `release-publication` actually enforces human required reviewers and only permits protected `main` deployments. Its **environment-only** secret `RELEASE_PUBLICATION_ARMED` must equal `enabled`. Do not set a repository/organization-level secret under that name. A YAML `environment:` declaration or mutable confirmation variable is *not* evidence that GitHub reviewer enforcement is configured; if the GitHub plan/settings cannot enforce it, leave publication disabled. This PR configures none of these protections.

**Manual `workflow_dispatch` on `refs/heads/main` — required inputs:**

| Input | Evidence-only preflight | Separately approved publication |
| --- | --- | --- |
| `source_sha` | Exact immutable 40-lowercase-hex `main` SHA, root VERSION=1.0.0 | Same SHA, still current main HEAD |
| `r4_run_id` | Positive successful `ghcr-verify.yml` run ID for that SHA | Same authenticated run/artifact |
| `approval_issue` | Dedicated release-approval GitHub Issue number | Same **open** non-PR Issue holding the run-bound owner approval |
| `publish` | `false` | `true` |
| `confirmation` | Empty | `PUBLISH v1.0.0` exactly |

GitHub Actions supplies `GH_TOKEN` from `github.token`, plus `GITHUB_REPOSITORY`, `GITHUB_REF`, `GITHUB_SHA` and `GITHUB_RUN_ID`; operators need no personal access token or repository secret. Preflight permissions are `contents/actions/checks/issues/packages/attestations: read`; only the independently environment-gated publication job has `contents: write`, never `packages: write` or NAS credentials.

**Exact independent approval messages (authenticated owner comments, not dispatch inputs):**

- Source-promotion approval on the R4 source authorization Issue: `FOX_DEN_SOURCE_PROMOTION_CONFIRMED <source_sha>`
- Rollback verification on that same source Issue: `FOX_DEN_ROLLBACK_VERIFIED <source_sha> <previous_lock_sha256> <rollback_report_sha256>`
- **Separate R5 run-bound publication approval** on the dedicated open release-approval Issue, after this attempt's preflight has completed: `APPROVE_FOXDEN_RELEASE_V2 v1.0.0 run=<run_id>.<attempt> intent=sha256:<digest> lifecycle=<sequence>:sha256:<digest> expires=<UTC>`; revoke with `REVOKE_FOXDEN_RELEASE_V2 run=<run_id>.<attempt>`. The preflight job summary prints the exact values.

The R5 script authenticates owner login `ItsFoxxin` **and** `author_association == OWNER`, requires an unedited comment, and applies the rules below. The environment reviewer approval is an **additional gate, not independent human authorization**: under the approved single-owner model the repository owner operates both the environment approval and this comment. These records are not NAS/R6 production authorization.

**Pre-publication read-only checks:** Current `main` SHA and `1.0.0` metadata; Monorepo strict gate, CodeQL (python), CodeQL (javascript-typescript) and CodeQL required contexts on that SHA; merged PR #63 ordering; Issue #18 **closed** and no open `release-blocker`; exact successful R4 run; signed `foxden-r4-release-ready-v1.0.0` root bytes and complete SHA-256 manifest; authoritative R2 lock, rendered Compose, shared Music web/worker digest, each enabled upstream signer and report, accepted security/rollback/no-rebuild and real first-party GHCR manifest/provenance/SPDX. Independently verify `release-publication` reviewers, artifact retention, supported `gh >= 2.102.0`, and the live remote tag/Release state (`ABSENT`, `TAG_ONLY`, `DRAFT_PARTIAL`, `DRAFT_COMPLETE`, `PUBLISHED`; anything else is `CONFLICT`). No authorized live R4/R5 handshake exists yet.

## Manual runbook — when all dependencies are complete

1. Select the R5 workflow on `main` and enter **full source SHA**, trusted `r4_run_id` and dedicated approval issue. Set `publish=false` to perform read-only evidence preflight.
2. Verify the exact main SHA has successful **Monorepo strict gate**, **CodeQL (python)**, **CodeQL (javascript-typescript)** and **CodeQL** checks; no open release-blocker issues; successful trusted R4 run; approved shared security policy; complete checksum-bound evidence.
3. Review supported architecture, no-rebuild integration, all real GHCR/upstream digests, provenance/SBOM verifications, final rollback identities, release notes and public sensitivity.
4. Dispatch with `publish=true` and `confirmation=PUBLISH v1.0.0`. When the preflight job finishes, compare the printed lifecycle with your own record, post the run-bound approval for exactly that run and attempt, and approve the protected environment.
5. The guarded publisher verifies the environment protections, then reconciles remote state and, before every write (tag, draft, each asset, publish), re-reads the approval and re-verifies the lifecycle, protected source and evidence. It never rebuilds or retags GHCR images.
6. After an interruption, dispatch a **new** run (or re-run all jobs) and post a **new** approval for it. Matching partial state resumes; anything else stops as `CONFLICT` and needs separately authorized manual remediation. Read-only preview/verifier checks are repeatable.

**Idempotent read-only verification after publication:** given the preserved trusted R4 artifact at `release-evidence/`, run `python -m scripts.release_publication published --source-sha <approved-main-sha> --r4-run-id <r4-run-id>` with read-only GitHub access. This verifies the existing annotated `v1.0.0` tag's peeled commit SHA, public non-draft/non-prerelease Release identity, complete expected asset set and each GitHub asset SHA-256. It performs **no upload, tag move, update or new publication**; repeating it has the same result. Missing GitHub asset digests fail closed rather than claiming unverifiable integrity.

Release assets must not contain private NAS configuration, credentials, private paths or topology, privileged tokens or sensitive exploit detail. Unfinished release notes are rejected.

## Test and security boundaries

The monorepo fixture tests simulate missing/failed CI, untrusted R4 workflow/branch, wrong SHA, blockers, missing independent approval, altered digests, missing artifacts, stale SBOM/security evidence, high/critical exceptions, invalid provenance, incompatible image/platform, mismatched Music worker, invalid rollback data and unapproved upstream images. The **real** GHCR integration cannot be tested until R3/R4 exists.

Publication has no production environment, production secrets, NAS runner, SSH/Docker-socket access or deploy steps. Merge/tag/Release/package events **cannot trigger** a NAS deployment. See the separate [R6 boundary](production-publication-boundary.md), [authoritative acceptance checklist](release-1.0-checklist.md) and [release design](release-publishing-1.0-design.md).

## Remaining R2–R4 prerequisites (not yet satisfied)

- PR #79 is **merged into dev**; independently approve and promote the exact R2 validator and release code into the intended `main` release source. R5's workflows now pass its mandatory `--rendered` input.
- The merged #81 R4 workflow signs the `foxden-r4-release-ready-v1.0.0` root with GitHub OIDC after separately authenticating R3, A/B/C, no-rebuild and operational acceptance. R5 must independently verify its *exact run attempt* and unchanged v1 file map. Live use still requires genuine signed A/B/C and R4 artifacts, reviewed upstream provenance, approved source and rollback evidence, and successful owner-gated operational acceptance. R5 cannot manufacture missing R4 outputs.
- The merged R3 workflow includes independently attested SPDX v2.3 evidence in addition to BuildKit SBOM. R5 verifies registry digests and signed provenance/SPDX, with runtime R3/A/B/C/R4 run-chain checks; no approved actual OCI subjects have yet demonstrated this live.
- Obtain documented source-promotion and publication decisions, clear master issue #18 and all open release-blocker issues, and configure a reviewed, supported protected GitHub publication environment. All remain independent of R5 implementation CI.

A fully green infrastructure PR is **not** authorization to release `v1.0.0`, publish packages, or access NAS production.

## F-03 run-bound publication authorization v2 (Issue #100)

**Status: implemented in source for independent review. Not operationally accepted, not a release authorization.** Nothing here was dispatched, configured or published.

### Two identities, deliberately separate

| Identity | Schema | Binds | Stability | Security purpose |
| --- | --- | --- | --- | --- |
| **Release-content identity** | `foxden.r5.release-content.v1` | repository, version, tag, exact source commit, release-lock digest, R4 run ID, SHA-256 of the signed `release-ready.json` root, SHA-256 of `assets.sha256` (the exact asset manifest) and SHA-256 of the release notes | Identical across every legitimate recovery attempt for the same content | Recorded in the annotated tag message, so a newly authorized retry can recognize an interrupted publication of exactly this content and refuse anything else |
| **Run-specific authorization identity** | `foxden.r5.publication-authorization.v2` | the full content document and digest, the freshly verified F-04 lifecycle `(sequence, sha256)`, the R5 run ID, the run attempt and the approval issue | Changes whenever the run, attempt, lifecycle or any content field changes | The only value the owner's approval names (`intent=`); it makes an approval useless to any other run, attempt, lifecycle or content |

Both are canonical-JSON SHA-256 digests (sorted keys, no whitespace). The run-specific digest is never the sole identity of the release tag, so a new run can legitimately resume. Lifecycle freshness is **not** inherited from the tag: every attempt verifies the F-04 lifecycle again, and a newer lifecycle cannot legitimize content whose R4, signed-review, source or lock evidence no longer verifies.

### Approval directives

`APPROVE_FOXDEN_RELEASE_V2 v1.0.0 run=<run_id>.<attempt> intent=sha256:<digest> lifecycle=<sequence>:sha256:<digest> expires=<UTC YYYY-MM-DDTHH:MM:SSZ>`

`REVOKE_FOXDEN_RELEASE_V2 run=<run_id>.<attempt>`

The publisher accepts a run only if the newest owner directive naming exactly this run and attempt is an approval that is:

- authored by `ItsFoxxin` with `author_association == OWNER`, never edited (`updated_at == created_at`), and exactly matching the grammar (any other owner-authored comment carrying the `FOXDEN_RELEASE_V2` marker is rejected, not guessed at);
- created strictly after this attempt's `preflight` job completed successfully in the same attempt (checked from the Actions jobs API);
- unexpired, with `created < expires <= created + 24h`;
- naming the recomputed authorization-intent digest and the freshly verified lifecycle `(sequence, sha256)`.

Directives are ordered by `(created_at, comment id)`, so the result does not depend on listing order. The complete comment list is retrieved (pagination that cannot be proven complete fails closed). Comments from other users and directives for other runs are inert, so concurrent runs cannot authorize or revoke each other. Legacy `APPROVE_FOXDEN_RELEASE` text is inert and rejected.

### Authorization before every GitHub write

Every actual request that changes GitHub is its own write with its own authorization: the annotated tag **object**, the tag **reference**, the draft release, **each** asset upload and the publish flip. For each one the publisher runs, in order:

1. select the next action from the observed remote state;
2. authorize: API-budget check, live protection verification (below, uncached), the merged F-04 `lifecycle_final_gate.final_gate` (main still equals the source, key policy unchanged, a fresh complete ledger yields the same owner state, live delivery variables unchanged), local evidence re-validation and re-hashing, recomputation of the intent, and a fresh read of the approval comments. the complete live readiness check (`live_check`: workflow identity, `VERSION`, adopted policy, main tip, the complete source check history, Issue #18, release blockers and the R4 run) runs before **every** write, asset uploads included; no write kind is exempt (R07).
3. **re-observe** the remote state and require the very same action on the very same target (tag object, tag reference, release id plus a fingerprint of its metadata and assets);
4. write, then re-read and re-classify.

Between steps 3 and 4 the REST API offers no transaction: a conflicting change can still land in that final gap. It is narrowed by the immediate re-observation and detected by the post-write reclassification, which stops without further writes; it is not eliminated and no atomicity is claimed. Authorization-time changes of the release (metadata, assets, a substituted release id, a conflicting or newly created reference) stop the run before the write.

**Tag creation** is two separate writes. After the object is created it is read back and must be exactly the approved object (tag name, commit target, content identity) before the reference is authorized; the reference is created only if the tag is still absent. A lost response after object creation is resolved by reading the deterministic object id (fixed tagger time) read-only; if it cannot be found the run stops and does not repeat the write. A lost response after reference creation is resolved by re-reading the reference. Orphaned tag objects are never deleted and references are never force-moved.

### Revocation durability (F03-R03)

Comment evidence cannot be made durable by this publisher alone: a comment can be deleted, and the GitHub comment API keeps no history of deleted comments. Within the approved architecture (no extra storage, credential or permission) the properties actually enforced are:

- **Sticky within an attempt.** After any authorization failure, including an observed revocation, every later authorization in that process fails without re-reading. Deleting the revocation afterwards cannot revive the approval.
- **Observed directives cannot disappear or change.** Every owner directive for this run read at any earlier write must still be present, unchanged; otherwise publication stops. Deleting a revocation (or approval) between writes therefore stops the next write.
- **Attempt binding.** An approval names one run and attempt, a run attempt executes the publisher once, and recovery needs a new run or attempt and a new explicit approval. Deleting a revocation is never reauthorization of a different attempt.
- **Residual.** A revocation created **and deleted** before the publisher's next read is indistinguishable from none. The window is the interval between consecutive per-write reads. Owners who need a hard revoke-all should shorten the approval expiry or issue a new F-04 lifecycle (a newer lifecycle sequence invalidates every outstanding approval, because the approval binds the lifecycle). Whether comment revocation is acceptable as best-effort within the unobserved window is an **owner decision**.

### Resumable reconciliation

| State | Meaning | Authorized behavior |
| --- | --- | --- |
| `ABSENT` | No tag, no release | Create the annotated tag object, then (separately) its reference |
| `TAG_ONLY` | Matching annotated tag to the approved commit, no release | Create the matching **draft** release |
| `DRAFT_PARTIAL` | Matching draft, some expected assets uploaded and verified | Upload only the missing expected assets |
| `DRAFT_COMPLETE` | Matching draft with the exact asset set | Publish it |
| `PUBLISHED` | Matching published release, exact assets and digests | Success, no write, no approval needed |
| `CONFLICT` | Anything else | Stop, no write |

`CONFLICT` includes a lightweight tag, a tag targeting another commit or recording another content identity, a release without its tag, several releases, wrong title, notes or prerelease flag, a foreign, duplicate, not-fully-uploaded or digest-mismatched asset, a missing digest, and a published release with missing assets. A write that had no observable effect is not repeated, whatever the response said. Nothing is ever deleted, overwritten, force-moved or repaired automatically. The publisher uses the REST API only with the job's `contents: write` token; no `git push` or `gh release create` remains.

### Release-note content contract (F03-R06)

The approved body is the exact UTF-8 text of `release-notes.md` with trailing newlines removed (`release_body`). Carriage returns, NUL bytes, invalid UTF-8 and empty notes are refused, not normalized. The release-content identity hashes exactly those bytes, the draft is created with exactly that string, and classification (preflight, recovery and final verification alike) compares it for **exact equality**; any remote difference, including added whitespace or a trailing newline, is `CONFLICT`. The raw file is separately bound as a release asset. GitHub is not documented to rewrite release bodies, so no tolerance is built in; if GitHub were found to alter a body, publication would stop (fail closed) pending an owner-reviewed, explicit canonical form.

### Protection model (F03-R04/R05)

Verified live, uncached, before the first write **and again immediately before every write**, with any missing, malformed, unauthorized or incomplete response failing closed:

| Control | Classification | Check |
| --- | --- | --- |
| Environment has identifiable required reviewers | **Mandatory** | at least one `User`/`Team` reviewer with an id |
| Deployment restricted to exactly the branch policy `main` | **Mandatory** | custom policy, exactly one policy named `main` |
| Active tag ruleset covering `refs/tags/v*` (or all tags) restricting update and deletion, no exclusions, no bypass actors | **Mandatory** | repository and inherited rulesets, paginated, detail read per ruleset |
| Immutable releases enabled | **Mandatory** | `GET /immutable-releases` |
| `RELEASE_PUBLICATION_ARMED` | Mandatory (existing) | confirmation step |
| `prevent_self_review` | **Mandatory** (D-F03-03) | must be explicitly `false` in the single required-reviewers rule (single-owner approval model); missing, null or any other value fails closed |
| `can_admins_bypass` | **Mandatory** | must be explicitly `false`; missing, null or truthy fails closed |
| Repository owner is a required reviewer | **Mandatory** | a `User` reviewer whose login is the repository owner; exactly one required-reviewers rule (more than one is ambiguous and refused) |

These checks run in `verify_environment`, the single protection boundary: the standalone `environment` workflow step, the up-front check, and before every write.

The owner has intentionally chosen a single-owner approval model. The environment approval and the owner's run-bound comment are therefore two controls operated by the same human; they are **not** independent human authorization, and the comment is not a second person. Nothing here changes any GitHub setting.

### Operational prerequisites (all UNVERIFIED; none configured by this change)

1. Tag ruleset on `refs/tags/v*` restricting update and deletion (no bypass actors, no exclusions).
2. Immutable releases enabled for the repository (plan availability UNVERIFIED).
3. `release-publication` environment: required reviewers that include the repository owner, `prevent_self_review=false`, administrator bypass disabled, deployment restricted to the single branch policy `main`, environment-only `RELEASE_PUBLICATION_ARMED=enabled`, environment-only `SECURITY_DISPOSITION_STATE_READ_TOKEN`, environment-only `RELEASE_PROTECTION_CHECK_TOKEN` (protection check only; Issue #124).
4. F-04 owner provisioning (pinned key, genesis, ledger rulesets, delivery variables) from [owner lifecycle v2](security/owner-lifecycle-v2.md).
5. **Protection-check credential (Issue #124).** `verify_environment` uses a dedicated environment-only secret `RELEASE_PROTECTION_CHECK_TOKEN` for these calls only: `GET environments/release-publication`, `.../deployment-branch-policies`, the tag ruleset list (repository and inherited, paged) and each ruleset's detail, and `GET immutable-releases`. Every other call keeps the job token, and the Variables-read token stays a separate secret. The publisher blocks before any request when the secret is absent, blank, malformed, or equal to the job token or the Variables-read token; it never falls back to the job token. The value is sent only in the Authorization header and is not printed or placed in error text.
   - **Bypass actors:** GitHub returns `bypass_actors` **only to a caller with write access to the ruleset**. An omitted field is reported separately ("omitted by GitHub") and is never treated as an empty list; `bypass_actors` must be exactly `[]` and `current_user_can_bypass` must be exactly `"never"`, both explicit.
   - **Capability is UNVERIFIED:** which minimum permission returns complete ruleset bypass information is **not established**. Read-only *Administration: read* may be insufficient, and a write-capable credential is not authorized. No credential has been created or tested; tests use synthetic credentials and mocked responses. Until an owner-authorized probe shows a read-only credential that returns `bypass_actors`, **operational publication stays blocked** and no requirement is relaxed. Documented endpoint permissions: `GET environments/{name}` needs *Actions: read*, `GET rulesets` needs *Metadata: read*; the permission for `GET immutable-releases` and the live shape of the branch-policy list are UNVERIFIED.
   - **Where the secret is exposed (B-1):** the secret is assigned at **step level only**, on exactly two steps of the `publish` job: "Verify publication environment and release protections before any write" and "Reconcile and publish under a fresh run-bound owner approval" (the publisher repeats the protection check before every write). It is not set at workflow or job level, so checkout, setup-python, `pip`, `gh`, `docker` and every other step never receive it; `pip install` was moved to its own step for that reason. Those two steps run only the `scripts.release_publication` entrypoint. Inside it, every child process launch (`gh`/`docker` verifiers and `git show`, in `release_publication.py` and `lifecycle_final_gate.py`) passes an environment without the secret, and a static test fails if a new launch does not. Static tests also pin the two-step assignment and the absence of job-level assignment.
   - **Residual exposure (not eliminated):** the publisher's own Python process holds the secret in its environment for its lifetime, so code imported into that process (the standard library and the pinned `cryptography` package) could read it; the two steps' shell sees it; GitHub masks it in logs but a workflow change merged to `main` could still exfiltrate it, which is why workflow changes stay on the protected review path and the secret exists only in the protected `release-publication` environment (reviewer-gated, `main` only). The pre-existing job-level secrets `RELEASE_PUBLICATION_ARMED` and `SECURITY_DISPOSITION_STATE_READ_TOKEN` keep their existing scope and are not changed here.
   - **Credential lifecycle (B-3), owner-operated; nothing is provisioned by this change and no read-only credential is claimed sufficient:**
     - **Type:** a fine-grained personal access token limited to this single repository, or a GitHub App installation token minted for this single repository, whichever the owner's capability probe shows can return complete ruleset bypass information. The type and permission set are decided after capability verification; classic tokens and organization-wide scope are not acceptable.
     - **Permissions:** the minimum that the probe shows is necessary for the five call classes above, starting from read-only *Metadata*, *Actions* and *Administration* and adding nothing else. A write-capable permission is not authorized by this document and would need a separate explicit owner risk decision.
     - **Expiry:** the shortest practical lifetime, for example days to weeks and never "no expiration", renewed deliberately before each planned release attempt.
     - **Ownership:** the repository owner (`ItsFoxxin`) creates, holds and is accountable for it; it is stored only as the environment secret `RELEASE_PROTECTION_CHECK_TOKEN` of `release-publication`, never at repository or organization scope, in a variable, an artifact, a command-line argument or a log.
     - **Rotation:** replace on expiry, after any suspected exposure, after a role or permission change, and after each release. Update the environment secret, then revoke the old token.
     - **Revocation:** revoke immediately on exposure or when no release attempt is planned. Any **temporary probe credential** is revoked as soon as its test is finished, and the probe records only response shape and status, never the token.
     - **Evidence:** record, privately, who created each credential, its scope and expiry, the probe outcome, and its revocation date.

### Workflow reruns

The R5 evidence artifact is named per attempt (`r5-validated-evidence-<run_attempt>`) in both jobs, and the publisher requires that the `preflight` job it binds the approval to ran successfully **in the same attempt**. "Re-run all jobs" produces a fresh preflight, artifact and intent; "Re-run failed jobs" cannot reuse the previous attempt's preflight or artifact and fails closed. Evidence is re-extracted and fully re-verified (signed R4 root, hashes) in the publish job regardless.

### Limitations

- Concurrency: the existing group `foxden-r5-publish-v1.0.0` (no cancellation) is preserved. Authorization is per run, so even without it only the approved run could write.
- The interval between the last re-observation and the write cannot be made atomic over REST; see the sequence above.
- A failed upload that leaves a partial asset is `CONFLICT` (never overwritten or deleted); remediation is a separately authorized manual action.
- API budget (R07): with the complete chain at every write, one write costs about 28 job-token REST calls (protections 5, F-04 gate about 4 plus the ledger tag objects once per attempt, live readiness 5, approval comments 2, three remote observations 12); delivery variables use the separate state-read token. The `GITHUB_TOKEN` primary limit is 1,000 requests per hour per repository (15,000 on GitHub Enterprise Cloud; plan UNVERIFIED). Before every write the publisher reads `/rate_limit` (not itself counted) and stops below a floor of 150, so one attempt completes roughly 28 writes (the three tag/draft writes, the publish flip, and about 24 asset uploads); a larger asset set, or other workflows spending the same hourly budget, stops the run cleanly and it resumes under a new attempt and a new approval. No check is ever skipped to save budget. Scoped optimization proposals (none implemented) are in the private report.
- R3 candidate approval hardening remains deferred until after 1.0.0 (D5). A compromised owner account remains out of scope.
