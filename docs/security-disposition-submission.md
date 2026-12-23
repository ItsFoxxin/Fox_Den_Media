# Security disposition submission transport (SEC-SUB, Issue #145)

**Status:** implemented in source; **not operational**. No reviewer, owner key, trust variable, environment or ledger record has been provisioned, and nothing here accepts a vulnerability. Synthetic tests and green CI are not security acceptance. FR-03 (release-lock schema v2) compatibility is **pending**: this workflow reads the release lock only through the unchanged verifier.

## Role in the chain

`.github/workflows/security-disposition-submission.yml` is the missing producer of artifact `security-disposition-submission-v1` that `security-disposition-review.yml` (stage B) downloads. It **transports** a submission that a human reviewer (and, for CRITICAL `NOT_AFFECTED`, the owner) prepared and signed **offline**. It never decides, never signs, never holds a human key and never writes a variable, tag or release. Stage B stays authoritative and re-verifies everything.

## Artifact contract (unchanged from stage B)

Artifact root: `dispositions.json` (attested subject), `signatures.json` (attested), `proofs/<slug>.json` (raw-hashed by the signed records, not attested individually, since a real review can exceed the 1,024-subject attestation limit) and `submission-receipt.json` (attested, non-secret: source, runs, producer, submitter, raw and canonical hashes, bundle hash). Original bytes are preserved exactly. Stage B checks the run (workflow path, `main`, `workflow_dispatch`, success, exact source SHA), the attestation (signer workflow, `refs/heads/main`, source digest) and that the submitter differs from the scan actor.

## What the workflow checks before attesting

1. Owner gates: `SECURITY_DISPOSITION_REVIEW_ENABLED`, `SECURITY_DISPOSITION_APPROVED_SOURCE_SHA`, `GITHUB_SHA` = input = live protected `main`; real `security-disposition-submission` environment (protected branches and required reviewers) and protected `main`.
2. R3 and scan runs are successful `workflow_dispatch` runs of the expected workflows on `main` at the exact SHA. The scan actor (stage A producer) must differ from the submitter. First attempt only; `actor == triggering_actor`.
3. Stage A `context.json` attestation (signer `trivy-digest-security.yml`).
4. Bundle bytes equal the dispatcher-supplied SHA-256, strict canonical base64, exact allowed paths, size caps, no duplicate keys or floats.
5. Layout and identity: document bound to the source, R3 run, scan run and producer; proof files exactly equal the signed records' references; the submitter is an owner-trusted reviewer who signed the document; the producer cannot approve its own findings.
6. A full dry run of the **unchanged** stage B verifier (`verify_security_dispositions.py verify`): every HIGH/CRITICAL occurrence, proofs, Ed25519 reviewer signatures, owner concurrence for CRITICAL `NOT_AFFECTED`, expiry, owner-bound trust, pinned key policy, complete ledger, revocation and supersession. The dry-run result is not published.
7. The F-04 final gate (source, key policy and ledger re-read) immediately before attestation.

## Owner-assisted procedure (nothing below has been performed)

Prerequisites (owner): the variables and environment above; `SECURITY_DISPOSITION_TRUST_B64`, lifecycle variables and a fresh lifecycle record (stage chain must fit the 24 h window); a reviewer GitHub account with a different identity from the stage A dispatcher and with workflow-dispatch rights; reviewer and owner Ed25519 keys held offline.

1. After stage A succeeds, the reviewer inspects the retained evidence and prepares `dispositions.json`, proofs and signatures offline (reviewer signs; owner co-signs the same document hash where required).
2. Build `bundle.json`: `{"schema_version":1,"files":{"dispositions.json":"<base64>","signatures.json":"<base64>","proofs/<slug>.json":"<base64>"}}`, base64 of the exact signed bytes.
3. Commit it as `security-submissions/<source_sha>/bundle.json` on any branch other than `main` (transport only; location is not trusted) and note the commit SHA and the file's SHA-256.
4. Reviewer dispatches the workflow on `main` with `source_sha`, `r3_run_id`, `scan_run_id`, `bundle_commit`, `bundle_sha256`; a required environment reviewer approves.
5. Use the successful run ID as `submission_run_id` for stage B within the lifecycle window.

## FR-03 release-lock v2 compatibility (verified on dev 0.14.0)

This transport makes no release-lock assumption of its own: the lock is read only by the shared verifier during the dry run. Since the consolidated consumer merge (#159), `validate_lock_coverage` accepts only lock `schema_version` 2 for 1.0.0 (v1, booleans and unknown versions are refused, and a lock without `rollback` fails closed). Synthetic regressions in this PR exercise the dry run against both typed rollback targets (`initial-operational-baseline`, `authenticated-release`) and the v1, malformed and wrong-lock negatives. The workflow itself needed no change. Two verifier details to keep in mind: the verifier checks the `rollback` key's presence, while the shape of each rollback target is validated by the release-contract validators (`scripts/release_contracts_v2.py`) in R4/R5, not here; and the submission dry run, stage B, stage C and R4 must stay on the same verifier revision so they cannot disagree.

## Owner provisioning checklist (nothing has been provisioned)

- [ ] Environment `security-disposition-submission`: required reviewers, deployment branches restricted to protected branches; `main` protected.
- [ ] Repository variables `SECURITY_DISPOSITION_REVIEW_ENABLED=true` and `SECURITY_DISPOSITION_APPROVED_SOURCE_SHA` = the frozen SHA (shared with stage B).
- [ ] Reviewer GitHub identity with workflow-dispatch rights, distinct from the stage A dispatcher and from the owner identity; reviewer Ed25519 key generated and held offline.
- [ ] Owner concurrence key (distinct from the lifecycle-signing key) for CRITICAL `NOT_AFFECTED`.
- [ ] Trust document naming the reviewer and owner keys; pinned lifecycle key in `security/disposition-owner-keys.json`; ledger tag ruleset; fresh lifecycle bound to that trust; the four `SECURITY_DISPOSITION_*` delivery variables.
- [ ] A non-`main` branch for committing `security-submissions/<source_sha>/bundle.json`.
- [ ] Stage A (`trivy-digest-security.yml collect`) completed by a different actor, then the whole A, submission, B, C chain inside one lifecycle window (24 h).
- [ ] Independent review of the first real submission before relying on it.

## Limits and remaining dependencies

- Replay: bound to source, R3/scan runs, producer, lock hash, expiry, lifecycle revocation and the one-attempt rule; a repeat submission of the same document is harmless but a new run ID is needed for B.
- Logs carry counts, hashes and static error reasons only; no evidence content is echoed.
- Not verifiable from source: repository rulesets, environment settings, plan limits, `contents` API behavior on large files (use bundles under 100 MB; caps here are 32 MiB), live attestation behavior.
- Pending: VERSION/CHANGELOG assignment by the Coordinator; provisioning and an independent review of the first real submission.
