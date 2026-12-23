# Independent acceptance producer (FR-04, Issue #144)

`.github/workflows/release-acceptance.yml` + `scripts/release_acceptance.py`. This is the workflow that
`ghcr-verify.yml` (R4) and `scripts/r4_release_ready.py` already reference. It **collects no evidence, holds no key and
writes nothing outside its artifact**. Nothing here is operational acceptance; it only turns owner-reviewed inputs into two
attested files. Synthetic tests prove behaviour, not a real acceptance.

## What it produces (exactly what R4 consumes)

Artifact `foxden-release-acceptance-v1.0.0` with two files, each OIDC-attested by this workflow
(`gh attestation verify --signer-workflow .../release-acceptance.yml`):

- `release-notes.md`: the reviewed notes, byte-for-byte (checked with R4's own `validate_notes`).
- `rollback-report.json`: the `foxden.rollback-receipt.v2` receipt (`authenticated_by.workflow/run_id/run_attempt` of
  this run, `disposition: accepted`, bound to the exact lock bytes and baseline digest). Deterministic serialization;
  the attested bytes are never re-serialized.

## Inputs and checks (all fail closed, stable `ACC_*` codes, no input echoed)

Inputs are owner-provided environment variables of the `release-acceptance` environment, each paired with a SHA-256
the workflow re-checks: the R2 lock (`GHCR_SECURITY_LOCK_B64`/`_SHA256`, same variables as the security producer),
the finalized baseline (`RELEASE_ACCEPTANCE_BASELINE_B64`/`_SHA256`) and the notes (`RELEASE_ACCEPTANCE_NOTES_B64`/`_SHA256`).
The notes contain the source SHA and lock hash, so they cannot be committed in the commit they name.

| Check | Failure code |
| --- | --- |
| dispatched commit is `main` HEAD of the input `source_sha`; disposition is `accepted` | workflow step / `ACC_NOT_ACCEPTED` |
| dispatching actor is the pinned owner | `ACC_ACTOR` |
| lock is a valid schema-2 lock for 1.0.0 and this source (v1 refused) | `ACC_FR01_*` / `ACC_LOCK_BINDING` |
| baseline passes `validate_baseline` (independent review before owner acceptance, all evidence layers, datasets) | `ACC_FR01_*` |
| lock's rollback target is `initial-operational-baseline` and equals the baseline digest | `ACC_BASELINE_BINDING` / `ACC_TARGET_UNSUPPORTED` |
| runner clock is a valid timestamp and later than the owner acceptance | `ACC_CLOCK` / `ACC_ORDER` |
| notes are valid (headings, source, lock hash, digests, no placeholders, secrets or private addresses) | `ACC_NOTES` |
| the finished receipt passes `validate_receipt` on its exact bytes | `ACC_FR01_*` |

A rejected, suspended or otherwise non-accepted disposition never produces files; the run fails.

## Owner prerequisites (not performed; nothing was created or changed)

1. Create the `release-acceptance` environment (required reviewer, `main` only) and set the baseline and notes variables.
2. Ensure `release-acceptance.yml` is on `main` at the frozen source SHA (R4 requires it).
3. Perform the real independent review and owner acceptance recorded in the baseline. The producer cannot create them.
4. No receipt freshness limit exists beyond ordering; the first-release initialization document (24 h, nonce) bounds replay
   downstream. Add a receipt age limit only if the owner wants one.
5. Live behaviour (attestation by this workflow, run identity round trip with R4) is UNVERIFIED until an owner-authorized dispatch.
