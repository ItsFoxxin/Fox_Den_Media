# First-release initialization: consumer behaviour (FR-03/05/06/07)

Contracts: `docs/release-rollback-contracts-v2.md`. This page records how R4, R5 and the security
disposition verifier consume them. Nothing here publishes, tags, deploys or touches the NAS.

## Order (each step binds the previous step's exact bytes)

1. Candidate lock (schema 2, `initial-operational-baseline`) is verified from its **raw bytes** by
   `release_contracts_v2.verify_lock_bytes`. `rollback_binding` is called only afterwards.
2. `release-acceptance.yml` produces the receipt (`rollback-report.json`, schema v2). R4 requires
   `authenticated_by.workflow`/`run_id` to match the accepted acceptance run, the receipt to bind the lock
   bytes and baseline digest, and `disposition == accepted`.
3. The owner posts one comment on the approval issue (marker `FOX_DEN_FIRST_RELEASE_INIT_V1`, two fenced JSON
   blocks: document, signature record). `scripts/init_authorization.py sign` produces it **on the owner's
   machine only** (never CI).
4. R4 verifies document (all bindings, receipt strictly older than authorization, window <= 24 h), the Ed25519
   signature against `security/disposition-owner-keys.json` (domain `foxden.first-release-initialization.v1`,
   key valid at the verified lifecycle sequence) and, read-only, that the nonce ref does not exist (R4 never writes; lookup failure fails closed). It stages both files and
   records `first_release_initialization` in `verification.json`.
5. R5 re-verifies at publication time (fresh `now`, key policy from the approved source commit, live lifecycle
   sequence), prechecks the nonce, requires an active tag ruleset covering `refs/tags/foxden-init-nonce/*` (update + deletion, no bypass, no `creation` rule) in the protection self-check, runs the existing F-03 run/attempt-bound approval (still mandatory and
   separate), and **consumes the nonce only after publication succeeded** by atomically creating
   `refs/tags/foxden-init-nonce/<nonce>`. This write is post-publication bookkeeping outside the owner-approved F-03 intent; it re-runs `verify_environment()` first, and any failure is reported as "published but nonce NOT consumed: do not re-run, reconcile manually".

## Decisions to confirm / residuals

- **Key role.** The signature reuses the lifecycle key policy file (empty today, so everything fails closed).
  A dedicated key role would need a policy-schema change; the domain prefix already prevents cross-use.
- **Nonce consumption timing.** After success, so a partially failed publication can be retried inside the
  24 h window. A crash between publication and consumption leaves a replayable window bounded by the
  immutable `v1.0.0` tag and the F-03 run binding.
- **Live behaviour UNVERIFIED:** git-ref creation under `refs/tags/foxden-init-nonce/` with the job token and
  whether the tag ruleset allows it. Needs the first operational run or an owner-authorized probe.
- **Producers.** `scripts/release_lock_producer.py` (Issue #143 follow-up) assembles the schema-2 candidate lock from the three
  R3 candidate evidence files plus owner-reviewed upstream pins and re-verifies the exact bytes with
  `verify_lock_bytes` before writing; see `docs/ghcr-release-lock.md`. The receipt producer is
  `scripts/release_acceptance.py` (schema v2). The workflows validate with `python -m scripts.release_contracts_v2 lock`
  (same arguments as the v1 verifier); v1 locks are refused for 1.0.0.
- `authenticated-release` targets are not accepted by R4/R5 yet (post-1.0 work).

## Owner prerequisites (not performed here; no ruleset or ref was created)

1. Pin an Ed25519 signing key in `security/disposition-owner-keys.json` (empty today: nothing can be authorized).
2. Create an active tag ruleset for `refs/tags/foxden-init-nonce/*` with update and deletion restrictions, no bypass
   actors and no creation restriction (the job token must be able to create the ref), or use `~ALL` with the same rules.
3. Run an owner-authorized live probe that the job token can create (and cannot delete) a ref in that namespace.
4. Eligibility (`no_authenticated_release_exists`, inventory commitment) is a signed claim, format-validated only;
   the immutable `v1.0.0` tag bounds the practical risk. Recomputing the inventory at R5 is a follow-up.
5. The signature reuses the lifecycle key policy: one pinned key is a single trust root for both purposes.
