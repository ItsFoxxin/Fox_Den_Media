# FR-03 consumer interfaces and dependency order for FR-04..FR-07

Issue #143 / PR #148. Interface mapping only. PR #148 modifies **no** consumer; the consolidated consumer PR does.
Current behaviour of each touch point is pinned by `tests/platform/test_fr01_consumer_interfaces.py`
(`*_today_*` tests) so the consumer PR must flip them deliberately.

## Shared interface (finalized in PR #148)

- `scripts.release_contracts_v2.verify_lock_bytes(raw, compose=, rendered=, expected_source=)`: strict dispatch; schema 1 rejected for 1.0.0.
- `rollback_binding(lock)`: the only accessor consumers may use for the rollback target; returns `("initial-operational-baseline", baseline_sha)` or `("authenticated-release", version, lock_sha)`.
- CLI: `python -m scripts.release_contracts_v2 {lock|baseline|receipt|init}`. `lock` takes the same arguments as `scripts/release_lock.py` (`--compose --rendered --source-sha`) and the same exit codes (0 valid, 1 rejected); failures print a stable `FR01_*` code only.

## Touch-point map (current assertions and required v2 change)

| Consumer | Today | Consumer-PR change |
| --- | --- | --- |
| `scripts/r4_release_ready.py` `validate_lock` call (about L450) | v1 verifier only | call `verify_lock_bytes` on the exact lock bytes (the file it already hashes) |
| `validate_rollback` (about L109-126) and owner token `FOX_DEN_ROLLBACK_VERIFIED <src> <prev-lock-sha> <report-sha>` | reads `lock["rollback"]["version"/"lock_sha256"]`; report schema 1 | dispatch on `rollback_binding`; for the initial target the receipt (schema `foxden.rollback-receipt.v2`) replaces the report and the token's second field is the baseline digest |
| `rollback_verified: True` in R4 `verification.json` (about L553) | boolean | unchanged meaning; set only after receipt `accepted` plus signed initialization authorization (first release) |
| `scripts/release_publication.py` (about L423-426, L470-478) | `set(rollback) == {version, lock_sha256}`, `lock["schema_version"] == 1`, `set(lock)` key check | accept schema 2 for 1.0.0 via the shared validator; remove the inline shape assertion in favour of `rollback_binding` |
| `scripts/verify_security_dispositions.py` `validate_lock_coverage` (about L576-584) | `is_schema_version(lock["schema_version"], 1)` and `version == "1.0.0"` | accept schema 2 (and refuse schema 1 for 1.0.0); the rest of the function only uses fields identical in v1 and v2 (tested). SEC-SUB #147 compatibility is this one change |
| `scripts/release_lock.py` CLI calls in `trivy-digest-security.yml` (L116, L348), `release-publish.yml` (L100, L220), `ghcr-verify.yml` (L333) | v1 CLI | switch to `python -m scripts.release_contracts_v2 lock ...` |
| `ghcr_digest_security.py`, `no_rebuild_integration.py` | hash exact lock bytes | no change |

Exact-byte rule for all consumers: hash and attest the lock file bytes as stored; never re-serialize.

## Initialization authorization (signed document retained)

Consumer FR-06 must: verify the document with `validate_initialization` using **all** inputs (clock supplied by the caller,
never read from a document); consume the `single_use_nonce` in an append-only store (does not exist today; this is the
largest new component and FR-06's); keep F-03 publication approval separate. Replay protection therefore has two layers:
document-level bindings (tested here) and nonce consumption (FR-06, **not implemented**).

## Dependency order

1. **PR #148** (this): contracts, validators, CLI, fixtures. Independent review of the corrected delta, then owner-controlled merge.
2. **Consolidated consumer PR** (FR-03, FR-05, FR-06, FR-07 plus SEC-SUB lock-v2 compatibility): needs 1 merged (or the branch as base). Includes the nonce store design and the first-release R4 bundle tests.
3. **#144 acceptance producer** (FR-04): last; must emit exactly what the consumer reads. Can be drafted in parallel against the `baseline` and `receipt` CLI contracts, but must not be finalized before 2 is reviewed. It does not exist yet (`release-acceptance.yml` is referenced by consumers).
4. SEC-SUB #147 stage-B dry run against a v2 synthetic lock: after 2.
5. Owner-controlled acceptance, signed R4 evidence, separate F-03 approval: not part of source work.

## Work that can proceed now without an unaccepted interface

Everything in this PR; drafting the #144 workflow skeleton against the CLI contract; the nonce-store design note for FR-06. Not yet: any consumer code, since the interface is not accepted until the corrected delta is reviewed.
