# Release rollback contracts v2 (FR-01)

**Non-release preparatory work (Issue #143).** This document and its schemas define
interfaces only. They do not authorize or prove a release, publication, deployment or
NAS change. FR-02..FR-07 consume them; no verifier workflow changes here.

Contracts: [release-lock-v2](release-lock-v2.schema.json),
[operational-baseline-v1](operational-baseline-v1.schema.json),
[rollback-receipt-v2](rollback-receipt-v2.schema.json),
[first-release-initialization-v1](first-release-initialization-v1.schema.json).
Authorization equivalence, FR-02 reconciliation and the consolidated plan: [release-rollback-v2-consumer-plan.md](release-rollback-v2-consumer-plan.md).
Reference validators: `scripts/release_contracts_v2.py`; tests:
`tests/platform/test_release_contracts_v2.py`; synthetic fixtures: `tests/fixtures/fr01/`.

## Three distinct identities

1. **Operational recovery baseline**: the independently verified existing deployment (baseline manifest).
2. **Authenticated release lock**: the immutable published release identity (exact lock bytes).
3. **Production recovery checkpoint**: the live state being changed. Out of scope here; never substituted for 1 or 2.

## Release lock v2

`schema_version` is the integer `2`. Root identity, service, profile, platform, image and
publisher rules are the v1 rules, reused by the validator rather than re-implemented
(the schema reuses v1 property definitions verbatim). Only `rollback` changes, to exactly
one typed target (extra, missing or mixed fields rejected):

| `target_type` | Allowed for | Fields |
| --- | --- | --- |
| `initial-operational-baseline` | version `1.0.0` only | `baseline_manifest_sha256` |
| `authenticated-release` | every version except `1.0.0` | `version` (strictly lower), `lock_sha256` |

Digests are 64-character lowercase hexadecimal SHA-256. `1.0.0` has no authenticated
predecessor (no release or tag exists), so an `authenticated-release` target for it is rejected, and the dispatcher
also rejects a schema-1 lock for `1.0.0` (v1 requires a predecessor) so the typed target cannot be bypassed.
A lock is always hashed over its **exact original bytes**, never a re-serialization.

## Historical compatibility

`verify_lock_bytes` dispatches strictly on integer `schema_version`: `1` goes to the
unchanged `scripts/release_lock.py` verifier; `2` goes to the v2 validator; anything else is
`FR01_SCHEMA_UNKNOWN`. A v2 document that fails validation is rejected and **never**
re-tried as v1 (and a v1 view of a v2 lock is rejected by the v1 verifier).
`release_lock.py` and the v1 schema are untouched.

## Operational baseline v1

Public-safe commitments only. Private operational evidence (paths, hostnames, logs, secrets)
is never embedded; every field is an enumerated token or digest, so free text cannot carry it.
A digest alone does not prove acceptance: it only commits to private evidence that R4/R5
reviewers must separately hold. Contents:

- deployment identity commitment, active profiles, platform;
- operational source provenance, `known` (SHA plus provenance commitment) or `unknown`;
- per image: Docker **configuration ID** (`sha256:` image ID) plus a recovery method, either a registry
  **OCI manifest** reference (`name@sha256:...`) or a verified local archive digest. The two identities are
  different fields and reuse of one as the other is `FR01_DIGEST_CONFUSION`;
- effective configuration commitments, required datasets (sorted, each `in-backup` or
  `independent-reference` for large data), four verified evidence layers (B-04 metadata,
  B-05 isolation, effective access, isolated restore/runtime), independent review, owner acceptance
  (reviewer differs from owner and precedes acceptance). All commitments must be distinct.

**Canonical serialization** (`foxden-canonical-json-v1`, baselines only): sorted keys, no
whitespace, UTF-8 without ASCII escaping, integers only. Baseline digest = SHA-256 of those bytes.

## Evidence dependency order (no circular commitments)

1. Finalize baseline. 2. Commit its digest. 3. Construct candidate lock (binds the digest).
4. Hash the exact lock bytes. 5. Authenticate the acceptance receipt binding baseline and lock.
6. Hash the exact receipt bytes; the owner issues the purpose-bound initialization authorization binding
baseline, lock and receipt digests. 7. Produce signed R4 evidence. 8. Obtain the separate fresh F-03/R5 authorization.
Each object commits only to earlier ones; nothing is circular.

## Rollback acceptance receipt v2

Binds repository, version, source SHA, exact lock-bytes digest, the lock's rollback target
(must equal it), the baseline digest (first release; `null` for an authenticated predecessor),
disposition, and the authenticating workflow/run/attempt.
The attestation subject is the digest of the receipt's exact bytes and is verified externally; it is never a field
inside the receipt (that would be self-referential). The same holds for every document: no document embeds its own
exact-byte digest, and the owner field carries an identity commitment, not a digest of the authorization itself.
Attestation verification is a later work package.

## First-release initialization authorization v1

The **final, purpose-bound owner GO** that `1.0.0` may initialize without an authenticated predecessor.
It is issued **after** the accepted receipt and binds: repository, version `1.0.0`, `purpose`
(`first-release-initialization`), approved source SHA, finalized baseline digest, exact candidate-lock bytes
digest, exact receipt bytes digest, eligibility (`no_authenticated_release_exists` plus a release-inventory
commitment), authenticated owner (login plus an owner-identity commitment, not a digest of this document), approval identity, `issued_at`,
`expires_at` (positive window, at most 24 hours; the owner approved 24h as the maximum on 2026-12-17, matching the F-03 `MAX_APPROVAL_LIFETIME`) and a single-use nonce. Baseline, lock and
receipt digests must be distinct. The validator has **no optional binding inputs** (fail closed): it requires `now`, baseline digest,
source SHA, the exact lock bytes and the exact receipt bytes, and verifies the whole chain: the lock is schema v2 with an
`initial-operational-baseline` target equal to the authorization's baseline, same version and source; the receipt binds that
same lock bytes and baseline, its rollback target equals the lock's, and its disposition is `accepted`. The authorization's `issued_at` must be strictly later than the receipt's `issued_at` (acceptance ordering). The owner login is pinned
(case-insensitively) to the repository owner, here and in the baseline's owner acceptance. Verification of the owner authentication itself and nonce
consumption belong to FR-06. An FR-06 consumer may realize the authorization through the existing `owner_decision` token mechanism instead
of a signed document with a consumed nonce only if it demonstrates equivalence (owner identity, purpose, exact
repo/version/source/baseline/lock/accepted-receipt binding, freshness, replay protection); otherwise this stronger contract stands.
The equivalence demonstration belongs to that consumer PR, not to FR-01. It is not a release, publication or deployment authorization: a separate fresh
F-03 run/attempt approval still follows.

An earlier eligibility/preflight authorization, if ever useful, would be a different object and never this GO.

## Discriminators

`rollback.target_type` is the single discriminator for rollback targets in every FR-02..FR-07 consumer
(the Architect's illustrative `kind` is not used). The image `recovery.method` field is a separate discriminator
for baseline image recovery only.

## Vocabulary

Dispositions: `accepted` (only value R4 evidence may consume), `rejected`, `suspended` (both stop the pipeline).

| Code | Meaning |
| --- | --- |
| `FR01_INPUT_TOO_LARGE` | Over the per-document byte cap |
| `FR01_INPUT_ENCODING` | Not strict UTF-8, or has a BOM |
| `FR01_INPUT_SYNTAX` | Not valid JSON |
| `FR01_DUPLICATE_KEY` | Duplicate object key at any depth |
| `FR01_NON_FINITE_NUMBER` | NaN or Infinity |
| `FR01_FLOAT_NOT_ALLOWED` | Any non-integer number |
| `FR01_LIMIT_EXCEEDED` | Depth, item, string or integer bound |
| `FR01_SCHEMA_UNKNOWN` | Unknown schema or version identifier |
| `FR01_SCHEMA_SHAPE` | Missing/unexpected fields or wrong root type |
| `FR01_FIELD_INVALID` | Field fails its pattern or rule |
| `FR01_ROLLBACK_TARGET` | Wrong or disallowed rollback target type |
| `FR01_ROLLBACK_ORDER` | Predecessor is not strictly earlier |
| `FR01_V1_COMPAT` | Historical v1 verification failed |
| `FR01_BINDING_MISMATCH` | Documents bind different repo/source/lock/baseline |
| `FR01_DIGEST_CONFUSION` | Configuration ID reused as a manifest/archive digest |
| `FR01_EVIDENCE_INCOMPLETE` | Unverified, missing, duplicated or non-independent evidence |
| `FR01_APPROVAL_INVALID` | Initialization authorization ineligible, wrong purpose/version, stale or outside the freshness bound |
| `FR01_DISPOSITION_INVALID` | Unknown disposition |

## Bounded parsing

Untrusted documents go through `parse_document`: byte caps (lock 64 KiB, baseline 256 KiB,
receipt 32 KiB, approval 16 KiB), strict UTF-8, no BOM, duplicate keys rejected at every depth,
no NaN/Infinity/floats, depth <= 8, <= 512 items per array/object, strings <= 1024, integers < 2^53,
object root; timestamps are calendar-valid with seconds 00-59 (no leap seconds, so lexical comparison equals time order). The CLI parses the rendered Compose JSON with `parse_rendered` (size cap, duplicate keys, NaN, depth <= 32, deep nesting reported as `FR01_INPUT_SYNTAX`). Errors are sanitized and never echo document content; malformed values (wrong types, impossible calendar dates) surface as
`ContractError`, never as bare `TypeError`/`ValueError`.

## Authenticated predecessor requirements (subsequent releases)

The predecessor `lock_sha256` must be the digest of that release's exact, previously authenticated lock bytes.
Confirming that the predecessor exists, is authenticated and is the live lifecycle head is FR-02/FR-03 work.
