# Release rollback contracts v2 (FR-01)

**Non-release preparatory work (Issue #143).** This document and its schemas define
interfaces only. They do not authorize or prove a release, publication, deployment or
NAS change. FR-02..FR-07 consume them; no verifier workflow changes here.

Contracts: [release-lock-v2](release-lock-v2.schema.json),
[operational-baseline-v1](operational-baseline-v1.schema.json),
[rollback-receipt-v2](rollback-receipt-v2.schema.json),
[first-release-initialization-v1](first-release-initialization-v1.schema.json).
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
predecessor (no release or tag exists), so an `authenticated-release` target for it is rejected.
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
4. Hash the exact lock bytes. 5. Authenticate the receipt binding baseline and lock.
6. Produce signed R4 evidence. 7. Obtain separate R5 authorization.
The initialization approval (below) precedes step 3 and therefore never binds the lock.

## Rollback acceptance receipt v2

Binds repository, version, source SHA, exact lock-bytes digest, the lock's rollback target
(must equal it), the baseline digest (first release; `null` for an authenticated predecessor),
disposition, and the authenticating workflow/run/attempt plus attestation subject digest.
Authentication itself (attestation verification) is a later work package.

## First-release initialization approval v1

Owner approval that `1.0.0` may initialize without an authenticated predecessor. Binds repository,
version `1.0.0`, approved source SHA and baseline digest; carries eligibility
(`no_authenticated_release_exists` plus a release-inventory commitment), approver, validity window
(`approved_at` < `expires_at`) and a single-use nonce. It is not a release, publication or deployment authorization.
*Reading note:* the FR-01 brief was truncated after "binding repository, version, approved source, baseline"; the
eligibility, window and nonce fields are this implementation's reading and are for the Coordinator to confirm.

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
| `FR01_APPROVAL_INVALID` | Initialization approval ineligible, expired or wrong version |
| `FR01_DISPOSITION_INVALID` | Unknown disposition |

## Bounded parsing

Untrusted documents go through `parse_document`: byte caps (lock 64 KiB, baseline 256 KiB,
receipt 32 KiB, approval 16 KiB), strict UTF-8, no BOM, duplicate keys rejected at every depth,
no NaN/Infinity/floats, depth <= 8, <= 512 items per array/object, strings <= 1024, integers < 2^53,
object root. Errors are sanitized and never echo document content.

## Authenticated predecessor requirements (subsequent releases)

The predecessor `lock_sha256` must be the digest of that release's exact, previously authenticated lock bytes.
Confirming that the predecessor exists, is authenticated and is the live lifecycle head is FR-02/FR-03 work.
