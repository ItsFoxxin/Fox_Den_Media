# Owner lifecycle v2 — pinned keys and continuity ledger (F-04, Issue #99)

**Status:** implemented in source; **not operational**. Real owner key
provisioning, ledger tags, rulesets and variable updates are separate owner
actions that this change does not perform. F-04 stays open until the owner
completes that configuration and an independent review has finished. Synthetic
tests and green CI do not close it.

## What changed

The owner disposition lifecycle (the list of revoked and superseded security
disposition documents) used to be trusted when it was signed, unexpired, and
equal to the current repository variables. The key that verified it came from
those same variables. Lifecycle v2 separates three questions:

| Question | Anchor | Where |
|---|---|---|
| Who may sign a lifecycle? | Pinned Ed25519 lifecycle-signing keys | `security/disposition-owner-keys.json`, read from the authenticated source **commit object** (`git show <sha>:…`), never from the worktree |
| Which lifecycle is the latest? | Append-only annotated-tag ledger | `refs/tags/lifecycle/v2/<9-digit sequence>` |
| Which reviewer keys are trusted? | Digest of the trust document bound into the signed lifecycle | `trust_sha256` field |

The four `SECURITY_DISPOSITION_*` repository variables are now **delivery
copies**. They must equal the verified ledger head and the trust it binds.
They are no longer continuity anchors.

Enforced at every lifecycle acceptance point (all fail closed):

- **B:** `security-disposition-review.yml` (`verify`)
- **C:** `trivy-digest-security.yml` (`finalize`)
- **R4:** `ghcr-verify.yml` → `scripts.r4_release_ready`
- **R5:** `release_publication.py dispositions`, both preview and `--final`

No workflow permission, trigger or secret was added. Each stage reads the ledger
with its existing `contents: read` token.

## Lifecycle v2 record

Schema: [`lifecycle-v2.schema.json`](lifecycle-v2.schema.json).

| Field | Meaning |
|---|---|
| `schema_version` | `2`. Lifecycle v1 is rejected everywhere; there is no fallback. |
| `repository` | Repository identity. |
| `sequence` | Integer ≥ 1. Equals the ledger tag number. |
| `previous_lifecycle_sha256` | Canonical digest of record `sequence-1`. Genesis uses 64 zeros. |
| `issued_at`, `expires_at` | UTC seconds. The validity period must be greater than 0 and at most 24h. |
| `owner_key_id` | The pinned key that signed this record. |
| `key_policy_sha256` | Canonical digest of the key policy this record was issued under. |
| `trust_sha256` | Canonical digest of the reviewer trust document. |
| `revoked_document_sha256`, `superseded_document_sha256` | Sorted, unique and **cumulative**: each record must contain every entry of its predecessor. |

**Signature:** Ed25519 over `b"foxden.lifecycle.v2\n"` followed by the 32 raw
bytes of the canonical digest. Canonical encoding is sorted keys, no
whitespace, ASCII, and no floating-point numbers.

**Ledger tag message:** exactly three lines: `foxden-lifecycle-v2`, the
canonical JSON, then the base64 signature. Any other encoding is rejected,
including a non-canonical JSON line.

## Verification order

1. **Key policy.**
   - Validate the pinned key policy.
   - An empty key list is the unprovisioned state and **fails closed**. This is the state committed by this change.
   - Each key's fingerprint must match its public key.
2. **History, without freshness (C3).** Read the complete ledger snapshot and check every record:
   - contiguous sequence numbers from 1, with the tag name equal to the record's sequence;
   - an annotated tag carrying a canonical message;
   - signed by a pinned key that is valid **for that sequence** (`valid_from_sequence ≤ n < revoked_from_sequence`);
   - bound to its predecessor's digest;
   - `issued_at` not earlier than the predecessor's;
   - revocations and supersessions cumulative.

   Expired records stay valid **historical** links.
3. **Head freshness.** Only the newest record must satisfy `issued_at ≤ now < expires_at`.
4. **Current source policy (C2).** The head's `key_policy_sha256` must equal the policy at the authenticated source commit. A run on an older source commit, or a newer policy for which no lifecycle has been issued yet, is rejected.
5. **Trust binding.** The head's `trust_sha256` must equal the delivered trust document. Lifecycle-signing keys must differ from the trust document's owner-concurrence key and from every reviewer key.
6. **Delivery copy.** The delivered lifecycle must be byte-identical to the head:
   - an older record is rejected as **rolled back**;
   - the same sequence with different content is rejected as **conflicting**;
   - a newer record that is not in the ledger is rejected.

   The delivered signature must equal the head's.
7. **Disposition state.** The disposition document must not be in the head's revoked or superseded lists.

**Ledger completeness:** the reader lists `refs/tags/lifecycle/v2/` and fetches
every tag object. It then proves the next sequence number is absent. Any API
error, unexpected reference in the namespace, duplicate, mismatched tag object
or newer record fails closed.

## Key policy, rotation and revocation (C2)

`security/disposition-owner-keys.json` (purpose `foxden.lifecycle-signing.v1`)
lists each key as `key_id`, `ed25519`, `public_key_raw_hex`,
`fingerprint_sha256`, `valid_from_sequence` and `revoked_from_sequence`.

- **Separation:** lifecycle-signing keys are distinct from the owner
  disposition-concurrence key in the trust document, and from reviewer keys.
  The verifier enforces this.
- **Keys are never deleted.** Retired or compromised keys stay listed with
  `revoked_from_sequence`, so historical ledger links remain verifiable after
  rotation. Deleting a key makes the history unverifiable, which fails closed.
- **Rotation (both steps require separate owner authorization):**
  1. A reviewed PR to protected source adds key B with
     `valid_from_sequence = n+1`. It sets key A `revoked_from_sequence = n+1`
     (or leaves A open until later).
  2. After that source is promoted, the owner signs record `n+1` with key B,
     bound to the new policy digest.

  Between those two steps, runs on the new source fail closed by design.
- **Emergency revocation:** set `revoked_from_sequence` on the compromised key
  to the first untrusted sequence. Ledger records it signed from that point on
  stop verifying. If such records already exist in the ledger, the ledger is
  blocked until the owner-authorized maintenance in C1 below.

## Required ledger protection (C1) — owner configuration, UNVERIFIED

The verifier assumes these settings; it cannot check them. Until the owner
configures and confirms them, they remain an **UNVERIFIED operational
prerequisite**.

| Ruleset | Target | Rules | Bypass |
|---|---|---|---|
| Lifecycle ledger: creation | tags `lifecycle/v2/**` | Restrict creations | Owner only (Repository admin role). Never GitHub Actions, integrations or deploy keys |
| Lifecycle ledger: immutability | tags `lifecycle/v2/**` | Restrict updates, restrict deletions, block force pushes | **None** |

- **Why two rulesets:** a bypass actor bypasses every rule in a ruleset. The
  owner may create records but cannot rewrite or delete them without first
  changing a ruleset, which is a separate and audited act.
- **Platform limits (UNVERIFIED for this user-owned repository):**
  - Whether the Repository admin role can be a bypass actor for tag
    rulesets here has not been confirmed.
  - Repository admins can always edit or disable rulesets.
  - If restricted creation cannot be configured, any writer could create a
    higher-numbered record. It would fail signature verification, so this is
    denial of service only, never acceptance. Accepting that degraded mode is
    an explicit owner decision.
- **Invalid permanent records:** a malformed or wrongly signed record blocks
  every stage, because the ledger fails closed. The signing helper verifies its
  output before printing it to reduce this risk. Recovery is an owner-authorized
  maintenance action: temporarily lift the immutability ruleset, remove only
  the invalid newest record, restore the ruleset, and record the action
  privately. It must never be automated.
- **Release tags:** the `v*` tag ruleset and immutable releases are approved
  design requirements for F-03 (Issue #100). They are not configured here.

## Owner procedure (offline)

Run `python -m scripts.owner_lifecycle_sign` only on the owner's offline
signing workstation, with the dedicated lifecycle key. It never runs in CI,
reads no GitHub credentials, calls no network service and pushes nothing.

1. `policy-entry` prints the pinned-key entry for the public key, to go into a reviewed source PR.
2. `issue --genesis`, or `issue --previous-lifecycle …`, writes:
   - `lifecycle.json`
   - `lifecycle.sig`
   - `ledger-tag-message.txt`
   - `delivery-variables.json`

   It prints the ledger tag name.
3. Record the annotated ledger tag with that exact message **first**. Then update the four delivery variables.

Lifecycles expire after at most 24h, so the owner re-issues them while release
stages are active.

## Interface for F-03 (C4)

Verification produces the verified owner state: `lifecycle_sequence`,
`lifecycle_sha256`, `key_policy_sha256`, `trust_sha256`, `owner_key_id`,
the revocation lists and `expires_at`. It is available in three places:

- `verify_security_dispositions.verify_owner_state()`;
- the verifier CLI `--owner-state-output`;
- R5 `revalidate_current_dispositions()`, which returns
  `{lifecycle_sequence, lifecycle_sha256}` and logs them. In `--final` mode it
  re-reads the ledger and rejects any change during verification.

F-03 (Issue #100) will bind this pair into publication authorization. That
future design must keep three identities separate:

- the **stable release-content identity**: source, version, lock, R4 run and asset digests;
- the **run-specific authorization identity**: the R5 run and attempt that is allowed to write;
- the owner lifecycle state above.

None of these may stand in for another. This change implements no F-03
approval or recovery logic.

## Compatibility

- The signed R4 envelope `foxden.r4.release-ready.v1` and its file map are
  unchanged.
- The independent review result (`disposition-verification.json`) keeps its
  exact field set. Its `lifecycle_sha256` now refers to a v2 record.
- Lifecycle v1 variables stop verifying as soon as this source is used. The
  owner must provision the key policy, genesis record and ledger before any B,
  C, R4 or R5 dispatch. Until then, every lifecycle acceptance point fails
  closed.

## Residual limitations

- An administrator of the owner account can edit rulesets, variables and source
  policy. All GitHub-hosted anchors ultimately rest on that account.
- The ledger and policy only protect what the verifier is run against. They do
  not replace the protected environments, required reviewers or F-03
  authorization.
- Each run reads every ledger tag, so reads grow linearly with history. The
  verifier is capped at 5,000 records, after which it fails closed and a
  successor namespace is required.
