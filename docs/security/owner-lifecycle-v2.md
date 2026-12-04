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

B, C and R4 verify twice: once when they produce their result, and again in a
final gate that runs as the last step before they attest it (see
[Final pre-attestation gate](#final-pre-attestation-gate-f04-01-f04-02)). R5
keeps its own final live-source checks and second ledger read.

No workflow permission, trigger or secret was added. Each stage reads the ledger
with its existing `contents: read` token. R4's final gate reuses the read-only
variables credential that R4 already held.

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
6. **Delivery copy.** The delivered lifecycle must have the same content as
   the head. This is not a byte comparison. The verifier parses the delivered
   copy as strict JSON and compares its canonical digest with the head's
   canonical digest. A delivered copy that differs only in whitespace or key
   order is therefore accepted as the same record. Separately, each workflow
   checks the raw delivered bytes against `SECURITY_DISPOSITION_LIFECYCLE_SHA256`.
   - an older record is rejected as **rolled back**;
   - the same sequence with different content is rejected as **conflicting**;
   - a newer record that is not in the ledger is rejected.

   The delivered signature must equal the head's signature after surrounding
   whitespace is stripped from the delivered copy. The ledger copy has none,
   because its message format is exact.
7. **Disposition state.** The disposition document must not be in the head's revoked or superseded lists.

**Ledger completeness:** the reader lists `refs/tags/lifecycle/v2/` and fetches
every tag object. It then proves the next sequence number is absent. Any API
error, unexpected reference in the namespace, duplicate, mismatched tag object
or newer record fails closed. These are separate requests, not an atomic
snapshot. A listing truncated for any reason, including undocumented
pagination of the matching-refs endpoint, fails closed, because the record
after the last listed one is found by the absence probe.

**Tag target contract:** every ledger reference must point to an annotated tag
object, whose name matches the reference. The tag's own target (`object.type`,
`object.sha`) must be a `commit` with a 40-character lowercase hexadecimal SHA.
No particular commit is required. The record is the tag message, and a
historical record must stay valid after `main` advances. Trees, blobs, nested
tags, missing targets and malformed SHAs are rejected.

## Final pre-attestation gate (F04-01, F04-02)

A long-running B, C or R4 job authenticates its source, key policy and ledger
near the start, then works for many minutes. During that time, `main` can
advance, the owner can issue a new lifecycle, or the head can expire. So each
of these jobs runs `python -m scripts.lifecycle_final_gate` as the step
directly before `actions/attest`. If the gate fails, the job fails and nothing
is attested.

The gate:

1. Checks that the workflow commit (`GITHUB_SHA`) is the authenticated source
   SHA, and that no file under `scripts/` differs from that commit. The gate's
   own code therefore comes from protected source, never from downloaded
   evidence.
2. Reads live `refs/heads/main`. It must still equal the source SHA. It
   rejects an advance even when the key policy is unchanged.
3. Reads the key policy from the source commit object. It must be
   byte-identical to the policy the job verified with. Its canonical digest
   must equal the recorded `key_policy_sha256`.
4. **R4 only:** reads the four delivery variables with R4's existing read-only
   credential. They must still equal the delivered copies.
5. Fetches a fresh, complete ledger and runs the full verification again:
   - history, signatures and continuity;
   - head freshness at the current time;
   - policy and trust binding;
   - delivery-copy equality.
6. Requires the result to be exactly the owner state the job recorded when it
   produced its result (`--owner-state-output`), and requires each bound
   result to carry that recorded `lifecycle_sha256`:
   - **B** binds `disposition-verification.json`.
   - **C** binds both the B result it attests and its own revalidation.
   - **R4** compares the state it used itself. That state is written outside
     the signed bundle, so the R4 envelope and file map are unchanged.
7. Reads live `main` once more.

The gate never replaces the recorded identity with a newer one. A genuine new
head, or a new delivery copy, still blocks. The stage must then be re-run, so
its result is produced against the new state.

**Remaining interval (not eliminated):** the gate narrows the race but cannot
close it. GitHub has no atomic read across refs, tag objects and variables, and
`actions/attest` runs a few seconds after the gate's last read. A ledger record
created, or a `main` push, inside that interval is not seen by this stage.
Every later stage (C, R4, R5 preview and R5 final) repeats the checks, and R5
`--final` re-reads the ledger and owner state after verification. A change
inside the interval is therefore caught at the next boundary, not at this one.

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
  blocked until the recovery procedure below is complete.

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
  output before printing it to reduce this risk. Recovery follows
  [Compromised-key and invalid-suffix recovery](#compromised-key-and-invalid-suffix-recovery).
  It must never be automated.
- **Release tags:** the `v*` tag ruleset and immutable releases are approved
  design requirements for F-03 (Issue #100). They are not configured here.

## Owner procedure (offline)

Run `python -m scripts.owner_lifecycle_sign` only on the owner's offline
signing workstation, with the dedicated lifecycle key. It never runs in CI,
reads no GitHub credentials, calls no network service and pushes nothing.

1. `policy-entry` prints the pinned-key entry for the public key, to go into a reviewed source PR.
2. `issue --genesis` writes the first record. It accepts no predecessor evidence.
3. `issue --previous-lifecycle … --previous-signature … --checkpoint …
   [--ledger-snapshot …]` writes a successor. Either form writes:
   - `lifecycle.json`
   - `lifecycle.sig`
   - `ledger-tag-message.txt`
   - `delivery-variables.json`
   - `checkpoint.json`

   It prints the ledger tag name, and refuses an existing output directory.
4. Record the annotated ledger tag with that exact message **first**. Confirm the
   tag is in the ledger. Then update the four delivery variables, and keep
   `checkpoint.json` in offline custody as the trusted checkpoint for the next
   issuance.

Lifecycles expire after at most 24h, so the owner re-issues them while release
stages are active.

### Authenticated predecessor (F04-03)

A successor is built only from predecessor evidence that the helper can
authenticate offline:

- The predecessor must be a valid v2 record.
- Its signature must verify under the key that the supplied key policy pins
  **for its sequence**. A predecessor signed by a key that is now retired
  still verifies, so rotation works. An expired predecessor is accepted,
  because expiry is a freshness rule for the head, not for history.
- It must agree with the owner's **trusted checkpoint**, a `checkpoint.json`
  holding the sequence and canonical digest of a record the owner issued and
  confirmed:
  - **Without `--ledger-snapshot`**, the predecessor must be exactly the
    checkpoint record. An older, validly signed predecessor is rejected as
    **stale**. A different record at the same sequence is rejected as
    **conflicting**. A newer one is rejected until a snapshot is supplied.
  - **With `--ledger-snapshot`** (the output of `scripts.lifecycle_ledger
    fetch`), the snapshot's whole history must verify under the pinned
    policy. It must contain the checkpoint at its sequence. The predecessor
    must be its head, including its signature.
- The successor's `issued_at` may not be earlier than the predecessor's. Its
  revocation and supersession lists include every entry of the predecessor's.

**Obtaining the checkpoint:** use the `checkpoint.json` that the helper wrote
when the predecessor was issued. Keep it only after the ledger tag was
confirmed. Before signing, cross-check it against the live ledger. Fetch a
snapshot on an online machine, carry it to the signing workstation, and pass
it with `--ledger-snapshot`. Do this even when the predecessor equals the
checkpoint. If the snapshot head is newer than the checkpoint, stop and find
out why before issuing anything. An unexplained record means the ledger or a
signing key may be compromised.

### Checkpoint backups (D7)

The checkpoint is the owner's independent anchor for recovery, so it must
survive the loss of the signing workstation.

- **Independent storage.** After each confirmed issuance, store copies of
  `checkpoint.json` in at least two locations. Both must be independent of
  the signing workstation and of each other, for example two separate
  offline media kept in different places. Never store it in this repository
  or in GitHub variables.
- **Integrity.** Record the SHA-256 of each `checkpoint.json` in a backup log
  kept separately from the copies. A copy is usable only if it matches its
  logged digest and agrees with the other copy.
- **Periodic verification.** At every issuance, and at least monthly while
  release work is active:
  - check that each backup copy still matches its logged digest;
  - check that the newest checkpoint appears in a freshly verified ledger
    snapshot.

  Record the result privately.
- **Recovery testing.** At least once per quarter, rehearse scenario 2
  offline: restore a checkpoint from backup, verify it, and run the helper
  against it, using a synthetic or offline snapshot. Never touch the live
  ledger in a rehearsal. Record the outcome privately.

**Offline authentication is not proof of live state.** These checks prove the
predecessor is a genuine owner record that agrees with the owner's own
custody, and with the snapshot that was supplied. They cannot prove that no
newer record was created after the snapshot was taken. Online, that guarantee
comes from two places:

- **Creating the ledger tag.** A tag for a sequence that already exists
  cannot be created again, and the immutability ruleset stops it from being
  moved.
- **Every verifier.** It rejects a delivered copy that is not the live head.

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

## Ledger capacity and API budget (F04-04)

**Request cost.** One complete ledger read for N records costs N + 2 REST
requests:

- one matching-refs listing;
- one tag-object request per record;
- one successor probe.

The independent probe measured 1,003 requests for 1,001 records. The final
gate adds two `main` reads. In R4 it also adds four variable reads, which use
the separate read-only credential.

**Per-stage use.** One run of one stage:

| Stage | Full ledger reads per run | Approximate requests (GITHUB_TOKEN) |
|---|---|---|
| B `verify` | 2 (initial, final gate) | 2N + 6 + B's other API calls |
| C `finalize` | 2 | 2N + 6 + C's other calls |
| R4 `verify` | 2 | 2N + 6 + R4's other calls |
| R5 preview `dispositions` | 1 | N + 2 |
| R5 `--final` | 2 | 2N + 4 |

**Aggregate use for the whole release chain.** B, C, R4, R5 preview and R5
final together make about 9 full reads. That is about 9N ledger requests, plus
every stage's other API calls and any stage that has to be re-run.

| Records (N) | One B, C or R4 run (ledger only) | Whole chain (ledger only) |
|---|---|---|
| 100 | about 210 | about 920 |
| 200 (warning) | about 410 | about 1,820 |
| 300 (scaling plan required) | about 610 | about 2,720 |
| 400 (hard cap) | about 810 | about 3,620 |

A single stage fits inside one hour's budget up to the cap. From about 100
records upwards, the whole chain does not, so its stages land in different hourly
windows.

**Budgets (GitHub documentation; check again before relying on them):**

- `GITHUB_TOKEN`: 1,000 requests per hour **per repository**. Every workflow
  that runs in the repository at the same time shares this budget, including
  CI, CodeQL and Dependabot runs. GitHub Enterprise Cloud resources get 15,000.
- Personal or fine-grained tokens and GitHub App user tokens: 5,000 per hour
  per user.
- GitHub App installation tokens: 5,000 to 12,500 per hour.
- Secondary limits: at most 100 concurrent requests, and 900 points per
  minute for REST. Most GETs cost 1 point.

**Sequential execution is not enough.** Running stages one at a time does not
by itself keep them within the shared hourly budget:

- **Shared budget.** Every concurrent workflow in the repository draws on the
  same `GITHUB_TOKEN` budget, so CI on other PRs, CodeQL, Dependabot and
  scheduled jobs all count. Work that is not part of the release can use
  most of an hour's budget before a release stage starts.
- **Reset window.** A stage that starts late in a window can run out partway
  through the stage, even when the stage alone would fit.
- **Visibility.** The remaining `GITHUB_TOKEN` capacity can be seen only from
  inside a workflow run, through the `x-ratelimit-remaining` and
  `x-ratelimit-reset` response headers. The owner's own token reports a
  different budget.

Before dispatching a stage, account for:

- the remaining request capacity in the current window;
- the workflows running or recently run in the repository;
- when the window resets.

If headroom is unclear, wait for a reset rather than dispatch into it. A stage
that runs out of budget fails closed. Re-running it costs its full budget
again.

**Practical limits enforced in code (owner decision D6, approved
2026-12-04):**

- **Hard cap: 400 records.** It was 5,000, which could never be read within a
  1,000 per hour budget. Above 400 the reader and verifier fail closed. Two
  reads at 400 records are about 804 requests, which leaves little headroom.
- **Maintenance threshold: 200 records.** At this size the reader emits a
  workflow warning on every read. At 200 records, one B, C or R4 run uses
  about 410 requests for the ledger alone.

At one lifecycle per day of active release work, 200 records is several months
of activity.

**Escalation procedure:**

1. When the warning first appears, the Coordinator opens a tracking issue for
   the owner. Release work may continue.
2. Before the ledger reaches 300 records, the owner must have a reviewed and
   approved scaling plan. Until then, run release stages one at a time, and
   time each one against the shared budget as described above.
3. A rate-limit error (HTTP 403 or 429) or the 400-record cap fails closed,
   like any other unavailable read. Retrying after the reset window is safe.
   Never retry by skipping the final gate, and never raise the cap without
   the approved scaling plan.

**Scaling options for owner review (not implemented or authorized here):**

- A reviewed successor namespace, such as `lifecycle/v3/`, whose genesis
  record binds the final verified digest of the v2 chain. This is a
  continuity checkpoint carried in signed content, so the v2 history does
  not need to be read again.
- A dedicated read-only credential with a larger budget for ledger reads,
  such as a GitHub App installation token.

Either option needs its own design review. This change implements neither,
and adds no ledger compaction. An unauthenticated cache, skipping historical
verification, or weakening the completeness probe is not acceptable.

## Compromised-key and invalid-suffix recovery

This section covers the case where one or more ledger records, at the end of
the ledger or **anywhere after a valid prefix**, are invalid. A record is
invalid if it is malformed, wrongly signed, or signed with a key that is or
must now be revoked. The ledger fails closed throughout (owner decision D7,
approved 2026-12-04).

Every step that deletes, rewrites or changes protection needs **its own
explicit owner approval** and a private audit record. Nothing here is
automated: no automatic genesis replacement, no automatic ledger reset, and
no checkpoint reconstruction from untrusted state.

Which scenario applies depends on what trusted checkpoint the owner still
holds.

### Scenario 1: a trusted checkpoint is available

1. **Suspend.** The ledger already fails closed, and every B, C, R4 and R5
   stage blocks. Also stop all release dispatches and issuance until recovery
   ends. The owner records the suspension privately.
2. **Last valid checkpoint.** On an offline machine, verify a fresh ledger
   snapshot record by record with the pinned policy. Find the highest
   sequence `k` that meets all three conditions:
   - every record from 1 to `k` verifies;
   - its signing key is not compromised;
   - it matches a checkpoint the owner holds independently.

   If no such checkpoint is available, go to scenario 2 or 3.
3. **Preserve evidence.** For every record from `k+1` to the head, record:
   - the reference, tag object SHA, target, message and tagger;
   - the timestamps;
   - the snapshot it came from;
   - the delivery variables in effect.

   Store these privately before anything is removed.
4. **Revoke and rotate the key.**
   - If a key is compromised, a reviewed source PR sets its
     `revoked_from_sequence` to the first sequence it may no longer sign,
     which is at most `k+1`. Never delete a key.
   - Add a new key with `valid_from_sequence = k+1`.
   - Promote the PR through the normal protected route.
5. **Remove the invalid suffix (destructive).** This needs separate owner
   approval and a private record:
   - lift the immutability ruleset;
   - delete only the tags from `k+1` to the head, newest first;
   - restore the ruleset immediately.

   The tags must never be rewritten in place.
6. **Re-issue.** With the new key, issue record `k+1` offline. Its
   predecessor evidence is record `k`, the checkpoint for `k` and a fresh
   snapshot whose head is `k`. Bind the record to the new policy digest,
   carry over every revocation and supersession, and add revocations for any
   disposition that the invalid records affected. Record the tag, then update
   the delivery variables.
7. **Restore and verify protection.** Confirm both ledger rulesets are in
   force and unchanged, including the no-bypass immutability ruleset. Confirm
   that a fresh read verifies end to end with head `k+1`. Only then resume
   release work, re-running every stage whose result relied on a record after
   `k`.

### Scenario 2: the checkpoint is lost, but an authenticated backup exists

The working `checkpoint.json` is lost or untrustworthy, but one of the
independent backups described in
[Checkpoint backups](#checkpoint-backups-d7) is available.

1. Suspend, as in scenario 1, step 1.
2. **Recover the checkpoint.** On the offline workstation, check each backup
   copy:
   - its SHA-256 must equal the digest recorded separately in the backup log;
   - at least two independently stored copies must agree;
   - its `repository` and `purpose` fields must be correct.

   A backup that fails any check is discarded, not repaired.
3. **Validate it.** The recovered checkpoint must appear in a fresh ledger
   snapshot whose history verifies up to that sequence under the pinned
   policy. If it does not, treat it as unavailable.
4. Continue with scenario 1 from step 2, using the recovered checkpoint.

Never derive a checkpoint from the live ledger, the delivery variables or any
other online state. Those are exactly what the checkpoint exists to check.

### Scenario 3: no independently trusted checkpoint exists

This scenario applies in either of two cases:

- the owner holds no checkpoint, and no authenticated backup, for any valid
  prefix;
- the pinned-policy source itself has been changed by an attacker.

In either case the trust anchor is lost.

1. **Suspend all release operations** indefinitely. Every lifecycle
   acceptance point already fails closed. Leave it that way.
2. **No repair inside the current design.** Do not reset, re-genesis or
   reuse the v2 namespace. Do not rebuild a checkpoint from the ledger.
3. **Re-establishing trust is a new owner decision.** It requires all of:
   - a separately approved architecture;
   - a new signing authority, meaning new keys generated and provisioned
     under fresh owner authorization;
   - a new ledger namespace;
   - an independent review before any stage relies on it.
4. **No carry-forward.** Security evidence accepted under the lost anchor
   does not carry forward automatically. This includes disposition reviews,
   C contracts, R4 bundles and owner lifecycle state. Each must be produced
   and accepted again under the new anchor.

## Residual limitations

- An administrator of the owner account can edit rulesets, variables and source
  policy. All GitHub-hosted anchors ultimately rest on that account.
- The ledger and policy only protect what the verifier is run against. They do
  not replace the protected environments, required reviewers or F-03
  authorization.
- Each run reads every ledger tag, so reads grow linearly with history. See
  [Ledger capacity and API budget](#ledger-capacity-and-api-budget-f04-04).
- The final gate narrows, but does not remove, the interval between the last
  read and the attestation that follows. No claim of atomicity is made.
- B and C cannot read the live delivery variables, because they hold no
  credential for it. For them, delivery copies are checked against the fresh
  ledger head. That head is authoritative, and the variables are only
  delivery copies.
