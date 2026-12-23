# Owner release-infrastructure setup package (1.0.0)

**Prepared:** 2026-12-23 against `dev` `087459f` (VERSION 0.14.0). **Status: preparation only.** Nothing in this package has been run. No key, environment, ruleset, variable, secret, tag or token was created or changed. Live GitHub state that the repository tooling could not read is marked **UNVERIFIED**. Only the repository owner (Fox) performs these steps; AI review and CI do not substitute for them. 1.0.0 stays NO-GO until the acceptance gates in `docs/release-1.0-checklist.md` are met.

## 0. What was verified live (2026-12-23, read-only)

| Item | Result |
|---|---|
| Rulesets | Exactly two exist, both branch rulesets: `dev integration gate` (26664707) and `main release gate` (26667058). **No tag ruleset exists** (no `v*`, no `lifecycle/v2/**`, no `foxden-init-nonce/*`). |
| `security/disposition-owner-keys.json` on `dev` | `"keys": []` (unprovisioned, everything fails closed). |
| Workflows on `dev` | `release-acceptance.yml` (env `release-acceptance`), `release-publish.yml` (env `release-publication`), `security-disposition-review.yml` (env `security-disposition-review`), `ghcr-candidates.yml` (env `ghcr-candidates`), `trivy-digest-security.yml` (env `ghcr-security`), `ghcr-verify.yml` (env `security-disposition-review`). |
| `security-disposition-submission.yml` (SEC-SUB) | **Not on dev.** Only in draft PR #147 (head `746ce6c`, env `security-disposition-submission`). Stage B cannot run without it. |
| Environments, variables, secrets, immutable-releases setting, plan limits | **UNVERIFIED.** The session's API proxy refuses these endpoints. Step 0.2 below has the owner capture them. |

## 1. Decisions to make before the session starts

| ID | Decision | Recommendation |
|---|---|---|
| D-1 | **Reviewer identity.** SEC-SUB and stage B require the reviewer to be a GitHub identity different from the stage A dispatcher (and the submission doc says different from the owner). A single-owner repository has one identity. | Create a second GitHub account for the reviewer role, with write access, and a reviewer key held by that person. Without a distinct identity, stage B cannot pass. This is an owner policy choice; no weakening is assumed. |
| D-2 | **Key count and custody.** Three distinct Ed25519 keys are required (see section 2). The repository helpers only read **unencrypted** PEM (`password=None`). | Generate on an offline machine, keep the PEM on an encrypted removable volume, copy to tmpfs only while signing, then wipe. Keep two encrypted backups in separate places. |
| D-3 | **Protection-check credential type.** `RELEASE_PROTECTION_CHECK_TOKEN` must see ruleset `bypass_actors` (GitHub hides that field from callers without write access to the ruleset) and read `environments` and `immutable-releases`. Whether a fine-grained token can do this for a user-owned repo is **UNVERIFIED**. | Fine-grained PAT, one repository, Administration: read only, 7-day expiry. If R5's check reports "bypass actors omitted", stop: that needs a design decision, not a broader token. |
| D-4 | **Lifecycle-ledger creation ruleset.** The design restricts creation of `lifecycle/v2/**` to the owner via a bypass actor. Whether the repository-admin role can be a bypass actor for tag rulesets on a user-owned repo is **UNVERIFIED**. | Try it in step B3. If unsupported, owner decides: accept degraded mode (anyone with write could create a bogus higher record, which fails signature verification and only blocks releases) or stop. |
| D-5 | **Timing.** Lifecycle records and the init authorization expire in at most 24 h. | Do phases A and B early; do phase C only inside the final release window (section 6). |

## 2. Key inventory (three distinct Ed25519 keys)

| Key | Purpose | Where the public key goes | Used by |
|---|---|---|---|
| **L** lifecycle-signing / init-signing | Signs lifecycle v2 records, and the first-release initialization document (the init signature reuses this key policy; domain `foxden.first-release-initialization.v1`) | Pinned in `security/disposition-owner-keys.json` | `scripts.owner_lifecycle_sign`, `scripts.init_authorization sign` |
| **O** owner disposition concurrence | Co-signs CRITICAL `NOT_AFFECTED` dispositions | `owner` entry of the trust document (`SECURITY_DISPOSITION_TRUST_B64`) | Offline owner tooling for dispositions |
| **R** reviewer | Signs security dispositions | `reviewers` map of the trust document | Reviewer (D-1), offline |

The verifier rejects L equal to O or to any R. One key being the single root for both lifecycle and init signing is a documented residual (`docs/first-release-initialization-consumers.md`); a dedicated init key needs a source change.

## 3. Phase A: offline preparation (any time, no GitHub access needed)

**A1. Generate keys (offline machine, repeat per key with a different file name).**
```
umask 077
openssl genpkey -algorithm ed25519 -out L.pem
openssl pkey -in L.pem -pubout -out L.pub.pem
```
Do this for L, O and R. Verify L, O, R public keys differ (`sha256sum *.pub.pem`).

**A2. Record the pinned-key entry for L.**
```
python -m scripts.owner_lifecycle_sign policy-entry --public-key L.pub.pem --key-id owner-lifecycle-2026a --valid-from 1
```
Output is the JSON object for `keys` (algorithm, fingerprint, public_key_raw_hex, valid/revoked sequences). Safe to share; it is public.

**A3. Store.** Encrypted volume, two offline copies, written custody note (who, where, how to restore). Never place private PEMs in the repository, a GitHub secret, chat, email or a CI machine. Verify a restore from each backup by deriving the public key and comparing the fingerprint.

**A4. Public key pinning (source change, owner-authorized, separate PR).** Edit `security/disposition-owner-keys.json`: put the A2 entry in `keys` (keep `policy_version`, `purpose`, `repository`, `schema_version`). Open a PR to `dev`, review it independently, and the pin only counts once that source is on `main` at the frozen SHA. Because every lifecycle record binds `key_policy_sha256`, **the policy must be final before any lifecycle record is issued** (any later policy change invalidates the head until a new record is issued). Do not merge or promote it from this package; this is an owner action.

**A5. Trust document.** Build `trust.json` per `docs/security-disposition-review.md` (fields `schema_version` 1, `repository`, `review_workflow`, `producer_workflow`, `reviewers` map `{identity: {key_id, public_key_pem}}`, `owner {identity,key_id,public_key_pem}`) using O and R public keys. Keep the exact bytes; its digest is bound into each lifecycle record.

## 4. Phase B: GitHub configuration (attended, owner in the browser or with an owner-scoped `gh`)

Do these in order. For each, verify with the read-only command and keep the output in your private evidence folder. Nothing here is performed by this package.

**B0. Capture current state.**
```
gh api repos/ItsFoxxin/Fox_Den_Media/environments --jq '.environments[]|{name,can_admins_bypass,protection_rules,deployment_branch_policy}'
gh api repos/ItsFoxxin/Fox_Den_Media/actions/variables --jq '.variables[].name'
gh api repos/ItsFoxxin/Fox_Den_Media/actions/secrets --jq '.secrets[].name'
gh api 'repos/ItsFoxxin/Fox_Den_Media/rulesets?targets=tag' ; gh api repos/ItsFoxxin/Fox_Den_Media/immutable-releases
```
Stop condition: any environment already exists with unexpected reviewers or branches. Reconcile first. Also confirm the plan supports required reviewers on environments in a private/public repo (`docs/ghcr-publisher.md` says to check); if not, the whole release path is blocked.

**B1. Environments** (Settings, Environments). For each: deployment branches = selected branches, one custom policy `main`; required reviewers = owner (and see per-row notes).

| Environment | Used by | Reviewers | Notes |
|---|---|---|---|
| `release-acceptance` | R4 producer | Owner | Variables: `GHCR_SECURITY_LOCK_B64/_SHA256`, `RELEASE_ACCEPTANCE_BASELINE_B64/_SHA256`, `RELEASE_ACCEPTANCE_NOTES_B64/_SHA256` (each raw input at most 36,000 bytes; set only in phase C). No secrets. Workflow also pins actor and triggering actor to the owner. |
| `security-disposition-review` | stage B, `ghcr-verify` | Owner | Checked by workflow variables `SECURITY_DISPOSITION_REVIEW_ENABLED=true` and `..._APPROVED_SOURCE_SHA` (set in phase C). |
| `security-disposition-submission` | SEC-SUB (only after #147 merges to dev and reaches main) | Owner; also set "protected branches" so `deployment_branch_policy.protected_branches == true`, which is what the #147 workflow checks (differs from the `main`-only custom policy used elsewhere) | `main` must be protected (it is: ruleset 26667058). |
| `ghcr-security` | stage A and C | Owner | Required human reviewer, restricted to protected `main`. |
| `ghcr-candidates` | R3 candidate publisher | Owner | Variables per `docs/ghcr-publisher.md` (`GHCR_CANDIDATES_ENABLED`, `GHCR_CANDIDATE_ENV_PROTECTED`, `GHCR_APPROVED_SOURCE_SHA`, `GHCR_SOURCE_APPROVAL_ISSUE`) only after source promotion approval. |
| `release-publication` | R5 | Owner as a **User** reviewer; exactly **one** required-reviewers rule; `prevent_self_review=false`; **administrators may not bypass** (`can_admins_bypass=false`); custom branch policy exactly one entry, `main`, type branch | Secrets (environment-level only): `RELEASE_PUBLICATION_ARMED` (value `enabled`, set last), `SECURITY_DISPOSITION_STATE_READ_TOKEN`, `RELEASE_PROTECTION_CHECK_TOKEN`. These three must be different values. The workflow's `validate_publication_environment` enforces every one of these exact settings. |

**B2. Credentials** (minimum scope, environment secrets of `release-publication` only, never repository secrets).
- `SECURITY_DISPOSITION_STATE_READ_TOKEN`: fine-grained PAT, this repository only, Variables: read only (plus Metadata: read, implicit), 7-day expiry.
- `RELEASE_PROTECTION_CHECK_TOKEN`: per D-3 (Administration: read, this repository only; **UNVERIFIED** that it reveals `bypass_actors`), 7-day expiry, separate from the token above and from `GITHUB_TOKEN`.
- No registry, NAS, deploy or signing key is ever stored in GitHub. Revoke both PATs after the release window.

**B3. Tag rulesets** (Settings, Rules, Rulesets, new tag ruleset). Enforcement Active. Create these four and nothing else:

| Ruleset | Target pattern | Rules | Bypass actors | Why |
|---|---|---|---|---|
| Release tags | `refs/tags/v*`, no excludes | Restrict updates, restrict deletions (also block force pushes) | **None** (R5 requires `bypass_actors == []` and `current_user_can_bypass == never` as seen by the check token) | F-03 and immutable v1.0.0 |
| Lifecycle ledger: creation | `refs/tags/lifecycle/v2/**` | Restrict creations | Repository admin role only (D-4). Never Actions, integrations or deploy keys | Only the owner appends |
| Lifecycle ledger: immutability | `refs/tags/lifecycle/v2/**` | Restrict updates, restrict deletions, block force pushes | **None** | Append-only |
| Init nonce | `refs/tags/foxden-init-nonce/*`, no excludes (or `~ALL` with the same rules) | Restrict updates, restrict deletions | **None**. **Do not add a creation restriction**: R5 creates the nonce ref with the job token and refuses a ruleset that restricts creation | Replay protection |

Also enable **Immutable releases** (Settings, General) and verify `gh api repos/ItsFoxxin/Fox_Den_Media/immutable-releases` shows `enabled: true`.

**B4. Verify ruleset behaviour** (no production impact; use a clearly named throwaway tag on a throwaway commit **only if you authorize it**; the repository docs call the nonce ref creation by the job token **UNVERIFIED** and recommend one owner-authorized probe): create and attempt to delete `refs/tags/foxden-init-nonce/probe-<date>` as the owner, expect delete refused. Note: a created ref in this namespace can never be removed without disabling the ruleset, so the probe is irreversible by design. Prefer to skip the probe and treat the first R5 run as the test, or use a different namespace in a scratch fork. This is an owner call.

**B5. Repository Variables set in phase B (no secrets, public-safe):** none. All `SECURITY_DISPOSITION_*` and acceptance variables belong to phase C.

## 5. Recovery procedures

| Situation | Action |
|---|---|
| Private key suspected exposed | Immediately set `revoked_from_sequence` on that key in a reviewed PR; do not issue records with it. See "Compromised-key and invalid-suffix recovery" in `docs/security/owner-lifecycle-v2.md`. Never automate. |
| Malformed or wrongly signed ledger record exists | Every stage fails closed. The ledger is immutable by ruleset; follow the documented recovery (key revocation or suspend and new design). Verify output with the helper before recording tags to avoid this. |
| Lifecycle or init authorization expired | Re-issue a new record (successor, needs `checkpoint.json`) or new init document. No GitHub change needed. |
| Wrong environment or ruleset setting | Edit and re-run the verification commands in B0/B3. R5 re-checks live before every write and refuses on any mismatch. |
| Token leaked | Revoke the PAT, create a new one, update the environment secret. |
| R5 reports "published but nonce NOT consumed" | Do not re-run. Reconcile manually per `docs/first-release-initialization-consumers.md`. |
| Lost private key | Restore from backup; if all copies lost, rotate (new key with `valid_from_sequence = n+1`) per the rotation procedure; history stays verifiable because old keys are never deleted. |

## 6. Phase C: release-window session (all within 24 h)

Run only after: source frozen on `main`, SEC-SUB (#147 plus the FR consumer PR) merged and promoted, stages A/B/C inputs ready, R4 receipt prerequisites met. All commands are owner-offline unless stated. Order:

1. Re-confirm phase B state (B0/B3 verification) and that `main` HEAD equals the frozen SHA.
2. Issue the genesis lifecycle record (first time):
   `python -m scripts.owner_lifecycle_sign issue --private-key L.pem --key-id owner-lifecycle-2026a --key-policy security/disposition-owner-keys.json --trust trust.json --genesis --valid-hours 24 --output-dir out/lifecycle-1`
   Create the annotated tag `lifecycle/v2/000000001` with the exact `ledger-tag-message.txt` **first**; confirm it exists; then set the four `SECURITY_DISPOSITION_*` repository variables from `delivery-variables.json` (`..._TRUST_B64`, `..._LIFECYCLE_B64`, `..._LIFECYCLE_SIG_B64`, `..._LIFECYCLE_SHA256`); keep `checkpoint.json` offline.
3. Set `SECURITY_DISPOSITION_REVIEW_ENABLED=true` and `SECURITY_DISPOSITION_APPROVED_SOURCE_SHA=<frozen SHA>`.
4. Run stage A, reviewer prepares and signs the submission, SEC-SUB dispatch, stage B, stage C (each environment approval is yours).
5. Set the `release-acceptance` variables (lock, baseline, notes plus SHA-256 each) and dispatch R4 acceptance (`disposition=accepted`).
6. Sign the initialization document on your machine only:
   `python -m scripts.init_authorization sign --private-key L.pem --key-id owner-lifecycle-2026a --document init-document.json --output init-comment.md`
   Post the output as one comment on the approval issue (marker `FOX_DEN_FIRST_RELEASE_INIT_V1`). The receipt must be strictly older than the authorization and the window at most 24 h.
7. Set `RELEASE_PUBLICATION_ARMED=enabled` last, run R5. Publication and tags remain the owner's separate decision.
8. Afterward: revoke PATs, delete `RELEASE_PUBLICATION_ARMED`, wipe tmpfs copies of PEMs.

## 7. Stop conditions

Stop and do not improvise if: environment API fields differ from the table; D-3 or D-4 platform limits fail; a helper `--help` differs from this package; any verifier reports an unexpected failure; `main` moves after freezing; any step would require a private key in GitHub or CI; the plan lacks required reviewers.

## 8. Not covered or still blocked

- SEC-SUB (#147) and the consolidated FR-03/05/06/07 consumer PR must merge first; they are not on `dev`.
- NAS Packages 4 to 6, real Trixie media acceptance, recovery rehearsal and external TLS are in `docs/nas-consolidated-campaign.md`.
- #76 CVE dispositions (libxml2 CVE-2026-6653 and others) need owner-approved, time-limited dispositions; none is in place.
- Everything marked UNVERIFIED is unconfirmed live behaviour and must be observed in the attended session.
