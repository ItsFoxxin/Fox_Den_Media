# Owner release-infrastructure setup package (1.0.0)

**Prepared:** 2026-12-23 against `dev` `087459f` (VERSION 0.14.0). **Status: preparation only.** None of the setup steps in this package has been run. Only read-only GitHub reads were made while preparing it (repository, rulesets list, PR metadata); no key, environment, ruleset, variable, secret, tag or token was created or changed. A throwaway key was generated in a temp directory to test `policy-entry` output and discarded; it is not a production key. Live GitHub state that could not be read is marked **UNVERIFIED**. Only the repository owner (Fox) performs these steps; AI review and CI do not substitute for them.

**Currency note (2026-12-23, dev `ed4cac0`, VERSION 0.15.0):** re-read after #164, #169 (D-7), #167, #168, #174, #147, #181, #182, #173, #180, #183, #184 and #185 merged. #181 and #182 only add the pinned `cryptography` install to `release-acceptance.yml` and `release-publish.yml` (no change to inputs, environments or secrets in this package); #173 and #180/#184 touch the FFmpeg builder retries and application whitelist tests; #183 is described under section 8. SEC-SUB (`security-disposition-submission.yml`) is now on dev (#147); it reaches `main` only by owner source promotion, and it is not a section 0 live-state fact. Otherwise sections 0 to 7 are unchanged: `security/disposition-owner-keys.json` still has `"keys": []`, and the `foxden.lifecycle.v2` domain string is already correct in `docs/security-disposition-review.md`. #168 (release-lock producer) adds tooling and tests only. #174 (Issue #171) does change `trivy-digest-security.yml`: stage A now runs `scripts.ffmpeg_evidence` and fails closed unless Music and Media carry the `+fdm1` librist-free FFmpeg rebuild, and attests `ffmpeg-packages.json` (see `docs/ghcr-digest-security-producer.md`), so stage A has a new failure mode. Live GitHub settings were not re-read.

**1.0.0 gates (`docs/release-1.0-checklist.md` at `dev` 087459f): every box is unchecked.** This package only supports the release-chain items: the pre-promotion readiness and blocker disposition item (line 31), the post-promotion R3/R4/R5 chain and separate release-publication approval (line 35), and the freeze items (lines 7 to 11). The copied-state and NAS acceptance items (lines 17 to 23), the maintenance-window and production-GO items (lines 39 to 42) and the cutover and stabilization items (lines 46 to 47) are not touched by this package and stay open. 1.0.0 stays NO-GO.

## 0. What was verified live (2026-12-23, read-only)

| Item | Result |
|---|---|
| Rulesets | Exactly two exist, both branch rulesets: `dev integration gate` (26664707) and `main release gate` (26667058). **No tag ruleset exists** (no `v*`, no `lifecycle/v2/**`, no `foxden-init-nonce/*`). |
| `security/disposition-owner-keys.json` on `dev` | `"keys": []` (unprovisioned, everything fails closed). |
| Workflows on `dev` | `release-acceptance.yml` (env `release-acceptance`), `release-publish.yml` (env `release-publication`), `security-disposition-review.yml` (env `security-disposition-review`), `ghcr-candidates.yml` (env `ghcr-candidates`), `trivy-digest-security.yml` (env `ghcr-security`), `ghcr-verify.yml` (env `security-disposition-review`). |
| `security-disposition-submission.yml` (SEC-SUB) | **On dev since #147 (merged 2026-12-24); not on `main` until owner promotion.** Env `security-disposition-submission`. Stage B cannot run without it on `main`. |
| Environments, variables, secrets, immutable-releases setting, plan limits | **UNVERIFIED.** The session's API proxy refuses these endpoints. Step 0.2 below has the owner capture them. |

## 1. Decisions to make before the session starts

| ID | Decision | Recommendation |
|---|---|---|
| D-1 | **Reviewer identity.** SEC-SUB and stage B require the reviewer to be a GitHub identity different from the stage A dispatcher (and the submission doc says different from the owner). A single-owner repository has one identity. | Create a second GitHub account for the reviewer role, with write access, and a reviewer key (R) held by that person offline. Without a distinct identity, stage B cannot pass. This is an owner policy choice; no weakening is assumed. See the signing-tool gap below: R's signatures cannot yet be produced with a repository helper. |
| D-2 | **Key count and custody.** Three distinct Ed25519 keys are required (see section 2). The repository helpers only read **unencrypted** PEM (`password=None`). | Generate on an offline machine, keep the PEM on an encrypted removable volume, copy to tmpfs only while signing, then wipe. Keep two encrypted backups in separate places. |
| D-3 | **Protection-check credential.** `RELEASE_PROTECTION_CHECK_TOKEN` must see ruleset `bypass_actors` (GitHub returns that field only to callers with write access to the ruleset) and read `environments` and `immutable-releases` (`docs/release-publication-r5.md` section on Issue #124). Which read-only permission set returns it is **UNVERIFIED**, and no read-only credential is claimed sufficient. | Fine-grained PAT, this one repository, 7-day expiry, read-only Metadata, **Actions** and Administration and nothing else (Actions: read is documented for `GET environments/{name}`; Metadata: read for `GET rulesets`). **If GitHub omits `bypass_actors`, R5 reports "omitted by GitHub" and publication stays blocked. Do not widen the token to a write permission** (not authorized; it needs a separate explicit owner risk decision). |
| D-4 | **Lifecycle-ledger creation ruleset.** The design restricts creation of `lifecycle/v2/**` to the owner via a bypass actor. Whether the repository-admin role can be a bypass actor for tag rulesets on a user-owned repo is **UNVERIFIED**. | Try it in step B3. If unsupported, owner decides: accept degraded mode (anyone with write could create a bogus higher record, which fails signature verification and only blocks releases) or stop. |
| D-6 | **Reviewer and owner signing tool (gap).** The repository has helpers only for lifecycle (`scripts.owner_lifecycle_sign`) and init-document (`scripts.init_authorization`) signing. There is **no repository helper to produce or verify `dispositions.json`/`signatures.json` signatures** for keys O and R (the verifier `scripts.verify_security_dispositions` only verifies). | **Blocker for stage B and SEC-SUB.** Either an owner-approved signing helper is added in a reviewed PR (message format: ASCII `foxden.dispositions.v1` newline plus the 32 raw bytes of the canonical disposition hash; signature standard base64 of 64 bytes; `signatures.json` records `role, identity, key_id, signature_base64`), or the owner accepts hand-signing with OpenSSL, which is error-prone. Do not run stage B until one exists and has an independent review. |
| D-7 | **SEC-SUB self-approval (review M1).** The SEC-SUB workflow checks that its environment has required reviewers and protected branches, but it does **not** check `prevent_self_review`. Under the single-owner model (`prevent_self_review=false`, as for `release-publication`), the person who dispatches SEC-SUB can approve their own gate. Environment approval then is not an independent control. | Choose one and record it: (a) add a second approver (the D-1 reviewer account or another trusted person) as a required reviewer of `security-disposition-submission` and set `prevent_self_review=true` on it; or (b) record a deliberate acceptance that the owner approves this environment alone, relying on the reviewer's offline signature and stage B re-verification as the independent controls. Do not leave it implicit. |
| D-5 | **Timing.** Lifecycle records and the init authorization expire in at most 24 h. | Do phases A and B early; do phase C only inside the final release window (section 6). |

## 2. Key inventory (three distinct Ed25519 keys)

| Key | Purpose | Where the public key goes | Used by |
|---|---|---|---|
| **L** lifecycle-signing / init-signing | Signs lifecycle v2 records, and the first-release initialization document (the init signature reuses this key policy; domain `foxden.first-release-initialization.v1`) | Pinned in `security/disposition-owner-keys.json` | `scripts.owner_lifecycle_sign`, `scripts.init_authorization sign` |
| **O** owner disposition concurrence | Co-signs CRITICAL `NOT_AFFECTED` dispositions | `owner` entry of the trust document (`SECURITY_DISPOSITION_TRUST_B64`) | **No repository signing helper exists (gap D-6)** |
| **R** reviewer | Signs security dispositions | `reviewers` map of the trust document | Reviewer (D-1), offline; **no repository signing helper (gap D-6)** |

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
| `security-disposition-review` | stage B (`security-disposition-review.yml`) and R4 (`ghcr-verify.yml`, which also reads the `SECURITY_DISPOSITION_STATE_READ_TOKEN` and `SECRET_SCANNING_ALERTS_READ_TOKEN` secrets) | Owner | Variables `SECURITY_DISPOSITION_REVIEW_ENABLED=true` and `..._APPROVED_SOURCE_SHA` (phase C). `ghcr-verify.yml` runs in this environment and reads `secrets.SECURITY_DISPOSITION_STATE_READ_TOKEN`, so that secret must also exist as an **environment secret of `security-disposition-review`** (same value policy, same PAT scope as B2; `release-publication` and this environment may use separate PATs, and each must differ from `RELEASE_PROTECTION_CHECK_TOKEN`). |
| `security-disposition-submission` | SEC-SUB (on dev since #147; usable only after promotion to main) | Owner, plus a second approver or a recorded acceptance per D-7 (the workflow does not enforce `prevent_self_review`); also set "protected branches" so `deployment_branch_policy.protected_branches == true`, which is what the #147 workflow checks (differs from the `main`-only custom policy used elsewhere) | `main` must be protected (it is: ruleset 26667058). |
| `ghcr-security` | stage A and C (`trivy-digest-security.yml`) | Owner | Required human reviewer, restricted to protected `main`. Variables (phase C): `GHCR_SECURITY_ENABLED=true`, `GHCR_SECURITY_ENV_PROTECTED=true`, `GHCR_SECURITY_APPROVED_SOURCE_SHA=<frozen SHA>`, `GHCR_SECURITY_LOCK_B64` and `GHCR_SECURITY_LOCK_SHA256`, `GHCR_SECURITY_RENDERED_B64` and `GHCR_SECURITY_RENDERED_SHA256` (complete, non-secret content; SHA-256 as hex; `docs/ghcr-digest-security-producer.md`). `..._ENV_PROTECTED` is an operator assertion, not verification. Stage C also reads the four `SECURITY_DISPOSITION_*` variables. |
| `ghcr-candidates` | R3 candidate publisher | Owner | Required human reviewer, restricted to protected `main`. Variables (phase C, only for an authorized run, clear afterward): `GHCR_CANDIDATES_ENABLED=true`, `GHCR_CANDIDATE_ENV_PROTECTED=true`, `GHCR_APPROVED_SOURCE_SHA=<frozen SHA>`, `GHCR_SOURCE_APPROVAL_ISSUE=<issue>`. The owner must post exactly one `GHCR-CANDIDATE-GO <40-hex main sha>` command in that issue; `GHCR-CANDIDATE-REVOKE <sha>` rescinds it. Grants `packages: write` only on the gated jobs. |
| `release-publication` | R5 | Owner as a **User** reviewer; exactly **one** required-reviewers rule; `prevent_self_review=false`; **administrators may not bypass** (`can_admins_bypass=false`); custom branch policy exactly one entry, `main`, type branch | Secrets (environment-level only): `RELEASE_PUBLICATION_ARMED` (value `enabled`, set last), `SECURITY_DISPOSITION_STATE_READ_TOKEN`, `RELEASE_PROTECTION_CHECK_TOKEN`. These three must be different values. The workflow's `validate_publication_environment` enforces every one of these exact settings. |

**Variable scope.** The workflows read `vars.*`, which resolves from the job's environment first and then the repository. Recommended: put the per-stage inputs (`GHCR_*`, `RELEASE_ACCEPTANCE_*`, `SECURITY_DISPOSITION_REVIEW_ENABLED`, `..._APPROVED_SOURCE_SHA`) in the **environment** that uses them. The four `SECURITY_DISPOSITION_TRUST_B64`, `..._LIFECYCLE_B64`, `..._LIFECYCLE_SIG_B64` and `..._LIFECYCLE_SHA256` must be **repository-level** variables, because R4 and R5 re-read them through the repository Variables API with the read-only token to detect replay. Exact scoping beyond that is UNVERIFIED until the first dispatch.

**B2. Credentials** (minimum scope, environment secrets only, never repository secrets: `release-publication` holds the three R5 secrets; `security-disposition-review` holds the state-read token and the secret-scanning read token).
- `SECURITY_DISPOSITION_STATE_READ_TOKEN`: fine-grained PAT, this repository only, **Variables: read** only (plus Metadata: read, implicit), 7-day expiry. Stored as an environment secret in **both** `release-publication` (R5) and `security-disposition-review` (`ghcr-verify.yml`, R4).
- `SECRET_SCANNING_ALERTS_READ_TOKEN` (Issue #186): fine-grained PAT, this repository only, **Secret scanning alerts: read** only (plus Metadata: read, implicit), 7-day expiry. Stored only as an environment secret of `security-disposition-review`, where R4 (`ghcr-verify.yml`) uses it for the `secret-scanning/alerts` query. GitHub does not let `GITHUB_TOKEN` read secret-scanning alerts, so R4 fails closed without it. Must differ from the other two tokens. (R4's Dependabot query needs no secret: the job grants `vulnerability-alerts: read`.)
- `RELEASE_PROTECTION_CHECK_TOKEN`: per D-3 (read-only Metadata, Actions, Administration, this repository only; **UNVERIFIED** that it reveals `bypass_actors`; never widen to write), 7-day expiry, separate from the token above and from `GITHUB_TOKEN`. Only an owner-authorized capability probe can settle the permission set; until then publication is blocked.
- No registry, NAS, deploy or signing key is ever stored in GitHub. Revoke both PATs after the release window.

**B3. Tag rulesets** (Settings, Rules, Rulesets, new tag ruleset). Enforcement Active. Create these four and nothing else:

| Ruleset | Target pattern | Rules | Bypass actors | Why |
|---|---|---|---|---|
| Release tags | `refs/tags/v*`, no excludes | Restrict updates, restrict deletions (also block force pushes) | **None** (R5 requires `bypass_actors == []` and `current_user_can_bypass == never` as seen by the check token) | F-03 and immutable v1.0.0 |
| Lifecycle ledger: creation | `refs/tags/lifecycle/v2/**` | Restrict creations | Repository admin role only (D-4). Never Actions, integrations or deploy keys | Only the owner appends |
| Lifecycle ledger: immutability | `refs/tags/lifecycle/v2/**` | Restrict updates, restrict deletions, block force pushes | **None** | Append-only |
| Init nonce | `refs/tags/foxden-init-nonce/*`, no excludes (or `~ALL` with the same rules) | Restrict updates, restrict deletions | **None**. **Do not add a creation restriction**: R5 creates the nonce ref with the job token and refuses a ruleset that restricts creation | Replay protection |

Also enable **Immutable releases** (Settings, General) and verify `gh api repos/ItsFoxxin/Fox_Den_Media/immutable-releases` shows `enabled: true`.

**B4. Nonce-ref probe: owner decision required (yes or no), irreversible.** `docs/first-release-initialization-consumers.md` records that job-token creation of a ref under `refs/tags/foxden-init-nonce/` is UNVERIFIED. A probe would create `refs/tags/foxden-init-nonce/probe-<date>` and attempt to delete it. Because the ruleset forbids deletion with no bypass, **the probe ref could never be removed** without disabling the ruleset. **Recommendation: NO.** Skip the probe and treat the first R5 run as the test, accepting that a failed consume reports "published but nonce NOT consumed" and needs manual reconciliation. Owner answer: [ ] YES [ ] NO. Nothing in this package performs the probe.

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

## 6. Phase C: release-window session (24 h windows)

Run only after: source frozen on `main`, SEC-SUB (#147, merged to dev) and its dependencies promoted to `main`, signing tool gap D-6 closed and reviewed, R4 prerequisites met. Three windows apply and none may be assumed to cover the whole chain: every lifecycle head expires at most 24 h after issue and every stage re-checks head freshness; the baseline owner acceptance must be at most 24 h before the acceptance run; the signed init document must be at most 24 h old at R5. Plan a cushion of at least 4 h on each, and do not start a stage with less than that left.

1. Re-confirm phase B (B0 and B3 commands) and that `main` HEAD equals the frozen SHA.
2. **Set and later disarm stage inputs.** Set the per-stage variables in section 4 B1 only now: `GHCR_CANDIDATES_*` (for the authorized R3 run), `GHCR_SECURITY_*`, `SECURITY_DISPOSITION_REVIEW_ENABLED=true`, `SECURITY_DISPOSITION_APPROVED_SOURCE_SHA`. After each stage completes, clear or set them false (the producer docs require disarming after authorized use).
3. Issue the lifecycle record (genesis first time):
   `python -m scripts.owner_lifecycle_sign issue --private-key L.pem --key-id owner-lifecycle-2026a --key-policy security/disposition-owner-keys.json --trust trust.json --genesis --valid-hours 24 --output-dir out/lifecycle-1`
   Record the annotated tag `lifecycle/v2/000000001` with the exact `ledger-tag-message.txt` **first**, confirm it exists, then set the four repository `SECURITY_DISPOSITION_*` variables from `delivery-variables.json`; keep `checkpoint.json` offline.
   **Re-issue path** (head expired or about to): `issue --previous-lifecycle <prev>/lifecycle.json --previous-signature <prev>/lifecycle.sig --checkpoint <prev>/checkpoint.json [--ledger-snapshot ledger.json] --output-dir out/lifecycle-N` with the same key policy and trust, then repeat the tag-first, variables-second order. Re-issue before any stage that would run past the head's expiry; stages already attested keep their evidence but every later stage and R5 need the then-current head.
4. Run stage A, then the reviewer's offline submission (blocked on D-6), SEC-SUB, stage B and stage C, each approved by you in its environment.
   **Stage A scanner identity.** Stage A installs checksum-verified Trivy 0.76.2 (`scripts/install_trivy.sh`) and records `trivy version --format json` as `scanner.json`. The verifier requires that version, a positive vulnerability-DB version and a DB timestamp no more than 14 days old, so a stage A run is only usable inside that window; if a later stage would fall outside it, stage A must be re-run and the downstream evidence regenerated. Do not edit or re-serialize `scanner.json` or the raw reports; their original bytes are hashed. A Docker Hub 429 during the scan is an infrastructure failure, not a finding: re-run, do not suppress.
5. Set the `release-acceptance` inputs (lock, baseline, notes plus SHA-256 each) and dispatch acceptance with `disposition=accepted`.
6. **Sign the initialization document after the acceptance receipt exists and before `ghcr-verify` (R4)**. The receipt must be strictly older than the authorization, and R4 refuses to run without this comment and the two `FOX_DEN_SOURCE_PROMOTION_CONFIRMED` / `FOX_DEN_ROLLBACK_VERIFIED` comments ([release sequence](release-1.0-sequence.md)). Then dispatch `ghcr-verify`. R5 checks the same 24 h window again, so sign with:
   `python -m scripts.init_authorization sign --private-key L.pem --key-id owner-lifecycle-2026a --document init-document.json --output init-comment.md`
   Post the output as one comment on the approval issue (marker `FOX_DEN_FIRST_RELEASE_INIT_V1`). **Expiry cushion:** set `expires_at` no more than 24 h after signing and plan to dispatch `ghcr-verify` and then R5 within the first 4 h. **Re-issue path:** if the window lapses, or R5 fails before publication, sign a new document with a new nonce and post a new comment. The nonce is consumed only after a successful publication, so an unused nonce stays valid within its window.
7. Set `RELEASE_PUBLICATION_ARMED=enabled` last and run R5. Publication, tags and the run-bound F-03 approval remain your separate decisions.
8. Afterward: revoke PATs, delete `RELEASE_PUBLICATION_ARMED`, disarm all stage variables, and wipe tmpfs copies of PEMs.

**Domain-string check (reported):** `docs/security-disposition-review.md` line 26 says the lifecycle signature uses `foxden.lifecycle.v1`. The verifier (`scripts/verify_security_dispositions.py`, `LIFECYCLE_DOMAIN = b"foxden.lifecycle.v2\n"`) and `docs/security/lifecycle-v2.schema.json` use **`foxden.lifecycle.v2`**. v2 is correct; that line of the review doc is stale and is corrected in this PR.

## 6a. Owner checklist additions

- [ ] D-7 decided and recorded: second approver on `security-disposition-submission` with `prevent_self_review=true`, or explicit acceptance of single-owner self-approval for that environment.

## 7. Stop conditions

Stop and do not improvise if: environment API fields differ from the table; D-3 or D-4 platform limits fail; a helper `--help` differs from this package; any verifier reports an unexpected failure; `main` moves after freezing; any step would require a private key in GitHub or CI; the plan lacks required reviewers.

## 8. Not covered or still blocked

- SEC-SUB (#147) and the FR-03/05/06/07 consumer work are on `dev` but not yet promoted to `main`; promotion is an owner action and is not covered here.
- NAS Packages 4 to 6, real Trixie media acceptance, recovery rehearsal and external TLS are in `docs/nas-consolidated-campaign.md`.
- #76 findings still block acceptance and no disposition is in place. The disposition verifier accepts only `FIXED` or `NOT_AFFECTED` (no risk acceptance), requires a record for every HIGH and CRITICAL occurrence, and fails on any `UNKNOWN` severity (`docs/security-disposition-review.md`). #183 (0.15.0) rebuilds FFmpeg for Music and Media without libxml2, so libxml2 and CVE-2026-6653 are expected gone. CI Trivy advisory counts on the 0.15.0 head (`0123805`, run 51551296315) show 0 CRITICAL in all three images, and the runtime Dockerfile stage fails the build if a `libxml2*` package is installed; the finding identity itself was not read from the logs (that run predates #185, which since 2026-12-24 makes the advisory Trivy workflow fail if CVE-2026-6653, -115490 or -116375 is reported or a removed package appears in the Music or Media findings or SBOM, and prints the CRITICAL/HIGH/UNKNOWN inventory to the job log; advisory only, no threshold or exception changes) and no release candidate has been scanned. That is not a disposition: HIGH remains (Portal 53, Music and Media 75, none fixable) and so does UNKNOWN (Portal 19, Music and Media 445), and the current candidate evidence must be regenerated for the frozen release. Before #183 the exposure reduction in #167 was independently verified by the CVE-2026-6653 whitelist review (no bypass found; private research, `independent-verification-cve-2026-6653-dev-0fc6690-2026-12-23.md`) but did not meet the verifier's non-bypassable-exclusion bar.
- Everything marked UNVERIFIED is unconfirmed live behaviour and must be observed in the attended session.
