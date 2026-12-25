"""Owner lifecycle v2 continuity anchor (Issue #99): synthetic tests only.

Every key here is generated in-process. GitHub API responses are mocked.
No real owner key, ledger tag, variable, ruleset or workflow is touched.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
import yaml

from scripts import lifecycle_ledger as ledger_reader
from scripts import owner_lifecycle_sign as signer
from scripts import verify_security_dispositions as v
import lifecycle_fixtures as lf

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
DOC = "sha256:" + "d" * 64


def pem(key):
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def trust_doc(owner_concurrence=None, reviewer=None):
    owner_concurrence = owner_concurrence or Ed25519PrivateKey.generate()
    reviewer = reviewer or Ed25519PrivateKey.generate()
    return {"schema_version": 1, "repository": v.REPOSITORY,
            "review_workflow": v.REVIEW_WORKFLOW,
            "producer_workflow": v.PRODUCER_WORKFLOW,
            "reviewers": {"github:independent-reviewer": {
                "key_id": "reviewer-key", "public_key_pem": pem(reviewer)}},
            "owner": {"identity": "github:ItsFoxxin", "key_id": "concurrence-key",
                      "public_key_pem": pem(owner_concurrence)}}


def check(state, *, now=NOW, **override):
    args = dict(lifecycle=state["lifecycle"],
                lifecycle_signature=state["lifecycle_signature"],
                trust=state["trust"], key_policy=state["key_policy"],
                ledger=state["ledger"], now=now)
    args.update(override)
    return v.verify_owner_state(**args)


def rejects(state, match, **override):
    with pytest.raises(v.DispositionError, match=match):
        check(state, **override)


def history(length=3, **kwargs):
    return lf.owner_state(trust_doc(), now=NOW, length=length, **kwargs)


# --- L1 / LG1: pinned key, head equals delivered copy -----------------------

def test_l1_lg1_valid_pinned_head_accepted_and_state_exposed():
    state = history()
    result = check(state)
    assert result["lifecycle_sequence"] == 3
    assert result["lifecycle_sha256"] == v.canonical_digest(state["lifecycle"])
    assert result["key_policy_sha256"] == v.canonical_digest(state["key_policy"])
    assert result["trust_sha256"] == v.canonical_digest(state["trust"])


def test_unprovisioned_repository_policy_fails_closed():
    policy = json.loads((ROOT / "security/disposition-owner-keys.json").read_text())
    assert policy["keys"] == []
    with pytest.raises(v.DispositionError, match="No owner lifecycle signing key"):
        v.validate_key_policy(policy)
    rejects(history(), "No owner lifecycle signing key", key_policy=policy)


# --- L2: substituted / unauthorized owner keys ------------------------------

def test_l2_ledger_and_copy_signed_by_substituted_key_rejected():
    state = history()
    attacker = lf.owner_state(state["trust"], now=NOW, length=3)
    # Attacker controls delivery copies and even the ledger, not source policy.
    rejects(attacker, "different owner key policy|unauthorized lifecycle signature",
            key_policy=state["key_policy"])
    forged = lf.owner_state(state["trust"], now=NOW, length=1,
                            key=Ed25519PrivateKey.generate())
    rejects(forged, "Invalid or unauthorized lifecycle signature",
            key_policy=state["key_policy"])


def test_l2_unpinned_key_id_and_bad_fingerprint_rejected():
    state = history(length=1)
    policy = json.loads(json.dumps(state["key_policy"]))
    policy["keys"][0]["key_id"] = "someone-else"
    with pytest.raises(v.DispositionError, match="unpinned owner key"):
        v.verify_ledger_history(state["ledger"], v.validate_key_policy(policy))
    policy = json.loads(json.dumps(state["key_policy"]))
    policy["keys"][0]["fingerprint_sha256"] = "sha256:" + "0" * 64
    with pytest.raises(v.DispositionError, match="fingerprint"):
        v.validate_key_policy(policy)


# --- L3 / L4: revocation, rotation and historical key validity --------------

def rotated(length_before=2):
    old = Ed25519PrivateKey.generate()
    new = Ed25519PrivateKey.generate()
    trust = trust_doc()
    policy_v1 = lf.key_policy(signer.policy_entry(old.public_key(), "owner-old", 1))
    state = {"chain": [], "key_policy": policy_v1, "trust": trust,
             "lifecycle_key": old, "key_id": "owner-old"}
    for hours in range(length_before, 0, -1):
        state = lf.extend(state, issued_at=NOW - timedelta(hours=hours + 30))
    rotation = length_before + 1
    policy_v2 = lf.key_policy(
        signer.policy_entry(old.public_key(), "owner-old", 1, rotation),
        signer.policy_entry(new.public_key(), "owner-new", rotation), version=2)
    state = lf.extend(state, issued_at=NOW - timedelta(minutes=20), key=new,
                      key_id="owner-new", policy=policy_v2)
    return state, old, new, policy_v1, policy_v2


def test_l4_rotation_keeps_expired_history_verifiable():
    state, *_ = rotated()
    # Records 1-2 expired >24h ago yet remain valid historical links (C3).
    assert check(state)["owner_key_id"] == "owner-new"


def test_l4_old_key_after_rotation_and_new_key_before_validity_rejected():
    state, old, new, policy_v1, policy_v2 = rotated()
    previous = {k: state[k] for k in state}
    previous["chain"] = state["chain"][:-1]
    late_old = lf.extend(previous, issued_at=NOW - timedelta(minutes=20), key=old,
                         key_id="owner-old", policy=policy_v2)
    rejects(late_old, "not valid for this lifecycle sequence")
    early = {"chain": [], "key_policy": policy_v2, "trust": state["trust"],
             "lifecycle_key": new, "key_id": "owner-new"}
    early = lf.extend(early, issued_at=NOW - timedelta(minutes=20))
    rejects(early, "not valid for this lifecycle sequence")


def test_l3_compromised_key_revoked_from_its_first_bad_sequence():
    state = history(length=3)
    policy = json.loads(json.dumps(state["key_policy"]))
    policy["keys"][0]["revoked_from_sequence"] = 3
    rejects(state, "not valid for this lifecycle sequence|different owner key policy",
            key_policy=policy)


# --- C2: stale workflow source policy ---------------------------------------

def test_c2_stale_source_policy_rejected_after_rotation():
    state, _, _, policy_v1, _ = rotated()
    # A run on an older source commit still pins only the old key policy.
    rejects(state, "unpinned owner key|different owner key policy", key_policy=policy_v1)


def test_c2_policy_merged_but_lifecycle_not_reissued_rejected():
    state = history(length=2)
    extra = Ed25519PrivateKey.generate()
    newer = lf.key_policy(*state["key_policy"]["keys"],
                          signer.policy_entry(extra.public_key(), "owner-next", 3),
                          version=2)
    rejects(state, "different owner key policy", key_policy=newer)


def test_c2_lifecycle_key_must_differ_from_concurrence_and_reviewer_keys():
    concurrence = Ed25519PrivateKey.generate()
    trust = trust_doc(owner_concurrence=concurrence)
    state = lf.owner_state(trust, now=NOW, key=concurrence)
    rejects(state, "reused as a concurrence or reviewer key")


# --- L5 / LG8: reviewer trust authentication --------------------------------

def test_l5_lg8_trust_swapped_while_ledger_intact_rejected():
    state = history()
    swapped = trust_doc()
    rejects(state, "not the owner-bound current trust", trust=swapped)


# --- L6 / LG2: rollback via the independent ledger --------------------------

def test_l6_lg2_rolled_back_delivery_copy_rejected():
    state = history(length=2)
    advanced = lf.extend(state, issued_at=NOW - timedelta(minutes=5), revoke=[DOC])
    # Delivery variables restored to the older, still-unexpired, signed record.
    rejects(advanced, "Rolled-back lifecycle",
            lifecycle=state["lifecycle"],
            lifecycle_signature=state["lifecycle_signature"])


def test_l6_copy_not_yet_in_ledger_rejected():
    state = history(length=2)
    advanced = lf.extend(state, issued_at=NOW - timedelta(minutes=5))
    rejects(advanced, "not recorded in the ledger", ledger=state["ledger"])


# --- L7: forks ---------------------------------------------------------------

def test_l7_fork_same_sequence_different_content_rejected():
    state = history(length=2)
    base = {**state, "chain": state["chain"][:1]}
    fork = lf.extend(base, issued_at=NOW - timedelta(minutes=10), revoke=[DOC])
    rejects(state, "Conflicting lifecycle", lifecycle=fork["lifecycle"],
            lifecycle_signature=fork["lifecycle_signature"])
    rejects(state, "signature differs",
            lifecycle_signature=fork["lifecycle_signature"])


# --- L8: v1 and missing predecessors ----------------------------------------

def test_l8_lifecycle_v1_rejected_without_fallback():
    legacy = {"schema_version": 1, "issued_at": "2026-12-04T11:00:00Z",
              "expires_at": "2026-12-04T23:00:00Z",
              "revoked_document_sha256": [], "superseded_document_sha256": []}
    rejects(history(), "Lifecycle v1 is no longer accepted", lifecycle=legacy)
    with pytest.raises(v.DispositionError, match="Lifecycle v1"):
        v.validate_lifecycle_record(legacy)


@pytest.mark.parametrize("field", ["previous_lifecycle_sha256", "sequence",
                                   "trust_sha256", "key_policy_sha256",
                                   "owner_key_id"])
def test_l8_missing_v2_field_rejected(field):
    state = history(length=1)
    lifecycle = dict(state["lifecycle"])
    del lifecycle[field]
    rejects(state, "Invalid lifecycle keys", lifecycle=lifecycle)


# --- L9 / LG9: freshness of the head only -----------------------------------

def test_l9_expired_and_future_head_rejected():
    state = history()
    rejects(state, "stale or future", now=NOW + timedelta(hours=13))
    rejects(state, "stale or future", now=NOW - timedelta(hours=1))


# --- Revoked / superseded state (cumulative) ---------------------------------

@pytest.mark.parametrize("kind", ["revoke", "supersede"])
def test_revoked_or_superseded_document_state(kind):
    state = history(**{kind: [DOC]})
    owner = check(state)
    with pytest.raises(v.DispositionError, match="Revoked or superseded"):
        v.validate_lifecycle(owner, DOC)


def test_dropped_earlier_revocation_breaks_history():
    state = history(length=1, revoke=[DOC])
    lifecycle = signer.build_lifecycle(
        previous=state["lifecycle"], key_id=lf.KEY_ID,
        key_policy=state["key_policy"], trust=state["trust"],
        issued_at=NOW - timedelta(minutes=5))
    lifecycle["revoked_document_sha256"] = []
    chain = [*state["chain"], (lifecycle, signer.sign_lifecycle(
        state["lifecycle_key"], lifecycle))]
    rejects(state, "dropped an earlier revocation", ledger=lf.ledger_snapshot(chain),
            lifecycle=lifecycle, lifecycle_signature=chain[-1][1])


# --- LG3-LG6: malformed, forged or discontinuous ledger records --------------

def entries(state):
    return json.loads(json.dumps(state["ledger"]))


def test_lg3_forged_higher_record_fails_closed():
    state = history(length=2)
    forged_key = Ed25519PrivateKey.generate()
    head = dict(state["lifecycle"])
    forged = signer.build_lifecycle(previous=head, key_id=lf.KEY_ID,
                                    key_policy=state["key_policy"],
                                    trust=state["trust"],
                                    issued_at=NOW - timedelta(minutes=1))
    chain = [*state["chain"], (forged, signer.sign_lifecycle(forged_key, forged))]
    rejects(state, "Invalid or unauthorized lifecycle signature",
            ledger=lf.ledger_snapshot(chain))


def test_lg4_gap_and_broken_predecessor_rejected():
    state = history(length=3)
    gap = entries(state)
    del gap["entries"][1]
    rejects(state, "Missing, reordered or misnamed", ledger=gap)
    unchained = {**state, "chain": state["chain"][:1]}
    other = lf.extend(unchained, issued_at=NOW - timedelta(hours=1, minutes=40))
    detached = dict(other["lifecycle"],
                    previous_lifecycle_sha256="sha256:" + "a" * 64)
    chain = [state["chain"][0], (detached, signer.sign_lifecycle(
        state["lifecycle_key"], detached)), *state["chain"][2:]]
    rejects(state, "Broken lifecycle predecessor", ledger=lf.ledger_snapshot(chain))
    no_genesis = entries(state)
    no_genesis["entries"] = no_genesis["entries"][1:]
    rejects(state, "Missing, reordered or misnamed", ledger=no_genesis)


def test_lg5_name_and_sequence_disagree():
    state = history(length=2)
    swapped = entries(state)
    a, b = swapped["entries"]
    a["message"], b["message"] = b["message"], a["message"]
    rejects(state, "name and sequence disagree", ledger=swapped)


@pytest.mark.parametrize("mutation", ["lightweight", "header", "noncanonical",
                                      "duplicate-key", "float", "extra-line",
                                      "short-signature", "bad-object-sha"])
def test_lg6_malformed_ledger_records_rejected(mutation):
    state = history(length=1)
    snap = entries(state)
    entry = snap["entries"][0]
    header, body, sig = entry["message"].rstrip("\n").split("\n")
    if mutation == "lightweight":
        entry.update(target_type="commit", message=None)
    elif mutation == "header":
        entry["message"] = "foxden-lifecycle-v1\n" + body + "\n" + sig + "\n"
    elif mutation == "noncanonical":
        entry["message"] = header + "\n" + json.dumps(json.loads(body)) + "\n" + sig
    elif mutation == "duplicate-key":
        entry["message"] = header + "\n" + body[:-1] + ',"sequence":1}\n' + sig
    elif mutation == "float":
        entry["message"] = header + "\n" + body.replace('"sequence":1', '"sequence":1.0') + "\n" + sig
    elif mutation == "extra-line":
        entry["message"] += "trailer\n"
    elif mutation == "short-signature":
        entry["message"] = header + "\n" + body + "\n" + sig[:40] + "\n"
    else:
        entry["tag_object_sha"] = "z" * 40
    with pytest.raises(v.DispositionError):
        check(state, ledger=snap)


def test_lg7_incomplete_or_unproven_snapshot_rejected():
    state = history()
    for change in ({"next_sequence_absent": False}, {"entries": []},
                   {"ref_prefix": "refs/tags/other/"}, {"repository": "x/y"}):
        rejects(state, r"\S", ledger={**state["ledger"], **change})


def test_c3_issue_time_regression_rejected():
    state = history(length=1)
    with pytest.raises(v.DispositionError, match="before its predecessor"):
        signer.build_lifecycle(
            previous=state["lifecycle"], key_id=lf.KEY_ID,
            key_policy=state["key_policy"], trust=state["trust"],
            issued_at=NOW - timedelta(hours=3))
    # A regressed record made outside the helper is still rejected on read.
    later = signer.build_lifecycle(
        previous=state["lifecycle"], key_id=lf.KEY_ID,
        key_policy=state["key_policy"], trust=state["trust"],
        issued_at=NOW)
    later.update(issued_at="2026-12-04T09:00:00Z", expires_at="2026-12-04T21:00:00Z")
    chain = [*state["chain"], (later, signer.sign_lifecycle(state["lifecycle_key"], later))]
    rejects(state, "issued before its predecessor", ledger=lf.ledger_snapshot(chain),
            lifecycle=later, lifecycle_signature=chain[-1][1], now=NOW - timedelta(hours=2))


# --- LG7: ledger reader fails closed on GitHub API problems ------------------

def api_for(state, *, successor=None, extra_refs=(), tag_override=None):
    refs, tags = [], {}
    for entry in state["ledger"]["entries"]:
        refs.append({"ref": entry["ref"], "object": {"type": entry["target_type"],
                                                     "sha": entry["tag_object_sha"]}})
        tags[entry["tag_object_sha"]] = {"sha": entry["tag_object_sha"],
                                         "tag": entry["ref"][len("refs/tags/"):],
                                         "message": entry["message"],
                                         "object": {"type": entry["tag_target_type"],
                                                    "sha": entry["tag_target_sha"]},
                                         **(tag_override or {})}
    refs.extend(extra_refs)
    calls = []

    def api(path, *, missing_ok=False):
        calls.append(path)
        prefix = "repos/" + v.REPOSITORY + "/git/"
        assert path.startswith(prefix)
        rest = path[len(prefix):]
        if rest == "matching-refs/tags/lifecycle/v2/":
            return refs
        if rest.startswith("tags/"):
            return tags[rest[len("tags/"):]]
        if rest.startswith("ref/tags/lifecycle/v2/"):
            assert missing_ok
            return successor
        raise AssertionError(path)
    api.calls = calls
    return api


def test_reader_snapshot_round_trips_into_verifier():
    state = history()
    snapshot = ledger_reader.fetch_ledger(v.REPOSITORY, api=api_for(state))
    assert snapshot == state["ledger"]
    assert check(state, ledger=snapshot)["lifecycle_sequence"] == 3


@pytest.mark.parametrize("problem", ["error", "empty", "not-list", "successor",
                                     "foreign-ref", "duplicate", "tag-mismatch",
                                     "wrong-repository"])
def test_lg7_reader_fails_closed(problem):
    state = history(length=2)
    kwargs = {}
    if problem == "successor":
        kwargs["successor"] = {"ref": "refs/tags/lifecycle/v2/000000003"}
    elif problem == "foreign-ref":
        kwargs["extra_refs"] = [{"ref": "refs/tags/lifecycle/v2/latest",
                                 "object": {"type": "tag", "sha": "a" * 40}}]
    elif problem == "duplicate":
        kwargs["extra_refs"] = [{"ref": state["ledger"]["entries"][0]["ref"],
                                 "object": {"type": "tag", "sha": "b" * 40}}]
    elif problem == "tag-mismatch":
        kwargs["tag_override"] = {"tag": "lifecycle/v2/000000009"}
    api = api_for(state, **kwargs)
    if problem == "error":
        def api(path, *, missing_ok=False):
            raise ledger_reader.LedgerError("Lifecycle ledger unavailable (HTTP 502)")
    elif problem == "empty":
        api = lambda path, *, missing_ok=False: []  # noqa: E731
    elif problem == "not-list":
        api = lambda path, *, missing_ok=False: {"message": "Not Found"}  # noqa: E731
    repository = "someone/else" if problem == "wrong-repository" else v.REPOSITORY
    with pytest.raises(ledger_reader.LedgerError):
        ledger_reader.fetch_ledger(repository, api=api)


def test_reader_and_verifier_share_namespace_contract():
    assert ledger_reader.REF_PREFIX == v.LEDGER_REF_PREFIX
    assert ledger_reader.REF.pattern == v.LEDGER_REF.pattern
    assert ledger_reader.MAX_ENTRIES == v.MAX_LEDGER_ENTRIES
    assert ledger_reader.REPOSITORY == v.REPOSITORY


# --- Owner signing helper (offline) -----------------------------------------

def test_owner_signing_cli_genesis_then_next(tmp_path):
    key = Ed25519PrivateKey.generate()
    (tmp_path / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (tmp_path / "pub.pem").write_text(pem(key), encoding="ascii")
    trust = trust_doc()
    (tmp_path / "trust.json").write_text(json.dumps(trust), encoding="utf-8")
    run = lambda *args: subprocess.run(  # noqa: E731
        [sys.executable, "-m", "scripts.owner_lifecycle_sign", *args],
        cwd=ROOT, capture_output=True, text=True, check=False)
    entry = run("policy-entry", "--public-key", str(tmp_path / "pub.pem"),
                "--key-id", "owner-lifecycle-synthetic", "--valid-from", "1")
    assert entry.returncode == 0, entry.stderr
    policy = lf.key_policy(json.loads(entry.stdout))
    (tmp_path / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    common = ["--private-key", str(tmp_path / "key.pem"), "--key-id",
              "owner-lifecycle-synthetic", "--key-policy", str(tmp_path / "policy.json"),
              "--trust", str(tmp_path / "trust.json")]
    first = run("issue", *common, "--genesis", "--output-dir", str(tmp_path / "one"))
    assert first.returncode == 0, first.stderr
    assert "lifecycle/v2/000000001" in first.stdout
    unauthenticated = run("issue", *common, "--previous-lifecycle",
                          str(tmp_path / "one/lifecycle.json"), "--revoke", DOC,
                          "--output-dir", str(tmp_path / "two"))
    assert unauthenticated.returncode != 0 and "--checkpoint" in unauthenticated.stderr
    assert not (tmp_path / "two").exists()
    second = run("issue", *common, "--previous-lifecycle",
                 str(tmp_path / "one/lifecycle.json"),
                 "--previous-signature", str(tmp_path / "one/lifecycle.sig"),
                 "--checkpoint", str(tmp_path / "one/checkpoint.json"),
                 "--revoke", DOC, "--output-dir", str(tmp_path / "two"))
    assert second.returncode == 0, second.stderr
    chain = []
    for name in ("one", "two"):
        message = (tmp_path / name / "ledger-tag-message.txt").read_text()
        lifecycle, signature = v.parse_ledger_message(message)
        chain.append((lifecycle, signature))
    delivered = json.loads((tmp_path / "two/delivery-variables.json").read_text())
    assert set(delivered) == {"SECURITY_DISPOSITION_TRUST_B64",
                              "SECURITY_DISPOSITION_LIFECYCLE_B64",
                              "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64",
                              "SECURITY_DISPOSITION_LIFECYCLE_SHA256"}
    state = {"lifecycle": v.load_json(tmp_path / "two/lifecycle.json"),
             "lifecycle_signature": (tmp_path / "two/lifecycle.sig").read_text(),
             "trust": trust, "key_policy": policy,
             "ledger": lf.ledger_snapshot(chain)}
    owner = check(state, now=datetime.now(timezone.utc))
    assert owner["lifecycle_sequence"] == 2 and owner["revoked_document_sha256"] == [DOC]
    refused = run("issue", *common, "--genesis", "--output-dir", str(tmp_path / "one"))
    assert refused.returncode != 0  # never overwrites an issued record


def test_owner_signing_helper_never_reaches_network_or_ci():
    source = (ROOT / "scripts/owner_lifecycle_sign.py").read_text()
    for forbidden in ("urllib", "requests", "GH_TOKEN", "subprocess", "git push"):
        assert forbidden not in source
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        assert "owner_lifecycle_sign" not in workflow.read_text()


# --- Enforcement at every B / C / R4 / R5 acceptance point -------------------

ACCEPTANCE_POINTS = {
    "security-disposition-review.yml": ("verify", "verify_security_dispositions.py verify",
                                        ("--key-policy", "--ledger")),
    "trivy-digest-security.yml": ("finalize", "verify_security_dispositions.py verify",
                                  ("--key-policy", "--ledger")),
    "ghcr-verify.yml": ("verify", "scripts.r4_release_ready",
                        ("--key-policy-path", "--ledger-path")),
}
EXPECTED_PERMISSIONS = {
    "security-disposition-review.yml": {"contents": "read", "actions": "read",
                                        "attestations": "write", "id-token": "write"},
    "trivy-digest-security.yml": {"contents": "read", "actions": "read",
                                  "packages": "read", "attestations": "write",
                                  "id-token": "write"},
    "ghcr-verify.yml": {"contents": "read", "actions": "read", "packages": "read",
                        "issues": "read", "security-events": "read",
                        "vulnerability-alerts": "read",  # Issue #186
                        "id-token": "write", "attestations": "write"},
}


@pytest.mark.parametrize("name", sorted(ACCEPTANCE_POINTS))
def test_every_workflow_acceptance_point_requires_pinned_policy_and_ledger(name):
    job_name, verifier_call, flags = ACCEPTANCE_POINTS[name]
    workflow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
    job = workflow["jobs"][job_name]
    assert job["permissions"] == EXPECTED_PERMISSIONS[name]
    runs = [step.get("run", "") for step in job["steps"]]
    fetch = [i for i, r in enumerate(runs) if "scripts.lifecycle_ledger fetch" in r]
    policy = [i for i, r in enumerate(runs)
              if 'git show "$GITHUB_SHA:security/disposition-owner-keys.json"' in r]
    verify = [i for i, r in enumerate(runs) if verifier_call in r]
    assert len(fetch) == 1 and len(policy) == 1 and len(verify) == 1
    assert fetch[0] < verify[0] and policy[0] < verify[0]
    for flag in flags:
        assert flag + ' "$RUNNER_TEMP/owner-lifecycle/' in runs[verify[0]]
    fetch_step = job["steps"][fetch[0]]
    assert fetch_step["env"]["GH_TOKEN"] == "${{ github.token }}"
    # Lifecycle inputs stay out of the worktree where artifacts are extracted.
    assert "owner-lifecycle" not in json.dumps(workflow.get("on", {}))


def test_no_workflow_triggers_on_tag_pushes():
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        data = yaml.safe_load(workflow.read_text())
        triggers = data.get("on", data.get(True, {}))
        push = triggers.get("push") if isinstance(triggers, dict) else None
        assert not (isinstance(push, dict) and "tags" in push), workflow.name


def test_r5_reads_pinned_policy_from_source_object_not_worktree():
    source = (ROOT / "scripts/release_publication.py").read_text()
    assert '["git", "show", source_sha + ":" + KEY_POLICY_PATH]' in source
    assert '"--key-policy", str(review / "key-policy.json")' in source
    assert '"--ledger", str(review / "ledger.json")' in source


# --- Signed R4 envelope compatibility ----------------------------------------

def test_signed_review_result_schema_unchanged():
    from scripts import release_publication as r5
    assert r5.RESULT_FIELDS == {
        "schema_version", "decision", "disposition_document_sha256",
        "lifecycle_sha256", "source_sha", "release_lock_sha256", "r3_run_id",
        "scan_run_id", "reviewed_at", "expires_at", "cleared_finding_count",
        "image_count"}
    assert r5.RELEASE_READY_SCHEMA == "foxden.r4.release-ready.v1"
