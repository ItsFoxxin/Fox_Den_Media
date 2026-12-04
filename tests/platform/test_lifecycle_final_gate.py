"""F-04 review corrections: final gate, authenticated predecessor, tag target.

Synthetic keys, synthetic ledgers and mocked GitHub responses only. Nothing
here reaches GitHub, real owner keys or the real ledger namespace.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import shlex
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
import yaml

from scripts import lifecycle_final_gate as gate
from scripts import lifecycle_ledger as ledger_reader
from scripts import owner_lifecycle_sign as signer
from scripts import r4_release_ready as consumer
from scripts import verify_security_dispositions as v
import lifecycle_fixtures as lf
from test_lifecycle_ledger import trust_doc
from test_r4_integrated_v2_consumer import evidence as r4_evidence

ROOT = Path(__file__).resolve().parents[2]
SOURCE = "a" * 40
ADVANCED = "b" * 40
NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
DOC = "sha256:" + "d" * 64


# --- Mocked GitHub: live main, ledger refs, tag objects, delivery variables --

class FakeGitHub:
    """Mutable synthetic repository state; mutations can run mid-gate."""

    def __init__(self, state, main=SOURCE):
        self.ledger = state["ledger"]
        self.main = main
        self.successor = None
        self.fail = None
        self.calls = []
        self.on_call = {}  # call index -> callback, to change state mid-read
        self.variables = None

    def __call__(self, path, *, missing_ok=False, token=None):
        index = len(self.calls)
        self.calls.append(path)
        if index in self.on_call:
            self.on_call.pop(index)(self)
        if self.fail and self.fail in path:
            raise ledger_reader.LedgerError("Lifecycle ledger unavailable (HTTP 502)")
        prefix = "repos/" + v.REPOSITORY + "/"
        assert path.startswith(prefix), path
        rest = path[len(prefix):]
        if rest == "git/ref/heads/main":
            return {"ref": "refs/heads/main",
                    "object": {"type": "commit", "sha": self.main}}
        if rest == "git/matching-refs/tags/lifecycle/v2/":
            return [{"ref": e["ref"], "object": {"type": e["target_type"],
                                                  "sha": e["tag_object_sha"]}}
                    for e in self.ledger["entries"]]
        if rest.startswith("git/tags/"):
            sha = rest[len("git/tags/"):]
            entry = next(e for e in self.ledger["entries"] if e["tag_object_sha"] == sha)
            return {"sha": sha, "tag": entry["ref"][len("refs/tags/"):],
                    "message": entry["message"],
                    "object": {"type": entry["tag_target_type"],
                               "sha": entry["tag_target_sha"]}}
        if rest.startswith("git/ref/tags/lifecycle/v2/"):
            assert missing_ok
            return self.successor
        if rest.startswith("actions/variables/"):
            name = rest[len("actions/variables/"):]
            return {"name": name, "value": self.variables[name]}
        raise AssertionError(path)


def delivered(state):
    lifecycle = v.canonical(state["lifecycle"])
    signature = state["lifecycle_signature"] + "\n"
    trust = v.canonical(state["trust"])
    return lifecycle, signature, trust


def variables_for(state):
    lifecycle, signature, trust = delivered(state)
    return {"SECURITY_DISPOSITION_TRUST_B64": base64.b64encode(trust).decode(),
            "SECURITY_DISPOSITION_LIFECYCLE_B64": base64.b64encode(lifecycle).decode(),
            "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64":
                base64.b64encode(signature.encode()).decode(),
            "SECURITY_DISPOSITION_LIFECYCLE_SHA256":
                "sha256:" + hashlib.sha256(lifecycle).hexdigest()}


def recorded(state, now=NOW):
    return v.verify_owner_state(
        lifecycle=state["lifecycle"], lifecycle_signature=state["lifecycle_signature"],
        trust=state["trust"], key_policy=state["key_policy"], ledger=state["ledger"],
        now=now)


def source_policy_for(policy_by_commit):
    def show(commit, path):
        assert path == gate.KEY_POLICY_PATH
        return policy_by_commit[commit]
    return show


def run_gate(state, github, *, owner_state=None, policy_bytes=None,
             source_policies=None, bound=None, now=NOW, live=False,
             workflow_sha=SOURCE, delivered_state=None):
    lifecycle, signature, trust = delivered(delivered_state or state)
    policy_bytes = policy_bytes or v.canonical(state["key_policy"])
    owner_state = owner_state or recorded(state)
    return gate.final_gate(
        repository=v.REPOSITORY, source_sha=SOURCE, workflow_sha=workflow_sha,
        key_policy_bytes=policy_bytes, lifecycle_bytes=lifecycle,
        lifecycle_signature=signature, trust_bytes=trust,
        owner_state=owner_state,
        bound_results=bound if bound is not None else
        [{"lifecycle_sha256": owner_state["lifecycle_sha256"]}],
        api=github,
        source_policy=source_policy_for(source_policies or
                                        {SOURCE: v.canonical(state["key_policy"])}),
        delivery_api=github if live else None, now=now)


def blocked(match, *args, **kwargs):
    with pytest.raises(gate.FinalGateError, match=match):
        run_gate(*args, **kwargs)


def history(length=2, now=NOW, **kwargs):
    return lf.owner_state(trust_doc(), now=now, length=length, **kwargs)


def test_gate_passes_only_when_source_policy_and_ledger_are_unchanged():
    state = history()
    github = FakeGitHub(state)
    fresh = run_gate(state, github)
    assert fresh == recorded(state)
    main_reads = [c for c in github.calls if c.endswith("git/ref/heads/main")]
    assert len(main_reads) == 2  # before and after the final ledger read
    assert github.calls[0].endswith("git/ref/heads/main")
    assert github.calls[-1].endswith("git/ref/heads/main")


# --- F04-01: source and key-policy freshness at the final boundary ---------

def test_f0401_main_advanced_with_unchanged_policy_rejected():
    state = history()
    policy = v.canonical(state["key_policy"])
    github = FakeGitHub(state, main=ADVANCED)
    blocked("main advanced after preflight", state, github,
            source_policies={SOURCE: policy, ADVANCED: policy})


def test_f0401_main_advanced_with_changed_policy_rejected():
    state = history()
    new_key = Ed25519PrivateKey.generate()
    rotated = lf.key_policy(*state["key_policy"]["keys"],
                            signer.policy_entry(new_key.public_key(), "owner-lifecycle-b", 3),
                            version=2)
    github = FakeGitHub(state, main=ADVANCED)
    blocked("main advanced after preflight", state, github,
            source_policies={SOURCE: v.canonical(state["key_policy"]),
                             ADVANCED: v.canonical(rotated)})


def test_f0401_main_advances_during_final_ledger_read_rejected():
    state = history()
    github = FakeGitHub(state)
    # Call 0 is the first main read; advance main while the ledger is read.
    github.on_call[2] = lambda gh: setattr(gh, "main", ADVANCED)
    blocked("main advanced after preflight", state, github)


def test_f0401_policy_used_differs_from_source_policy_rejected():
    state = history()
    other = lf.key_policy(signer.policy_entry(
        Ed25519PrivateKey.generate().public_key(), "owner-lifecycle-x", 1))
    blocked("differs from the authenticated source policy", state, FakeGitHub(state),
            policy_bytes=v.canonical(other))


def test_f0401_stale_policy_identity_in_recorded_state_rejected():
    state = history()
    stale = {**recorded(state), "key_policy_sha256": "sha256:" + "e" * 64}
    blocked("Stale owner key policy", state, FakeGitHub(state), owner_state=stale,
            bound=[{"lifecycle_sha256": stale["lifecycle_sha256"]}])


def test_f0401_workflow_commit_must_be_source():
    state = history()
    blocked("not the authenticated source commit", state, FakeGitHub(state),
            workflow_sha=ADVANCED)


# --- F04-02: late ledger revalidation --------------------------------------

def test_f0402_ledger_advanced_after_verification_rejected():
    state = history()
    github = FakeGitHub(state)
    github.ledger = lf.extend(state, issued_at=NOW - timedelta(minutes=5))["ledger"]
    blocked("Rolled-back lifecycle", state, github)


def test_f0402_ledger_and_delivery_advanced_together_do_not_replace_identity():
    state = history()
    newer = lf.extend(state, issued_at=NOW - timedelta(minutes=5), revoke=[DOC])
    github = FakeGitHub(newer)
    # The fresh state is genuine and consistent, but it is not the state the
    # result was produced with: the result must be re-produced, not relabelled.
    blocked("ledger head changed after verification", state, github,
            delivered_state=newer, owner_state=recorded(state))


def test_f0402_late_expiration_rejected():
    state = history()
    expires = v.timestamp(state["lifecycle"]["expires_at"])
    blocked("stale or future lifecycle", state, FakeGitHub(state), now=expires)


def test_f0402_trust_changed_after_verification_rejected():
    state = history()
    swapped = {**state, "trust": trust_doc()}
    blocked("not the owner-bound current trust", state, FakeGitHub(state),
            delivered_state=swapped)


def test_f0402_live_delivery_copy_changed_rejected_in_r4_mode():
    state = history()
    github = FakeGitHub(state)
    github.variables = variables_for(state)
    run_gate(state, github, live=True)
    other = lf.extend(state, issued_at=NOW - timedelta(minutes=5))
    github = FakeGitHub(state)
    github.variables = variables_for(other)
    blocked("Delivery copies changed", state, github, live=True)


def test_f0402_live_delivery_variable_unavailable_rejected():
    state = history()
    github = FakeGitHub(state)
    github.variables = variables_for(state)
    github.fail = "actions/variables/SECURITY_DISPOSITION_LIFECYCLE_SIG_B64"
    blocked("Live delivery variable unavailable", state, github, live=True)


@pytest.mark.parametrize("failure", ["git/ref/heads/main", "matching-refs",
                                     "git/tags/", "git/ref/tags/lifecycle"])
def test_f0402_unavailable_reads_rejected(failure):
    state = history()
    github = FakeGitHub(state)
    github.fail = failure
    with pytest.raises(gate.FinalGateError):
        run_gate(state, github)


def test_f0402_incomplete_or_truncated_listing_rejected():
    state = history(length=3)
    github = FakeGitHub(state)
    github.successor = {"ref": "refs/tags/lifecycle/v2/000000004"}
    blocked("incomplete", state, github)
    # A listing truncated by pagination looks like an older head; the
    # successor probe finds the next record and fails closed.
    truncated = FakeGitHub(state)
    truncated.ledger = {**state["ledger"], "entries": state["ledger"]["entries"][:2]}
    truncated.successor = {"ref": "refs/tags/lifecycle/v2/000000003"}
    blocked("incomplete", state, truncated)


def test_f0402_bound_result_must_carry_recorded_lifecycle():
    state = history()
    blocked("bound to a different lifecycle", state, FakeGitHub(state),
            bound=[{"lifecycle_sha256": "sha256:" + "f" * 64}])


def test_f0402_history_is_still_fully_verified_at_the_final_read():
    state = history(length=3)
    github = FakeGitHub(state)
    entries = [dict(e) for e in state["ledger"]["entries"]]
    header, body, sig = entries[0]["message"].rstrip("\n").split("\n")
    flipped = sig[:10] + ("B" if sig[10] != "B" else "C") + sig[11:]
    entries[0]["message"] = header + "\n" + body + "\n" + flipped + "\n"
    github.ledger = {**state["ledger"], "entries": entries}
    blocked("signature", state, github)


def test_f0402_r4_integration_initial_state_then_ledger_advance(tmp_path):
    """R4 assembler state feeds the gate; a mid-run ledger change blocks."""
    case = r4_evidence(tmp_path)
    inputs = dict(
        security=case["contract"], lock=case["lock"], scanner=case["scanner"],
        ledger=case["policy"], source=lf_source(case), r3_id=113, scan_id=235,
        review_id=236, scan_actor="github:scan-bot", security_dir=case["final"],
        scan_dir=case["scan"], policy_path=case["source_policy"],
        review_dir=case["review"], trust_path=case["trust"] / "trust.json",
        lifecycle_path=case["trust"] / "lifecycle.json",
        lifecycle_signature_path=case["trust"] / "lifecycle.sig",
        key_policy_path=case["trust"] / "key-policy.json",
        ledger_path=case["trust"] / "ledger.json")
    _, _, owner_state = consumer.revalidate_with_owner_state(**inputs)
    state = {**case["owner_lifecycle"], "trust": case["trust_doc"]}
    now = datetime.now(timezone.utc)
    github = FakeGitHub(state, main=lf_source(case))
    passed = gate.final_gate(
        repository=v.REPOSITORY, source_sha=lf_source(case),
        workflow_sha=lf_source(case),
        key_policy_bytes=(case["trust"] / "key-policy.json").read_bytes(),
        lifecycle_bytes=(case["trust"] / "lifecycle.json").read_bytes(),
        lifecycle_signature=(case["trust"] / "lifecycle.sig").read_text(),
        trust_bytes=(case["trust"] / "trust.json").read_bytes(),
        owner_state=owner_state, bound_results=[], api=github,
        source_policy=lambda commit, path: (case["trust"] / "key-policy.json").read_bytes(),
        now=now)
    assert passed == owner_state
    github.ledger = lf.extend(state, issued_at=now - timedelta(minutes=1))["ledger"]
    with pytest.raises(gate.FinalGateError, match="Rolled-back"):
        gate.final_gate(
            repository=v.REPOSITORY, source_sha=lf_source(case),
            workflow_sha=lf_source(case),
            key_policy_bytes=(case["trust"] / "key-policy.json").read_bytes(),
            lifecycle_bytes=(case["trust"] / "lifecycle.json").read_bytes(),
            lifecycle_signature=(case["trust"] / "lifecycle.sig").read_text(),
            trust_bytes=(case["trust"] / "trust.json").read_bytes(),
            owner_state=owner_state, bound_results=[], api=github,
            source_policy=lambda commit, path: (case["trust"] / "key-policy.json").read_bytes(),
            now=now)


def lf_source(case):
    return case["context"]["source_sha"]


def test_r4_owner_state_output_must_stay_outside_signed_bundle(tmp_path):
    with pytest.raises(consumer.ReleaseEvidenceError, match="outside the release-ready"):
        consumer.assemble_bundle(
            source=SOURCE, r3_id=1, r4_id=1, scan_id=1, review_id=1,
            scan_actor="github:x", acceptance_id=1, approval_issue=1,
            security_dir=tmp_path, scan_dir=tmp_path, review_dir=tmp_path,
            trust_path=tmp_path, lifecycle_path=tmp_path,
            lifecycle_signature_path=tmp_path, key_policy_path=tmp_path,
            ledger_path=tmp_path, candidates_dir=tmp_path, provenance_dir=tmp_path,
            integration_path=tmp_path, acceptance_dir=tmp_path, issue_path=tmp_path,
            comments_path=tmp_path, alerts_dir=tmp_path, compose_path=tmp_path,
            policy_path=tmp_path, output=tmp_path / "bundle",
            owner_state_output=tmp_path / "bundle" / "owner-state.json")


# --- F04-05: annotated-tag target contract ----------------------------------

@pytest.mark.parametrize("target_type,target_sha", [
    ("tree", "c" * 40), ("blob", "c" * 40), ("tag", "c" * 40), (None, "c" * 40),
    ("commit", "C" * 40), ("commit", "c" * 39), ("commit", "c" * 64),
    ("commit", None), ("commit", 7),
])
def test_f0405_malformed_tag_target_rejected(target_type, target_sha):
    state = history(length=2)
    entries = [dict(e) for e in state["ledger"]["entries"]]
    entries[0].update(tag_target_type=target_type, tag_target_sha=target_sha)
    with pytest.raises(v.DispositionError, match="tag target"):
        recorded({**state, "ledger": {**state["ledger"], "entries": entries}})


def test_f0405_reader_passes_nested_target_and_rejects_missing_object():
    state = history(length=2)
    github = FakeGitHub(state)
    snapshot = ledger_reader.fetch_ledger(v.REPOSITORY, api=github)
    assert snapshot == state["ledger"]
    assert all(e["tag_target_type"] == "commit" for e in snapshot["entries"])

    def no_object(path, *, missing_ok=False):
        result = github(path, missing_ok=missing_ok)
        if "/git/tags/" in path:
            result = {k: val for k, val in result.items() if k != "object"}
        return result
    with pytest.raises(ledger_reader.LedgerError):
        ledger_reader.fetch_ledger(v.REPOSITORY, api=no_object)


def test_f0405_historical_targets_need_not_equal_current_main():
    state = history(length=3)
    targets = {e["tag_target_sha"] for e in state["ledger"]["entries"]}
    assert len(targets) == 3 and SOURCE not in targets
    assert run_gate(state, FakeGitHub(state))["lifecycle_sequence"] == 3


# --- F04-03: authenticated offline predecessor ------------------------------

def authenticate(state, previous=None, signature=None, checkpoint=None,
                 snapshot=None, policy=None):
    previous = previous or state["lifecycle"]
    return signer.authenticate_predecessor(
        previous=previous,
        previous_signature=signature or state["lifecycle_signature"] + "\n",
        checkpoint=checkpoint or signer.checkpoint_for(previous),
        pinned=v.validate_key_policy(policy or state["key_policy"]),
        ledger_snapshot=snapshot)


def test_f0403_valid_expired_predecessor_with_checkpoint_accepted():
    state = history()
    expired = v.timestamp(state["lifecycle"]["expires_at"]) + timedelta(days=3)
    authenticate(state)
    successor = signer.build_lifecycle(
        previous=state["lifecycle"], key_id=lf.KEY_ID, key_policy=state["key_policy"],
        trust=state["trust"], issued_at=expired, revoke=[DOC])
    assert successor["sequence"] == 3
    assert successor["previous_lifecycle_sha256"] == v.canonical_digest(state["lifecycle"])


def test_f0403_unauthenticated_predecessor_rejected():
    state = history()
    other = Ed25519PrivateKey.generate()
    with pytest.raises(v.DispositionError, match="signature"):
        authenticate(state, signature=signer.sign_lifecycle(other, state["lifecycle"]))
    forged = {**state["lifecycle"], "trust_sha256": "sha256:" + "7" * 64}
    with pytest.raises(v.DispositionError):
        authenticate(state, previous=forged,
                     checkpoint=signer.checkpoint_for(forged))


def test_f0403_predecessor_signed_by_unpinned_key_rejected():
    state = history()
    rogue = lf.owner_state(state["trust"], now=NOW, length=2)  # different key
    with pytest.raises(v.DispositionError, match="signature"):
        authenticate(state, previous=rogue["lifecycle"],
                     signature=rogue["lifecycle_signature"],
                     checkpoint=signer.checkpoint_for(rogue["lifecycle"]))


def test_f0403_validly_signed_stale_predecessor_rejected():
    state = history(length=3)
    old, old_sig = state["chain"][0]
    with pytest.raises(v.DispositionError, match="Stale predecessor"):
        authenticate(state, previous=old, signature=old_sig,
                     checkpoint=signer.checkpoint_for(state["lifecycle"]))


def test_f0403_validly_signed_conflicting_predecessor_rejected():
    state = history(length=2)
    base = {**state, "chain": state["chain"][:1]}
    fork = lf.extend(base, issued_at=NOW - timedelta(minutes=10), supersede=[DOC])
    assert fork["lifecycle"]["sequence"] == state["lifecycle"]["sequence"]
    with pytest.raises(v.DispositionError, match="conflicts with the trusted checkpoint"):
        authenticate(state, previous=fork["lifecycle"],
                     signature=fork["lifecycle_signature"],
                     checkpoint=signer.checkpoint_for(state["lifecycle"]))


def test_f0403_newer_predecessor_needs_snapshot_containing_checkpoint():
    state = history(length=3)
    checkpoint = signer.checkpoint_for(state["chain"][1][0])
    with pytest.raises(v.DispositionError, match="newer than the trusted checkpoint"):
        authenticate(state, checkpoint=checkpoint)
    authenticate(state, checkpoint=checkpoint, snapshot=state["ledger"])
    foreign = {**checkpoint, "lifecycle_sha256": "sha256:" + "9" * 64}
    with pytest.raises(v.DispositionError, match="does not contain the trusted checkpoint"):
        authenticate(state, checkpoint=foreign, snapshot=state["ledger"])
    beyond = {**checkpoint, "sequence": 7}
    with pytest.raises(v.DispositionError, match="does not contain the trusted checkpoint"):
        authenticate(state, checkpoint=beyond, snapshot=state["ledger"])


def test_f0403_predecessor_must_be_snapshot_head():
    state = history(length=3)
    old, old_sig = state["chain"][1]
    with pytest.raises(v.DispositionError, match="not the head"):
        authenticate(state, previous=old, signature=old_sig,
                     checkpoint=signer.checkpoint_for(state["chain"][0][0]),
                     snapshot=state["ledger"])


def test_f0403_snapshot_history_is_fully_verified():
    state = history(length=3)
    entries = [dict(e) for e in state["ledger"]["entries"]]
    entries[1]["tag_target_type"] = "tree"
    with pytest.raises(v.DispositionError):
        authenticate(state, checkpoint=signer.checkpoint_for(state["chain"][0][0]),
                     snapshot={**state["ledger"], "entries": entries})


def test_f0403_key_rotation_predecessor_under_retired_key_accepted():
    key_a = Ed25519PrivateKey.generate()
    state = lf.owner_state(trust_doc(), now=NOW, length=2, key=key_a, revoke=[DOC])
    key_b = Ed25519PrivateKey.generate()
    entry_a = dict(state["key_policy"]["keys"][0], revoked_from_sequence=3)
    rotated = lf.key_policy(entry_a, signer.policy_entry(
        key_b.public_key(), "owner-lifecycle-b", 3), version=2)
    authenticate(state, policy=rotated)  # predecessor 2 still verifies under A
    nxt = lf.extend(state, issued_at=NOW, key=key_b, key_id="owner-lifecycle-b",
                    policy=rotated)
    assert nxt["lifecycle"]["revoked_document_sha256"] == [DOC]
    owner = v.verify_owner_state(
        lifecycle=nxt["lifecycle"], lifecycle_signature=nxt["lifecycle_signature"],
        trust=nxt["trust"], key_policy=rotated, ledger=nxt["ledger"],
        now=NOW + timedelta(minutes=1))
    assert owner["owner_key_id"] == "owner-lifecycle-b"
    # The retired key cannot sign the successor.
    by_a = {**nxt["lifecycle"], "owner_key_id": lf.KEY_ID}
    with pytest.raises(v.DispositionError, match="not valid for this lifecycle sequence"):
        v.verify_lifecycle_signature(by_a, signer.sign_lifecycle(key_a, by_a),
                                     v.validate_key_policy(rotated))


def test_f0403_cli_requires_checkpoint_and_preserves_revocations(tmp_path):
    from cryptography.hazmat.primitives import serialization
    import subprocess
    key = Ed25519PrivateKey.generate()
    (tmp_path / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    policy = lf.key_policy(signer.policy_entry(key.public_key(), "owner-lifecycle-cli", 1))
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    (tmp_path / "trust.json").write_text(json.dumps(trust_doc()))
    common = ["--private-key", str(tmp_path / "key.pem"), "--key-id",
              "owner-lifecycle-cli", "--key-policy", str(tmp_path / "policy.json"),
              "--trust", str(tmp_path / "trust.json")]

    def run(*args):
        return subprocess.run([sys.executable, "-m", "scripts.owner_lifecycle_sign",
                               "issue", *common, *args], cwd=ROOT,
                              capture_output=True, text=True, check=False)

    assert run("--genesis", "--revoke", DOC, "--output-dir", str(tmp_path / "1")).returncode == 0
    assert json.loads((tmp_path / "1/checkpoint.json").read_text())["sequence"] == 1
    bad_genesis = run("--genesis", "--checkpoint", str(tmp_path / "1/checkpoint.json"),
                      "--output-dir", str(tmp_path / "g"))
    assert bad_genesis.returncode != 0 and not (tmp_path / "g").exists()
    previous = ["--previous-lifecycle", str(tmp_path / "1/lifecycle.json"),
                "--previous-signature", str(tmp_path / "1/lifecycle.sig")]
    assert run(*previous, "--output-dir", str(tmp_path / "x")).returncode != 0
    ok = run(*previous, "--checkpoint", str(tmp_path / "1/checkpoint.json"),
             "--output-dir", str(tmp_path / "2"))
    assert ok.returncode == 0, ok.stderr
    second = json.loads((tmp_path / "2/lifecycle.json").read_text())
    assert second["sequence"] == 2 and second["revoked_document_sha256"] == [DOC]
    # Stale: issuing from record 1 again, against checkpoint 2, is refused.
    stale = run(*previous, "--checkpoint", str(tmp_path / "2/checkpoint.json"),
                "--output-dir", str(tmp_path / "3"))
    assert stale.returncode != 0 and "Stale predecessor" in stale.stderr
    # No overwrite of an issued output directory.
    again = run(*previous, "--checkpoint", str(tmp_path / "1/checkpoint.json"),
                "--output-dir", str(tmp_path / "2"))
    assert again.returncode != 0
    assert json.loads((tmp_path / "2/lifecycle.json").read_text()) == second


# --- Workflow enforcement: the exact gate step guards each attestation ------

GATED = {
    "security-disposition-review.yml": {
        "job": "verify", "producer": "verify_security_dispositions.py verify",
        "lifecycle": "review/lifecycle.json", "bound": ["security/disposition-verification.json"],
        "live": False},
    "trivy-digest-security.yml": {
        "job": "finalize", "producer": "verify_security_dispositions.py verify",
        "lifecycle": "trusted/lifecycle.json",
        "bound": ["security/review/disposition-verification.json",
                  "trusted/revalidated.json"], "live": False},
    "ghcr-verify.yml": {
        "job": "verify", "producer": "scripts.r4_release_ready",
        "lifecycle": "governance/disposition-lifecycle.json", "bound": [],
        "live": True},
}
STATE = '"$RUNNER_TEMP/owner-lifecycle/owner-state.json"'


def gate_command(run):
    joined = run.replace("\\\n", " ")
    line = next(l for l in joined.splitlines() if "scripts.lifecycle_final_gate" in l)
    return shlex.split(line.strip())


@pytest.mark.parametrize("name", sorted(GATED))
def test_gate_step_is_last_before_attestation_and_wired_to_recorded_state(name):
    spec = GATED[name]
    workflow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
    steps = workflow["jobs"][spec["job"]]["steps"]
    attest = [i for i, s in enumerate(steps)
              if str(s.get("uses", "")).startswith("actions/attest@")]
    gates = [i for i, s in enumerate(steps)
             if "scripts.lifecycle_final_gate" in s.get("run", "")]
    producers = [i for i, s in enumerate(steps) if spec["producer"] in s.get("run", "")]
    assert len(attest) == 1 and len(gates) == 1 and len(producers) == 1
    assert gates[0] == attest[0] - 1 and producers[0] < gates[0]
    assert "--owner-state-output " + STATE in steps[producers[0]]["run"]
    step = steps[gates[0]]
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert step["env"]["SOURCE_SHA"] == "${{ inputs.source_sha }}"
    assert 'git diff --quiet "$GITHUB_SHA" -- scripts' in step["run"]
    assert "git status --porcelain --untracked-files=all -- scripts" in step["run"]
    argv = gate_command(step["run"])
    assert argv[:3] == ["python", "-m", "scripts.lifecycle_final_gate"]
    pairs = {argv[i]: argv[i + 1] for i in range(3, len(argv) - 1)
             if argv[i].startswith("--") and not argv[i + 1].startswith("--")}
    assert pairs["--source-sha"] == "$SOURCE_SHA"
    assert pairs["--owner-state"] == "$RUNNER_TEMP/owner-lifecycle/owner-state.json"
    assert pairs["--key-policy"] == "$RUNNER_TEMP/owner-lifecycle/key-policy.json"
    assert pairs["--lifecycle"] == spec["lifecycle"]
    bound = [argv[i + 1] for i, a in enumerate(argv) if a == "--bound-result"]
    assert bound == spec["bound"]
    subjects = str(steps[attest[0]]["with"]["subject-path"])
    for path in bound:
        if path.startswith("security/"):
            assert path in subjects  # the gate guards the attested bytes
    assert ("--live-delivery-copies" in argv) is spec["live"]
    if spec["live"]:
        assert step["env"]["STATE_READ_TOKEN"] == \
            "${{ secrets.SECURITY_DISPOSITION_STATE_READ_TOKEN }}"
    else:
        assert "secrets." not in json.dumps(step)


@pytest.mark.parametrize("name", sorted(GATED))
def test_workflow_gate_command_blocks_when_main_advances(name, tmp_path, monkeypatch):
    """Run the exact argv from the workflow against mocked GitHub state."""
    spec = GATED[name]
    workflow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
    step = next(s for s in workflow["jobs"][spec["job"]]["steps"]
                if "scripts.lifecycle_final_gate" in s.get("run", ""))
    now = datetime.now(timezone.utc).replace(microsecond=0)
    state = history(now=now)
    lifecycle, signature, trust = delivered(state)
    owner = recorded(state, now=now)
    runner = tmp_path / "runner"
    (runner / "owner-lifecycle").mkdir(parents=True)
    (runner / "owner-lifecycle/key-policy.json").write_bytes(v.canonical(state["key_policy"]))
    (runner / "owner-lifecycle/owner-state.json").write_bytes(v.canonical(owner))
    argv = []
    for arg in gate_command(step["run"])[2:]:
        argv.append(arg.replace("$RUNNER_TEMP", str(runner))
                    .replace("$GITHUB_REPOSITORY", v.REPOSITORY)
                    .replace("$SOURCE_SHA", SOURCE))
    work = tmp_path / "work"
    pairs = {argv[i]: argv[i + 1] for i in range(len(argv) - 1) if argv[i].startswith("--")}
    for flag, data in (("--lifecycle", lifecycle), ("--lifecycle-signature", signature.encode()),
                       ("--trust", trust)):
        target = work / pairs[flag]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    for path in spec["bound"]:
        target = work / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(v.canonical({"lifecycle_sha256": owner["lifecycle_sha256"]}))
    github = FakeGitHub(state)
    github.variables = variables_for(state)
    monkeypatch.chdir(work)
    monkeypatch.setenv("GITHUB_SHA", SOURCE)
    monkeypatch.setenv("STATE_READ_TOKEN", "synthetic-token")
    monkeypatch.setattr(ledger_reader, "github_api", github)
    monkeypatch.setattr(gate, "git_show",
                        lambda commit, path: v.canonical(state["key_policy"]))
    monkeypatch.setattr(sys, "argv", argv)
    assert gate.main() == 0
    github.main = ADVANCED
    assert gate.main() == 1
    github.main = SOURCE
    github.ledger = lf.extend(state, issued_at=now)["ledger"]
    assert gate.main() == 1


# --- Owner decisions D6 / D7: documented limits match enforced behavior -----

DOC_PATH = ROOT / "docs/security/owner-lifecycle-v2.md"


def test_d6_documented_capacity_matches_enforced_limits():
    text = DOC_PATH.read_text()
    assert v.MAX_LEDGER_ENTRIES == ledger_reader.MAX_ENTRIES == 400
    assert v.LEDGER_MAINTENANCE_THRESHOLD == ledger_reader.MAINTENANCE_THRESHOLD == 200
    assert "**Hard cap: 400 records.**" in text
    assert "**Maintenance threshold: 200 records.**" in text
    assert "Before the ledger reaches 300 records" in text
    assert "**Per-stage use.**" in text and "**Aggregate use for the whole release chain.**" in text
    assert "**Sequential execution is not enough.**" in text
    for phrase in ("remaining request capacity", "running or recently run", "window resets"):
        assert phrase in text
    for name in ("compaction", "successor namespace"):
        assert name in text  # documented as not implemented


def test_d6_ledger_above_cap_fails_closed_in_reader_and_verifier():
    state = history(length=1)
    entry = state["ledger"]["entries"][0]
    oversized = {**state["ledger"], "entries": [entry] * (v.MAX_LEDGER_ENTRIES + 1)}
    with pytest.raises(v.DispositionError, match="oversized"):
        recorded({**state, "ledger": oversized})
    refs = [{"ref": v.ledger_ref(i), "object": {"type": "tag", "sha": "c" * 40}}
            for i in range(1, ledger_reader.MAX_ENTRIES + 2)]
    with pytest.raises(ledger_reader.LedgerError, match="oversized"):
        ledger_reader.fetch_ledger(v.REPOSITORY, api=lambda path, **_: refs)


def test_d6_reader_warns_at_maintenance_threshold(tmp_path, monkeypatch, capsys):
    state = history(length=1)
    snapshot = {**state["ledger"],
                "entries": state["ledger"]["entries"] * ledger_reader.MAINTENANCE_THRESHOLD}
    monkeypatch.setattr(ledger_reader, "fetch_ledger", lambda repository: snapshot)
    monkeypatch.setattr(sys, "argv", ["lifecycle_ledger", "fetch", "--repository",
                                      v.REPOSITORY, "--output", str(tmp_path / "l.json")])
    assert ledger_reader.main() == 0
    assert "::warning::Lifecycle ledger has 200 records" in capsys.readouterr().out


def test_d7_recovery_scenarios_and_checkpoint_backups_documented():
    text = DOC_PATH.read_text()
    for heading in ("### Scenario 1: a trusted checkpoint is available",
                    "### Scenario 2: the checkpoint is lost, but an authenticated backup exists",
                    "### Scenario 3: no independently trusted checkpoint exists",
                    "### Checkpoint backups (D7)"):
        assert heading in text
    scenario3 = text[text.index("### Scenario 3"):text.index("## Residual limitations")]
    for phrase in ("separately approved architecture", "new signing authority",
                   "new ledger namespace", "independent review", "No carry-forward"):
        assert phrase in scenario3
    backups = text[text.index("### Checkpoint backups"):text.index("## Interface for F-03")]
    for phrase in ("Independent storage", "Integrity", "Periodic verification",
                   "Recovery testing"):
        assert phrase in backups
    assert "no checkpoint reconstruction from untrusted state" in text


def test_d7_helper_never_derives_checkpoint_from_untrusted_state():
    """A checkpoint must be supplied; the snapshot alone never substitutes."""
    state = history(length=2)
    with pytest.raises(v.DispositionError):
        signer.validate_checkpoint({})
    source = (ROOT / "scripts/owner_lifecycle_sign.py").read_text()
    assert "A successor needs --previous-signature and a trusted --checkpoint" in source
    # A snapshot whose head matches the predecessor is not enough without a
    # checkpoint that the snapshot itself is checked against.
    wrong = {**signer.checkpoint_for(state["chain"][0][0]),
             "lifecycle_sha256": "sha256:" + "8" * 64}
    with pytest.raises(v.DispositionError, match="does not contain the trusted checkpoint"):
        authenticate(state, checkpoint=wrong, snapshot=state["ledger"])
