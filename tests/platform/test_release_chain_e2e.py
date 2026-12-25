"""Full synthetic R4 assemble -> R5 consume chain (no GitHub OIDC, no NAS, no credentials).

Until now R5 tests consumed a hand-built bundle, so a drift between what
`r4_release_ready.assemble_bundle` writes and what `release_publication.validate_bundle` reads
could not be detected. These tests run the real assembler (real A/B/C verifier fixtures, real
signed lifecycle, real signed initialization comment, real acceptance receipt layout) and feed its
exact output to R5's bundle, asset and publish-time initialization checks.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts import init_authorization as ia
from scripts import r4_release_ready as r4
from scripts import release_publication as R5
from scripts import release_contracts_v2 as c

from fr01_fixtures import make_receipt, receipt_bytes, h
from test_r4_integrated_v2_consumer import evidence as r4_evidence
import lifecycle_fixtures as lf

ACCEPT_RUN, ACCEPT_ATTEMPT, R4_RUN, APPROVAL_ISSUE = 777, 1, 888, 18


def _write(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else json.dumps(data, sort_keys=True).encode())
    return path


def build_inputs(tmp: Path):
    case = r4_evidence(tmp, "CLEAN", "FIXED")
    lock, source = case["lock"], case["lock"]["source_sha"]
    lock_raw = (case["final"] / "release-lock.json").read_bytes()
    (case["final"] / "security-contract.json").write_text(json.dumps(case["contract"]), encoding="utf-8")
    root = tmp / "r4-in"
    candidates = root / "candidates"
    provenance = root / "provenance"
    for name in r4.COMPONENTS:
        image = lock["images"][name]
        repo, digest = image["ref"].rsplit("@", 1)
        _write(candidates / f"{name}.json", {
            "component": name, "image": repo, "source_sha": source, "digest": digest,
            "platform": "linux/amd64", "platform_digest": "sha256:" + image["platform_digest"],
            "workflow": "ghcr-candidates.yml", "run_id": lock["publisher"]["run_id"]})
    for name, image in lock["images"].items():
        repo, digest = image["ref"].rsplit("@", 1)
        _write(provenance / f"{name}.json", [{"verificationResult": {"statement": {"subject": [
            {"name": repo, "digest": {"sha256": digest.split(":")[1]}}]}}}])
    integration = _write(root / "no-rebuild.json", {
        "schema_version": 1, "source_sha": source, "r4_run_id": R4_RUN,
        "lock_sha256": hashlib.sha256(lock_raw).hexdigest(), "decision": "pass",
        "mode": "pulled-digest-no-build", "images": {k: v["ref"] for k, v in lock["images"].items()}})
    acceptance = root / "acceptance"
    receipt = make_receipt(lock_raw, lock)
    receipt["source_sha"] = source
    receipt["authenticated_by"] = {"workflow": ".github/workflows/release-acceptance.yml",
                                   "run_id": ACCEPT_RUN, "run_attempt": ACCEPT_ATTEMPT}
    receipt_raw = receipt_bytes(receipt)
    _write(acceptance / "rollback-report.json", receipt_raw)
    notes = ["# Fox Den Media 1.0.0", ""]
    notes += [f"## {x}\nok." for x in r4.NOTE_HEADINGS]
    notes += ["", f"Source {source}", f"Lock {hashlib.sha256(lock_raw).hexdigest()}"]
    notes += [lock["images"][n]["ref"] for n in r4.COMPONENTS]
    _write(acceptance / "release-notes.md", ("\n".join(notes) + "\n").encode())
    _write(acceptance / "run.json", {
        "id": ACCEPT_RUN, "run_attempt": ACCEPT_ATTEMPT, "repository": {"full_name": r4.REPO},
        "path": r4.ACCEPTANCE_WORKFLOW, "event": "workflow_dispatch", "head_sha": source,
        "head_branch": "main", "status": "completed", "conclusion": "success"})
    alerts = root / "alerts"
    for kind in ("code-scanning", "dependabot", "secret-scanning"):
        _write(alerts / f"{kind}.json", [])
    # Owner approvals: promotion, rollback-verified, signed init authorization.
    now = case["now"]
    init = {
        "schema_version": "foxden.first-release-initialization.v1", "repository": r4.REPO,
        "version": "1.0.0", "purpose": "first-release-initialization", "approved_source_sha": source,
        "baseline_manifest_sha256": lock["rollback"]["baseline_manifest_sha256"],
        "lock_sha256": hashlib.sha256(lock_raw).hexdigest(),
        "receipt_sha256": hashlib.sha256(receipt_raw).hexdigest(),
        "eligibility": {"no_authenticated_release_exists": True,
                        "release_inventory_commitment_sha256": h("inventory")},
        "owner": {"login": "ItsFoxxin", "identity_commitment_sha256": h("owner-auth")},
        "approval_identity": "init-approval-0001",
        "issued_at": (now).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (now.replace(microsecond=0) + __import__("datetime").timedelta(hours=23)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "single_use_nonce": h("nonce")}
    return case, dict(candidates=candidates, provenance=provenance, integration=integration,
                      acceptance=acceptance, alerts=alerts, init=init, receipt_raw=receipt_raw,
                      lock_raw=lock_raw, root=root, source=source)


def assemble(tmp: Path, monkeypatch, drop_comment_ids=()):
    case, x = build_inputs(tmp)
    # The shared A/B/C fixture lock carries a synthetic Compose hash and an empty rendered
    # file; Compose/rendered binding is covered by test_release_lock_producer.
    real = c.verify_lock_bytes
    patch = monkeypatch.context()
    mp = patch.__enter__()
    mp.setattr(r4.contracts, "verify_lock_bytes",
               lambda raw, **kw: real(raw, expected_source=kw["expected_source"]))
    source = x["source"]
    key = case["owner_lifecycle"]["lifecycle_key"]
    init_raw = json.dumps(x["init"], sort_keys=True).encode()
    sig = ia.sign(key, init_raw, lf.KEY_ID)
    owner = {"login": "ItsFoxxin"}
    comments = [
        {"id": 1, "user": owner, "author_association": "OWNER", "created_at": "2026-12-24T10:00:00Z",
         "body": "FOX_DEN_SOURCE_PROMOTION_CONFIRMED " + source},
        {"id": 2, "user": owner, "author_association": "OWNER", "created_at": "2026-12-24T10:01:00Z",
         "body": "FOX_DEN_ROLLBACK_VERIFIED " + source + " " + case["lock"]["rollback"]["baseline_manifest_sha256"]
                 + " " + hashlib.sha256(x["receipt_raw"]).hexdigest()},
        {"id": 3, "user": owner, "author_association": "OWNER", "created_at": "2026-12-24T10:02:00Z",
         "body": ia.render_comment(init_raw, sig)},
    ]
    comments = [cm for cm in comments if cm["id"] not in drop_comment_ids]
    issue = _write(x["root"] / "issue.json", {"number": APPROVAL_ISSUE, "state": "open", "pull_request": None})
    comments_path = _write(x["root"] / "comments.json", comments)
    compose = tmp / "compose.yaml"
    compose.write_bytes(Path("deploy/compose.yaml").read_bytes())
    try:
        out = tmp / "release-bundle"
        manifest = r4.assemble_bundle(
            source=source, r3_id=case["lock"]["publisher"]["run_id"], r4_id=R4_RUN, scan_id=235,
            review_id=236, scan_actor="github:scan-bot", acceptance_id=ACCEPT_RUN,
            approval_issue=APPROVAL_ISSUE, security_dir=case["final"], scan_dir=case["scan"],
            review_dir=case["review"], trust_path=case["trust"] / "trust.json",
            lifecycle_path=case["trust"] / "lifecycle.json",
            lifecycle_signature_path=case["trust"] / "lifecycle.sig",
            key_policy_path=case["trust"] / "key-policy.json", ledger_path=case["trust"] / "ledger.json",
            candidates_dir=x["candidates"], provenance_dir=x["provenance"],
            integration_path=x["integration"], acceptance_dir=x["acceptance"], issue_path=issue,
            comments_path=comments_path, alerts_dir=x["alerts"], compose_path=compose,
            policy_path=case["source_policy"], output=out,
            now=case["now"].strftime("%Y-%m-%dT%H:%M:%SZ"), nonce_store=ia.MemoryNonceStore())
    finally:
        patch.__exit__(None, None, None)
    return case, x, out, manifest


def test_real_r4_bundle_is_accepted_by_r5(tmp_path, monkeypatch):
    case, x, out, manifest = assemble(tmp_path, monkeypatch)
    summary = R5.validate_bundle(out, x["source"], R4_RUN)
    assert summary
    assets = R5.expected_assets(out)
    assert {"release-lock.json", "verification.json", "release-notes.md", "assets.sha256"} <= set(assets)
    assert "integration--first-release-initialization.json" in assets
    assert R5.release_body(out)


def test_real_r4_bundle_passes_publish_time_initialization_check(tmp_path, monkeypatch):
    case, x, out, manifest = assemble(tmp_path, monkeypatch)
    R5.validate_bundle(out, x["source"], R4_RUN)
    policy = json.loads((case["trust"] / "key-policy.json").read_bytes())
    monkeypatch.setattr(R5, "source_key_policy", lambda sha: json.dumps(policy).encode())
    now = case["now"].strftime("%Y-%m-%dT%H:%M:%SZ")
    state = R5.verify_initialization_at_publish(
        out, x["source"], {"lifecycle_sequence": case["owner_lifecycle"]["lifecycle"]["sequence"]},
        ia.MemoryNonceStore(), now=now)
    assert state["nonce"] == h("nonce")


# ---- Negative coverage on the real assembler output (tamper, identity, staleness, replay, loss) ----

import shutil
import datetime as _dt


def _bundle(tmp_path, monkeypatch):
    case, x, out, _ = assemble(tmp_path, monkeypatch)
    return case, x, out


def _copy(out: Path, tmp_path: Path) -> Path:
    dest = tmp_path / "tampered"
    shutil.copytree(out, dest)
    return dest


def _publish_check(case, monkeypatch, root, source, store, now=None):
    policy = json.loads((case["trust"] / "key-policy.json").read_bytes())
    monkeypatch.setattr(R5, "source_key_policy", lambda sha: json.dumps(policy).encode())
    return R5.verify_initialization_at_publish(
        root, source, {"lifecycle_sequence": case["owner_lifecycle"]["lifecycle"]["sequence"]},
        store, now=now or case["now"].strftime("%Y-%m-%dT%H:%M:%SZ"))


@pytest.mark.parametrize("name", ["release-lock.json", "verification.json", "release-notes.md"])
def test_tampered_bundle_file_is_refused(tmp_path, monkeypatch, name):
    case, x, out = _bundle(tmp_path, monkeypatch)
    bad = _copy(out, tmp_path)
    target = bad / name
    target.write_bytes(target.read_bytes() + b" ")
    with pytest.raises((R5.ReleaseBlocked, c.ContractError)) as _e:
        R5.validate_bundle(bad, x["source"], R4_RUN)


@pytest.mark.parametrize("relative", ["release-lock.json", "integration/rollback-report.json"])
def test_missing_bundle_artifact_is_refused(tmp_path, monkeypatch, relative):
    case, x, out = _bundle(tmp_path, monkeypatch)
    bad = _copy(out, tmp_path)
    (bad / relative).unlink()
    with pytest.raises((R5.ReleaseBlocked, c.ContractError)) as _e:
        R5.validate_bundle(bad, x["source"], R4_RUN)


def test_wrong_source_or_r4_run_identity_is_refused(tmp_path, monkeypatch):
    case, x, out = _bundle(tmp_path, monkeypatch)
    with pytest.raises((R5.ReleaseBlocked, c.ContractError)) as _e:
        R5.validate_bundle(out, "0" * 40, R4_RUN)
    with pytest.raises((R5.ReleaseBlocked, c.ContractError)) as _e:
        R5.validate_bundle(out, x["source"], R4_RUN + 1)


def test_initialization_nonce_replay_is_refused(tmp_path, monkeypatch):
    case, x, out = _bundle(tmp_path, monkeypatch)
    store = ia.MemoryNonceStore()
    state = _publish_check(case, monkeypatch, out, x["source"], store)
    store.consume(state["nonce"], source_sha=x["source"])
    with pytest.raises(R5.ReleaseBlocked):
        _publish_check(case, monkeypatch, out, x["source"], store)


def test_expired_initialization_is_refused(tmp_path, monkeypatch):
    case, x, out = _bundle(tmp_path, monkeypatch)
    late = (case["now"] + _dt.timedelta(hours=25)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(R5.ReleaseBlocked):
        _publish_check(case, monkeypatch, out, x["source"], ia.MemoryNonceStore(), now=late)


def test_initialization_for_other_source_is_refused(tmp_path, monkeypatch):
    case, x, out = _bundle(tmp_path, monkeypatch)
    with pytest.raises(R5.ReleaseBlocked):
        _publish_check(case, monkeypatch, out, "1" * 40, ia.MemoryNonceStore())


def test_swapped_receipt_breaks_initialization_binding(tmp_path, monkeypatch):
    case, x, out = _bundle(tmp_path, monkeypatch)
    bad = _copy(out, tmp_path)
    receipt = bad / "integration" / "rollback-report.json"
    receipt.write_bytes(receipt.read_bytes() + b"\n")
    with pytest.raises(R5.ReleaseBlocked):
        _publish_check(case, monkeypatch, bad, x["source"], ia.MemoryNonceStore())


def test_modified_initialization_document_is_refused_before_signature(tmp_path, monkeypatch):
    case, x, out = _bundle(tmp_path, monkeypatch)
    bad = _copy(out, tmp_path)
    doc = bad / "integration" / "first-release-initialization.json"
    obj = json.loads(doc.read_bytes())
    obj["version"] = "1.0.1"
    doc.write_bytes(json.dumps(obj, sort_keys=True).encode())
    with pytest.raises(R5.ReleaseBlocked, match="FR01_"):
        _publish_check(case, monkeypatch, bad, x["source"], ia.MemoryNonceStore())


def _direct_verify(case, x, root, store=None):
    """Call the init verifier on the bundle's staged files so the exact refusal message is visible."""
    lock_raw = (root / "release-lock.json").read_bytes()
    lock = c.verify_lock_bytes(lock_raw, expected_source=x["source"])
    return ia.verify_first_release(
        document_raw=(root / "integration/first-release-initialization.json").read_bytes(),
        signature_raw=(root / "integration/first-release-initialization-signature.json").read_bytes(),
        lock_raw=lock_raw, receipt_raw=(root / "integration/rollback-report.json").read_bytes(),
        baseline_sha256=c.rollback_binding(lock)[1], source_sha=x["source"],
        now=case["now"].strftime("%Y-%m-%dT%H:%M:%SZ"),
        key_policy=json.loads((case["trust"] / "key-policy.json").read_bytes()),
        lifecycle_sequence=case["owner_lifecycle"]["lifecycle"]["sequence"], store=store)


def test_untouched_bundle_initialization_verifies_directly(tmp_path, monkeypatch):
    case, x, out = _bundle(tmp_path, monkeypatch)
    assert _direct_verify(case, x, out)["nonce"] == h("nonce")


def test_reserialized_initialization_document_no_longer_matches_signature(tmp_path, monkeypatch):
    # Same fields, different bytes: only the signature's document digest can catch this.
    case, x, out = _bundle(tmp_path, monkeypatch)
    bad = _copy(out, tmp_path)
    doc = bad / "integration" / "first-release-initialization.json"
    doc.write_bytes(json.dumps(json.loads(doc.read_bytes()), sort_keys=True, indent=1).encode())
    with pytest.raises(c.ContractError, match="does not cover these document bytes") as err:
        _direct_verify(case, x, bad)
    assert err.value.code == "FR01_BINDING_MISMATCH"
    with pytest.raises(R5.ReleaseBlocked, match="FR01_BINDING_MISMATCH"):
        _publish_check(case, monkeypatch, bad, x["source"], ia.MemoryNonceStore())


def test_flipped_signature_bytes_fail_the_ed25519_check(tmp_path, monkeypatch):
    import base64
    case, x, out = _bundle(tmp_path, monkeypatch)
    bad = _copy(out, tmp_path)
    sig = bad / "integration" / "first-release-initialization-signature.json"
    record = json.loads(sig.read_bytes())
    raw = bytearray(base64.b64decode(record["signature"]))
    raw[0] ^= 0x01
    record["signature"] = base64.b64encode(bytes(raw)).decode("ascii")
    sig.write_bytes(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())
    with pytest.raises(c.ContractError, match="invalid initialization signature") as err:
        _direct_verify(case, x, bad)
    assert err.value.code == "FR01_APPROVAL_INVALID"
    with pytest.raises(R5.ReleaseBlocked, match="FR01_APPROVAL_INVALID"):
        _publish_check(case, monkeypatch, bad, x["source"], ia.MemoryNonceStore())


def test_signature_by_unpinned_key_is_refused(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    case, x, out = _bundle(tmp_path, monkeypatch)
    bad = _copy(out, tmp_path)
    doc = bad / "integration" / "first-release-initialization.json"
    stranger = Ed25519PrivateKey.generate()
    (bad / "integration" / "first-release-initialization-signature.json").write_bytes(
        ia.sign(stranger, doc.read_bytes(), "unpinned-key-b"))
    with pytest.raises(c.ContractError, match="unpinned key") as err:
        _direct_verify(case, x, bad)
    assert err.value.code == "FR01_APPROVAL_INVALID"
    # Right key id but a different private key: the signature must fail, not the key lookup.
    (bad / "integration" / "first-release-initialization-signature.json").write_bytes(
        ia.sign(stranger, doc.read_bytes(), lf.KEY_ID))
    with pytest.raises(c.ContractError, match="invalid initialization signature"):
        _direct_verify(case, x, bad)


def test_initialization_validity_window_boundaries(tmp_path, monkeypatch):
    case, x, out = _bundle(tmp_path, monkeypatch)
    expires = _dt.datetime.strptime(json.loads((out / "integration/first-release-initialization.json")
                                               .read_bytes())["expires_at"], "%Y-%m-%dT%H:%M:%SZ")
    just_before = (expires - _dt.timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    at_expiry = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert _publish_check(case, monkeypatch, out, x["source"], ia.MemoryNonceStore(), now=just_before)
    with pytest.raises(R5.ReleaseBlocked):
        _publish_check(case, monkeypatch, out, x["source"], ia.MemoryNonceStore(), now=at_expiry)


@pytest.mark.parametrize("dropped", [1, 2, 3])
def test_missing_owner_approval_stops_assembly_without_bundle(tmp_path, monkeypatch, dropped):
    expected = {1: "owner approval missing: FOX_DEN_SOURCE_PROMOTION_CONFIRMED",
                2: "owner approval missing: FOX_DEN_ROLLBACK_VERIFIED",
                3: "expected exactly one owner initialization authorization comment"}
    with pytest.raises(Exception, match=expected[dropped]) as err:
        assemble(tmp_path, monkeypatch, drop_comment_ids=(dropped,))
    assert not isinstance(err.value, (TypeError, KeyError, AttributeError)), repr(err.value)
    assert not (tmp_path / "release-bundle" / "release-lock.json").exists()
