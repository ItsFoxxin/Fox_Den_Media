"""Synthetic end-to-end tests of the inactive residual-risk path through every consumer.

Producer C (ghcr_digest_security), R4 (r4_release_ready), R5 bundle validation
(release_publication) and SEC-SUB (security_disposition_submission) are exercised
with real functions and throwaway keys. No OIDC, real CVE, signature or acceptance.
Default-off equivalence is covered by the existing consumer suites, which pass unmodified.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from scripts import ghcr_digest_security as producer
from scripts import r4_release_ready as consumer
from scripts import release_publication as R5
from scripts import security_disposition_submission as sub
from scripts import verify_security_dispositions as verifier
import lifecycle_fixtures as lf
from test_ghcr_digest_security import SOURCE, decimal_trivy_fixture, metadata
from test_r4_integrated_v2_consumer import (
    accept, public, sign, utc, write, write_owner_lifecycle,
)


def policy_doc(**over):
    p = {"schema_version": 1, "repository": verifier.REPOSITORY,
         "purpose": verifier.RESIDUAL_POLICY_PURPOSE, "severities": ["HIGH", "UNKNOWN"],
         "max_accept_days": 30, "max_reassess_days": 14, "max_records": 5}
    p.update(over)
    return p


def residual_evidence(tmp_path, *, severity="HIGH", fixed=None, status="affected",
                      verify=True):
    plan, reports, lock_path, scanner_path, policy, _, _ = decimal_trivy_fixture(
        tmp_path, severity=severity)
    report_path = reports / "portal.vuln.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    vuln = report["Results"][0]["Vulnerabilities"][0]
    vuln.pop("FixedVersion", None)
    if fixed:
        vuln["FixedVersion"] = fixed
    vuln["Status"] = status
    report_path.write_text(json.dumps(report), encoding="utf-8")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    scanner = metadata(utc(now))
    write(scanner_path, scanner)
    context = producer.collect_v2_context(
        plan, reports, scanner, policy, lock_path, scanner_path,
        SOURCE, 113, 235, "github:scan-bot", now)
    detail = producer.severe_detail(context, reports, unknown_in_scope=True)
    subject = detail[("portal", 0, 0)][0]
    review_dir = tmp_path / "review-b"
    reviewer, owner = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    proof = {
        "schema_version": 1, "kind": "RESIDUAL_RISK", "source_sha": SOURCE,
        "release_lock_sha256": context["release_lock_sha256"],
        "r3_run_id": 113, "scan_run_id": 235,
        "image_repository": subject["image_repository"],
        "manifest_digest": subject["manifest_digest"],
        "platform_digest": subject["platform_digest"],
        "finding_sha256": subject["finding_sha256"],
        "installed_version": subject["installed_version"],
        "binary_sha256": "sha256:" + "e" * 64,
        "advisory_url": "https://security.example.org/advisory/2099-1",
        "advisory_sha256": "sha256:" + "d" * 64,
        "no_fix_basis": verifier.RESIDUAL_NO_FIX[status] if status in verifier.RESIDUAL_NO_FIX
        else "end-of-life",
        "no_fix_evidence_url": "https://tracker.example.org/CVE-2099-1",
        "no_fix_evidence_sha256": "sha256:" + "a" * 64,
        "exposure_analysis": "Present in the image; reachable only via owner-supplied "
                             "local files on a private network segment.",
        "remediation_plan": "Re-check the upstream tracker and rebuild on any fix.",
    }
    proof_path = review_dir / "review/proofs/finding.json"
    write(proof_path, proof)
    record = {"status": "RESIDUAL_RISK", "subject": subject,
              "proof_path": "proofs/finding.json",
              "proof_sha256": verifier.raw_digest(proof_path),
              "reviewer_id": "github:independent-reviewer"}
    document = {
        "schema_version": 1, "repository": verifier.REPOSITORY, "source_sha": SOURCE,
        "producer_actor": "github:scan-bot",
        "release_lock_sha256": context["release_lock_sha256"],
        "r3_run_id": 113, "scan_run_id": 235,
        "created_at": utc(now - timedelta(hours=2)),
        "reviewed_at": utc(now - timedelta(hours=1)),
        "expires_at": utc(now + timedelta(days=14)), "records": [record]}
    doc_hash = verifier.canonical_digest(document)
    signature_doc = {"schema_version": 1, "document_sha256": doc_hash, "signatures": [
        {"role": "reviewer", "identity": "github:independent-reviewer",
         "key_id": "reviewer-test",
         "signature_base64": sign(reviewer, b"foxden.dispositions.v1\n", document)}]}
    policy_value = policy_doc()
    authorization = {
        "schema_version": 1, "repository": verifier.REPOSITORY,
        "purpose": verifier.RESIDUAL_AUTH_PURPOSE, "source_sha": SOURCE,
        "release_lock_sha256": context["release_lock_sha256"],
        "r3_run_id": 113, "scan_run_id": 235,
        "disposition_document_sha256": doc_hash,
        "policy_sha256": verifier.canonical_digest(policy_value),
        "issued_at": utc(now - timedelta(minutes=30)),
        "findings": [{
            "component": "portal", "result_index": 0, "vulnerability_index": 0,
            "severity": severity, "finding_sha256": subject["finding_sha256"],
            "manifest_digest": subject["manifest_digest"],
            "platform_digest": subject["platform_digest"],
            "proof_sha256": record["proof_sha256"],
            "accepted_until": utc(now + timedelta(days=10)),
            "reassess_by": utc(now + timedelta(days=5))}]}
    envelope = {"schema_version": 1, "authorization": authorization,
                "signature_base64": sign(owner, verifier.RESIDUAL_DOMAIN, authorization)}
    trust = {"schema_version": 1, "repository": verifier.REPOSITORY,
             "review_workflow": verifier.REVIEW_WORKFLOW,
             "producer_workflow": verifier.PRODUCER_WORKFLOW,
             "reviewers": {"github:independent-reviewer": {
                 "key_id": "reviewer-test", "public_key_pem": public(reviewer)}},
             "owner": {"identity": "github:ItsFoxxin", "key_id": "owner-test",
                       "public_key_pem": public(owner)}}
    state = lf.owner_state(trust, now=now)
    trusted = tmp_path / "owner-managed"
    write(trusted / "trust.json", trust)
    write_owner_lifecycle(trusted, state)
    write(review_dir / "review/dispositions.json", document)
    write(review_dir / "review/signatures.json", signature_doc)
    write(review_dir / "review/residual-risk-authorization.json", envelope)
    pinned = tmp_path / "pinned-residual-policy.json"
    write(pinned, policy_value)

    scan, final = tmp_path / "scan-a", tmp_path / "security-c"
    source_policy = tmp_path / "source-policy.json"
    write(source_policy, policy)
    for root in (scan, final):
        for name, src in (("release-lock.json", lock_path), ("scanner.json", scanner_path),
                          ("vulnerability-exceptions.json", source_policy)):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, root / name)
        write(root / "context.json", context)
        write(root / "rendered-release-compose.json", {"services": {}})
        (root / "reports").mkdir(parents=True)
        for artifact in reports.glob("*"):
            if artifact.name.endswith((".vuln.json", ".sbom.spdx.json")):
                shutil.copyfile(artifact, root / "reports" / artifact.name)
    if verify:
        result = verifier.verify(
            context=context, dispositions=document, signatures=signature_doc,
            **lf.verify_kwargs(state), trust=trust, evidence_dir=scan,
            proofs_dir=review_dir / "review", lock_path=scan / "release-lock.json",
            scanner=scanner, scanner_path=scan / "scanner.json", exceptions=policy,
            expected_source_sha=SOURCE, expected_r3_run_id=113, expected_scan_run_id=235,
            expected_producer_actor="github:scan-bot",
            residual_policy=policy_value, residual_authorization=authorization,
            residual_authorization_signature=envelope["signature_base64"], now=now)
    else:  # crafted result for consumer-only negatives
        result = {
            "schema_version": 1, "decision": "pass",
            "disposition_document_sha256": doc_hash,
            "lifecycle_sha256": "sha256:" + "c" * 64, "source_sha": SOURCE,
            "release_lock_sha256": context["release_lock_sha256"],
            "r3_run_id": 113, "scan_run_id": 235, "reviewed_at": document["reviewed_at"],
            "expires_at": document["expires_at"], "cleared_finding_count": 1,
            "image_count": len(context["images"]),
            "residual_risk": {
                "count": 1, "policy_sha256": verifier.canonical_digest(policy_value),
                "authorization_sha256": verifier.canonical_digest(authorization),
                "earliest_reassess_by": utc(now + timedelta(days=5))}}
    write(review_dir / "security/disposition-verification.json", result)
    write(final / "review/disposition-verification.json", result)
    raw = (review_dir / "security/disposition-verification.json").read_bytes()
    return {
        "plan": plan, "reports": reports, "lock_path": lock_path,
        "scanner_path": scanner_path, "scanner": scanner, "policy": policy,
        "context": context, "document": document, "result": result, "raw": raw,
        "review": review_dir, "scan": scan, "final": final, "trust": trusted,
        "output": tmp_path / "r4-output", "source_policy": source_policy,
        "pinned": pinned, "now": now, "envelope": envelope, "policy_value": policy_value,
        "lock": json.loads(lock_path.read_text()), "tmp": tmp_path,
        "signatures": signature_doc, "owner": owner, "state": state, "trust_doc": trust,
    }


def finalize(c, **over):
    args = dict(plan=c["plan"], reports=c["reports"], scanner=c["scanner"],
                policy=c["policy"], lock_path=c["lock_path"],
                scanner_path=c["scanner_path"], context=c["context"],
                reviewed=c["result"], revalidated=c["result"], reviewed_raw=c["raw"],
                dispositions=c["document"], source=SOURCE, r3_run=113, scan_run=235,
                producer_actor="github:scan-bot", review_run=236, now=c["now"])
    args.update(over)
    return producer.final_v2_contract(
        args["plan"], args["reports"], args["scanner"], args["policy"],
        args["lock_path"], args["scanner_path"], args["context"], args["reviewed"],
        args["revalidated"], args["reviewed_raw"], args["dispositions"], args["source"],
        args["r3_run"], args["scan_run"], args["producer_actor"], args["review_run"],
        args["now"])


def r4_accept(c, **over):
    inputs = dict(residual_policy_path=c["pinned"])
    inputs.update(over)
    return accept(c | {"contract": c["contract"], "policy": c["policy"]}, **inputs)


# ---------------------------------------------------------------- producer C

def test_c_accepts_authorized_residual_review(tmp_path):
    c = residual_evidence(tmp_path)
    contract = finalize(c)
    assert contract["schema_version"] == 2
    assert c["result"]["residual_risk"]["count"] == 1


@pytest.mark.parametrize("name,mutate,reason", [
    ("count_zero", lambda r: r["residual_risk"].update(count=0), "does not match"),
    ("count_two", lambda r: r["residual_risk"].update(count=2), "does not match"),
    ("bad_hash", lambda r: r["residual_risk"].update(policy_sha256="x"), "does not match"),
    ("extra_key", lambda r: r["residual_risk"].update(blanket=True), "does not match"),
    ("overdue", lambda r: r["residual_risk"].update(
        earliest_reassess_by="2020-01-01T00:00:00Z"), "overdue"),
    ("dropped", lambda r: r.pop("residual_risk"), "Forged disposition record"),
])
def test_c_rejects_inconsistent_residual_result(tmp_path, name, mutate, reason):
    c = residual_evidence(tmp_path)
    bad = copy.deepcopy(c["result"])
    mutate(bad)
    with pytest.raises(producer.DispositionError if hasattr(producer, "DispositionError")
                       else Exception, match=reason):
        finalize(c, reviewed=bad, revalidated=bad)


def test_c_requires_fresh_revalidation_to_match(tmp_path):
    c = residual_evidence(tmp_path)
    other = copy.deepcopy(c["result"])
    other["residual_risk"]["authorization_sha256"] = "sha256:" + "0" * 64
    with pytest.raises(Exception, match="No matching signed and freshly revalidated"):
        finalize(c, revalidated=other)


@pytest.mark.parametrize("kwargs,reason", [
    ({"fixed": "1.1"}, "ineligible or fixable"),
    ({"status": "fixed"}, "ineligible or fixable"),
    ({"status": "not_affected"}, "ineligible or fixable"),
    ({"severity": "CRITICAL"}, "ineligible or fixable"),
])
def test_c_rechecks_eligibility_from_the_original_report(tmp_path, kwargs, reason):
    """Even a perfectly consistent signed result cannot clear a fixable or CRITICAL finding."""
    c = residual_evidence(tmp_path, verify=False, **kwargs)
    with pytest.raises(Exception, match=reason):
        finalize(c)


def test_c_without_residual_claim_still_refuses_residual_records(tmp_path):
    c = residual_evidence(tmp_path)
    bad = copy.deepcopy(c["result"])
    bad.pop("residual_risk")
    with pytest.raises(Exception, match="Forged disposition record"):
        finalize(c, reviewed=bad, revalidated=bad)


# --------------------------------------------------------------------- R4

REASONS_R4 = {
    "no_pinned_policy": "need the pinned policy",
    "no_envelope": "need the pinned policy",
    "tampered_signature": "Invalid or unauthorized Ed25519 signature",
    "other_policy": "not bound to this document and policy",
    "stale_authorization": "not bound to this document and policy",
    "reviewer_signs_authorization": "Invalid or unauthorized Ed25519 signature",
}
REASONS_R5 = {
    "missing_policy": "evidence missing from the signed file map",
    "missing_envelope": "evidence missing from the signed file map",
    "policy_changed": "not bound to the signed policy and authorization",
    "authorization_changed": "not bound to the signed policy and authorization",
    "extra_envelope_key": "not bound to the signed policy and authorization",
    "overdue": "reassessment is overdue",
}


def r4_case(tmp_path, **kw):
    c = residual_evidence(tmp_path, **kw)
    c["contract"] = finalize(c)
    return c


def stage(c, document=None, signed=None, **over):
    kwargs = dict(review_dir=c["review"], output=c["output"],
                  dispositions=document or c["document"],
                  signed_result=signed or c["result"],
                  binding=c["contract"]["disposition_review"], review_id=236,
                  residual_policy_path=c["pinned"])
    kwargs.update(over)
    return consumer.stage_independent_dispositions(**kwargs)


def files_of(c):
    return {p.relative_to(c["output"]).as_posix(): consumer.sha_file(p)
            for p in c["output"].rglob("*.json")}


def test_r4_revalidates_and_stages_residual_evidence(tmp_path):
    c = r4_case(tmp_path)
    signed, document = r4_accept(c)
    assert signed == c["result"] and document == c["document"]
    binding = stage(c, document, signed)
    files = files_of(c)
    assert {"integration/residual-risk-policy.json",
            "integration/residual-risk-authorization.json"} <= set(files)
    consumer.validate_disposition_file_map(
        files=files, output=c["output"], dispositions=document, binding=binding)


@pytest.mark.parametrize("name", [
    "no_pinned_policy", "no_envelope", "tampered_signature", "other_policy",
    "stale_authorization", "reviewer_signs_authorization"])
def test_r4_rejects_broken_residual_inputs(tmp_path, name):
    c = r4_case(tmp_path)
    env_path = c["review"] / "review/residual-risk-authorization.json"
    over = {}
    if name == "no_pinned_policy":
        over["residual_policy_path"] = None
    elif name == "no_envelope":
        env_path.unlink()
    elif name == "tampered_signature":
        env = json.loads(env_path.read_text())
        env["signature_base64"] = env["signature_base64"][:-4] + "AAA="
        write(env_path, env)
    elif name == "other_policy":
        write(c["pinned"], policy_doc(max_accept_days=29))
    elif name == "stale_authorization":
        env = json.loads(env_path.read_text())
        env["authorization"]["disposition_document_sha256"] = "sha256:" + "0" * 64
        env["signature_base64"] = sign(c["owner"], verifier.RESIDUAL_DOMAIN,
                                       env["authorization"])
        write(env_path, env)
    else:
        env = json.loads(env_path.read_text())
        env["signature_base64"] = sign(Ed25519PrivateKey.generate(),
                                       verifier.RESIDUAL_DOMAIN, env["authorization"])
        write(env_path, env)
    with pytest.raises(Exception) as err:
        r4_accept(c, **over)
    assert REASONS_R4[name] in str(err.value)


def test_r4_refuses_residual_inputs_without_residual_records(tmp_path):
    c = r4_case(tmp_path)
    clean = copy.deepcopy(c["document"])
    clean["records"][0]["status"] = "FIXED"
    with pytest.raises(Exception, match="without residual risk records"):
        consumer.residual_verifier_inputs(clean, c["review"], c["pinned"], verifier.load_json)
    with pytest.raises(Exception, match="without residual risk records"):
        consumer.residual_verifier_inputs(clean, c["review"], None, verifier.load_json)


def test_r4_file_map_must_list_residual_files_exactly(tmp_path):
    c = r4_case(tmp_path)
    signed, document = r4_accept(c)
    binding = stage(c, document, signed)
    files = files_of(c)
    for victim in ("integration/residual-risk-policy.json",
                   "integration/residual-risk-authorization.json"):
        broken = {k: v for k, v in files.items() if k != victim}
        with pytest.raises(Exception, match="omitted or added"):
            consumer.validate_disposition_file_map(
                files=broken, output=c["output"], dispositions=document, binding=binding)
    smuggled = dict(files)
    clean = copy.deepcopy(document)
    clean["records"][0]["status"] = "FIXED"
    with pytest.raises(Exception, match="omitted or added"):
        consumer.validate_disposition_file_map(
            files=smuggled, output=c["output"], dispositions=clean, binding=binding)


# --------------------------------------------------------------------- R5

def r5_bundle(c):
    signed, document = r4_accept(c)
    binding = stage(c, document, signed)
    files = files_of(c)
    (c["output"] / "security-contract.json").write_text(json.dumps(c["contract"]))
    files["security-contract.json"] = R5.hash_file(c["output"] / "security-contract.json")
    verification = {"disposition_review": binding, "files": files}
    sha = R5.hash_file(c["scan"] / "release-lock.json")
    return document, verification, sha


def validate(c, verification, sha, now=None):
    return R5.validate_disposition_bundle(
        c["output"], verification, SOURCE, sha, c["lock"], now=now)


def test_r5_accepts_bound_residual_bundle(tmp_path):
    c = r4_case(tmp_path)
    document, verification, sha = r5_bundle(c)
    result = validate(c, verification, sha)
    assert result["result"]["residual_risk"]["count"] == 1


def rewrite_envelope(c, verification, mutate):
    path = c["output"] / "integration/residual-risk-authorization.json"
    env = json.loads(path.read_text())
    mutate(env)
    write(path, env)
    verification["files"]["integration/residual-risk-authorization.json"] = R5.hash_file(path)


@pytest.mark.parametrize("name", [
    "missing_policy", "missing_envelope", "policy_changed", "authorization_changed",
    "extra_envelope_key", "overdue"])
def test_r5_rejects_unbound_or_missing_residual_evidence(tmp_path, name):
    c = r4_case(tmp_path)
    document, verification, sha = r5_bundle(c)
    pol = "integration/residual-risk-policy.json"
    aut = "integration/residual-risk-authorization.json"
    now = None
    if name == "missing_policy":
        verification["files"].pop(pol)
    elif name == "missing_envelope":
        verification["files"].pop(aut)
    elif name == "policy_changed":
        write(c["output"] / pol, policy_doc(max_records=4))
        verification["files"][pol] = R5.hash_file(c["output"] / pol)
    elif name == "authorization_changed":
        rewrite_envelope(c, verification,
                         lambda e: e["authorization"].update(issued_at="2026-01-01T00:00:00Z"))
    elif name == "extra_envelope_key":
        rewrite_envelope(c, verification, lambda e: e.update(extra=1))
    else:
        now = c["now"] + timedelta(days=6)
    with pytest.raises(Exception) as err:
        validate(c, verification, sha, now=now)
    assert REASONS_R5[name] in str(err.value)


def test_r5_rejects_residual_files_without_residual_records(tmp_path):
    c = r4_case(tmp_path)
    document, verification, sha = r5_bundle(c)
    doc_path = c["output"] / "integration/security-dispositions.json"
    clean = copy.deepcopy(document)
    clean["records"][0]["status"] = "FIXED"
    write(doc_path, clean)
    with pytest.raises(Exception) as err:
        validate(c, verification, sha)
    # The signed result still carries a residual_risk block the records do not support.
    assert "Unrecognized or incomplete independent disposition result" in str(err.value)


def test_r5_pinned_policy_must_match_source_commit(tmp_path, monkeypatch):
    """revalidate_current_dispositions compares the bundle copy to the git-pinned bytes."""
    monkeypatch.setattr(R5, "valid_sha", lambda s: True)

    class Done:
        returncode = 0
        stdout = b'{"schema_version":1}'

    monkeypatch.setattr(R5.subprocess, "run", lambda *a, **k: Done())
    assert R5.source_residual_policy("a" * 40) == Done.stdout
    Done.returncode = 1
    with pytest.raises(Exception, match="unavailable at source commit"):
        R5.source_residual_policy("a" * 40)


# ------------------------------------------------------------------ SEC-SUB

def submission(c, tmp_path):
    out = tmp_path / "submission"
    shutil.copytree(c["review"] / "review", out)
    return out


def validate_submission(directory, c):
    return sub.validate(
        directory, c["trust_doc"], actor="independent-reviewer",
        triggering_actor="independent-reviewer", run_attempt=1,
        producer_actor="github:scan-bot", source_sha=SOURCE, r3_run_id=113,
        scan_run_id=235)


def test_secsub_requires_envelope_exactly_when_residual_records_exist(tmp_path):
    c = r4_case(tmp_path)
    directory = submission(c, tmp_path)
    assert validate_submission(directory, c)["record_count"] == 1
    (directory / sub.RESIDUAL_FILE).unlink()
    with pytest.raises(sub.SubmissionError, match="exactly when residual"):
        validate_submission(directory, c)


def test_secsub_rejects_envelope_without_residual_records(tmp_path):
    c = r4_case(tmp_path)
    directory = submission(c, tmp_path)
    doc = json.loads((directory / "dispositions.json").read_text())
    doc["records"][0]["status"] = "FIXED"
    (directory / "dispositions.json").write_text(json.dumps(doc))
    with pytest.raises(sub.SubmissionError, match="exactly when residual"):
        validate_submission(directory, c)


def test_secsub_rejects_malformed_envelope_and_receipt_binds_it(tmp_path):
    c = r4_case(tmp_path)
    directory = submission(c, tmp_path)
    receipt = sub.receipt(
        directory, bundle_sha256="a" * 64, source_sha=SOURCE, r3_run_id=113,
        scan_run_id=235, producer_actor="github:scan-bot", actor="independent-reviewer",
        run_id=9, run_attempt=1)
    assert receipt["residual_authorization_raw_sha256"].startswith("sha256:")
    (directory / sub.RESIDUAL_FILE).write_text('{"schema_version":1}')
    with pytest.raises(sub.SubmissionError):
        validate_submission(directory, c)


def test_secsub_unpack_allows_the_envelope_name_only(tmp_path):
    import base64
    files = {"dispositions.json": base64.b64encode(b"{}").decode(),
             "signatures.json": base64.b64encode(b"{}").decode(),
             sub.RESIDUAL_FILE: base64.b64encode(b"{}").decode()}
    raw = json.dumps({"schema_version": sub.BUNDLE_SCHEMA, "files": files}).encode()
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(raw)
    import hashlib
    digest = hashlib.sha256(raw).hexdigest()
    assert sub.unpack(bundle, digest, tmp_path / "out")["file_count"] == 3
    files["residual-risk-policy.json"] = files[sub.RESIDUAL_FILE]
    raw = json.dumps({"schema_version": sub.BUNDLE_SCHEMA, "files": files}).encode()
    bundle.write_bytes(raw)
    with pytest.raises(sub.SubmissionError, match="Unexpected bundle path"):
        sub.unpack(bundle, hashlib.sha256(raw).hexdigest(), tmp_path / "out2")


# ----------------------------------------- R5 static survivors (delta review)

def test_r5_authorization_must_name_this_document(tmp_path):
    c = r4_case(tmp_path)
    document, verification, sha = r5_bundle(c)
    rewrite_envelope(c, verification, lambda e: e["authorization"].update(
        disposition_document_sha256="sha256:" + "0" * 64))
    # Make the signed result agree with the rewritten authorization, so only the
    # document-hash binding can still refuse it.
    path = c["output"] / "integration/disposition-verification.json"
    result = json.loads(path.read_text())
    envelope = json.loads((c["output"] / "integration/residual-risk-authorization.json").read_text())
    result["residual_risk"]["authorization_sha256"] = R5.canonical_hash(envelope["authorization"])
    write(path, result)
    verification["files"]["integration/disposition-verification.json"] = R5.hash_file(path)
    verification["disposition_review"]["verification_sha256"] = "sha256:" + R5.hash_file(path)
    with pytest.raises(Exception, match="not bound to the signed policy and authorization"):
        validate(c, verification, sha)


def test_r5_claim_count_must_equal_residual_record_count(tmp_path):
    c = r4_case(tmp_path)
    document, verification, sha = r5_bundle(c)
    path = c["output"] / "integration/disposition-verification.json"
    result = json.loads(path.read_text())
    result["residual_risk"]["count"] = 2
    write(path, result)
    verification["files"]["integration/disposition-verification.json"] = R5.hash_file(path)
    verification["disposition_review"]["verification_sha256"] = "sha256:" + R5.hash_file(path)
    with pytest.raises(Exception, match="not bound to the signed policy and authorization"):
        validate(c, verification, sha)


def test_r5_residual_files_without_residual_records_are_refused(tmp_path):
    """No residual record and no claim in the result, yet residual files are sealed."""
    from test_r4_integrated_v2_consumer import evidence as plain_evidence
    case = plain_evidence(tmp_path, "HIGH", "FIXED")
    signed, document = accept(case)
    binding = consumer.stage_independent_dispositions(
        review_dir=case["review"], output=case["output"], dispositions=document,
        signed_result=signed, binding=case["contract"]["disposition_review"], review_id=236)
    files = {p.relative_to(case["output"]).as_posix(): consumer.sha_file(p)
             for p in case["output"].rglob("*.json")}
    (case["output"] / "security-contract.json").write_text(json.dumps(case["contract"]))
    files["security-contract.json"] = R5.hash_file(case["output"] / "security-contract.json")
    verification = {"disposition_review": binding, "files": files}
    sha = R5.hash_file(case["scan"] / "release-lock.json")
    assert R5.validate_disposition_bundle(case["output"], verification, SOURCE, sha,
                                          case["lock"])["result"]["cleared_finding_count"] == 1
    smuggled = case["output"] / "integration/residual-risk-policy.json"
    write(smuggled, policy_doc())
    verification["files"]["integration/residual-risk-policy.json"] = R5.hash_file(smuggled)
    with pytest.raises(Exception, match="Residual risk evidence without residual risk records"):
        R5.validate_disposition_bundle(case["output"], verification, SOURCE, sha, case["lock"])
