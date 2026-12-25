"""Synthetic tests for the residual-risk disposition extension (Issue #76).

Everything here is fictional: CVE-2099-* identifiers, throwaway in-memory keys,
no real scan, signature or acceptance. The extension is inactive unless an
owner-pinned policy object is passed, and these tests prove both halves.
"""
from __future__ import annotations

import copy
from datetime import timedelta

import pytest

from scripts import verify_security_dispositions as v
import test_verify_security_dispositions as base
from test_verify_security_dispositions import NOW, utc

AUTH_FINDING_KEYS = ("component", "result_index", "vulnerability_index", "severity",
                     "finding_sha256", "manifest_digest", "platform_digest",
                     "proof_sha256", "accepted_until", "reassess_by")


def policy(**over):
    p = {"schema_version": 1, "repository": v.REPOSITORY,
         "purpose": v.RESIDUAL_POLICY_PURPOSE, "severities": ["HIGH", "UNKNOWN"],
         "max_accept_days": 30, "max_reassess_days": 14, "max_records": 5}
    p.update(over)
    return p


def residual_proof():
    return {"schema_version": 1, "kind": "RESIDUAL_RISK", "source_sha": "", "release_lock_sha256": "",
            "r3_run_id": 0, "scan_run_id": 0, "image_repository": "", "manifest_digest": "",
            "platform_digest": "", "finding_sha256": "", "installed_version": "",
            "binary_sha256": "sha256:" + "e" * 64,
            "advisory_url": "https://security.example.org/advisory/2099-1000",
            "advisory_sha256": "sha256:" + "d" * 64,
            "no_fix_basis": "no-fixed-version-in-supported-suite",
            "no_fix_evidence_url": "https://tracker.example.org/CVE-2099-1000",
            "no_fix_evidence_sha256": "sha256:" + "a" * 64,
            "exposure_analysis": "Library is present in the image; reachable only through "
                                 "owner-supplied local files on a private network.",
            "remediation_plan": "Re-check the upstream tracker and rebuild on any fix."}


def make_auth(c, **over):
    rec = c["doc"]["records"][0]
    s = rec["subject"]
    item = {"component": s["component"], "result_index": s["result_index"],
            "vulnerability_index": s["vulnerability_index"],
            "severity": c["report"]["Results"][0]["Vulnerabilities"][0]["Severity"],
            "finding_sha256": s["finding_sha256"], "manifest_digest": s["manifest_digest"],
            "platform_digest": s["platform_digest"], "proof_sha256": rec["proof_sha256"],
            "accepted_until": utc(NOW + timedelta(days=14)),
            "reassess_by": utc(NOW + timedelta(days=7))}
    auth = {"schema_version": 1, "repository": v.REPOSITORY,
            "purpose": v.RESIDUAL_AUTH_PURPOSE, "source_sha": c["context"]["source_sha"],
            "release_lock_sha256": c["context"]["release_lock_sha256"],
            "r3_run_id": 101, "scan_run_id": 202,
            "disposition_document_sha256": v.canonical_digest(c["doc"]),
            "policy_sha256": v.canonical_digest(c["policy"]),
            "issued_at": utc(NOW - timedelta(minutes=10)), "findings": [item]}
    auth.update(over)
    return auth


def sign_auth(c, auth=None, key=None, domain=v.RESIDUAL_DOMAIN):
    auth = c["auth"] if auth is None else auth
    return base.signed(key or c["owner"], domain, auth)


def build(tmp_path, severity="HIGH", status="affected", fixed=None):
    c = base.case_factory(tmp_path, "FIXED", severity)
    vuln = c["report"]["Results"][0]["Vulnerabilities"][0]
    vuln.pop("FixedVersion", None)
    if fixed is not None:
        vuln["FixedVersion"] = fixed
    if status is not None:
        vuln["Status"] = status
    c["proof"] = residual_proof()
    c["doc"]["records"][0]["status"] = "RESIDUAL_RISK"
    base.refresh(c)
    c["policy"] = policy()
    c["auth"] = make_auth(c)
    c["auth_sig"] = sign_auth(c)
    return c


def run(c, *, now=NOW, **over):
    p = c["root"]
    args = dict(
        context=c["context"], dispositions=c["doc"], signatures=c["signatures"],
        lifecycle=c["lifecycle"], lifecycle_signature=c["lifecycle_signature"],
        trust=c["trust"], key_policy=c["key_policy"], ledger=c["ledger"],
        evidence_dir=p / "security", proofs_dir=p / "review",
        lock_path=p / "security/release-lock.json", scanner=c["scanner"],
        scanner_path=p / "security/scanner.json", exceptions=c["exceptions"],
        expected_source_sha=base.SOURCE, expected_r3_run_id=101, expected_scan_run_id=202,
        expected_producer_actor=c["context"]["producer_actor"],
        residual_policy=c["policy"], residual_authorization=c["auth"],
        residual_authorization_signature=c["auth_sig"], now=now)
    args.update(over)
    return v.verify(**args)


def reseal(c):
    """Re-sign the document and the authorization (an attacker with all keys)."""
    base.resign_document(c)
    c["auth"] = make_auth(c)
    c["auth_sig"] = sign_auth(c)


def rewrite_proof(c, **fields):
    c["proof"].update(fields)
    base.refresh(c)
    c["auth"] = make_auth(c)
    c["auth_sig"] = sign_auth(c)


# ---------------------------------------------------------------- acceptance

@pytest.mark.parametrize("severity", ["HIGH", "UNKNOWN"])
def test_authorized_unfixed_finding_passes(tmp_path, severity):
    c = build(tmp_path, severity)
    result = run(c)
    assert result["decision"] == "pass"
    assert result["cleared_finding_count"] == 1
    # The review's own expiry is unchanged; the reassessment deadline, policy and
    # authorization identities are carried explicitly in the attested result.
    assert result["expires_at"] == c["doc"]["expires_at"]
    assert result["residual_risk"] == {
        "count": 1, "policy_sha256": v.canonical_digest(c["policy"]),
        "authorization_sha256": v.canonical_digest(c["auth"]),
        "earliest_reassess_by": utc(NOW + timedelta(days=7))}


@pytest.mark.parametrize("status,basis", [
    ("affected", "no-fixed-version-in-supported-suite"),
    ("will_not_fix", "vendor-will-not-fix"),
    ("fix_deferred", "fix-deferred"),
    ("end_of_life", "end-of-life")])
def test_each_no_fix_status_needs_its_matching_basis(tmp_path, status, basis):
    c = build(tmp_path, status=status)
    with pytest.raises(v.DispositionError, match="basis disagrees"):
        if basis != "no-fixed-version-in-supported-suite":
            run(c)
        else:
            rewrite_proof(c, no_fix_basis="vendor-will-not-fix")
            run(c)
    rewrite_proof(c, no_fix_basis=basis)
    assert run(c)["decision"] == "pass"


def test_inactive_by_default_original_behavior_unchanged(tmp_path):
    c = build(tmp_path)
    with pytest.raises(v.DispositionError, match="Unsupported security disposition"):
        run(c, residual_policy=None, residual_authorization=None,
            residual_authorization_signature=None)


def test_unknown_still_blocks_without_policy_or_when_policy_excludes_it(tmp_path):
    c = build(tmp_path, "UNKNOWN")
    with pytest.raises(v.DispositionError, match="UNKNOWN"):
        run(c, residual_policy=None, residual_authorization=None,
            residual_authorization_signature=None)
    c["policy"] = policy(severities=["HIGH"])
    c["auth"] = make_auth(c)
    c["auth_sig"] = sign_auth(c)
    with pytest.raises(v.DispositionError, match="UNKNOWN"):
        run(c)


def test_existing_fixed_and_not_affected_still_work_under_active_policy(tmp_path):
    for status, sev in (("FIXED", "HIGH"), ("NOT_AFFECTED", "CRITICAL")):
        c = base.case_factory(tmp_path / status, status, sev)
        assert run(c | {"policy": policy(), "auth": None, "auth_sig": None})["decision"] == "pass"


def test_unknown_cannot_be_cleared_as_fixed_or_not_affected_under_policy(tmp_path):
    c = base.case_factory(tmp_path, "FIXED", "UNKNOWN")
    with pytest.raises(v.DispositionError, match="UNKNOWN finding requires"):
        run(c | {"policy": policy(), "auth": None, "auth_sig": None})


# ------------------------------------------------------------ CRITICAL guard

def test_critical_is_never_eligible(tmp_path):
    c = build(tmp_path, "CRITICAL")
    with pytest.raises(v.DispositionError, match="not eligible"):
        run(c)


@pytest.mark.parametrize("bad", [
    {"severities": ["CRITICAL"]}, {"severities": ["HIGH", "CRITICAL"]},
    {"severities": ["MEDIUM"]}, {"severities": []}, {"severities": ["HIGH", "HIGH"]},
    {"severities": "HIGH"}, {"max_accept_days": 31}, {"max_accept_days": 0},
    {"max_reassess_days": 15}, {"max_accept_days": 5, "max_reassess_days": 6},
    {"max_records": 101}, {"max_records": True}, {"schema_version": True},
    {"repository": "example/other"}, {"purpose": "other"}, {"extra": 1}])
def test_policy_cannot_widen_scope(tmp_path, bad):
    c = build(tmp_path)
    c["policy"] = policy(**bad)
    with pytest.raises(v.DispositionError):
        run(c)


# ------------------------------------------------- no automatic acceptance

@pytest.mark.parametrize("fixed", ["1.1", "2:1.0-1+deb13u1", "  x "])
def test_finding_with_upstream_fix_cannot_be_accepted(tmp_path, fixed):
    c = build(tmp_path, fixed=fixed)
    with pytest.raises(v.DispositionError, match="fix is available"):
        run(c)


@pytest.mark.parametrize("status", [None, "fixed", "not_affected", "unknown",
                                    "under_investigation", "", "AFFECTED", 3])
def test_scanner_status_must_establish_no_fix(tmp_path, status):
    c = build(tmp_path, status=None)
    if status is not None:
        c["report"]["Results"][0]["Vulnerabilities"][0]["Status"] = status
    base.refresh(c)
    c["auth"] = make_auth(c)
    c["auth_sig"] = sign_auth(c)
    with pytest.raises(v.DispositionError, match="status does not establish"):
        run(c)


def test_missing_authorization_blocks(tmp_path):
    c = build(tmp_path)
    for kw in ({"residual_authorization": None},
               {"residual_authorization_signature": None}):
        with pytest.raises(v.DispositionError):
            run(c, **kw)


def test_reviewer_signature_alone_never_accepts_risk(tmp_path):
    c = build(tmp_path)
    c["auth_sig"] = sign_auth(c, key=c["reviewer"])
    with pytest.raises(v.DispositionError, match="signature"):
        run(c)


def test_authorization_without_residual_records_is_rejected(tmp_path):
    c = base.case_factory(tmp_path, "FIXED", "HIGH")
    c["policy"] = policy()
    c["auth"] = {"schema_version": 1}
    c["auth_sig"] = "AA=="
    with pytest.raises(v.DispositionError, match="without residual risk records"):
        run(c)


def test_authorization_without_policy_is_rejected(tmp_path):
    c = build(tmp_path)
    with pytest.raises(v.DispositionError, match="without an active policy"):
        run(c, residual_policy=None)


# --------------------------------------------------------------- authorization

BOUND = "not bound to"
BINDING_CASES = [
    ("doc_hash", lambda a: a.update(disposition_document_sha256="sha256:" + "0" * 64), BOUND),
    ("policy_hash", lambda a: a.update(policy_sha256="sha256:" + "0" * 64), BOUND),
    ("source", lambda a: a.update(source_sha="f" * 40), "wrong release"),
    ("lock", lambda a: a.update(release_lock_sha256="sha256:" + "0" * 64), "wrong release"),
    ("r3", lambda a: a.update(r3_run_id=999), "wrong release"),
    ("scan", lambda a: a.update(scan_run_id=999), "wrong release"),
    ("repo", lambda a: a.update(repository="example/other"), "Unsupported residual"),
    ("purpose", lambda a: a.update(purpose="other"), "Unsupported residual"),
    ("schema", lambda a: a.update(schema_version=True), "Unsupported residual"),
    ("extra_key", lambda a: a.update(blanket=True), "Invalid residual risk authorization keys"),
    ("finding_hash", lambda a: a["findings"][0].update(finding_sha256="sha256:" + "0" * 64), BOUND),
    ("manifest", lambda a: a["findings"][0].update(manifest_digest="sha256:" + "0" * 64), BOUND),
    ("platform", lambda a: a["findings"][0].update(platform_digest="sha256:" + "0" * 64), BOUND),
    ("proof_hash", lambda a: a["findings"][0].update(proof_sha256="sha256:" + "0" * 64), BOUND),
    ("severity", lambda a: a["findings"][0].update(severity="UNKNOWN"), BOUND),
    ("index", lambda a: a["findings"][0].update(vulnerability_index=1), "duplicate or unrecorded"),
    ("list_index", lambda a: a["findings"][0].update(result_index=[0]), "Malformed residual"),
    ("list_component", lambda a: a["findings"][0].update(component=["portal"]), "Malformed residual"),
    ("bool_index", lambda a: a["findings"][0].update(result_index="0"), "Malformed residual"),
    ("extra_item_key", lambda a: a["findings"][0].update(all=True), "Invalid residual authorization finding keys"),
    ("empty", lambda a: a.update(findings=[]), "count mismatch"),
    ("duplicate", lambda a: a["findings"].append(copy.deepcopy(a["findings"][0])), "count mismatch"),
    ("not_a_list", lambda a: a.update(findings={}), "count mismatch"),
]


@pytest.mark.parametrize("name,mutate,reason", BINDING_CASES, ids=[c[0] for c in BINDING_CASES])
def test_authorization_binding_negatives_even_when_owner_signs(tmp_path, name, mutate, reason):
    c = build(tmp_path)
    mutate(c["auth"])
    c["auth_sig"] = sign_auth(c)  # owner signs the tampered object: still refused
    with pytest.raises(v.DispositionError, match=reason):
        run(c)


@pytest.mark.parametrize("name,tamper", [
    ("flip_signature", lambda c: c.update(auth_sig=c["auth_sig"][:-4] + "AAA=")),
    ("garbage", lambda c: c.update(auth_sig="not base64!!")),
    ("empty", lambda c: c.update(auth_sig="")),
    ("non_string", lambda c: c.update(auth_sig=None)),
    ("wrong_domain", lambda c: c.update(auth_sig=sign_auth(c, domain=b"foxden.dispositions.v1\n"))),
    ("lifecycle_domain", lambda c: c.update(auth_sig=sign_auth(c, domain=b"foxden.lifecycle.v2\n"))),
    ("other_key", lambda c: c.update(auth_sig=sign_auth(
        c, key=base.Ed25519PrivateKey.generate()))),
    ("late_edit", lambda c: c["auth"]["findings"][0].update(
        reassess_by=utc(NOW + timedelta(days=9)))),
])
def test_signature_tampering(tmp_path, name, tamper):
    c = build(tmp_path)
    tamper(c)
    with pytest.raises(v.DispositionError, match="Invalid or unauthorized Ed25519 signature"):
        run(c)


def test_document_changed_after_authorization_is_refused(tmp_path):
    c = build(tmp_path)
    c["doc"]["expires_at"] = utc(NOW + timedelta(days=21))
    base.resign_document(c)  # reviewer re-signs; owner authorization is now stale
    with pytest.raises(v.DispositionError, match="not bound to this document"):
        run(c)


def test_revoked_document_is_refused(tmp_path):
    c = build(tmp_path)
    base.reissue_owner_state(c, revoke=[v.canonical_digest(c["doc"])])
    with pytest.raises(v.DispositionError):
        run(c)


# ------------------------------------------------- expiry and reassessment

@pytest.mark.parametrize("name,fields", [
    ("until_beyond_doc", {"accepted_until": utc(NOW + timedelta(days=21)),
                          "reassess_by": utc(NOW + timedelta(days=7))}),
    ("over_policy_accept", {"accepted_until": utc(NOW + timedelta(days=31)),
                            "reassess_by": utc(NOW + timedelta(days=7))}),
    ("over_policy_reassess", {"accepted_until": utc(NOW + timedelta(days=19)),
                              "reassess_by": utc(NOW + timedelta(days=15))}),
    ("reassess_after_accept", {"accepted_until": utc(NOW + timedelta(days=3)),
                               "reassess_by": utc(NOW + timedelta(days=4))}),
    ("already_expired", {"accepted_until": utc(NOW - timedelta(days=1)),
                         "reassess_by": utc(NOW - timedelta(days=2))}),
    ("equal_to_issue", {"accepted_until": utc(NOW - timedelta(minutes=10)),
                        "reassess_by": utc(NOW - timedelta(minutes=10))}),
    ("bad_timestamp", {"accepted_until": "2027-01-01", "reassess_by": "2027-01-01"}),
])
def test_acceptance_window_limits(tmp_path, name, fields):
    c = build(tmp_path)
    c["auth"]["findings"][0].update(fields)
    c["auth_sig"] = sign_auth(c)
    reason = "Invalid UTC timestamp" if name == "bad_timestamp" else "window exceeds policy"
    with pytest.raises(v.DispositionError, match=reason):
        run(c)


@pytest.mark.parametrize("policy_over,days_accept,days_reassess", [
    ({"max_accept_days": 10, "max_reassess_days": 5}, 14, 5),   # accept cap alone
    ({"max_accept_days": 10, "max_reassess_days": 5}, 10, 6),   # reassess cap alone
    ({"max_accept_days": 1, "max_reassess_days": 1}, 2, 1),
])
def test_policy_tighter_than_ceiling_is_enforced_per_finding(
        tmp_path, policy_over, days_accept, days_reassess):
    c = build(tmp_path)
    c["policy"] = policy(**policy_over)
    c["auth"] = make_auth(c)
    c["auth"]["findings"][0].update(
        accepted_until=utc(NOW - timedelta(minutes=10) + timedelta(days=days_accept)),
        reassess_by=utc(NOW - timedelta(minutes=10) + timedelta(days=days_reassess)))
    c["auth_sig"] = sign_auth(c)
    with pytest.raises(v.DispositionError, match="window exceeds policy"):
        run(c)


def at(c, when):
    """Fresh owner lifecycle for a later clock (it is valid for only 24 hours)."""
    state = base.lf.owner_state(c["trust"], now=when)
    return dict(now=when, lifecycle=state["lifecycle"],
                lifecycle_signature=state["lifecycle_signature"],
                key_policy=state["key_policy"], ledger=state["ledger"])


def test_reassessment_overdue_blocks_even_before_acceptance_expires(tmp_path):
    c = build(tmp_path)
    assert run(c, **at(c, NOW + timedelta(days=6, hours=23)))["decision"] == "pass"
    with pytest.raises(v.DispositionError, match="overdue"):
        run(c, **at(c, NOW + timedelta(days=7, seconds=1)))


def test_authorization_cannot_predate_review_or_be_in_the_future(tmp_path):
    for issued in (utc(NOW - timedelta(hours=3)), utc(NOW + timedelta(minutes=1))):
        c = build(tmp_path / issued)
        c["auth"]["issued_at"] = issued
        c["auth_sig"] = sign_auth(c)
        with pytest.raises(v.DispositionError):
            run(c)


# ------------------------------------------------------------- per-finding proof

@pytest.mark.parametrize("name,fields", [
    ("wrong_kind", {"kind": "NOT_AFFECTED"}),
    ("wrong_source", {"source_sha": "f" * 40}),
    ("wrong_image", {"manifest_digest": "sha256:" + "f" * 64}),
    ("http_url", {"advisory_url": "http://security.example.org/x"}),
    ("credential_url", {"no_fix_evidence_url": "https://u:p@tracker.example.org/x"}),
    ("fragment_url", {"advisory_url": "https://security.example.org/x#a"}),
    ("bad_hash", {"advisory_sha256": "*"}),
    ("thin_exposure", {"exposure_analysis": "fine"}),
    ("blank_plan", {"remediation_plan": "   "}),
    ("wildcard_plan", {"remediation_plan": "Re-check upstream every week and rebuild*"}),
    ("bad_basis", {"no_fix_basis": "trust-me"}),
    ("version_mismatch", {"installed_version": "9.9"}),
])
def test_per_finding_proof_negatives(tmp_path, name, fields):
    c = build(tmp_path)
    c["proof"].update(fields)
    # Re-run the fixture refresh, but keep the deliberately wrong bindings.
    saved = {k: c["proof"][k] for k in fields if k in v.PROOF_FIELDS and
             k in {"source_sha", "manifest_digest", "installed_version"}}
    base.refresh(c)
    c["proof"].update(saved)
    base.put(tmp_path / "review/proofs/proof.json", c["proof"])
    c["doc"]["records"][0]["proof_sha256"] = v.raw_digest(tmp_path / "review/proofs/proof.json")
    reseal(c)
    with pytest.raises(v.DispositionError):
        run(c)


def test_proof_with_missing_or_extra_key_is_refused(tmp_path):
    c = build(tmp_path)
    for mutate in (lambda p: p.pop("exposure_analysis"), lambda p: p.update(approved=True),
                   lambda p: p.update(technical_basis="vulnerable-implementation-absent")):
        c = build(tmp_path / str(id(mutate)))
        mutate(c["proof"])
        base.put(c["root"] / "review/proofs/proof.json", c["proof"])
        c["doc"]["records"][0]["proof_sha256"] = v.raw_digest(c["root"] / "review/proofs/proof.json")
        reseal(c)
        with pytest.raises(v.DispositionError):
            run(c)


def test_modified_proof_bytes_after_authorization(tmp_path):
    c = build(tmp_path)
    (tmp_path / "review/proofs/proof.json").write_text("{}")
    with pytest.raises(v.DispositionError, match="Modified or missing proof"):
        run(c)


def test_scan_evidence_tamper_still_detected(tmp_path):
    c = build(tmp_path)
    c["report"]["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = "9"
    base.put(tmp_path / "security/reports/portal.vuln.json", c["report"])
    with pytest.raises(v.DispositionError, match="Modified original"):
        run(c)


def test_producer_cannot_be_the_residual_reviewer(tmp_path):
    """The producer is a *trusted, validly signing* reviewer here, so only the
    producer-separation rule can refuse it."""
    c = build(tmp_path)
    producer = c["context"]["producer_actor"]
    key = base.Ed25519PrivateKey.generate()
    c["trust"]["reviewers"][producer] = {"key_id": "producer-key-v1",
                                         "public_key_pem": base.public(key)}
    base.reissue_owner_state(c)
    c["doc"]["records"][0]["reviewer_id"] = producer
    h = v.canonical_digest(c["doc"])
    c["signatures"] = {"schema_version": 1, "document_sha256": h, "signatures": [
        {"role": "reviewer", "identity": producer, "key_id": "producer-key-v1",
         "signature_base64": base.signed(key, b"foxden.dispositions.v1\n", c["doc"])}]}
    c["auth"] = make_auth(c)
    c["auth_sig"] = sign_auth(c)
    v.validate_signatures(c["doc"], c["signatures"], c["trust"], False)  # signatures are valid
    with pytest.raises(v.DispositionError, match="producer cannot approve"):
        run(c)


# ------------------------------------------------------- no blanket coverage

def add_second_finding(c, tmp_path):
    result = c["report"]["Results"][0]
    second = copy.deepcopy(result["Vulnerabilities"][0])
    second.update(VulnerabilityID="CVE-2099-2000", PkgName="libother")
    result["Vulnerabilities"].append(second)
    im = c["context"]["images"]["portal"]
    base.put(tmp_path / "security/reports/portal.vuln.json", c["report"])
    im["trivy_report_sha256"] = v.raw_digest(tmp_path / "security/reports/portal.vuln.json")
    first = c["doc"]["records"][0]
    rec = copy.deepcopy(first)
    rec["subject"] = v.finding_subject("portal", 0, 1, result, second, im)
    proof = copy.deepcopy(c["proof"])
    proof["finding_sha256"] = rec["subject"]["finding_sha256"]
    rec["proof_path"] = "proofs/second.json"
    base.put(tmp_path / "review/proofs/second.json", proof)
    rec["proof_sha256"] = v.raw_digest(tmp_path / "review/proofs/second.json")
    c["doc"]["records"].append(rec)
    # The first subject's report hash binding changed too.
    first["subject"]["trivy_report_sha256"] = im["trivy_report_sha256"]
    return rec


def two_finding_case(tmp_path, *, authorize_both=True, **policy_over):
    c = build(tmp_path)
    rec = add_second_finding(c, tmp_path)
    base.resign_document(c)
    c["policy"] = policy(**policy_over)
    auth = make_auth(c)
    item2 = dict(auth["findings"][0])
    item2.update(vulnerability_index=1, finding_sha256=rec["subject"]["finding_sha256"],
                 proof_sha256=rec["proof_sha256"])
    if authorize_both:
        auth["findings"].append(item2)
    c["auth"] = auth
    c["auth_sig"] = sign_auth(c)
    return c


def test_two_individually_authorized_findings_pass(tmp_path):
    assert run(two_finding_case(tmp_path))["residual_risk"]["count"] == 2


def test_authorization_must_cover_every_residual_record(tmp_path):
    c = two_finding_case(tmp_path, authorize_both=False)
    with pytest.raises(v.DispositionError, match="count mismatch"):
        run(c)


def test_record_cap_is_enforced(tmp_path):
    c = two_finding_case(tmp_path, max_records=1)
    with pytest.raises(v.DispositionError, match="Too many residual"):
        run(c)


def test_authorization_listing_one_finding_twice_cannot_cover_two(tmp_path):
    """[A, A] for residual {A, B}: counts match, so only the duplicate/cover checks stop it."""
    c = two_finding_case(tmp_path)
    c["auth"]["findings"][1] = copy.deepcopy(c["auth"]["findings"][0])
    c["auth_sig"] = sign_auth(c)
    with pytest.raises(v.DispositionError, match="duplicate or unrecorded"):
        run(c)


def test_authorization_listing_unrecorded_finding_instead_of_a_record(tmp_path):
    c = two_finding_case(tmp_path)
    c["auth"]["findings"][1]["vulnerability_index"] = 7
    c["auth_sig"] = sign_auth(c)
    with pytest.raises(v.DispositionError, match="duplicate or unrecorded"):
        run(c)


def test_one_proof_cannot_cover_two_findings(tmp_path):
    c = two_finding_case(tmp_path)
    c["doc"]["records"][1]["proof_path"] = c["doc"]["records"][0]["proof_path"]
    c["doc"]["records"][1]["proof_sha256"] = c["doc"]["records"][0]["proof_sha256"]
    base.resign_document(c)
    c["auth"]["disposition_document_sha256"] = v.canonical_digest(c["doc"])
    c["auth_sig"] = sign_auth(c)
    with pytest.raises(v.DispositionError, match="Duplicate proof path"):
        run(c)


def test_missing_record_for_a_finding_still_fails_closed(tmp_path):
    c = two_finding_case(tmp_path)
    c["doc"]["records"].pop()
    base.resign_document(c)
    c["auth"] = make_auth(c)
    c["auth_sig"] = sign_auth(c)
    with pytest.raises(v.DispositionError, match="Unresolved HIGH or CRITICAL"):
        run(c)


# ------------------------------------------------------------------ hygiene

def test_policy_default_in_repo_is_absent():
    """Activation is a separate owner decision: no pinned policy ships with this change."""
    from pathlib import Path
    root = Path(v.__file__).resolve().parents[1]
    assert not list((root / "security").glob("*residual*")) if (root / "security").exists() else True
    # Inactive templates under docs/templates/ are allowed; anything else is a pinned policy.
    assert not [p for p in root.rglob("residual-risk-policy*.json")
                if p.relative_to(root).parts[:2] != ("docs", "templates")]
