"""Isolated synthetic tests: no images, real CVEs, release workflows or secrets."""
from __future__ import annotations

import base64
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts import verify_security_dispositions as v
import lifecycle_fixtures as lf

NOW = datetime(2026, 11, 9, 18, 0, tzinfo=timezone.utc)
SOURCE = "a" * 40
IMG = "sha256:" + "b" * 64
PLATFORM = "sha256:" + "c" * 64


def utc(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
                    encoding="utf-8")


def public(key):
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def signed(key, domain, obj):
    digest = bytes.fromhex(v.canonical_digest(obj)[7:])
    return base64.b64encode(key.sign(domain + digest)).decode("ascii")


def refresh(case, *, resign=True):
    p = case["root"]
    put(p / "security/reports/portal.vuln.json", case["report"])
    put(p / "security/reports/portal.sbom.spdx.json", case["sbom"])
    put(p / "security/scanner.json", case["scanner"])
    put(p / "security/release-lock.json", case["lock"])
    im = case["context"]["images"]["portal"]
    im["trivy_report_sha256"] = v.raw_digest(p / "security/reports/portal.vuln.json")
    im["spdx_sbom_sha256"] = v.raw_digest(p / "security/reports/portal.sbom.spdx.json")
    case["context"]["scanner_metadata_sha256"] = v.raw_digest(p / "security/scanner.json")
    case["context"]["release_lock_sha256"] = v.raw_digest(p / "security/release-lock.json")
    case["doc"]["source_sha"] = case["context"]["source_sha"]
    case["doc"]["producer_actor"] = case["context"]["producer_actor"]
    case["doc"]["release_lock_sha256"] = case["context"]["release_lock_sha256"]
    case["doc"]["r3_run_id"] = case["context"]["r3_run_id"]
    case["doc"]["scan_run_id"] = case["context"]["scan_run_id"]
    if case["doc"]["records"]:
        record = case["doc"]["records"][0]
        item = case["report"]["Results"][0]["Vulnerabilities"][0]
        record["subject"] = v.finding_subject("portal", 0, 0, case["report"]["Results"][0],
                                              item, im)
        proof = case["proof"]
        for field in ("source_sha", "release_lock_sha256", "r3_run_id", "scan_run_id"):
            proof[field] = case["context"][field]
        for field in ("image_repository", "manifest_digest", "platform_digest",
                      "finding_sha256", "installed_version"):
            proof[field] = record["subject"][field]
        put(p / "review/proofs/proof.json", proof)
        record["proof_sha256"] = v.raw_digest(p / "review/proofs/proof.json")
    if resign:
        resign_document(case)


def resign_document(case):
    h = v.canonical_digest(case["doc"])
    sigs = []
    if case["doc"]["records"]:
        sigs.append({"role": "reviewer", "identity": "github:independent-reviewer",
                     "key_id": "reviewer-key-v1",
                     "signature_base64": signed(case["reviewer"],
                                                b"foxden.dispositions.v1\n", case["doc"])})
        if case["doc"]["records"][0]["status"] == "NOT_AFFECTED" and \
                case["report"]["Results"][0]["Vulnerabilities"][0]["Severity"] == "CRITICAL":
            sigs.append({"role": "owner", "identity": "github:ItsFoxxin",
                         "key_id": "owner-key-v1",
                         "signature_base64": signed(case["owner"],
                                                    b"foxden.dispositions.v1\n", case["doc"])})
    case["signatures"] = {"schema_version": 1, "document_sha256": h, "signatures": sigs}


def case_factory(tmp_path, status="FIXED", severity="HIGH"):
    p = tmp_path
    reviewer = Ed25519PrivateKey.generate()
    owner = Ed25519PrivateKey.generate()
    vuln = {"VulnerabilityID": "CVE-2099-1000", "PkgName": "libsynthetic",
            "InstalledVersion": "1.0", "Severity": severity, "FixedVersion": "1.1"}
    report = {"ArtifactType": "container_image",
              "ArtifactName": "ghcr.io/example/portal@" + IMG,
              "Results": [{"Target": "debian:12", "Type": "debian",
                           "Vulnerabilities": [] if severity == "CLEAN" else [vuln]}]}
    case = {
        "root": p, "reviewer": reviewer, "owner": owner, "report": report,
        "sbom": {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
                 "packages": [{"SPDXID": "SPDXRef-Package-a"}]},
        "scanner": {"Version": "0.76.2",
                    "VulnerabilityDB": {"Version": 2, "UpdatedAt": utc(NOW)}},
        "lock": {"schema_version": 2, "version": "1.0.0",
                 "source_sha": SOURCE, "compose_sha256": "f" * 64,
                 "platform": "linux/amd64", "profiles": [],
                 "images": {"portal": {"ref": "ghcr.io/example/portal@" + IMG,
                                       "platform": "linux/amd64",
                                       "platform_digest": PLATFORM[7:],
                                       "source_sha": SOURCE}},
                 "services": {"portal": "portal"},
                 "rollback": {"target_type": "initial-operational-baseline", "baseline_manifest_sha256": "e" * 64},
                 "publisher": {"workflow": "ghcr-candidates.yml",
                               "run_id": 101, "source_sha": SOURCE}},
        "context": {"schema_version": 1, "repository": v.REPOSITORY,
                    "source_sha": SOURCE, "producer_actor": "github:security-producer", "release_lock_sha256": "",
                    "r3_run_id": 101, "scan_run_id": 202,
                    "scanner_metadata_sha256": "",
                    "images": {"portal": {"image_repository": "ghcr.io/example/portal",
                                          "manifest_digest": IMG, "platform_digest": PLATFORM,
                                          "trivy_report_sha256": "", "spdx_sbom_sha256": ""}}},
        "doc": {"schema_version": 1, "repository": v.REPOSITORY,
                "source_sha": SOURCE, "producer_actor": "github:security-producer", "release_lock_sha256": "", "r3_run_id": 101,
                "scan_run_id": 202, "created_at": utc(NOW - timedelta(hours=2)),
                "reviewed_at": utc(NOW - timedelta(hours=1)),
                "expires_at": utc(NOW + timedelta(days=20)), "records": []},
        "proof": {"schema_version": 1, "kind": status, "source_sha": SOURCE,
                  "release_lock_sha256": "", "r3_run_id": 101, "scan_run_id": 202,
                  "image_repository": "ghcr.io/example/portal", "manifest_digest": IMG,
                  "platform_digest": PLATFORM, "finding_sha256": "",
                  "reference_url": "https://security.example.org/advisory/2099-1000",
                  "reference_sha256": "sha256:" + "d" * 64,
                  "verification_method": "Inspect exact signed image package and binary",
                  "binary_sha256": "sha256:" + "e" * 64,
                  "installed_version": "1.0",
                  "technical_basis": "authoritative-remediation-and-installed-image" if
                  status == "FIXED" else "vulnerable-implementation-absent"},
        "trust": {"schema_version": 1, "repository": v.REPOSITORY,
                  "review_workflow": v.REVIEW_WORKFLOW,
                  "producer_workflow": v.PRODUCER_WORKFLOW,
                  "reviewers": {"github:independent-reviewer": {
                      "key_id": "reviewer-key-v1", "public_key_pem": public(reviewer)}},
                  "owner": {"identity": "github:ItsFoxxin", "key_id": "owner-key-v1",
                            "public_key_pem": public(owner)}},
        "exceptions": {"schema_version": 1, "exceptions": []},
    }
    if severity != "CLEAN":
        case["doc"]["records"].append(
            {"status": status, "subject": {}, "proof_path": "proofs/proof.json",
             "proof_sha256": "", "reviewer_id": "github:independent-reviewer"})
    refresh(case)
    reissue_owner_state(case)
    return case


def reissue_owner_state(case, **kwargs):
    """Fresh synthetic pinned-key ledger bound to the case's current trust."""
    state = lf.owner_state(case["trust"], now=NOW, **kwargs)
    case["owner_state"] = state
    case["lifecycle"] = state["lifecycle"]
    case["lifecycle_signature"] = state["lifecycle_signature"]
    case["key_policy"] = state["key_policy"]
    case["ledger"] = state["ledger"]
    return state


def check(c, *, now=NOW):
    p = c["root"]
    return v.verify(
        context=c["context"], dispositions=c["doc"], signatures=c["signatures"],
        lifecycle=c["lifecycle"], lifecycle_signature=c["lifecycle_signature"],
        trust=c["trust"], key_policy=c["key_policy"], ledger=c["ledger"],
        evidence_dir=p / "security", proofs_dir=p / "review",
        lock_path=p / "security/release-lock.json",
        scanner=c["scanner"], scanner_path=p / "security/scanner.json",
        exceptions=c["exceptions"], expected_source_sha=SOURCE,
        expected_r3_run_id=101, expected_scan_run_id=202,
        expected_producer_actor=c["context"]["producer_actor"], now=now)


@pytest.mark.parametrize("status,severity", [
    ("FIXED", "HIGH"), ("FIXED", "CRITICAL"),
    ("NOT_AFFECTED", "HIGH"), ("NOT_AFFECTED", "CRITICAL")])
def test_complete_authenticated_review(tmp_path, status, severity):
    c = case_factory(tmp_path, status, severity)
    result = check(c)
    assert result["decision"] == "pass"
    assert result["cleared_finding_count"] == 1
    assert result["disposition_document_sha256"] == v.canonical_digest(c["doc"])


def test_clean_image_is_not_a_fabricated_disposition(tmp_path):
    c = case_factory(tmp_path, severity="CLEAN")
    assert check(c)["cleared_finding_count"] == 0


@pytest.mark.parametrize("status,severity", [
    ("FIXED", "HIGH"), ("NOT_AFFECTED", "CRITICAL")])
def test_unresolved_severe(tmp_path, status, severity):
    c = case_factory(tmp_path, status, severity)
    c["doc"]["records"] = []
    resign_document(c)
    with pytest.raises(v.DispositionError):
        check(c)


def test_unknown_always_blocks(tmp_path):
    c = case_factory(tmp_path, severity="UNKNOWN")
    with pytest.raises(v.DispositionError, match="UNKNOWN"):
        check(c)


@pytest.mark.parametrize("name,mutator", [
    ("wrong_source", lambda c: c["context"].update(source_sha="f" * 40)),
    ("wrong_lock", lambda c: c["doc"].update(release_lock_sha256="sha256:" + "f" * 64)),
    ("wrong_r3", lambda c: c["doc"].update(r3_run_id=999)),
    ("wrong_scan", lambda c: c["doc"].update(scan_run_id=999)),
    ("wrong_cve", lambda c: c["doc"]["records"][0]["subject"].update(cve_id="CVE-2099-9999")),
    ("wrong_target", lambda c: c["doc"]["records"][0]["subject"].update(target="alpine")),
    ("wrong_ecosystem", lambda c: c["doc"]["records"][0]["subject"].update(ecosystem="alpine")),
    ("wrong_version", lambda c: c["doc"]["records"][0]["subject"].update(installed_version="999")),
    ("wrong_component", lambda c: c["doc"]["records"][0]["subject"].update(component="music")),
    ("wrong_manifest", lambda c: c["doc"]["records"][0]["subject"].update(manifest_digest="sha256:" + "f" * 64)),
    ("wrong_platform", lambda c: c["doc"]["records"][0]["subject"].update(platform_digest="sha256:" + "f" * 64)),
    ("wrong_finding", lambda c: c["doc"]["records"][0]["subject"].update(finding_sha256="sha256:" + "f" * 64)),
    ("bad_digest", lambda c: c["doc"]["records"][0].update(proof_sha256="*")),
    ("extra_record_key", lambda c: c["doc"]["records"][0].update(approved=True)),
    ("wrong_schema", lambda c: c["doc"].update(schema_version=2)),
    ("wrong_repo", lambda c: c["doc"].update(repository="example/other")),
])
def test_rejects_wrong_binding_even_with_new_signature(tmp_path, name, mutator):
    c = case_factory(tmp_path)
    mutator(c)
    resign_document(c)
    with pytest.raises(v.DispositionError):
        check(c)


def test_original_report_changed(tmp_path):
    c = case_factory(tmp_path)
    c["report"]["Results"][0]["Vulnerabilities"][0]["PkgName"] = "changed"
    put(tmp_path / "security/reports/portal.vuln.json", c["report"])
    with pytest.raises(v.DispositionError, match="Modified original"):
        check(c)


def test_original_sbom_changed(tmp_path):
    c = case_factory(tmp_path)
    (tmp_path / "security/reports/portal.sbom.spdx.json").write_text("{}")
    with pytest.raises(v.DispositionError, match="Modified original"):
        check(c)


def test_mutated_proof_file(tmp_path):
    c = case_factory(tmp_path)
    (tmp_path / "review/proofs/proof.json").write_text("{}")
    with pytest.raises(v.DispositionError, match="Modified or missing proof"):
        check(c)


def test_modified_signed_document(tmp_path):
    c = case_factory(tmp_path)
    c["doc"]["expires_at"] = utc(NOW + timedelta(days=21))
    with pytest.raises(v.DispositionError, match="Modified disposition"):
        check(c)


def test_duplicate_ambiguous_finding(tmp_path):
    c = case_factory(tmp_path)
    c["report"]["Results"][0]["Vulnerabilities"].append(
        copy.deepcopy(c["report"]["Results"][0]["Vulnerabilities"][0]))
    refresh(c)
    with pytest.raises(v.DispositionError, match="Ambiguous duplicate"):
        check(c)



@pytest.mark.parametrize("variation", [
    "identical", "high_low", "critical_high", "fixed_version",
    "description", "separate_results", "separate_results_high_low",
])
def test_conflicting_underlying_finding_is_rejected_with_valid_evidence(
        tmp_path, variation):
    """Reject duplicate CVE/package/target occurrences before disposition matching."""
    c = case_factory(tmp_path, severity="CRITICAL" if variation == "critical_high"
                     else "HIGH")
    result = c["report"]["Results"][0]
    duplicate = copy.deepcopy(result["Vulnerabilities"][0])
    if variation in {"high_low", "separate_results_high_low"}:
        duplicate["Severity"] = "LOW"
    elif variation == "critical_high":
        duplicate["Severity"] = "HIGH"
    elif variation == "fixed_version":
        duplicate["FixedVersion"] = "2.0"
    elif variation == "description":
        duplicate["Description"] = "Conflicting metadata for the same occurrence"

    if variation.startswith("separate_results"):
        result2 = copy.deepcopy(result)
        result2["Vulnerabilities"] = [duplicate]
        c["report"]["Results"].append(result2)
    else:
        result["Vulnerabilities"].append(duplicate)

    refresh(c)
    # Original report bytes, first disposition signature, and proof stay consistent.
    assert v.raw_digest(tmp_path / "security/reports/portal.vuln.json") == (
        c["context"]["images"]["portal"]["trivy_report_sha256"])
    v.validate_signatures(c["doc"], c["signatures"], c["trust"], False)
    with pytest.raises(v.DispositionError,
                       match="Ambiguous duplicate finding identity"):
        check(c)


@pytest.mark.parametrize("difference", [
    "package", "installed_version", "cve", "target", "ecosystem",
])
def test_distinct_findings_in_same_image_can_each_be_signed(
        tmp_path, difference):
    """Keep distinct underlying package/CVE and target/ecosystem occurrences."""
    c = case_factory(tmp_path, status="FIXED", severity="HIGH")
    base_result = c["report"]["Results"][0]
    additional_vuln = copy.deepcopy(base_result["Vulnerabilities"][0])
    if difference == "package":
        additional_vuln["PkgName"] = "libsynthetic-other"
    elif difference == "installed_version":
        additional_vuln["InstalledVersion"] = "2.0"
    elif difference == "cve":
        additional_vuln["VulnerabilityID"] = "CVE-2099-1001"

    if difference in {"target", "ecosystem"}:
        result2 = copy.deepcopy(base_result)
        result2["Vulnerabilities"] = [additional_vuln]
        if difference == "target":
            result2["Target"] = "debian:12-other-layer"
        else:
            result2["Type"] = "other-ecosystem"
        c["report"]["Results"].append(result2)
        result_index, vuln_index = 1, 0
    else:
        base_result["Vulnerabilities"].append(additional_vuln)
        result_index, vuln_index = 0, 1

    refresh(c)
    selected_result = c["report"]["Results"][result_index]
    subject2 = v.finding_subject(
        "portal", result_index, vuln_index, selected_result,
        additional_vuln, c["context"]["images"]["portal"])
    assert subject2["finding_sha256"] == v.canonical_digest(additional_vuln)
    proof2 = copy.deepcopy(c["proof"])
    for field in ("image_repository", "manifest_digest", "platform_digest",
                  "finding_sha256", "installed_version"):
        proof2[field] = subject2[field]
    proof_path = tmp_path / "review/proofs/distinct.json"
    put(proof_path, proof2)
    c["doc"]["records"].append({
        "status": "FIXED", "subject": subject2,
        "proof_path": "proofs/distinct.json",
        "proof_sha256": v.raw_digest(proof_path),
        "reviewer_id": "github:independent-reviewer"})
    resign_document(c)
    assert check(c)["cleared_finding_count"] == 2


def test_duplicate_review_record(tmp_path):
    c = case_factory(tmp_path)
    c["doc"]["records"].append(copy.deepcopy(c["doc"]["records"][0]))
    resign_document(c)
    with pytest.raises(v.DispositionError, match="Duplicate"):
        check(c)


def test_duplicate_json_keys(tmp_path):
    f = tmp_path / "bad.json"
    f.write_text('{"schema_version":1,"schema_version":2}')
    with pytest.raises(v.DispositionError, match="Duplicate JSON key"):
        v.load_json(f)


@pytest.mark.parametrize("raw", ['{"a":NaN}', '{"a":1.5}', '{"a":Infinity}'])
def test_invalid_json_numeric_encoding(tmp_path, raw):
    f = tmp_path / "bad.json"
    f.write_text(raw)
    with pytest.raises(v.DispositionError):
        v.load_json(f)


def test_signed_high_finding_accepts_original_nested_cvss_decimals(tmp_path):
    c = case_factory(tmp_path, status="NOT_AFFECTED", severity="HIGH")
    vuln = c["report"]["Results"][0]["Vulnerabilities"][0]
    vuln["CVSS"] = {
        "redhat": {"V2Vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
                   "V2Score": 3.7, "V3Score": 7.8},
        "nvd": {"V3Score": 8.1},
    }
    c["report"]["Results"][0]["Class"] = "os-pkgs"
    refresh(c)
    path = tmp_path / "security/reports/portal.vuln.json"
    original_bytes = path.read_bytes()
    parsed = v.load_json(path, scanner_evidence=True)
    parsed_vuln = parsed["Results"][0]["Vulnerabilities"][0]
    expected_finding_hash = v.canonical_digest(parsed_vuln)
    # Mirror PR #84's independent producer canonicalization without changing its branch.
    producer_finding_hash = "sha256:" + hashlib.sha256(json.dumps(
        parsed_vuln, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("utf-8")).hexdigest()
    assert expected_finding_hash == producer_finding_hash
    assert parsed_vuln["CVSS"]["redhat"]["V2Score"] == 3.7
    assert expected_finding_hash == v.canonical_digest(vuln)
    assert c["doc"]["records"][0]["subject"]["finding_sha256"] == expected_finding_hash
    assert c["context"]["images"]["portal"]["trivy_report_sha256"] == v.raw_digest(path)
    assert check(c)["cleared_finding_count"] == 1
    v.validate_signatures(c["doc"], c["signatures"], c["trust"], False)
    assert path.read_bytes() == original_bytes


def test_finite_cvss_canonical_hash_normalizes_number_spelling_not_raw_bytes(tmp_path):
    path = tmp_path / "scanner.json"
    path.write_bytes(b'{"CVSS":{"nvd":{"V3Score":3.700}}}\n')
    raw_first = v.raw_digest(path)
    first = v.load_json(path, scanner_evidence=True)
    path.write_bytes(b'{"CVSS":{"nvd":{"V3Score":3.7}}}\n')
    raw_second = v.raw_digest(path)
    second = v.load_json(path, scanner_evidence=True)
    assert raw_first != raw_second
    assert v.canonical(first) == v.canonical(second)
    assert v.canonical_digest(first) == v.canonical_digest(second)
    assert v.canonical(first) == b'{"CVSS":{"nvd":{"V3Score":3.7}}}'


def test_modified_original_decimal_report_fails_raw_byte_binding(tmp_path):
    c = case_factory(tmp_path, status="FIXED", severity="HIGH")
    c["report"]["Results"][0]["Vulnerabilities"][0]["CVSS"] = {
        "nvd": {"V3Score": 3.7}}
    refresh(c)
    path = tmp_path / "security/reports/portal.vuln.json"
    original_bytes = path.read_bytes()
    changed_bytes = original_bytes.replace(b'"V3Score":3.7', b'"V3Score":3.8')
    assert original_bytes != changed_bytes
    path.write_bytes(changed_bytes)
    with pytest.raises(v.DispositionError, match="Modified original vulnerability report"):
        check(c)


@pytest.mark.parametrize("bad_number", [
    "NaN", "Infinity", "-Infinity", "1e309", "-1e309", "9.9e99999",
])
def test_original_scanner_rejects_nonfinite_json_numbers(tmp_path, bad_number):
    path = tmp_path / "scanner.json"
    path.write_text('{"CVSS":{"nvd":{"V3Score":' + bad_number + '}}}',
                    encoding="utf-8")
    with pytest.raises(v.DispositionError, match="nonfinite|Nonfinite"):
        v.load_json(path, scanner_evidence=True)


def test_original_scanner_rejects_nested_duplicate_cvss_keys(tmp_path):
    path = tmp_path / "scanner.json"
    path.write_text('{"CVSS":{"nvd":{"V3Score":3.7,"V3Score":8.1}}}',
                    encoding="utf-8")
    with pytest.raises(v.DispositionError, match="Duplicate JSON key"):
        v.load_json(path, scanner_evidence=True)


@pytest.mark.parametrize("bad_bytes", [
    b'{"CVSS":', b'{"CVSS":"' + bytes([255]) + b'"}', bytes([255]),
])
def test_original_scanner_rejects_malformed_json_or_utf8(tmp_path, bad_bytes):
    path = tmp_path / "scanner.json"
    path.write_bytes(bad_bytes)
    with pytest.raises(v.DispositionError, match="Invalid UTF-8 JSON"):
        v.load_json(path, scanner_evidence=True)


def test_signed_control_document_still_rejects_finite_decimals(tmp_path):
    path = tmp_path / "dispositions.json"
    path.write_text('{"schema_version":1.0}', encoding="utf-8")
    with pytest.raises(v.DispositionError, match="Unsupported floating-point"):
        v.load_json(path)


@pytest.mark.parametrize("document", ["context", "disposition", "publisher", "proof"])
@pytest.mark.parametrize("bad_run_id", [101.0, True])
def test_required_run_id_rejects_float_or_boolean(tmp_path, document, bad_run_id):
    c = case_factory(tmp_path)
    if document == "context":
        c["context"]["r3_run_id"] = bad_run_id
    elif document == "disposition":
        c["doc"]["r3_run_id"] = bad_run_id
        resign_document(c)
    elif document == "publisher":
        c["lock"]["publisher"]["run_id"] = bad_run_id
        refresh(c)
    else:
        c["proof"]["r3_run_id"] = bad_run_id
        proof_path = tmp_path / "review/proofs/proof.json"
        put(proof_path, c["proof"])
        c["doc"]["records"][0]["proof_sha256"] = v.raw_digest(proof_path)
        resign_document(c)
    with pytest.raises(v.DispositionError):
        check(c)


@pytest.mark.parametrize("bad_index", [0.0, False])
def test_signed_occurrence_index_requires_exact_integer(tmp_path, bad_index):
    c = case_factory(tmp_path)
    c["doc"]["records"][0]["subject"]["result_index"] = bad_index
    resign_document(c)
    with pytest.raises(v.DispositionError, match="Invalid result index"):
        check(c)


def test_duplicate_finding_with_conflicting_decimal_metadata_rejected(tmp_path):
    c = case_factory(tmp_path)
    first = c["report"]["Results"][0]["Vulnerabilities"][0]
    first["CVSS"] = {"nvd": {"V3Score": 3.7}}
    second = copy.deepcopy(first)
    second["CVSS"]["nvd"]["V3Score"] = 8.1
    c["report"]["Results"][0]["Vulnerabilities"].append(second)
    refresh(c)
    with pytest.raises(v.DispositionError, match="Ambiguous duplicate finding identity"):
        check(c)


@pytest.mark.parametrize("bad_db_version", [2.0, True])
def test_scanner_database_version_requires_exact_integer(tmp_path, bad_db_version):
    c = case_factory(tmp_path)
    c["scanner"]["VulnerabilityDB"]["Version"] = bad_db_version
    refresh(c)
    with pytest.raises(v.DispositionError, match="Wrong scanner version"):
        check(c)


@pytest.mark.parametrize("field,bad_run_id", [
    ("r3_run_id", 101.0), ("r3_run_id", True),
    ("scan_run_id", 202.0), ("scan_run_id", True),
])
def test_r4_v2_adapter_rejects_noninteger_review_result_runs(
        tmp_path, field, bad_run_id):
    c = case_factory(tmp_path)
    result = check(c)
    result[field] = bad_run_id
    raw = v.canonical(result) + b"\n"
    binding = {
        "schema_version": 1,
        "artifact_name": "security-disposition-review-v1",
        "verification_file": "disposition-verification.json",
        "verification_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "dispositions_sha256": result["disposition_document_sha256"],
        "review_workflow": v.REVIEW_WORKFLOW,
        "review_run_id": 404,
        "verified_at": utc(NOW),
    }
    contract = {"schema_version": 2, "disposition_review": binding}
    with pytest.raises(v.DispositionError, match="Invalid review result"):
        v.require_r4_contract_v2(contract, result, raw)


def test_missing_or_bad_reviewer_signature(tmp_path):
    c = case_factory(tmp_path)
    c["signatures"]["signatures"] = []
    with pytest.raises(v.DispositionError):
        check(c)
    resign_document(c)
    c["signatures"]["signatures"][0]["signature_base64"] = "A" * 88
    with pytest.raises(v.DispositionError):
        check(c)


def test_unapproved_signer_workflow(tmp_path):
    c = case_factory(tmp_path)
    c["trust"]["review_workflow"] = ".github/workflows/trivy-digest-security.yml"
    with pytest.raises(v.DispositionError, match="Unauthorized repository"):
        check(c)


def test_self_approval_and_shared_owner_key(tmp_path):
    c = case_factory(tmp_path, status="NOT_AFFECTED", severity="CRITICAL")
    c["trust"]["reviewers"]["github:independent-reviewer"]["public_key_pem"] = public(c["owner"])
    with pytest.raises(v.DispositionError, match="shares owner key"):
        check(c)


def test_critical_na_without_owner_concurrence(tmp_path):
    c = case_factory(tmp_path, status="NOT_AFFECTED", severity="CRITICAL")
    c["signatures"]["signatures"] = c["signatures"]["signatures"][:1]
    with pytest.raises(v.DispositionError, match="owner concurrence"):
        check(c)


@pytest.mark.parametrize("which", ["created_at", "reviewed_at", "expires_at"])
def test_future_or_expired_dates(tmp_path, which):
    c = case_factory(tmp_path)
    if which == "expires_at":
        c["doc"][which] = utc(NOW - timedelta(seconds=1))
    else:
        c["doc"][which] = utc(NOW + timedelta(days=1))
    resign_document(c)
    with pytest.raises(v.DispositionError, match="expired, future"):
        check(c)


def test_over_30_day_review(tmp_path):
    c = case_factory(tmp_path)
    c["doc"]["expires_at"] = utc(NOW + timedelta(days=31))
    resign_document(c)
    with pytest.raises(v.DispositionError):
        check(c)


@pytest.mark.parametrize("field", ["revoked_document_sha256", "superseded_document_sha256"])
def test_revoked_or_superseded(tmp_path, field):
    c = case_factory(tmp_path)
    reissue_owner_state(c, **{"revoke" if field.startswith("revoked")
                              else "supersede": [v.canonical_digest(c["doc"])]})
    with pytest.raises(v.DispositionError, match="Revoked or superseded"):
        check(c)


def test_lifecycle_forgery_and_replay(tmp_path):
    c = case_factory(tmp_path)
    c["lifecycle"] = dict(c["lifecycle"], issued_at=utc(NOW - timedelta(days=2)))
    with pytest.raises(v.DispositionError):
        check(c)
    c = case_factory(tmp_path)
    c["lifecycle"] = dict(c["lifecycle"], revoked_document_sha256=["sha256:" + "f" * 64])
    with pytest.raises(v.DispositionError, match="Conflicting lifecycle"):
        check(c)


def test_fixed_from_other_image_or_unmerged_source(tmp_path):
    c = case_factory(tmp_path)
    c["proof"]["manifest_digest"] = "sha256:" + "f" * 64
    put(tmp_path / "review/proofs/proof.json", c["proof"])
    c["doc"]["records"][0]["proof_sha256"] = v.raw_digest(tmp_path / "review/proofs/proof.json")
    resign_document(c)
    with pytest.raises(v.DispositionError, match="Proof not bound"):
        check(c)
    c = case_factory(tmp_path)
    c["proof"]["source_sha"] = "e" * 40
    put(tmp_path / "review/proofs/proof.json", c["proof"])
    c["doc"]["records"][0]["proof_sha256"] = v.raw_digest(tmp_path / "review/proofs/proof.json")
    resign_document(c)
    with pytest.raises(v.DispositionError, match="Proof for wrong"):
        check(c)


def test_nonreproduction_is_not_proof(tmp_path):
    c = case_factory(tmp_path, status="NOT_AFFECTED")
    c["proof"]["technical_basis"] = "failed-exploit-reproduction"
    c["proof"]["verification_method"] = "Failed exploit reproduction with synthetic input"
    put(tmp_path / "review/proofs/proof.json", c["proof"])
    c["doc"]["records"][0]["proof_sha256"] = v.raw_digest(tmp_path / "review/proofs/proof.json")
    resign_document(c)
    with pytest.raises(v.DispositionError):
        check(c)


def test_nonempty_exception_and_stale_db(tmp_path):
    c = case_factory(tmp_path)
    c["exceptions"]["exceptions"].append({"CVE": "CVE-2099-1000"})
    with pytest.raises(v.DispositionError, match="security exceptions"):
        check(c)
    c["exceptions"]["exceptions"] = []
    c["scanner"]["VulnerabilityDB"]["UpdatedAt"] = utc(NOW - timedelta(days=15))
    put(tmp_path / "security/scanner.json", c["scanner"])
    c["context"]["scanner_metadata_sha256"] = v.raw_digest(tmp_path / "security/scanner.json")
    with pytest.raises(v.DispositionError, match="scanner database"):
        check(c)


def test_expiration_between_r4_and_r5(tmp_path):
    c = case_factory(tmp_path)
    c["doc"]["expires_at"] = utc(NOW + timedelta(hours=1))
    resign_document(c)
    assert check(c)["decision"] == "pass"
    state = lf.owner_state(c["trust"], now=NOW)
    state = lf.extend(state, issued_at=NOW - timedelta(minutes=10),
                      valid_for=timedelta(hours=1, minutes=40))
    c.update(lifecycle=state["lifecycle"], lifecycle_signature=state["lifecycle_signature"],
             key_policy=state["key_policy"], ledger=state["ledger"])
    assert check(c)["decision"] == "pass"
    with pytest.raises(v.DispositionError):
        check(c, now=NOW + timedelta(hours=2))


def test_security_producer_cannot_sign_own_disposition(tmp_path):
    c = case_factory(tmp_path)
    c["context"]["producer_actor"] = "github:independent-reviewer"
    c["doc"]["producer_actor"] = "github:independent-reviewer"
    resign_document(c)
    with pytest.raises(v.DispositionError, match="cannot approve own"):
        check(c)


def test_same_cve_two_independent_image_occurrences(tmp_path):
    c = case_factory(tmp_path, status="FIXED", severity="CRITICAL")
    image2 = copy.deepcopy(c["context"]["images"]["portal"])
    image2["image_repository"] = "ghcr.io/example/music"
    image2["manifest_digest"] = "sha256:" + "9" * 64
    image2["platform_digest"] = "sha256:" + "8" * 64
    report2 = copy.deepcopy(c["report"])
    report2["ArtifactName"] = image2["image_repository"] + "@" + image2["manifest_digest"]
    reportpath = tmp_path / "security/reports/music.vuln.json"
    spdxpath = tmp_path / "security/reports/music.sbom.spdx.json"
    put(reportpath, report2)
    put(spdxpath, c["sbom"])
    image2["trivy_report_sha256"] = v.raw_digest(reportpath)
    image2["spdx_sbom_sha256"] = v.raw_digest(spdxpath)
    c["context"]["images"]["music"] = image2
    c["lock"]["images"]["music"] = {
        "ref": image2["image_repository"] + "@" + image2["manifest_digest"],
        "platform": "linux/amd64", "platform_digest": image2["platform_digest"][7:],
        "source_sha": SOURCE}
    c["lock"]["services"]["music"] = "music"
    refresh(c)
    subject2 = v.finding_subject(
        "music", 0, 0, report2["Results"][0],
        report2["Results"][0]["Vulnerabilities"][0], image2)
    proof2 = copy.deepcopy(c["proof"])
    for field in ("image_repository", "manifest_digest", "platform_digest",
                  "finding_sha256", "installed_version"):
        proof2[field] = subject2[field]
    proofpath = tmp_path / "review/proofs/music.json"
    put(proofpath, proof2)
    c["doc"]["records"].append({
        "status": "FIXED", "subject": subject2,
        "proof_path": "proofs/music.json", "proof_sha256": v.raw_digest(proofpath),
        "reviewer_id": "github:independent-reviewer"})
    resign_document(c)
    assert check(c)["cleared_finding_count"] == 2
    c["doc"]["records"][1]["subject"]["platform_digest"] = PLATFORM
    resign_document(c)
    with pytest.raises(v.DispositionError, match="Changed CVE"):
        check(c)


def test_v1_contract_never_passes_as_v2(tmp_path):
    c = case_factory(tmp_path)
    result = check(c)
    raw = v.canonical(result) + b"\n"
    binding = {
        "schema_version": 1, "artifact_name": "security-disposition-review-v1",
        "verification_file": "disposition-verification.json",
        "verification_sha256": "sha256:" + __import__("hashlib").sha256(raw).hexdigest(),
        "dispositions_sha256": result["disposition_document_sha256"],
        "review_workflow": v.REVIEW_WORKFLOW,
        "review_run_id": 404, "verified_at": utc(NOW)}
    contract = {"schema_version": 2, "disposition_review": binding}
    v.require_r4_contract_v2(contract, result, raw)
    contract["schema_version"] = 1
    with pytest.raises(v.DispositionError, match="no v1-to-v2 fallback"):
        v.require_r4_contract_v2(contract, result, raw)
    contract["schema_version"] = 2
    contract["disposition_review"]["verification_sha256"] = "sha256:" + "f" * 64
    with pytest.raises(v.DispositionError, match="Changed signed review"):
        v.require_r4_contract_v2(contract, result, raw)


def test_unauthorized_owner_identity_even_with_valid_key(tmp_path):
    c = case_factory(tmp_path, status="NOT_AFFECTED", severity="CRITICAL")
    c["trust"]["owner"]["identity"] = "github:someone-else"
    with pytest.raises(v.DispositionError, match="Unrecognized repository owner"):
        check(c)


def test_omitted_or_tampered_locked_image_fails(tmp_path):
    c = case_factory(tmp_path)
    c["lock"]["images"]["nginx"] = {
        "ref": "docker.io/library/nginx@sha256:" + "e" * 64,
        "platform": "linux/amd64", "platform_digest": "f" * 64,
        "source_sha": None}
    c["lock"]["services"]["nginx"] = "nginx"
    put(tmp_path / "security/release-lock.json", c["lock"])
    c["context"]["release_lock_sha256"] = v.raw_digest(
        tmp_path / "security/release-lock.json")
    c["doc"]["release_lock_sha256"] = c["context"]["release_lock_sha256"]
    c["proof"]["release_lock_sha256"] = c["context"]["release_lock_sha256"]
    put(tmp_path / "review/proofs/proof.json", c["proof"])
    c["doc"]["records"][0]["proof_sha256"] = v.raw_digest(
        tmp_path / "review/proofs/proof.json")
    resign_document(c)
    with pytest.raises(v.DispositionError, match="unscanned locked image"):
        check(c)
    c = case_factory(tmp_path)
    c["lock"]["images"]["portal"]["platform_digest"] = "f" * 64
    put(tmp_path / "security/release-lock.json", c["lock"])
    c["context"]["release_lock_sha256"] = v.raw_digest(
        tmp_path / "security/release-lock.json")
    with pytest.raises(v.DispositionError):
        check(c)


def test_r3_source_lock_tampering_rejected(tmp_path):
    c = case_factory(tmp_path)
    c["lock"]["publisher"]["run_id"] = 999
    put(tmp_path / "security/release-lock.json", c["lock"])
    c["context"]["release_lock_sha256"] = v.raw_digest(
        tmp_path / "security/release-lock.json")
    with pytest.raises(v.DispositionError, match="R3 publisher"):
        check(c)

@pytest.mark.parametrize("invalid_version", [True, False, "1", None, 1.0])
@pytest.mark.parametrize("document", [
    "context", "dispositions", "trust", "signatures",
    "lifecycle", "release_lock", "exceptions", "proof",
])
def test_schema_version_requires_exact_integer_with_valid_evidence(
        tmp_path, document, invalid_version):
    """Recompute authentic signatures/hashes where applicable, then reject types."""
    c = case_factory(tmp_path)
    if document == "context":
        c["context"]["schema_version"] = invalid_version
    elif document == "dispositions":
        c["doc"]["schema_version"] = invalid_version
        resign_document(c)
    elif document == "trust":
        c["trust"]["schema_version"] = invalid_version
    elif document == "signatures":
        c["signatures"]["schema_version"] = invalid_version
    elif document == "lifecycle":
        c["lifecycle"] = dict(c["lifecycle"], schema_version=invalid_version)
    elif document == "release_lock":
        c["lock"]["schema_version"] = invalid_version
        refresh(c)
    elif document == "exceptions":
        c["exceptions"]["schema_version"] = invalid_version
    elif document == "proof":
        c["proof"]["schema_version"] = invalid_version
        proof_path = tmp_path / "review/proofs/proof.json"
        put(proof_path, c["proof"])
        c["doc"]["records"][0]["proof_sha256"] = v.raw_digest(proof_path)
        resign_document(c)
    with pytest.raises(v.DispositionError):
        check(c)


@pytest.mark.parametrize("invalid_version", [True, False, "1", None, 1.0])
@pytest.mark.parametrize("document", ["contract", "binding", "review_result"])
def test_r4_v2_adapter_rejects_noninteger_schema_versions(
        tmp_path, document, invalid_version):
    c = case_factory(tmp_path)
    result = check(c)
    raw = v.canonical(result) + b"\n"
    binding = {
        "schema_version": 1,
        "artifact_name": "security-disposition-review-v1",
        "verification_file": "disposition-verification.json",
        "verification_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "dispositions_sha256": result["disposition_document_sha256"],
        "review_workflow": v.REVIEW_WORKFLOW,
        "review_run_id": 404,
        "verified_at": utc(NOW),
    }
    contract = {"schema_version": 2, "disposition_review": binding}
    v.require_r4_contract_v2(contract, result, raw)
    if document == "contract":
        contract["schema_version"] = invalid_version
    elif document == "binding":
        binding["schema_version"] = invalid_version
    else:
        result["schema_version"] = invalid_version
        raw = v.canonical(result) + b"\n"
        binding["verification_sha256"] = "sha256:" + hashlib.sha256(raw).hexdigest()
    with pytest.raises(v.DispositionError):
        v.require_r4_contract_v2(contract, result, raw)


def _review_attestation_command(workflow_text: str, subject: str) -> str:
    lines = workflow_text.splitlines()
    start = "gh attestation verify " + subject + " \\"
    matches = [i for i, line in enumerate(lines) if line.strip() == start]
    assert len(matches) == 1
    pos = matches[0]
    pieces = []
    while True:
        line = lines[pos].strip()
        pieces.append(line.removesuffix("\\").strip())
        if not line.endswith("\\"):
            return " ".join(pieces)
        pos += 1
        assert pos < len(lines)


def _has_strict_attestation_identity(command: str, workflow_filename: str) -> bool:
    signer = ('--signer-workflow '
              '"$GITHUB_REPOSITORY/.github/workflows/' + workflow_filename + '"')
    return (command.count("--signer-workflow") == 1
            and signer in command
            and '--repo "$GITHUB_REPOSITORY"' in command
            and "--source-ref refs/heads/main" in command
            and '--source-digest "$SOURCE_SHA"' in command)


@pytest.mark.parametrize("subject,workflow_filename", [
    ("security/context.json", "trivy-digest-security.yml"),
    ("review/dispositions.json", "security-disposition-submission.yml"),
])
def test_review_workflow_pins_full_attestation_signers_and_main(
        subject, workflow_filename):
    workflow_text = (Path(__file__).resolve().parents[2] / ".github/workflows"
                     / "security-disposition-review.yml").read_text(encoding="utf-8")
    assert "tuple(map(int,m.groups())) >= (2,102,0)" in workflow_text
    assert workflow_text.count("gh attestation verify ") == 2
    command = _review_attestation_command(workflow_text, subject)
    assert _has_strict_attestation_identity(command, workflow_filename)

    expected = ('"$GITHUB_REPOSITORY/.github/workflows/' + workflow_filename + '"')
    for unsafe_identity in (
        '".github/workflows/' + workflow_filename + '"',
        '"$GITHUB_REPOSITORY/.github/workflows/' + workflow_filename[:-4] + '"',
        '"$GITHUB_REPOSITORY/.github/workflows/' + workflow_filename + '-prefix"',
    ):
        assert not _has_strict_attestation_identity(
            command.replace(expected, unsafe_identity), workflow_filename)
    assert not _has_strict_attestation_identity(
        command.replace("--source-ref refs/heads/main", ""),
        workflow_filename)
