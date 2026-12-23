"""Synthetic tests for the security-disposition submission transport.

Ephemeral in-process Ed25519 keys only. No GitHub access, real CVE, ledger,
credential or release workflow is involved; this is not a vulnerability
acceptance and never signs a real decision.
"""
from __future__ import annotations

import base64
import copy
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest
import yaml

from scripts import security_disposition_submission as sub
from scripts import verify_security_dispositions as v
import test_verify_security_dispositions as base

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/security-disposition-submission.yml"
REVIEW = ROOT / ".github/workflows/security-disposition-review.yml"
ACTOR = "independent-reviewer"
PRODUCER = "github:security-producer"


def bundle_files(case) -> dict[str, bytes]:
    files = {
        "dispositions.json": json.dumps(case["doc"], sort_keys=True).encode(),
        "signatures.json": json.dumps(case["signatures"], sort_keys=True).encode(),
    }
    for record in case["doc"]["records"]:
        files[record["proof_path"]] = (
            case["root"] / "review" / record["proof_path"]).read_bytes()
    return files


def pack(files: dict[str, bytes], where: Path, schema=1) -> tuple[Path, str]:
    raw = json.dumps({"schema_version": schema, "files": {
        k: base64.b64encode(b).decode() for k, b in files.items()}}).encode()
    path = where / "bundle.json"
    path.write_bytes(raw)
    return path, hashlib.sha256(raw).hexdigest()


def submit(case, tmp_path, files=None, **overrides):
    """Unpack + validate like the workflow; returns the unpacked directory."""
    files = files if files is not None else bundle_files(case)
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    path, digest = pack(files, work)
    out = tmp_path / "unpacked"
    sub.unpack(path, digest, out)
    args = dict(actor=ACTOR, triggering_actor=ACTOR, run_attempt=1,
                producer_actor=PRODUCER, source_sha=base.SOURCE,
                r3_run_id=101, scan_run_id=202)
    args.update(overrides)
    sub.validate(out, case["trust"], **args)
    return out, digest


def preverify(case, directory, doc=None, signatures=None):
    p = case["root"]
    return v.verify(
        context=case["context"], dispositions=doc or v.load_json(directory / "dispositions.json"),
        signatures=signatures or v.load_json(directory / "signatures.json"),
        lifecycle=case["lifecycle"], lifecycle_signature=case["lifecycle_signature"],
        trust=case["trust"], key_policy=case["key_policy"], ledger=case["ledger"],
        evidence_dir=p / "security", proofs_dir=directory,
        lock_path=p / "security/release-lock.json", scanner=case["scanner"],
        scanner_path=p / "security/scanner.json", exceptions=case["exceptions"],
        expected_source_sha=base.SOURCE, expected_r3_run_id=101,
        expected_scan_run_id=202, expected_producer_actor=PRODUCER, now=base.NOW)


# --- positive path ---------------------------------------------------------

@pytest.mark.parametrize("status,severity", [
    ("FIXED", "HIGH"), ("FIXED", "CRITICAL"),
    ("NOT_AFFECTED", "HIGH"), ("NOT_AFFECTED", "CRITICAL")])
def test_submission_roundtrips_original_bytes_and_passes_review_verifier(
        tmp_path, status, severity):
    case = base.case_factory(tmp_path, status, severity)
    files = bundle_files(case)
    out, digest = submit(case, tmp_path, files)
    for name, data in files.items():
        assert (out / name).read_bytes() == data  # exact original bytes
    assert preverify(case, out)["decision"] == "pass"
    result = sub.receipt(out, bundle_sha256=digest, source_sha=base.SOURCE,
                         r3_run_id=101, scan_run_id=202, producer_actor=PRODUCER,
                         actor=ACTOR, run_id=9, run_attempt=1)
    assert result["disposition_document_sha256"] == v.canonical_digest(case["doc"])
    assert result["dispositions_raw_sha256"] == "sha256:" + hashlib.sha256(
        files["dispositions.json"]).hexdigest()
    assert result["submitter"] == "github:" + ACTOR
    assert "signature_base64" not in json.dumps(result)


def test_clean_image_submits_no_fabricated_decision(tmp_path):
    case = base.case_factory(tmp_path, severity="CLEAN")
    # An empty record set has no reviewer signature, hence no authorized submitter.
    with pytest.raises(sub.SubmissionError, match="has not signed"):
        submit(case, tmp_path)


def test_cli_end_to_end(tmp_path):
    case = base.case_factory(tmp_path)
    files = bundle_files(case)
    path, digest = pack(files, tmp_path)
    trust = tmp_path / "trust.json"
    base.put(trust, case["trust"])
    run = lambda *a: subprocess.run(  # noqa: E731
        [sys.executable, "-m", "scripts.security_disposition_submission", *a],
        cwd=ROOT, capture_output=True, text=True)
    common = ["--actor", ACTOR, "--run-attempt", "1", "--producer-actor", PRODUCER,
              "--source-sha", base.SOURCE, "--r3-run-id", "101", "--scan-run-id", "202"]
    assert run("unpack", "--bundle", str(path), "--bundle-sha256", digest,
               "--output", str(tmp_path / "out-review")).returncode == 0
    assert run("validate", "--dir", str(tmp_path / "out-review"), "--trust", str(trust),
               "--triggering-actor", ACTOR, *common).returncode == 0
    done = run("receipt", "--dir", str(tmp_path / "out-review"), "--bundle-sha256",
               digest, "--run-id", "5", "--output", str(tmp_path / "r.json"), *common)
    assert done.returncode == 0 and (tmp_path / "r.json").is_file()
    bad = run("unpack", "--bundle", str(path), "--bundle-sha256", "0" * 64,
              "--output", str(tmp_path / "other"))
    assert bad.returncode == 1 and "digest mismatch" in bad.stderr
    assert not (tmp_path / "other").exists()


# --- adversarial bundle handling -------------------------------------------

def test_bundle_digest_mismatch_and_missing_inputs(tmp_path):
    case = base.case_factory(tmp_path)
    path, digest = pack(bundle_files(case), tmp_path)
    for bad in ("0" * 64, "xyz", digest.upper()):
        with pytest.raises(sub.SubmissionError):
            sub.unpack(path, bad, tmp_path / "o")
    with pytest.raises(sub.SubmissionError):
        sub.unpack(tmp_path / "missing.json", digest, tmp_path / "o")
    (tmp_path / "link.json").symlink_to(path)
    with pytest.raises(sub.SubmissionError, match="symlinked"):
        sub.unpack(tmp_path / "link.json", digest, tmp_path / "o")


@pytest.mark.parametrize("name", [
    "../evil.json", "/etc/passwd", "proofs/../x.json", "proofs/UPPER.json",
    "proofs/a/b.json", "extra.json", "proofs/x.txt", "signatures.json.bak", ""])
def test_unexpected_or_traversing_paths_are_refused(tmp_path, name):
    case = base.case_factory(tmp_path)
    files = bundle_files(case)
    files[name] = b"{}"
    path, digest = pack(files, tmp_path)
    with pytest.raises(sub.SubmissionError, match="Unexpected bundle path"):
        sub.unpack(path, digest, tmp_path / "o")
    assert not (tmp_path / "o").exists() and not (tmp_path.parent / "evil.json").exists()


def write_raw(tmp_path, raw: bytes):
    path = tmp_path / "raw.json"
    path.write_bytes(raw)
    return path, hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("raw", [
    b"not json", b"[]", b'{"schema_version":1,"files":{},"files":{}}',
    b'{"schema_version":true,"files":{}}', b'{"schema_version":1.0,"files":{}}',
    b'{"schema_version":1,"files":{},"extra":1}', b'{"schema_version":1,"files":[]}',
    b'{"schema_version":2,"files":{}}', b'{"schema_version":1,"files":{}}',
    b'{"schema_version":1,"files":{"dispositions.json":"e30="}}',
    b'{"schema_version":1,"files":{"dispositions.json":"e30=","signatures.json":"not base64!"}}',
    b'{"schema_version":1,"files":{"dispositions.json":"e30","signatures.json":"e30="}}',
    b'{"schema_version":1,"files":{"dispositions.json":"","signatures.json":"e30="}}',
    b'{"schema_version":1,"files":{"dispositions.json":1,"signatures.json":"e30="}}',
    b'{"schema_version":NaN,"files":{}}', b"",
])
def test_malformed_bundle_is_refused(tmp_path, raw):
    path, digest = write_raw(tmp_path, raw)
    with pytest.raises(sub.SubmissionError):
        sub.unpack(path, digest, tmp_path / "o")


def test_oversized_file_and_bundle_refused(tmp_path):
    big = base64.b64encode(b"x" * (sub.MAX_FILE_BYTES + 1)).decode()
    raw = json.dumps({"schema_version": 1, "files": {
        "dispositions.json": big, "signatures.json": "e30="}}).encode()
    path, digest = write_raw(tmp_path, raw)
    with pytest.raises(sub.SubmissionError, match="oversized"):
        sub.unpack(path, digest, tmp_path / "o")
    huge = tmp_path / "huge.json"
    huge.write_bytes(b" " * (sub.MAX_BUNDLE_BYTES + 1))
    with pytest.raises(sub.SubmissionError, match="oversized"):
        sub.unpack(huge, hashlib.sha256(huge.read_bytes()).hexdigest(), tmp_path / "o2")


def test_unpack_never_writes_into_populated_directory(tmp_path):
    case = base.case_factory(tmp_path)
    path, digest = pack(bundle_files(case), tmp_path)
    target = tmp_path / "o"
    target.mkdir()
    (target / "stale.json").write_text("{}")
    with pytest.raises(sub.SubmissionError, match="new and empty"):
        sub.unpack(path, digest, target)


# --- layout, binding, submitter authorization ------------------------------

def test_missing_extra_and_swapped_proofs_are_refused(tmp_path):
    case = base.case_factory(tmp_path)
    files = bundle_files(case)
    missing = {k: x for k, x in files.items() if not k.startswith("proofs/")}
    (tmp_path / "a").mkdir()
    with pytest.raises(sub.SubmissionError, match="exactly match"):
        submit(case, tmp_path / "a", missing)
    extra = dict(files)
    extra["proofs/unreferenced.json"] = b"{}"
    (tmp_path / "b").mkdir()
    with pytest.raises(sub.SubmissionError, match="exactly match"):
        submit(case, tmp_path / "b", extra)


def test_tampered_proof_is_caught_by_the_review_verifier_before_attestation(tmp_path):
    case = base.case_factory(tmp_path)
    files = bundle_files(case)
    files["proofs/proof.json"] = files["proofs/proof.json"].replace(b"2099", b"2098")
    out, _ = submit(case, tmp_path, files)  # layout is fine; hashes are not
    with pytest.raises(v.DispositionError, match="Modified or missing proof"):
        preverify(case, out)


@pytest.mark.parametrize("field,value", [
    ("source_sha", "d" * 40), ("scan_run_id", 203), ("r3_run_id", 102),
    ("producer_actor", "github:someone-else"),
    ("repository", "Other/Repo")])
def test_document_bound_to_other_source_or_runs_is_refused(tmp_path, field, value):
    case = base.case_factory(tmp_path)
    case["doc"][field] = value
    with pytest.raises(sub.SubmissionError, match="not bound"):
        submit(case, tmp_path)


@pytest.mark.parametrize("overrides,message", [
    (dict(actor="someone-else", triggering_actor="someone-else"), "not an owner-trusted"),
    (dict(triggering_actor="other-trigger"), "differs from the triggering"),
    (dict(run_attempt=2), "first attempt"),
    (dict(run_attempt=True), "first attempt"),
    (dict(actor="security-producer", triggering_actor="security-producer"),
     "scan producer cannot submit"),
    (dict(actor="ItsFoxxin", triggering_actor="ItsFoxxin"), "not an owner-trusted"),
    (dict(actor="bad actor!", triggering_actor="bad actor!"), "differs from"),
])
def test_submitter_authorization(tmp_path, overrides, message):
    case = base.case_factory(tmp_path)
    with pytest.raises(sub.SubmissionError, match=message):
        submit(case, tmp_path, **overrides)


def test_producer_as_trusted_reviewer_still_cannot_submit_or_approve(tmp_path):
    case = base.case_factory(tmp_path)
    case["trust"]["reviewers"][PRODUCER] = copy.deepcopy(
        case["trust"]["reviewers"]["github:independent-reviewer"])
    case["trust"]["reviewers"][PRODUCER]["key_id"] = "other-key"
    with pytest.raises(sub.SubmissionError, match="scan producer cannot submit"):
        submit(case, tmp_path, actor="security-producer",
               triggering_actor="security-producer")


def test_self_approval_by_producer_identity_is_refused(tmp_path):
    case = base.case_factory(tmp_path)
    case["doc"]["records"][0]["reviewer_id"] = PRODUCER
    base.resign_document(case)
    with pytest.raises(sub.SubmissionError, match="own findings"):
        submit(case, tmp_path)


def test_unsigned_submitter_and_unsigned_document_are_refused(tmp_path):
    case = base.case_factory(tmp_path)
    case["signatures"]["signatures"] = []
    with pytest.raises(sub.SubmissionError, match="has not signed"):
        submit(case, tmp_path)


# --- the shared verifier remains the authority on content -------------------

def test_modified_document_after_signing_is_rejected(tmp_path):
    case = base.case_factory(tmp_path)
    out, _ = submit(case, tmp_path)
    doc = v.load_json(out / "dispositions.json")
    doc["expires_at"] = base.utc(base.NOW + timedelta(days=21))
    with pytest.raises(v.DispositionError, match="Modified disposition"):
        preverify(case, out, doc=doc)


def test_expired_review_is_rejected(tmp_path):
    case = base.case_factory(tmp_path)
    case["doc"]["expires_at"] = base.utc(base.NOW - timedelta(minutes=1))
    base.resign_document(case)
    out, _ = submit(case, tmp_path)
    with pytest.raises(v.DispositionError, match="expired"):
        preverify(case, out)


def test_revoked_and_superseded_documents_are_rejected(tmp_path):
    for field in ("revoke", "supersede"):
        (tmp_path / field).mkdir()
        case = base.case_factory(tmp_path / field)
        digest = v.canonical_digest(case["doc"])
        base.reissue_owner_state(case, **{field: [digest]})
        out, _ = submit(case, tmp_path / field)
        with pytest.raises(v.DispositionError, match="Revoked or superseded"):
            preverify(case, out)


def test_replay_against_other_scan_run_is_rejected(tmp_path):
    case = base.case_factory(tmp_path)
    out, _ = submit(case, tmp_path)
    with pytest.raises(sub.SubmissionError, match="not bound"):
        sub.validate(out, case["trust"], actor=ACTOR, triggering_actor=ACTOR,
                     run_attempt=1, producer_actor=PRODUCER,
                     source_sha=base.SOURCE, r3_run_id=101, scan_run_id=999)
    other = "e" * 40
    with pytest.raises(sub.SubmissionError, match="not bound"):
        sub.validate(out, case["trust"], actor=ACTOR, triggering_actor=ACTOR,
                     run_attempt=1, producer_actor=PRODUCER,
                     source_sha=other, r3_run_id=101, scan_run_id=202)


def test_critical_not_affected_requires_owner_concurrence(tmp_path):
    case = base.case_factory(tmp_path, "NOT_AFFECTED", "CRITICAL")
    case["signatures"]["signatures"] = [
        s for s in case["signatures"]["signatures"] if s["role"] == "reviewer"]
    out, _ = submit(case, tmp_path)
    with pytest.raises(v.DispositionError, match="owner concurrence"):
        preverify(case, out)


def test_no_automatic_waiver_unresolved_finding_is_rejected(tmp_path):
    case = base.case_factory(tmp_path)
    case["doc"]["records"] = []
    base.resign_document(case)
    case["signatures"]["signatures"] = []
    work = tmp_path / "w"
    work.mkdir()
    files = bundle_files(case)
    files = {k: x for k, x in files.items() if not k.startswith("proofs/")}
    path, digest = pack(files, work)
    sub.unpack(path, digest, tmp_path / "o")
    with pytest.raises(v.DispositionError, match="Unresolved HIGH"):
        preverify(case, tmp_path / "o")


def test_error_messages_do_not_echo_evidence(tmp_path, capsys):
    case = base.case_factory(tmp_path)
    secret = "SECRET-PROOF-MARKER-12345"
    files = bundle_files(case)
    files["proofs/proof.json"] = files["proofs/proof.json"].replace(
        b"Inspect exact", secret.encode())
    path, digest = pack(files, tmp_path)
    assert sub.main(["unpack", "--bundle", str(path), "--bundle-sha256",
                     "0" * 64, "--output", str(tmp_path / "o")]) == 1
    captured = capsys.readouterr()
    assert secret not in captured.out + captured.err


# --- workflow contract and hardening ---------------------------------------

def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def triggers(workflow):
    return workflow.get("on", workflow.get(True))


def test_workflow_is_manual_main_only_and_least_privilege():
    wf = load(WORKFLOW)
    assert set(triggers(wf)) == {"workflow_dispatch"}
    assert set(triggers(wf)["workflow_dispatch"]["inputs"]) == {
        "source_sha", "r3_run_id", "scan_run_id", "bundle_commit", "bundle_sha256"}
    assert wf["permissions"] == {"contents": "read"}
    job = wf["jobs"]["submit"]
    assert set(wf["jobs"]) == {"submit"}
    assert job["permissions"] == {"contents": "read", "actions": "read",
                                  "attestations": "write", "id-token": "write"}
    assert job["environment"] == "security-disposition-submission"
    assert "refs/heads/main" in job["if"] and "workflow_dispatch" in job["if"]
    assert wf["concurrency"]["cancel-in-progress"] is False
    text = WORKFLOW.read_text()
    for forbidden in ("secrets.", "packages: write", "pull_request", "push:",
                      "contents: write", "issues: write", "pull-requests", "set -x",
                      "pull_request_target", "workflow_run", "gh variable", "gh secret",
                      "git push", "git tag", "ACCEPT", "--exceptions-write"):
        assert forbidden not in text, forbidden


def test_workflow_dependencies_are_pinned_and_untrusted_input_never_in_shell():
    wf = load(WORKFLOW)
    steps = wf["jobs"]["submit"]["steps"]
    for step in steps:
        if "uses" in step:
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", step["uses"]), step["uses"]
        run = step.get("run", "")
        assert "${{" not in run, step.get("name")
        assert "bash" == step.get("shell", "bash")
    assert "persist-credentials" in WORKFLOW.read_text()
    assert "cryptography==50.0.2" in WORKFLOW.read_text()
    review_pins = set(re.findall(r"uses: ([\w./-]+@[0-9a-f]{40})", REVIEW.read_text()))
    mine = set(re.findall(r"uses: ([\w./-]+@[0-9a-f]{40})", WORKFLOW.read_text()))
    assert mine <= review_pins | {"actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"}


def test_workflow_matches_existing_consumer_contract():
    review = REVIEW.read_text()
    mine = WORKFLOW.read_text()
    assert sub.SUBMISSION_WORKFLOW == ".github/workflows/security-disposition-submission.yml"
    assert WORKFLOW.name in review and sub.ARTIFACT_NAME in review
    assert "name: " + sub.ARTIFACT_NAME in mine
    assert 'review:$REVIEW_ID:' + sub.SUBMISSION_WORKFLOW in review
    # The consumer attests/reads dispositions.json at the artifact root and
    # signatures.json beside it; proofs under proofs/.
    assert "review/dispositions.json" in review and "review/signatures.json" in review
    attest = [s for s in load(WORKFLOW)["jobs"]["submit"]["steps"]
              if str(s.get("uses", "")).startswith("actions/attest@")]
    assert len(attest) == 1
    subjects = attest[0]["with"]["subject-path"].split()
    assert "review/dispositions.json" in subjects and "review/signatures.json" in subjects
    upload = [s for s in load(WORKFLOW)["jobs"]["submit"]["steps"]
              if str(s.get("uses", "")).startswith("actions/upload-artifact@")][0]
    assert upload["with"]["name"] == "security-disposition-submission-v1"
    assert upload["with"]["path"] == "review/"
    # Same owner-controlled gates and verifier invocation as stage B.
    for token in ("SECURITY_DISPOSITION_REVIEW_ENABLED",
                  "SECURITY_DISPOSITION_APPROVED_SOURCE_SHA",
                  "SECURITY_DISPOSITION_TRUST_B64",
                  "disposition-owner-keys.json", "scripts.lifecycle_ledger fetch",
                  "scripts.lifecycle_final_gate", "verify_security_dispositions.py verify",
                  '--expected-producer-actor "$SCAN_PRODUCER"',
                  "ghcr-security-contract-v2-inputs",
                  "--signer-workflow", "trivy-digest-security.yml"):
        assert token in mine, token


def test_workflow_step_order_gates_attestation():
    steps = load(WORKFLOW)["jobs"]["submit"]["steps"]
    blob = [(s.get("run") or "") + str(s.get("uses", "")) for s in steps]
    def at(marker):
        hits = [i for i, b in enumerate(blob) if marker in b]
        assert len(hits) == 1, marker
        return hits[0]
    order = [at("test \"$ENABLED\" = true"), at("gh run download"),
             at("security_disposition_submission unpack"),
             at("security_disposition_submission validate"),
             at("verify_security_dispositions.py verify"),
             at("scripts.lifecycle_final_gate"),
             at("security_disposition_submission receipt"),
             at("actions/attest@"), at("actions/upload-artifact@")]
    assert order == sorted(order)
    assert at("scripts.lifecycle_ledger fetch") < at("verify_security_dispositions.py verify")
    text = WORKFLOW.read_text()
    assert 'test "$RUN_ATTEMPT" = 1' in text and 'test "$ACTOR" = "$TRIGGERING_ACTOR"' in text
    assert 'test "$scan_actor" != "$ACTOR"' in text


def test_submission_script_holds_no_keys_or_network():
    source = (ROOT / "scripts/security_disposition_submission.py").read_text()
    for forbidden in ("urllib", "requests", "subprocess", "GH_TOKEN", "sign(",
                      "private_bytes", "Ed25519PrivateKey", "generate("):
        assert forbidden not in source, forbidden


def test_cryptography_is_installed_once_before_every_python_step_that_needs_it():
    steps = load(WORKFLOW)["jobs"]["submit"]["steps"]
    runs = [s.get("run", "") for s in steps]
    installs = [i for i, r in enumerate(runs) if "pip install cryptography==50.0.2" in r]
    assert len(installs) == 1
    # Every step that runs repository Python (all import the verifier or ledger
    # reader, which need cryptography) must come after the install.
    users = [i for i, r in enumerate(runs)
             if re.search(r"python -m scripts\.|python scripts/|\bpython -c\b", r)
             and "check-gh-version" not in r]
    assert users and all(i > installs[0] for i in users if "gh --version" not in runs[i])
    first_module = min(i for i, r in enumerate(runs) if "python -m scripts." in r)
    assert installs[0] < first_module
    assert "pip install" not in "".join(runs[installs[0] + 1:])


# --- exact bytes, malformed documents, run provenance ----------------------

def test_non_canonical_original_bytes_survive_unpack_and_receipt_hashes_them(tmp_path):
    case = base.case_factory(tmp_path)
    files = bundle_files(case)
    pretty = json.dumps(json.loads(files["dispositions.json"]), indent=4).encode() + b"\r\n"
    files["dispositions.json"] = pretty  # whitespace differs, canonical hash does not
    out, digest = submit(case, tmp_path, files)
    assert (out / "dispositions.json").read_bytes() == pretty
    result = sub.receipt(out, bundle_sha256=digest, source_sha=base.SOURCE,
                         r3_run_id=101, scan_run_id=202, producer_actor=PRODUCER,
                         actor=ACTOR, run_id=9, run_attempt=1)
    assert result["dispositions_raw_sha256"] == "sha256:" + hashlib.sha256(pretty).hexdigest()
    assert result["disposition_document_sha256"] == v.canonical_digest(case["doc"])
    assert preverify(case, out)["decision"] == "pass"


@pytest.mark.parametrize("mutate", [
    lambda b: b"\xef\xbb\xbf" + b,                      # BOM
    lambda b: b[:-1] + b',"records":[]}',               # duplicate key
    lambda b: b.replace(b'"schema_version": 1', b'"schema_version": 1.0', 1)
    if b'"schema_version": 1' in b else b.replace(b'"schema_version":1', b'"schema_version":1.0', 1),
    lambda b: b"[]",
    lambda b: b"\xff\xfe",
])
def test_malformed_document_bytes_are_refused_before_attestation(tmp_path, mutate):
    case = base.case_factory(tmp_path)
    files = bundle_files(case)
    files["dispositions.json"] = mutate(files["dispositions.json"])
    with pytest.raises(sub.SubmissionError):
        submit(case, tmp_path, files)


def test_malformed_signatures_file_is_refused(tmp_path):
    case = base.case_factory(tmp_path)
    files = bundle_files(case)
    files["signatures.json"] = b'{"schema_version":1,"schema_version":1}'
    with pytest.raises(sub.SubmissionError):
        submit(case, tmp_path, files)


def test_tampered_signature_is_caught_by_review_verifier(tmp_path):
    case = base.case_factory(tmp_path)
    sigs = copy.deepcopy(case["signatures"])
    raw = bytearray(base64.b64decode(sigs["signatures"][0]["signature_base64"]))
    raw[0] ^= 1
    sigs["signatures"][0]["signature_base64"] = base64.b64encode(bytes(raw)).decode()
    case["signatures"] = sigs
    out, _ = submit(case, tmp_path)
    with pytest.raises(v.DispositionError, match="Invalid or unauthorized"):
        preverify(case, out)


def test_workflow_requires_exact_run_provenance_for_r3_and_scan():
    text = WORKFLOW.read_text()
    for needle in ('.head_sha == $sha', '.head_branch == "main"',
                   '.event == "workflow_dispatch"', '.path == $wf',
                   '.status == "completed" and .conclusion == "success"',
                   '.repository.full_name == $repo',
                   ".github/workflows/ghcr-candidates.yml",
                   ".github/workflows/trivy-digest-security.yml",
                   "deployment_branch_policy.protected_branches == true",
                   'type == "required_reviewers"', '.protected == true'):
        assert needle in text, needle
    # Same gates as stage B, minus the submission run itself.
    review = REVIEW.read_text()
    for needle in ('.head_sha == $sha', '.head_branch == "main"', '.path == $wf'):
        assert needle in review


def test_workflow_never_logs_evidence_or_enables_tracing():
    text = WORKFLOW.read_text()
    for forbidden in ("cat review", "cat security", "jq . ", "base64 --decode |",
                      "echo \"$TRUST", "ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"):
        assert forbidden not in text, forbidden
    assert "continue-on-error" not in text


# --- release-lock v2 consumer compatibility (FR-03, shared verifier) --------

def lock_case(tmp_path, mutate):
    case = base.case_factory(tmp_path)
    mutate(case["lock"])
    base.refresh(case)  # re-hash lock/context, re-sign the document
    return case


@pytest.mark.parametrize("rollback", [
    {"target_type": "initial-operational-baseline", "baseline_manifest_sha256": "e" * 64},
    {"target_type": "authenticated-release", "version": "0.9.9", "lock_sha256": "d" * 64},
])
def test_v2_lock_with_either_typed_rollback_target_passes_the_dry_run(tmp_path, rollback):
    case = lock_case(tmp_path, lambda lock: lock.update(rollback=rollback))
    out, _ = submit(case, tmp_path)
    assert preverify(case, out)["decision"] == "pass"
    assert v.load_json(case["root"] / "security/release-lock.json")["schema_version"] == 2


@pytest.mark.parametrize("mutate", [
    lambda lock: lock.update(schema_version=1),
    lambda lock: lock.update(schema_version=True),
    lambda lock: lock.update(schema_version=3),
    lambda lock: lock.pop("rollback"),
    lambda lock: lock.update(version="1.0.1"),
])
def test_v1_unknown_or_malformed_lock_fails_closed_before_attestation(tmp_path, mutate):
    case = lock_case(tmp_path, mutate)
    out, _ = submit(case, tmp_path)
    with pytest.raises(v.DispositionError):
        preverify(case, out)


def test_document_bound_to_a_different_lock_is_rejected(tmp_path):
    case = base.case_factory(tmp_path)
    out, _ = submit(case, tmp_path)
    case["lock"]["compose_sha256"] = "a" * 64
    base.put(case["root"] / "security/release-lock.json", case["lock"])
    with pytest.raises(v.DispositionError, match="Modified release lock"):
        preverify(case, out)


def test_receipt_rejects_document_missing_fields(tmp_path):
    import pytest
    from scripts import security_disposition_submission as sub
    (tmp_path / "dispositions.json").write_text("{}")
    (tmp_path / "signatures.json").write_text("{}")
    with pytest.raises(sub.SubmissionError):
        sub.receipt(tmp_path, bundle_sha256="0" * 64, source_sha="a" * 40,
                    r3_run_id=1, scan_run_id=2, producer_actor="p", actor="q",
                    run_id=3, run_attempt=1)
