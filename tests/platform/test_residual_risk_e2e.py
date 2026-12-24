"""End-to-end residual-risk path with real Ed25519 signatures and the REAL verifier.

R5's live revalidation (`revalidate_current_dispositions`) runs the verifier CLI as a
real subprocess over a bundle built by the real R4 staging code. Only GitHub itself
(run metadata, downloads, attestations, owner variables) is replaced. All keys,
CVEs and evidence are synthetic; nothing is signed or accepted for real.
"""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts import release_publication as R5
from scripts import verify_security_dispositions as verifier
from test_residual_risk_consumers import (
    r4_accept, r4_case, files_of, r5_bundle, stage, write, SOURCE,
)

ROOT = Path(__file__).resolve().parents[2]
R4_RUN = 900
FINAL = 56789


def run_record(ident, workflow, *, actor="scan-bot", inputs=None, at="2026-11-01T00:00:00Z"):
    return {"id": ident, "repository": {"full_name": R5.REPOSITORY}, "head_branch": "main",
            "head_sha": SOURCE, "event": "workflow_dispatch", "path": workflow,
            "status": "completed", "conclusion": "success", "run_attempt": 1,
            "actor": {"login": actor}, "created_at": at, "inputs": inputs or {}}


def build(tmp_path):
    c = r4_case(tmp_path)
    document, verification, sha = r5_bundle(c)
    out = c["output"]
    # Remaining signed-R4 bytes the live flow compares with the downloads.
    for name in ("release-lock.json", "scanner.json", "rendered-release-compose.json"):
        shutil.copyfile(c["final"] / name, out / name)
    (out / "reports").mkdir(exist_ok=True)
    for f in (c["final"] / "reports").iterdir():
        shutil.copyfile(f, out / "reports" / f.name)
    for root in (c["scan"], c["final"]):  # the repo's own exceptions file is the reference
        shutil.copyfile(ROOT / "security/vulnerability-exceptions.json",
                        root / "vulnerability-exceptions.json")
    shutil.copyfile(out / "security-contract.json", c["final"] / "security-contract.json")
    shutil.copyfile(out / "integration/disposition-verification.json",
                    c["final"] / "review/disposition-verification.json")
    result = R5.validate_disposition_bundle(out, verification, SOURCE, sha, c["lock"])
    c["summary"] = {
        "disposition": result, "lock": c["lock"],
        "release_ready": {"r4_run_id": R4_RUN},
    }
    return c


LAST = {}


def live(c):
    r3, scan, review = 113, 235, 236
    ids = {"publisher_run_id": str(r3), "scan_run_id": str(scan), "review_run_id": str(review)}
    runs = {
        r3: run_record(r3, R5.CHAIN_R3, inputs={"source_sha": SOURCE}),
        scan: run_record(scan, R5.SCAN_WORKFLOW, at="2026-11-02T00:00:00Z", inputs={
            "source_sha": SOURCE, "stage": "collect", "publisher_run_id": str(r3)}),
        review: run_record(review, R5.REVIEW_WORKFLOW, actor="independent-reviewer",
                           at="2026-11-03T00:00:00Z", inputs={
                               "source_sha": SOURCE, "r3_run_id": str(r3),
                               "scan_run_id": str(scan)}),
        FINAL: run_record(FINAL, R5.SCAN_WORKFLOW, at="2026-11-04T00:00:00Z", inputs={
            "source_sha": SOURCE, "stage": "finalize", **ids}),
        R4_RUN: run_record(R4_RUN, R5.R4_WORKFLOW, at="2026-11-05T00:00:00Z", inputs={
            "source_sha": SOURCE, "security_run_id": str(FINAL), **ids}),
    }
    trust = c["trust"]
    state = {"SECURITY_DISPOSITION_TRUST_B64": (trust / "trust.json").read_bytes(),
             "SECURITY_DISPOSITION_LIFECYCLE_B64": (trust / "lifecycle.json").read_bytes(),
             "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64": (trust / "lifecycle.sig").read_bytes()}
    ledger = json.loads((trust / "ledger.json").read_text())
    seen = LAST
    seen.clear()

    def runner(command, *, output=False):
        if command[:3] == ["gh", "run", "download"]:
            dst = Path(command[command.index("--dir") + 1])
            name = command[command.index("--name") + 1]
            source = c["scan"] if name == "ghcr-security-contract-v2-inputs" else c["final"]
            shutil.copytree(source, dst, dirs_exist_ok=True)
            return ""
        if "scripts.verify_security_dispositions" in command:
            seen["residual"] = "--residual-risk-policy" in command
            done = subprocess.run(command, text=True, capture_output=True, check=False,
                                  env=R5.child_environment())  # real verifier, real signatures
            seen["stderr"] = done.stderr
            R5.require(done.returncode == 0, "External image/attestation verifier failed")
            return ""
        return ""

    with patch.object(R5, "api", side_effect=lambda p, **k: runs[int(p.rsplit("/", 1)[-1])]), \
         patch.object(R5, "verify_attested_review_file"), \
         patch.object(R5, "owner_disposition_state", return_value=state), \
         patch.object(R5, "source_key_policy", return_value=(trust / "key-policy.json").read_bytes()), \
         patch.object(R5, "source_residual_policy", return_value=c["pinned"].read_bytes()), \
         patch.object(R5, "lifecycle_ledger_snapshot", return_value=ledger), \
         patch.object(R5, "run_command", side_effect=runner):
        out = R5.revalidate_current_dispositions(c["output"], c["summary"], SOURCE, latest=True)
    return out, seen


def test_real_signatures_through_real_verifier_in_r5_live_flow(tmp_path):
    c = build(tmp_path)
    out, seen = live(c)
    assert seen["residual"] is True
    assert out["lifecycle_sequence"] > 0


@pytest.mark.parametrize("tamper", ["flipped_signature", "wrong_owner_key", "reviewer_key"])
def test_real_verifier_rejects_bad_owner_signature_in_live_flow(tmp_path, tamper):
    c = build(tmp_path)
    path = c["output"] / "integration/residual-risk-authorization.json"
    env = json.loads(path.read_text())
    if tamper == "flipped_signature":
        raw = bytearray(base64.b64decode(env["signature_base64"]))
        raw[0] ^= 1
        env["signature_base64"] = base64.b64encode(bytes(raw)).decode()
    else:  # authorization object unchanged, so every static hash binding still holds
        key = Ed25519PrivateKey.generate()
        digest = bytes.fromhex(verifier.canonical_digest(env["authorization"])[7:])
        env["signature_base64"] = base64.b64encode(
            key.sign(verifier.RESIDUAL_DOMAIN + digest)).decode()
    write(path, env)
    # keep the signed file map consistent: only the real signature check can refuse it
    manifest_files = c["summary"]["disposition"]
    assert manifest_files["document"]["records"][0]["status"] == "RESIDUAL_RISK"
    with pytest.raises(R5.ReleaseBlocked, match="External image/attestation verifier failed"):
        live(c)
    assert "Invalid or unauthorized Ed25519 signature" in LAST["stderr"]


def test_live_flow_rejects_pinned_policy_that_differs_from_bundle(tmp_path):
    c = build(tmp_path)
    write(c["pinned"], dict(c["policy_value"], max_records=4))
    with pytest.raises(R5.ReleaseBlocked, match="differs from the pinned source policy"):
        live(c)


def test_future_policy_path_is_owner_protected_and_not_yet_pinned():
    codeowners = (ROOT / ".github/CODEOWNERS").read_text()
    rules = [line.split() for line in codeowners.splitlines()
             if line.strip() and not line.startswith("#")]
    assert ["/" + verifier.RESIDUAL_POLICY_PATH, "@ItsFoxxin"] in rules
    assert not (ROOT / verifier.RESIDUAL_POLICY_PATH).exists()  # nothing is pinned or active
    assert R5.RESIDUAL_POLICY_PATH == verifier.RESIDUAL_POLICY_PATH
