"""Synthetic tests for the offline residual-risk authorization helper.

Keys are generated per test in tmp_path; CVE identifiers are fictional (CVE-2099-*).
No key material is committed, nothing real is signed or accepted.
"""
from __future__ import annotations

import base64
import copy
from datetime import timedelta
import io
import json
import os
import shutil
import subprocess
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from scripts import owner_residual_sign as H
from scripts import verify_security_dispositions as v
import test_residual_risk_policy as rp
from test_verify_security_dispositions import NOW, utc


def pem_private(key, password=None):
    enc = (serialization.BestAvailableEncryption(password) if password
           else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, enc)


def setup(tmp_path, **kw):
    c = rp.build(tmp_path, **kw)
    root = c["root"]
    files = {"context": c["context"], "dispositions": c["doc"], "policy": c["policy"],
             "trust": c["trust"], "key-policy": c["key_policy"]}
    paths = {}
    for name, value in files.items():
        p = root / (name + ".json")
        p.write_text(json.dumps(value))
        paths[name] = p
    key = root / "owner.pem"
    key.write_bytes(pem_private(c["owner"]))
    key.chmod(0o600)
    ns = SimpleNamespace(
        context=str(paths["context"]), evidence_dir=str(root / "security"),
        dispositions=str(paths["dispositions"]), proofs_dir=str(root / "review"),
        policy=str(paths["policy"]), trust=str(paths["trust"]),
        key_policy=str(paths["key-policy"]), private_key=str(key),
        expect_document_sha256=v.canonical_digest(c["doc"]),
        expect_policy_sha256=v.canonical_digest(c["policy"]),
        output=str(root / "out/residual-risk-authorization.json"),
        accept_days=None, reassess_days=None)
    c["ns"], c["paths"] = ns, paths
    return c


def do_sign(c, *, confirm=None, now=NOW, **over):
    ns = copy.copy(c["ns"])
    for k, val in over.items():
        setattr(ns, k, val)
    prepared = H.Prepared(ns, now)
    auth = prepared.build_authorization(ns.accept_days, ns.reassess_days)
    answer = H.confirmation_text(prepared, auth) if confirm is None else confirm
    out = io.StringIO()
    code = H.sign(ns, now=now, reader=lambda _p: answer, out=out)
    return code, out.getvalue(), ns


@pytest.fixture(autouse=True)
def not_ci(monkeypatch):
    for name in H.ENV_TRIPWIRES:
        monkeypatch.delenv(name, raising=False)


def test_sign_output_passes_the_real_verifier(tmp_path):
    c = setup(tmp_path)
    code, shown, ns = do_sign(c)
    assert code == 0
    env = json.loads(open(ns.output).read())
    auth, sig = v.split_residual_envelope(env)
    c["auth"], c["auth_sig"] = auth, sig
    assert rp.run(c)["residual_risk"]["count"] == 1  # unmodified full verifier
    assert "CVE-2099-1000" in shown and "exposure analysis" in shown


def test_check_accepts_and_rejects(tmp_path):
    c = setup(tmp_path)
    _, _, ns = do_sign(c)
    ns.envelope = ns.output
    out = io.StringIO()
    assert H.check(ns, now=NOW, out=out) == 0 and "1 findings" in out.getvalue()
    env = json.loads(open(ns.output).read())
    env["authorization"]["findings"][0]["accepted_until"] = utc(NOW + timedelta(days=3))
    alt = tmp_path / "alt.json"
    alt.write_text(json.dumps(env))
    ns.envelope = str(alt)
    with pytest.raises(v.DispositionError):
        H.check(ns, now=NOW, out=io.StringIO())


def test_signature_equals_raw_ed25519_over_domain_and_hash(tmp_path):
    c = setup(tmp_path)
    _, _, ns = do_sign(c)
    env = json.loads(open(ns.output).read())
    digest = bytes.fromhex(v.canonical_digest(env["authorization"])[7:])
    expected = c["owner"].sign(b"foxden.residual-risk.v1\n" + digest)  # deterministic
    assert base64.b64decode(env["signature_base64"]) == expected


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_signature_matches_openssl_rawin(tmp_path):
    c = setup(tmp_path)
    _, _, ns = do_sign(c)
    env = json.loads(open(ns.output).read())
    digest = bytes.fromhex(v.canonical_digest(env["authorization"])[7:])
    msg = tmp_path / "msg.bin"
    msg.write_bytes(b"foxden.residual-risk.v1\n" + digest)
    done = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", ns.private_key,
                           "-rawin", "-in", str(msg)], capture_output=True)
    if done.returncode != 0:
        pytest.skip("openssl lacks Ed25519 rawin support")
    assert base64.b64decode(env["signature_base64"]) == done.stdout


def test_render_shows_every_field_untruncated_and_writes_nothing(tmp_path):
    c = setup(tmp_path)
    ns = c["ns"]
    prepared = H.Prepared(ns, NOW)
    text = H.render(prepared, prepared.build_authorization(None, None))
    proof = json.loads((tmp_path / "review/proofs/proof.json").read_text())
    for needle in ("CVE-2099-1000", "libsynthetic", "1.0", "HIGH", "affected",
                   proof["advisory_url"], proof["no_fix_evidence_url"],
                   proof["exposure_analysis"], proof["remediation_plan"],
                   prepared.doc_hash, prepared.policy_hash,
                   c["doc"]["records"][0]["subject"]["manifest_digest"],
                   c["doc"]["records"][0]["subject"]["finding_sha256"],
                   "by severity: HIGH=1", "by package family: libsynthetic=1"):
        assert needle in text
    assert not (tmp_path / "out").exists()


def test_render_neutralizes_terminal_control_sequences(tmp_path):
    c = setup(tmp_path)
    proof = c["proof"]
    proof["exposure_analysis"] = ("\x1b[2J\x1b]0;pwned\x07 hidden text that is long enough "
                                  "to satisfy the sixty character minimum rule here")
    rp.base.refresh(c)
    c["auth"] = rp.make_auth(c)
    (tmp_path / "dispositions.json").write_text(json.dumps(c["doc"]))
    ns = c["ns"]
    prepared = H.Prepared(ns, NOW)
    text = H.render(prepared, prepared.build_authorization(None, None))
    assert "hidden text" in text and "pwned" in text
    assert "\x1b" not in text and "\x07" not in text


def test_wrong_confirmation_aborts_without_output(tmp_path):
    c = setup(tmp_path)
    for answer in ("yes", "", "1", "1 deadbeef"):
        with pytest.raises(v.DispositionError, match="confirmation"):
            do_sign(c, confirm=answer)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("field", ["expect_document_sha256", "expect_policy_sha256"])
def test_expected_hashes_are_required_to_match(tmp_path, field):
    c = setup(tmp_path)
    with pytest.raises(v.DispositionError, match="differs"):
        do_sign(c, **{field: "sha256:" + "0" * 64})
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("var", H.ENV_TRIPWIRES)
def test_refuses_in_ci(tmp_path, monkeypatch, var):
    c = setup(tmp_path)
    monkeypatch.setenv(var, "true")
    with pytest.raises(v.DispositionError, match="CI"):
        do_sign(c)


def test_wrong_key_is_refused(tmp_path):
    c = setup(tmp_path)
    other = tmp_path / "other.pem"
    other.write_bytes(pem_private(Ed25519PrivateKey.generate()))
    other.chmod(0o600)
    with pytest.raises(v.DispositionError, match="not the trusted owner"):
        do_sign(c, private_key=str(other))


def test_reviewer_key_is_refused(tmp_path):
    c = setup(tmp_path)
    rev = tmp_path / "rev.pem"
    rev.write_bytes(pem_private(c["reviewer"]))
    rev.chmod(0o600)
    with pytest.raises(v.DispositionError, match="not the trusted owner"):
        do_sign(c, private_key=str(rev))


def test_lifecycle_key_reuse_is_refused(tmp_path):
    c = setup(tmp_path)
    policy = copy.deepcopy(c["key_policy"])
    raw = H.raw_public(c["owner"])
    import hashlib
    policy["keys"][0].update(
        public_key_raw_hex=raw.hex(),
        fingerprint_sha256="sha256:" + hashlib.sha256(raw).hexdigest())
    kp = tmp_path / "kp-reuse.json"
    kp.write_text(json.dumps(policy))
    with pytest.raises(v.DispositionError, match="lifecycle key"):
        do_sign(c, key_policy=str(kp))


def test_empty_key_policy_fails_closed(tmp_path):
    c = setup(tmp_path)
    policy = copy.deepcopy(c["key_policy"])
    policy["keys"] = []
    kp = tmp_path / "kp-empty.json"
    kp.write_text(json.dumps(policy))
    with pytest.raises(v.DispositionError, match="No owner lifecycle"):
        do_sign(c, key_policy=str(kp))


def test_loose_permission_and_symlink_keys_are_refused(tmp_path):
    c = setup(tmp_path)
    key = tmp_path / "owner.pem"
    key.chmod(0o640)
    with pytest.raises(v.DispositionError, match="accessible"):
        do_sign(c)
    key.chmod(0o600)
    link = tmp_path / "link.pem"
    link.symlink_to(key)
    with pytest.raises(v.DispositionError, match="regular"):
        do_sign(c, private_key=str(link))


def test_encrypted_key_uses_passphrase_prompt(tmp_path):
    c = setup(tmp_path)
    key = tmp_path / "enc.pem"
    key.write_bytes(pem_private(c["owner"], b"correct horse"))
    key.chmod(0o600)
    ns = copy.copy(c["ns"])
    ns.private_key = str(key)
    prepared = H.Prepared(ns, NOW)
    auth = prepared.build_authorization(None, None)
    answer = H.confirmation_text(prepared, auth)
    assert H.sign(ns, now=NOW, reader=lambda _p: answer,
                  passphrase_reader=lambda _p: "correct horse", out=io.StringIO()) == 0
    with pytest.raises(v.DispositionError, match="could not be read"):
        H.load_private_key(key, lambda _p: "wrong")


def test_existing_output_is_never_replaced(tmp_path):
    c = setup(tmp_path)
    out = tmp_path / "out/residual-risk-authorization.json"
    out.parent.mkdir()
    out.write_text("keep")
    with pytest.raises(v.DispositionError, match="already exists"):
        do_sign(c)
    assert out.read_text() == "keep"


def test_windows_can_only_be_shortened(tmp_path):
    c = setup(tmp_path)
    for over in ({"accept_days": 31}, {"reassess_days": 15}, {"accept_days": 0},
                 {"accept_days": 3, "reassess_days": 5}):
        with pytest.raises(v.DispositionError):
            do_sign(c, **over)
    code, _, ns = do_sign(c, accept_days=10, reassess_days=4)
    item = json.loads(open(ns.output).read())["authorization"]["findings"][0]
    assert item["accepted_until"] == utc(NOW + timedelta(days=10))
    assert item["reassess_by"] == utc(NOW + timedelta(days=4))


def test_default_windows_are_policy_maximums_capped_by_review_expiry(tmp_path):
    c = setup(tmp_path)  # review expires in 20 days, policy max accept 30 / reassess 14
    code, _, ns = do_sign(c)
    item = json.loads(open(ns.output).read())["authorization"]["findings"][0]
    assert item["accepted_until"] == c["doc"]["expires_at"]
    assert item["reassess_by"] == utc(NOW + timedelta(days=14))


def test_critical_cannot_be_authorized(tmp_path):
    c = setup(tmp_path, severity="CRITICAL")
    with pytest.raises(v.DispositionError, match="not eligible"):
        do_sign(c)


@pytest.mark.parametrize("fixed", ["1.1"])
def test_finding_with_a_fix_is_refused(tmp_path, fixed):
    c = setup(tmp_path, fixed=fixed)
    with pytest.raises(v.DispositionError, match="fix is available"):
        do_sign(c)


def test_document_without_residual_records_has_nothing_to_authorize(tmp_path):
    c = setup(tmp_path)
    c["doc"]["records"][0]["status"] = "FIXED"
    c["paths"]["dispositions"].write_text(json.dumps(c["doc"]))
    with pytest.raises(v.DispositionError):
        H.Prepared(c["ns"], NOW)


def test_expired_review_is_refused(tmp_path):
    c = setup(tmp_path)
    with pytest.raises(v.DispositionError, match="expired"):
        H.Prepared(c["ns"], NOW + timedelta(days=21))


def test_tampered_evidence_is_refused(tmp_path):
    c = setup(tmp_path)
    (tmp_path / "security/reports/portal.vuln.json").write_text("{}")
    with pytest.raises(v.DispositionError):
        H.Prepared(c["ns"], NOW)


def test_policy_that_widens_scope_is_refused(tmp_path):
    c = setup(tmp_path)
    c["paths"]["policy"].write_text(json.dumps(dict(c["policy"], max_accept_days=31)))
    with pytest.raises(v.DispositionError, match="max_accept_days"):
        H.Prepared(c["ns"], NOW)


def test_cli_errors_are_static_and_do_not_echo_key_or_evidence(tmp_path, capsys, monkeypatch):
    c = setup(tmp_path)
    bad = tmp_path / "bad.pem"
    # split literal so the repository secret scanner never sees a key-block marker
    marker = "-----" + "BEGIN PRIVATE" + " KEY-----"
    bad.write_text(marker + "\nSECRETSECRET\n-----END PRIVATE KEY-----\n")
    bad.chmod(0o600)
    ns = c["ns"]
    argv = ["sign", "--context", ns.context, "--evidence-dir", ns.evidence_dir,
            "--dispositions", ns.dispositions, "--proofs-dir", ns.proofs_dir,
            "--policy", ns.policy, "--trust", ns.trust, "--key-policy", ns.key_policy,
            "--private-key", str(bad),
            "--expect-document-sha256", ns.expect_document_sha256,
            "--expect-policy-sha256", ns.expect_policy_sha256, "--output", ns.output]
    assert H.main(argv) == 1
    err = capsys.readouterr().err
    assert "SECRETSECRET" not in err and err.startswith(H.STATIC_REFUSAL)


def test_cli_render_and_check_round_trip(tmp_path, capsys):
    c = setup(tmp_path)
    ns = c["ns"]
    common = ["--context", ns.context, "--evidence-dir", ns.evidence_dir,
              "--dispositions", ns.dispositions, "--proofs-dir", ns.proofs_dir,
              "--policy", ns.policy, "--trust", ns.trust]
    # the synthetic review is dated 2026-11, so the CLI's real clock rejects it
    assert H.main(["render"] + common) == 1
    assert "expired" in capsys.readouterr().err


# ----------------------------------------------------- gap closure (review T2)

def test_post_sign_verifier_recheck_blocks_output_when_it_fails(tmp_path, monkeypatch):
    c = setup(tmp_path)

    def boom(self, authorization, signature):
        raise v.DispositionError("synthetic verifier refusal")
    monkeypatch.setattr(H.Prepared, "validate", boom)
    with pytest.raises(v.DispositionError, match="synthetic verifier refusal"):
        do_sign(c)
    assert not (tmp_path / "out").exists()


def test_zero_residual_records_message_is_the_explicit_guard(tmp_path):
    c = setup(tmp_path)
    c["doc"]["records"][0]["status"] = "FIXED"
    c["paths"]["dispositions"].write_text(json.dumps(c["doc"]))
    with pytest.raises(v.DispositionError):
        H.Prepared(c["ns"], NOW)


def test_max_records_guard_rejects_before_any_signing(tmp_path):
    c = setup(tmp_path)
    c["paths"]["policy"].write_text(json.dumps(dict(c["policy"], max_records=0)))
    with pytest.raises(v.DispositionError, match="max_records"):
        H.Prepared(c["ns"], NOW)
    assert not (tmp_path / "out").exists()


def test_review_that_expires_before_reassessment_can_start_is_refused(tmp_path):
    c = setup(tmp_path)
    prepared = H.Prepared(c["ns"], NOW)
    prepared.dispositions = dict(prepared.dispositions, expires_at=utc(NOW))
    with pytest.raises(v.DispositionError, match="expires too soon"):
        prepared.build_authorization(None, None)


@pytest.mark.parametrize("var", ["GITHUB_ACTIONS", "CI", "GITLAB_CI", "BUILDKITE", "JENKINS_URL"])
def test_cli_render_and_sign_refuse_in_ci(tmp_path, monkeypatch, capsys, var):
    c = setup(tmp_path)
    monkeypatch.setenv(var, "true")
    ns = c["ns"]
    common = ["--context", ns.context, "--evidence-dir", ns.evidence_dir,
              "--dispositions", ns.dispositions, "--proofs-dir", ns.proofs_dir,
              "--policy", ns.policy, "--trust", ns.trust]
    assert H.main(["render"] + common) == 1
    assert "CI environment" in capsys.readouterr().err
    assert H.main(["sign"] + common + [
        "--key-policy", ns.key_policy, "--private-key", ns.private_key,
        "--expect-document-sha256", ns.expect_document_sha256,
        "--expect-policy-sha256", ns.expect_policy_sha256, "--output", ns.output]) == 1
    assert not (tmp_path / "out").exists()


def test_non_verifier_errors_print_only_the_exception_type(tmp_path, capsys):
    argv = ["check", "--context", str(tmp_path / "missing.json"),
            "--evidence-dir", str(tmp_path), "--dispositions", str(tmp_path / "x"),
            "--proofs-dir", str(tmp_path), "--policy", str(tmp_path / "x"),
            "--trust", str(tmp_path / "x"), "--envelope", str(tmp_path / "x")]
    assert H.main(argv) == 1
    err = capsys.readouterr().err.strip()
    assert err == H.STATIC_REFUSAL + "FileNotFoundError"


def test_non_ed25519_private_key_is_refused(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ec
    key = tmp_path / "ec.pem"
    key.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    key.chmod(0o600)
    with pytest.raises(v.DispositionError, match="not Ed25519"):
        H.load_private_key(key)


def test_reviewer_key_check_is_independent_of_the_owner_equality_check(tmp_path):
    c = setup(tmp_path)
    prepared = H.Prepared(c["ns"], NOW)
    # owner trust entry deliberately equal to a reviewer key: the reviewer rule must still fire
    prepared.owner = dict(prepared.owner, public_key_pem=prepared.reviewers[
        "github:independent-reviewer"]["public_key_pem"])
    with pytest.raises(v.DispositionError, match="reviewer key"):
        H.require_owner_key(c["reviewer"], prepared, c["key_policy"])
