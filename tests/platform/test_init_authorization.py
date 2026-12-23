import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts import init_authorization as ia
from scripts import release_contracts_v2 as c
from tests.platform.fr01_fixtures import (SRC, baseline_digest, h, lock_bytes, make_init, make_lock_v2,
                                          make_receipt, receipt_bytes)

NOW = "2026-12-21T13:00:00Z"
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def policy(start=1, end=None, key=KEY, key_id="owner-key-1"):
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"schema_version": 1, "repository": "ItsFoxxin/Fox_Den_Media", "purpose": "foxden.lifecycle-signing.v1",
            "policy_version": 1, "keys": [{"key_id": key_id, "algorithm": "ed25519",
                                           "public_key_raw_hex": raw.hex(),
                                           "fingerprint_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
                                           "valid_from_sequence": start, "revoked_from_sequence": end}]}


@pytest.fixture
def chain():
    lock = make_lock_v2(); lock_raw = lock_bytes(lock)
    receipt_raw = receipt_bytes(make_receipt(lock_raw, lock))
    doc_raw = json.dumps(make_init(lock_raw, receipt_raw), sort_keys=True).encode()
    sig_raw = ia.sign(KEY, doc_raw, "owner-key-1")
    return dict(lock_raw=lock_raw, receipt_raw=receipt_raw, doc=doc_raw, sig=sig_raw)


def args(chain, **over):
    base = dict(document_raw=chain["doc"], signature_raw=chain["sig"], lock_raw=chain["lock_raw"],
                receipt_raw=chain["receipt_raw"], baseline_sha256=baseline_digest(), source_sha=SRC, now=NOW,
                key_policy=policy(), lifecycle_sequence=5)
    base.update(over)
    return base


def code(fn, *a, **k):
    with pytest.raises(c.ContractError) as e:
        fn(*a, **k)
    return e.value.code


def test_valid_authorization(chain):
    out = ia.verify_first_release(**args(chain))
    assert out["nonce"] == h("nonce") and out["key_id"] == "owner-key-1"
    assert out["authorization_sha256"] == hashlib.sha256(chain["doc"]).hexdigest()


def test_unprovisioned_policy_fails_closed(chain):
    p = policy(); p["keys"] = []
    assert code(ia.verify_first_release, **args(chain, key_policy=p)) == "FR01_APPROVAL_INVALID"


def test_wrong_key_unpinned_and_tampered(chain):
    other = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    bad = ia.sign(other, chain["doc"], "owner-key-1")
    assert code(ia.verify_first_release, **args(chain, signature_raw=bad)) == "FR01_APPROVAL_INVALID"
    unpinned = ia.sign(KEY, chain["doc"], "other-key")
    assert code(ia.verify_first_release, **args(chain, signature_raw=unpinned)) == "FR01_APPROVAL_INVALID"
    changed = chain["doc"].replace(b"init-approval-0001", b"init-approval-0002")
    assert code(ia.verify_first_release, **args(chain, document_raw=changed)) == "FR01_BINDING_MISMATCH"


def test_key_validity_window(chain):
    assert code(ia.verify_first_release, **args(chain, key_policy=policy(start=9))) == "FR01_APPROVAL_INVALID"
    assert code(ia.verify_first_release, **args(chain, key_policy=policy(end=5))) == "FR01_APPROVAL_INVALID"


def test_domain_separation(chain):
    digest = hashlib.sha256(chain["doc"]).digest()
    record = json.loads(chain["sig"])
    import base64
    record["signature"] = base64.b64encode(KEY.sign(digest)).decode()  # no domain prefix
    assert code(ia.verify_first_release, **args(chain, signature_raw=json.dumps(record).encode())) == "FR01_APPROVAL_INVALID"


def test_binding_failures_propagate(chain):
    assert code(ia.verify_first_release, **args(chain, source_sha="b" * 40)) is not None
    assert code(ia.verify_first_release, **args(chain, now="2026-12-23T00:00:00Z")) is not None  # expired
    assert code(ia.verify_first_release, **args(chain, now="2026-12-21T11:00:00Z")) is not None  # before issue
    assert code(ia.verify_first_release, **args(chain, baseline_sha256="e" * 64)) is not None


def test_nonce_replay_and_consume(chain):
    store = ia.MemoryNonceStore()
    ia.verify_first_release(**args(chain, store=store))
    store.consume(h("nonce"), source_sha=SRC)
    assert code(ia.verify_first_release, **args(chain, store=store)) == "FR01_APPROVAL_INVALID"
    with pytest.raises(ia.NonceReplay):
        store.consume(h("nonce"), source_sha=SRC)


def comment(body, login="ItsFoxxin", assoc="OWNER"):
    return {"body": body, "user": {"login": login}, "author_association": assoc}


def test_comment_transport(chain):
    body = ia.render_comment(chain["doc"], chain["sig"])
    out = ia.verify_first_release(**{**args(chain, document_raw=None, signature_raw=None),
                                     "comments": [comment("noise"), comment(body)]})
    assert out["nonce"] == h("nonce")
    base = {**args(chain, document_raw=None, signature_raw=None)}
    for comments in ([], [comment(body, login="mallory", assoc="NONE")], [comment(body), comment(body)],
                     [comment(body.replace("```json", "```", 1))], None):
        assert code(ia.verify_first_release, **base, comments=comments) in {"FR01_APPROVAL_INVALID", "FR01_SCHEMA_SHAPE"}


def test_git_ref_store_atomic():
    refs = {}

    def read(path):
        r = path.split("/git/ref/", 1)[1]
        return {"ref": "refs/" + r} if "refs/" + r in refs else None

    def create(path, body):
        if body["ref"] in refs:
            raise RuntimeError("422")
        refs[body["ref"]] = body["sha"]
    s = ia.GitRefNonceStore("ItsFoxxin/Fox_Den_Media", read, create)
    assert not s.is_consumed(h("n"))
    s.consume(h("n"), source_sha=SRC)
    assert s.is_consumed(h("n")) and refs == {ia.NONCE_REF_PREFIX + h("n"): SRC}
    with pytest.raises(ia.NonceReplay):
        s.consume(h("n"), source_sha=SRC)

    raced = ia.GitRefNonceStore("ItsFoxxin/Fox_Den_Media", lambda p: None if not refs.get("x") else {},
                                lambda p, b: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        raced.consume(h("m"), source_sha=SRC)  # non-replay write failure propagates, never consumed silently


def test_cli_sign_roundtrip(chain, tmp_path):
    pem = tmp_path / "k.pem"
    pem.write_bytes(KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    doc = tmp_path / "d.json"; doc.write_bytes(chain["doc"])
    out = tmp_path / "comment.md"
    assert ia.main(["sign", "--private-key", str(pem), "--key-id", "owner-key-1", "--document", str(doc),
                    "--output", str(out)]) == 0
    got = ia.verify_first_release(**{**args(chain, document_raw=None, signature_raw=None),
                                     "comments": [comment(out.read_text())]})
    assert got["nonce"] == h("nonce")
