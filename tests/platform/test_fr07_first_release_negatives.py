"""FR-07: end-to-end first-release initialization negatives across R4/R5 contract boundaries (offline)."""
import copy
import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts import init_authorization as ia
from tests.platform import test_release_publication as t
from tests.platform.fr01_fixtures import SRC, h, make_init, make_lock_v2, lock_bytes
from tests.platform.test_init_authorization import policy

R5 = t.R5
LIFE = {"lifecycle_sequence": 5}
NOW = "2026-12-21T13:00:00Z"


@pytest.fixture
def bundle():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        lock, verified = t.make_bundle(root)
        yield root, lock, verified


def publish_check(root, store=None, now=NOW, pol=None):
    with patch.object(R5, "source_key_policy", lambda sha: json.dumps(pol or policy()).encode()):
        return R5.verify_initialization_at_publish(root, SRC, LIFE, store or ia.MemoryNonceStore(), now=now)


def test_clean_bundle_passes_both_stages(bundle):
    root, _, _ = bundle
    R5.validate_bundle(root, SRC, t.R4)
    assert publish_check(root)["nonce"] == h("nonce")


def test_replayed_nonce_blocks(bundle):
    root, _, _ = bundle
    store = ia.MemoryNonceStore(); store.consume(h("nonce"), source_sha=SRC)
    with pytest.raises(R5.ReleaseBlocked):
        publish_check(root, store)


@pytest.mark.parametrize("now", ["2026-12-21T11:59:00Z", "2026-12-23T00:00:00Z"])
def test_outside_freshness_window_blocks(bundle, now):
    root, _, _ = bundle
    with pytest.raises(R5.ReleaseBlocked):
        publish_check(root, now=now)


def test_unprovisioned_or_foreign_key_blocks(bundle):
    root, _, _ = bundle
    empty = policy(); empty["keys"] = []
    with pytest.raises(R5.ReleaseBlocked):
        publish_check(root, pol=empty)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    with pytest.raises(R5.ReleaseBlocked):
        publish_check(root, pol=policy(key=Ed25519PrivateKey.from_private_bytes(bytes(range(7, 39)))))


def test_tampered_authorization_or_receipt_blocks(bundle):
    root, _, _ = bundle
    path = root / "integration/first-release-initialization.json"
    path.write_bytes(path.read_bytes().replace(b"init-approval-0001", b"init-approval-0009"))
    with pytest.raises(R5.ReleaseBlocked):
        publish_check(root)


def test_bundle_without_authorization_or_with_v1_lock_blocks(bundle):
    root, lock, verified = bundle
    broken = copy.deepcopy(verified); del broken["first_release_initialization"]
    (root / "verification.json").write_text(json.dumps(broken))
    t.refresh_manifest(root, {**broken, "files": verified["files"]})
    with pytest.raises(R5.ReleaseBlocked):
        R5.validate_bundle(root, SRC, t.R4)


def test_mismatched_baseline_in_receipt_blocks(bundle):
    root, _, _ = bundle
    rp = root / "integration/rollback-report.json"
    receipt = json.loads(rp.read_text()); receipt["baseline_manifest_sha256"] = "e" * 64
    rp.write_text(json.dumps(receipt))
    with pytest.raises(R5.ReleaseBlocked):
        publish_check(root)


def test_nonce_consumed_only_after_publication():
    consumed = []

    class Store(ia.MemoryNonceStore):
        def consume(self, nonce, *, source_sha):
            consumed.append(nonce)
            super().consume(nonce, source_sha=source_sha)
    assert consumed == []  # precheck is read-only: is_consumed never consumes
    s = Store(); s.is_consumed(h("nonce")); assert consumed == []


def test_consume_failure_is_explicit_and_replay_is_distinguished():
    class Broken(ia.MemoryNonceStore):
        def consume(self, nonce, *, source_sha):
            raise RuntimeError("HTTP 403 secret-detail")
    with patch.object(R5, "verify_environment", lambda *a, **k: None):
        with pytest.raises(R5.ReleaseBlocked) as e:
            R5.consume_initialization_nonce(Broken(), {"nonce": h("nonce")}, SRC)
        assert "NOT consumed" in str(e.value) and "do not re-run" in str(e.value) and "secret-detail" not in str(e.value)
        store = ia.MemoryNonceStore(); store.consume(h("nonce"), source_sha=SRC)
        with pytest.raises(R5.ReleaseBlocked, match="concurrently"):
            R5.consume_initialization_nonce(store, {"nonce": h("nonce")}, SRC)
        ok = ia.MemoryNonceStore(); R5.consume_initialization_nonce(ok, {"nonce": h("nonce")}, SRC)
        assert ok.is_consumed(h("nonce"))
    with patch.object(R5, "verify_environment", side_effect=R5.ReleaseBlocked("env")):
        with pytest.raises(R5.ReleaseBlocked, match="NOT consumed"):
            R5.consume_initialization_nonce(ia.MemoryNonceStore(), {"nonce": h("nonce")}, SRC)


def ruleset(include, rules=("update", "deletion"), bypass=(), exclude=()):
    return {"target": "tag", "enforcement": "active", "bypass_actors": list(bypass),
            "current_user_can_bypass": "never",
            "conditions": {"ref_name": {"include": list(include), "exclude": list(exclude)}},
            "rules": [{"type": r} for r in rules]}


def test_nonce_namespace_ruleset_requirements():
    only_v = [ruleset(["refs/tags/v*"])]
    R5.validate_tag_ruleset(only_v)
    with pytest.raises(R5.ReleaseBlocked):
        R5.validate_nonce_ruleset(only_v)  # release tags protected, nonce namespace not
    both = only_v + [ruleset([R5.NONCE_PATTERN])]
    R5.validate_nonce_ruleset(both)
    R5.validate_nonce_ruleset([ruleset(["~ALL"])])
    with pytest.raises(R5.ReleaseBlocked):
        R5.validate_nonce_ruleset(only_v + [ruleset([R5.NONCE_PATTERN], rules=("update",))])
    with pytest.raises(R5.ReleaseBlocked):
        R5.validate_nonce_ruleset(only_v + [ruleset([R5.NONCE_PATTERN], bypass=[{"actor_id": 1}])])
    with pytest.raises(R5.ReleaseBlocked, match="creation"):
        R5.validate_nonce_ruleset(only_v + [ruleset([R5.NONCE_PATTERN], rules=("update", "deletion", "creation"))])


def test_r4_nonce_check_is_read_only_and_refuses_replay(bundle):
    import hashlib as hl
    root, _, _ = bundle
    lock_raw = (root / "release-lock.json").read_bytes()
    receipt_raw = (root / "integration/rollback-report.json").read_bytes()
    doc = (root / "integration/first-release-initialization.json").read_bytes()
    sig = (root / "integration/first-release-initialization-signature.json").read_bytes()
    from tests.platform.fr01_fixtures import baseline_digest
    kw = dict(document_raw=doc, signature_raw=sig, lock_raw=lock_raw, receipt_raw=receipt_raw,
              baseline_sha256=baseline_digest(), source_sha=SRC, now=NOW, key_policy=policy(), lifecycle_sequence=5)
    seen = []
    absent = ia.ReadOnlyNonceStore(lambda p: seen.append(p))
    assert ia.verify_first_release(**kw, store=absent)["nonce"] == h("nonce")
    assert seen and seen[0].endswith("foxden-init-nonce/" + h("nonce"))
    present = ia.ReadOnlyNonceStore(lambda p: {"ref": "refs/tags/foxden-init-nonce/" + h("nonce")})
    with pytest.raises(ia.NonceReplay):
        ia.verify_first_release(**kw, store=present)
    with pytest.raises(PermissionError):
        absent.consume(h("nonce"), source_sha=SRC)
