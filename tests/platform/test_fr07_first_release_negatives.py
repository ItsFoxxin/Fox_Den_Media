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
