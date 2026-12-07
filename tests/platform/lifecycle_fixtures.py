"""Synthetic owner lifecycle v2 fixtures: pinned policy, chain and ledger.

Only in-process generated Ed25519 keys are used. Nothing here touches
GitHub, real owner keys or the real ledger namespace.
"""
from __future__ import annotations

from datetime import datetime, timedelta
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts import owner_lifecycle_sign as signer
from scripts import verify_security_dispositions as v

KEY_ID = "owner-lifecycle-test-a"


def key_policy(*entries: dict, version: int = 1) -> dict:
    return {"schema_version": 1, "repository": v.REPOSITORY,
            "purpose": v.KEY_POLICY_PURPOSE, "policy_version": version,
            "keys": list(entries)}


def ledger_snapshot(chain: list[tuple[dict, str]]) -> dict:
    entries = []
    for lifecycle, signature in chain:
        ref = v.ledger_ref(lifecycle["sequence"])
        entries.append({
            "ref": ref,
            "tag_object_sha": hashlib.sha1(ref.encode()).hexdigest(),  # noqa: S324 - synthetic object id
            "target_type": "tag",
            "tag_target_type": "commit",
            "tag_target_sha": hashlib.sha1(  # noqa: S324 - synthetic commit id
                ("commit:" + ref).encode()).hexdigest(),
            "message": v.ledger_message(lifecycle, signature),
        })
    return {"schema_version": 1, "repository": v.REPOSITORY,
            "ref_prefix": v.LEDGER_REF_PREFIX, "next_sequence_absent": True,
            "entries": entries}


def extend(state: dict, *, issued_at: datetime, revoke=(), supersede=(),
           key: Ed25519PrivateKey | None = None, key_id: str | None = None,
           policy: dict | None = None, trust: dict | None = None,
           valid_for: timedelta = timedelta(hours=12)) -> dict:
    """Append one signed lifecycle to a fixture state (returns a new state)."""
    key = key or state["lifecycle_key"]
    key_id = key_id or state["key_id"]
    policy = policy or state["key_policy"]
    trust = trust or state["trust"]
    previous = state["chain"][-1][0] if state["chain"] else None
    lifecycle = signer.build_lifecycle(
        previous=previous, key_id=key_id, key_policy=policy, trust=trust,
        issued_at=issued_at, valid_for=valid_for, revoke=list(revoke),
        supersede=list(supersede))
    signature = signer.sign_lifecycle(key, lifecycle)
    chain = [*state["chain"], (lifecycle, signature)]
    return {**state, "chain": chain, "key_policy": policy, "trust": trust,
            "lifecycle_key": key, "key_id": key_id,
            "ledger": ledger_snapshot(chain), "lifecycle": lifecycle,
            "lifecycle_signature": signature}


def owner_state(trust: dict, *, now: datetime, length: int = 1,
                revoke=(), supersede=(),
                key: Ed25519PrivateKey | None = None) -> dict:
    """A valid pinned-key ledger of `length` records ending in a fresh head."""
    key = key or Ed25519PrivateKey.generate()
    policy = key_policy(signer.policy_entry(key.public_key(), KEY_ID, 1))
    state = {"chain": [], "key_policy": policy, "trust": trust,
             "lifecycle_key": key, "key_id": KEY_ID}
    for index in range(length):
        last = index == length - 1
        state = extend(state, issued_at=now - timedelta(minutes=30) -
                       timedelta(hours=length - 1 - index),
                       revoke=revoke if last else (),
                       supersede=supersede if last else ())
    return state


def verify_kwargs(state: dict) -> dict:
    return {"lifecycle": state["lifecycle"],
            "lifecycle_signature": state["lifecycle_signature"],
            "key_policy": state["key_policy"], "ledger": state["ledger"]}
