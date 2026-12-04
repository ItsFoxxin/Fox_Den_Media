#!/usr/bin/env python3
"""Owner-local lifecycle v2 signing helper. NEVER run in CI.

Run only on the owner's offline signing workstation with the dedicated
lifecycle-signing key (distinct from the owner disposition-concurrence key).
It reads no GitHub credentials, calls no network service and pushes nothing.
It prints the exact ledger tag name and message; the owner records the tag
and updates the delivery variables separately.

    python -m scripts.owner_lifecycle_sign policy-entry --public-key pub.pem \
        --key-id owner-lifecycle-2026a --valid-from 1
    python -m scripts.owner_lifecycle_sign issue --private-key key.pem \
        --key-id owner-lifecycle-2026a --key-policy security/disposition-owner-keys.json \
        --trust trust.json (--genesis | --previous-lifecycle prev/lifecycle.json \
        --previous-signature prev/lifecycle.sig --checkpoint prev/checkpoint.json \
        [--ledger-snapshot ledger.json]) \
        [--revoke sha256:...] [--supersede sha256:...] --output-dir out/

A successor is issued only from an authenticated predecessor: its signature
must verify under the key pinned for its sequence, and it must match the
owner's trusted offline checkpoint, or be the head of a ledger snapshot whose
full history verifies and which contains that checkpoint. This proves the
predecessor is a genuine owner record consistent with the owner's own
custody. It does NOT prove it is the current live ledger head; the
create-only ledger tag and every verifier establish that online.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from scripts import verify_security_dispositions as v


def utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def policy_entry(public_key: Ed25519PublicKey, key_id: str, valid_from: int,
                 revoked_from: int | None = None) -> dict:
    raw = public_key.public_bytes(encoding=serialization.Encoding.Raw,
                                  format=serialization.PublicFormat.Raw)
    return {"key_id": key_id, "algorithm": "ed25519",
            "public_key_raw_hex": raw.hex(),
            "fingerprint_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
            "valid_from_sequence": valid_from,
            "revoked_from_sequence": revoked_from}


CHECKPOINT_PURPOSE = "foxden.lifecycle-checkpoint.v1"
CHECKPOINT_FIELDS = {"schema_version", "repository", "purpose", "sequence",
                     "lifecycle_sha256"}


def checkpoint_for(lifecycle: dict) -> dict:
    """Offline custody record of an issued lifecycle (sequence and digest)."""
    return {"schema_version": 1, "repository": v.REPOSITORY,
            "purpose": CHECKPOINT_PURPOSE, "sequence": lifecycle["sequence"],
            "lifecycle_sha256": v.canonical_digest(lifecycle)}


def validate_checkpoint(checkpoint: dict) -> dict:
    v.keys(checkpoint, CHECKPOINT_FIELDS, "trusted lifecycle checkpoint")
    v.require(v.is_schema_version(checkpoint["schema_version"], 1) and
              checkpoint["repository"] == v.REPOSITORY and
              checkpoint["purpose"] == CHECKPOINT_PURPOSE,
              "Unsupported trusted lifecycle checkpoint")
    v.integer(checkpoint["sequence"], "checkpoint sequence")
    v.digest(checkpoint["lifecycle_sha256"], "checkpoint lifecycle digest")
    return checkpoint


def authenticate_predecessor(*, previous: dict, previous_signature: str,
                             checkpoint: dict, pinned: dict[str, dict],
                             ledger_snapshot: dict | None = None) -> None:
    """Fail unless the predecessor is genuine and consistent with custody.

    Expiry is not checked: a legitimate predecessor is usually expired.
    """
    v.validate_lifecycle_record(previous)
    v.verify_lifecycle_signature(previous, previous_signature, pinned)
    validate_checkpoint(checkpoint)
    sequence, previous_digest = previous["sequence"], v.canonical_digest(previous)
    if ledger_snapshot is None:
        v.require(sequence >= checkpoint["sequence"],
                  "Stale predecessor: older than the trusted checkpoint")
        v.require(sequence <= checkpoint["sequence"],
                  "Predecessor is newer than the trusted checkpoint; supply an "
                  "authenticated ledger snapshot that contains the checkpoint")
        v.require(previous_digest == checkpoint["lifecycle_sha256"],
                  "Predecessor conflicts with the trusted checkpoint")
        return
    chain = v.verify_ledger_history(ledger_snapshot, pinned)
    position = checkpoint["sequence"]
    v.require(position <= len(chain) and
              v.canonical_digest(chain[position - 1][0]) ==
              checkpoint["lifecycle_sha256"],
              "Ledger snapshot does not contain the trusted checkpoint")
    head, head_signature = chain[-1]
    v.require(sequence == head["sequence"] and
              previous_digest == v.canonical_digest(head) and
              previous_signature.strip() == head_signature,
              "Stale or conflicting predecessor: not the head of the "
              "authenticated ledger snapshot")


def build_lifecycle(*, previous: dict | None, key_id: str, key_policy: dict,
                    trust: dict, issued_at: datetime,
                    valid_for: timedelta = timedelta(hours=24),
                    revoke: list[str] = (), supersede: list[str] = ()) -> dict:
    """Next lifecycle: sequence+1, predecessor-bound, cumulative revocations."""
    if previous is None:
        sequence, previous_digest = 1, v.GENESIS_PREVIOUS
        revoked, superseded = set(), set()
    else:
        v.validate_lifecycle_record(previous)
        sequence = previous["sequence"] + 1
        previous_digest = v.canonical_digest(previous)
        revoked = set(previous["revoked_document_sha256"])
        superseded = set(previous["superseded_document_sha256"])
        v.require(issued_at.astimezone(timezone.utc).replace(microsecond=0) >=
                  v.timestamp(previous["issued_at"]),
                  "Successor cannot be issued before its predecessor")
    for value in (*revoke, *supersede):
        v.digest(value, "revocation digest")
    lifecycle = {
        "schema_version": v.LIFECYCLE_SCHEMA, "repository": v.REPOSITORY,
        "sequence": sequence, "previous_lifecycle_sha256": previous_digest,
        "issued_at": utc(issued_at), "expires_at": utc(issued_at + valid_for),
        "owner_key_id": key_id,
        "key_policy_sha256": v.canonical_digest(key_policy),
        "trust_sha256": v.canonical_digest(trust),
        "revoked_document_sha256": sorted(revoked | set(revoke)),
        "superseded_document_sha256": sorted(superseded | set(supersede)),
    }
    v.validate_lifecycle_record(lifecycle)
    return lifecycle


def sign_lifecycle(private_key: Ed25519PrivateKey, lifecycle: dict) -> str:
    message = v.LIFECYCLE_DOMAIN + bytes.fromhex(v.canonical_digest(lifecycle)[7:])
    return base64.b64encode(private_key.sign(message)).decode("ascii")


def issue(args: argparse.Namespace) -> int:
    private_key = serialization.load_pem_private_key(
        args.private_key.read_bytes(), password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise v.DispositionError("Lifecycle signing key must be Ed25519")
    key_policy = v.load_json(args.key_policy)
    trust = v.load_json(args.trust)
    pinned = v.validate_key_policy(key_policy)
    v.validate_trust(trust)
    previous = None
    if not args.genesis:
        v.require(args.previous_signature is not None and args.checkpoint is not None,
                  "A successor needs --previous-signature and a trusted --checkpoint")
        previous = v.load_json(args.previous_lifecycle)
        authenticate_predecessor(
            previous=previous,
            previous_signature=args.previous_signature.read_text(encoding="ascii"),
            checkpoint=v.load_json(args.checkpoint), pinned=pinned,
            ledger_snapshot=(v.load_json(args.ledger_snapshot)
                             if args.ledger_snapshot else None))
    else:
        v.require(args.previous_signature is None and args.checkpoint is None and
                  args.ledger_snapshot is None,
                  "Genesis takes no predecessor evidence")
    lifecycle = build_lifecycle(
        previous=previous, key_id=args.key_id, key_policy=key_policy,
        trust=trust, issued_at=datetime.now(timezone.utc),
        valid_for=timedelta(hours=args.valid_hours),
        revoke=args.revoke, supersede=args.supersede)
    signature = sign_lifecycle(private_key, lifecycle)
    # Self-check against the pinned policy before anything leaves the host.
    v.verify_lifecycle_signature(lifecycle, signature, pinned)
    out = args.output_dir
    out.mkdir(parents=True, exist_ok=False)
    lifecycle_bytes = v.canonical(lifecycle)
    (out / "lifecycle.json").write_bytes(lifecycle_bytes)
    (out / "lifecycle.sig").write_text(signature + "\n", encoding="ascii")
    (out / "ledger-tag-message.txt").write_text(
        v.ledger_message(lifecycle, signature), encoding="ascii")
    trust_bytes = args.trust.read_bytes()
    variables = {
        "SECURITY_DISPOSITION_TRUST_B64": base64.b64encode(trust_bytes).decode(),
        "SECURITY_DISPOSITION_LIFECYCLE_B64": base64.b64encode(lifecycle_bytes).decode(),
        "SECURITY_DISPOSITION_LIFECYCLE_SIG_B64": base64.b64encode(
            (signature + "\n").encode("ascii")).decode(),
        "SECURITY_DISPOSITION_LIFECYCLE_SHA256":
            "sha256:" + hashlib.sha256(lifecycle_bytes).hexdigest(),
    }
    (out / "delivery-variables.json").write_text(
        json.dumps(variables, indent=2, sort_keys=True) + "\n", encoding="ascii")
    (out / "checkpoint.json").write_bytes(v.canonical(checkpoint_for(lifecycle)))
    print("ledger tag: " + v.ledger_ref(lifecycle["sequence"])[len("refs/tags/"):])
    print("lifecycle: " + v.canonical_digest(lifecycle))
    print("Record the annotated tag with ledger-tag-message.txt BEFORE "
          "updating the delivery variables. Keep checkpoint.json in offline "
          "custody only after the tag is confirmed in the ledger.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    entry = sub.add_parser("policy-entry")
    entry.add_argument("--public-key", type=Path, required=True)
    entry.add_argument("--key-id", required=True)
    entry.add_argument("--valid-from", type=int, required=True)
    run = sub.add_parser("issue")
    run.add_argument("--private-key", type=Path, required=True)
    run.add_argument("--key-id", required=True)
    run.add_argument("--key-policy", type=Path, required=True)
    run.add_argument("--trust", type=Path, required=True)
    group = run.add_mutually_exclusive_group(required=True)
    group.add_argument("--genesis", action="store_true")
    group.add_argument("--previous-lifecycle", type=Path)
    run.add_argument("--previous-signature", type=Path)
    run.add_argument("--checkpoint", type=Path,
                     help="Owner's trusted offline checkpoint.json")
    run.add_argument("--ledger-snapshot", type=Path,
                     help="Ledger snapshot whose full history must verify and "
                          "contain the checkpoint; the predecessor must be its head")
    run.add_argument("--revoke", action="append", default=[])
    run.add_argument("--supersede", action="append", default=[])
    run.add_argument("--valid-hours", type=int, default=24)
    run.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "policy-entry":
            key = serialization.load_pem_public_key(args.public_key.read_bytes())
            if not isinstance(key, Ed25519PublicKey):
                raise v.DispositionError("Public key must be Ed25519")
            print(json.dumps(policy_entry(key, args.key_id, args.valid_from),
                             indent=2, sort_keys=True))
            return 0
        return issue(args)
    except (v.DispositionError, OSError, ValueError, TypeError) as exc:
        print("owner lifecycle signing refused: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
