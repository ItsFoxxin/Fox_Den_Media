"""FR-06: signed first-release initialization authorization, verification and single-use nonce.

The authorization document is `foxden.first-release-initialization.v1`
(scripts/release_contracts_v2.validate_initialization). Its authenticity comes from an Ed25519
signature by an owner key pinned in `security/disposition-owner-keys.json` (the same fail-closed
key policy the lifecycle uses; an empty key list is the unprovisioned state and always refuses).
The signature uses its own domain, so a lifecycle signature can never be replayed as an
initialization authorization or the other way round. The document travels as an owner comment
on the approval issue; the signature, not the comment author, is what authenticates it.

Single use: the nonce is consumed exactly once, atomically, by creating a git ref
(`refs/tags/foxden-init-nonce/<nonce>`). R4 only reads; R5 prechecks and consumes after the
publication it authorized completes. Replay is therefore bounded by (a) the 24 h window,
(b) exact lock/receipt/baseline/source bindings, (c) this atomic consumption and (d) the
immutable 1.0.0 tag. Live GitHub behaviour of the ref namespace is UNVERIFIED until the first
operational run.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts import release_contracts_v2 as c
from scripts.verify_security_dispositions import DispositionError, validate_key_policy

MARKER = "FOX_DEN_FIRST_RELEASE_INIT_V1"
SIGNATURE_RECORD_SCHEMA = "foxden.first-release-initialization-signature.v1"
DOMAIN = b"foxden.first-release-initialization.v1\x00"
SIGNATURE_KEYS = {"schema_version", "key_id", "document_sha256", "signature"}
NONCE_REF_PREFIX = "refs/tags/foxden-init-nonce/"
COMMENT = re.compile(
    re.escape(MARKER) + r"\n```json\n(.+?)\n```\n```json\n(.+?)\n```\n?\Z", re.DOTALL)
KEY_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}\Z")


class NonceReplay(c.ContractError):
    """The nonce was already consumed (or consumption could not be proven absent)."""

    def __init__(self, message: str = "initialization nonce already consumed"):
        super().__init__("FR01_APPROVAL_INVALID", message)


# ---------------------------------------------------------------- comment transport
def extract_from_comments(comments: Any, *, owner: str = c.REPOSITORY_OWNER) -> tuple[bytes, bytes]:
    """Exactly one owner-authored comment carrying the marker, with two fenced JSON blocks:
    the exact document bytes, then the signature record. Anything else is refused."""
    c.ensure(type(comments) is list, "FR01_APPROVAL_INVALID", "approval comments unavailable")
    found = []
    for comment in comments:
        c.ensure(type(comment) is dict, "FR01_SCHEMA_SHAPE", "malformed comment")
        body = comment.get("body")
        if type(body) is not str or MARKER not in body:
            continue
        user = comment.get("user")
        login = user.get("login") if type(user) is dict else None
        if type(login) is not str or login.casefold() != owner.casefold() or \
                comment.get("author_association") != "OWNER":
            continue  # inert: only the repository owner's comments can carry the document
        found.append(body.replace("\r\n", "\n"))
    c.ensure(len(found) == 1, "FR01_APPROVAL_INVALID",
             "expected exactly one owner initialization authorization comment")
    match = COMMENT.fullmatch(found[0].strip("\n") + "\n") or COMMENT.fullmatch(found[0].strip("\n"))
    c.ensure(match is not None, "FR01_APPROVAL_INVALID", "malformed authorization comment")
    return match.group(1).encode("utf-8"), match.group(2).encode("utf-8")


def render_comment(document_raw: bytes, signature_record_raw: bytes) -> str:
    """Owner-side helper: the exact comment body to post."""
    return (MARKER + "\n```json\n" + document_raw.decode("utf-8") + "\n```\n```json\n" +
            signature_record_raw.decode("utf-8") + "\n```\n")


# ----------------------------------------------------------------------- signature
def signing_message(document_raw: bytes) -> bytes:
    return DOMAIN + hashlib.sha256(document_raw).digest()


def sign(private_key: Ed25519PrivateKey, document_raw: bytes, key_id: str) -> bytes:
    """Owner-local only (never CI). Returns the exact signature-record bytes."""
    record = {"schema_version": SIGNATURE_RECORD_SCHEMA, "key_id": key_id,
              "document_sha256": "sha256:" + hashlib.sha256(document_raw).hexdigest(),
              "signature": base64.b64encode(private_key.sign(signing_message(document_raw))).decode("ascii")}
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")


@c._safe
def verify_signature(document_raw: bytes, signature_raw: bytes, key_policy: Any,
                     lifecycle_sequence: int) -> dict[str, Any]:
    record = c.parse_document(signature_raw, max_bytes=4096)
    c.ensure(set(record) == SIGNATURE_KEYS and record["schema_version"] == SIGNATURE_RECORD_SCHEMA,
             "FR01_SCHEMA_SHAPE", "malformed signature record")
    key_id = record["key_id"]
    c.ensure(type(key_id) is str and KEY_ID.fullmatch(key_id) is not None, "FR01_FIELD_INVALID", "invalid key id")
    c.ensure(record["document_sha256"] == "sha256:" + hashlib.sha256(document_raw).hexdigest(),
             "FR01_BINDING_MISMATCH", "signature does not cover these document bytes")
    c.ensure(type(lifecycle_sequence) is int and lifecycle_sequence >= 1, "FR01_FIELD_INVALID",
             "lifecycle sequence required")
    try:
        pinned = validate_key_policy(key_policy)  # empty key list -> refuses: unprovisioned
    except DispositionError:
        raise c.ContractError("FR01_APPROVAL_INVALID", "no valid pinned owner signing key") from None
    entry = pinned.get(key_id)
    c.ensure(entry is not None, "FR01_APPROVAL_INVALID", "signed by an unpinned key")
    c.ensure(entry["start"] <= lifecycle_sequence and
             (entry["end"] is None or lifecycle_sequence < entry["end"]),
             "FR01_APPROVAL_INVALID", "signing key not valid at the verified lifecycle sequence")
    try:
        value = base64.b64decode(record["signature"], validate=True)
        c.ensure(len(value) == 64, "FR01_FIELD_INVALID", "wrong signature size")
        entry["key"].verify(value, signing_message(document_raw))
    except (ValueError, binascii.Error, InvalidSignature, TypeError):
        raise c.ContractError("FR01_APPROVAL_INVALID", "invalid initialization signature") from None
    return {"key_id": key_id, "signature_sha256": hashlib.sha256(signature_raw).hexdigest()}


# --------------------------------------------------------------------- nonce stores
class NonceStore(Protocol):
    def is_consumed(self, nonce: str) -> bool: ...
    def consume(self, nonce: str, *, source_sha: str) -> None: ...


class MemoryNonceStore:
    """Reference/test implementation of the atomic semantics."""

    def __init__(self) -> None:
        self.consumed: dict[str, str] = {}

    def is_consumed(self, nonce: str) -> bool:
        return nonce in self.consumed

    def consume(self, nonce: str, *, source_sha: str) -> None:
        _check_nonce(nonce)
        if nonce in self.consumed:
            raise NonceReplay()
        self.consumed[nonce] = source_sha


def _check_nonce(nonce: Any) -> str:
    c.ensure(type(nonce) is str and c.SHA256.fullmatch(nonce) is not None, "FR01_FIELD_INVALID", "invalid nonce")
    return nonce


class GitRefNonceStore:
    """Consumption = atomic creation of one git ref. `read(path)` returns the parsed API object or
    None on 404; `create(path, body)` performs the POST and raises on any non-2xx. A failed create is
    re-read: ref present -> replay; ref absent -> the write failed for another reason and is propagated."""

    def __init__(self, repository: str, read: Callable[[str], Any],
                 create: Callable[[str, dict], Any]) -> None:
        self.base = "repos/" + repository + "/git/"
        self.read, self.create = read, create

    def _ref(self, nonce: str) -> str:
        return NONCE_REF_PREFIX + _check_nonce(nonce)

    def is_consumed(self, nonce: str) -> bool:
        found = self.read(self.base + "ref/" + self._ref(nonce).removeprefix("refs/"))
        c.ensure(found is None or (type(found) is dict and found.get("ref") == self._ref(nonce)),
                 "FR01_SCHEMA_SHAPE", "malformed nonce ref response")
        return found is not None

    def consume(self, nonce: str, *, source_sha: str) -> None:
        c.ensure(c.SHA1.fullmatch(source_sha) is not None, "FR01_FIELD_INVALID", "invalid source SHA")
        if self.is_consumed(nonce):
            raise NonceReplay()
        try:
            self.create(self.base + "refs", {"ref": self._ref(nonce), "sha": source_sha})
        except Exception:
            if self.is_consumed(nonce):
                raise NonceReplay() from None  # lost the race: someone else consumed it
            raise


class ReadOnlyNonceStore(GitRefNonceStore):
    """R4: may only read. Consumption is R5's job; R4 merely refuses an already-consumed nonce."""

    def __init__(self, read: Callable[[str], Any]) -> None:
        super().__init__(c.REPOSITORY, read, self._refuse)

    @staticmethod
    def _refuse(path: str, body: dict) -> Any:
        raise PermissionError("R4 never writes the nonce store")


# ------------------------------------------------------------------ orchestration
@c._safe
def verify_first_release(*, comments: Any = None, document_raw: bytes | None = None,
                         signature_raw: bytes | None = None, lock_raw: bytes, receipt_raw: bytes,
                         baseline_sha256: str, source_sha: str, now: str, key_policy: Any,
                         lifecycle_sequence: int, store: NonceStore | None = None) -> dict[str, Any]:
    """One call, all controls: transport (or staged files), signature, document, chain, freshness,
    ordering and (when a store is given) unconsumed nonce. Returns a public-safe summary."""
    if document_raw is None or signature_raw is None:
        document_raw, signature_raw = extract_from_comments(comments)
    document = c.parse_document(document_raw, max_bytes=c.MAX_INIT_BYTES)
    c.validate_initialization(document, now=now, baseline_sha256=baseline_sha256, source_sha=source_sha,
                              lock_raw=lock_raw, receipt_raw=receipt_raw)
    signed = verify_signature(document_raw, signature_raw, key_policy, lifecycle_sequence)
    if store is not None and store.is_consumed(document["single_use_nonce"]):
        raise NonceReplay()
    return {"authorization_sha256": hashlib.sha256(document_raw).hexdigest(),
            "signature_sha256": signed["signature_sha256"], "key_id": signed["key_id"],
            "nonce": document["single_use_nonce"], "approval_identity": document["approval_identity"],
            "baseline_manifest_sha256": document["baseline_manifest_sha256"],
            "lock_sha256": document["lock_sha256"], "receipt_sha256": document["receipt_sha256"],
            "issued_at": document["issued_at"], "expires_at": document["expires_at"]}


# ----------------------------------------------------------------- owner-local CLI
def main(argv: list[str] | None = None) -> int:
    """Owner-local signing helper. NEVER run in CI; reads no network and no GitHub credential."""
    parser = argparse.ArgumentParser(description=main.__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--private-key", type=Path, required=True, help="PEM Ed25519 private key")
    s.add_argument("--key-id", required=True)
    s.add_argument("--document", type=Path, required=True, help="exact document bytes to sign")
    s.add_argument("--output", type=Path, required=True, help="writes the comment body to post")
    args = parser.parse_args(argv)
    try:
        document_raw = args.document.read_bytes()
        document = c.parse_document(document_raw, max_bytes=c.MAX_INIT_BYTES)
        c.ensure(document.get("schema_version") == c.INIT_SCHEMA, "FR01_SCHEMA_UNKNOWN", "not an authorization")
        key = serialization.load_pem_private_key(args.private_key.read_bytes(), password=None)
        c.ensure(isinstance(key, Ed25519PrivateKey), "FR01_FIELD_INVALID", "not an Ed25519 key")
        body = render_comment(document_raw, sign(key, document_raw, args.key_id))
        args.output.write_text(body, encoding="utf-8")
    except (c.ContractError, OSError, ValueError, TypeError) as exc:
        parser.exit(1, "signing refused: " + (exc.code if isinstance(exc, c.ContractError) else "input") + "\n")
    print("authorization comment written; post it on the approval issue as the repository owner")
    return 0


if __name__ == "__main__":
    sys.exit(main())
