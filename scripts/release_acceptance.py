"""Independent acceptance producer core (FR-04, Issue #144).

Runs inside `.github/workflows/release-acceptance.yml`. It assembles and validates the
two files the R4 consumer downloads and authenticates:

* ``release-notes.md``      exact bytes of the reviewed notes
* ``rollback-report.json``  the FR-01 ``foxden.rollback-receipt.v2`` receipt, exact bytes

It collects no evidence and holds no key: every claim is a commitment already inside the
reviewed baseline. Anything missing, malformed, stale or inconsistent raises
``AcceptanceError`` (stable code only) and no output is written. A receipt whose
disposition is not ``accepted`` is never written: the workflow must fail closed.
Signing is done by the workflow (artifact attestation) over the exact bytes written here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from scripts import release_contracts_v2 as c
from scripts.r4_release_ready import ReleaseEvidenceError, validate_notes

WORKFLOW = ".github/workflows/release-acceptance.yml"
NOTES_NAME = "release-notes.md"
RECEIPT_NAME = "rollback-report.json"
MAX_NOTES_BYTES = 32 * 1024
# GitHub environment variables hold at most 48 KB; base64 inflates by 4/3, so every
# variable-delivered input is capped at 36 000 raw bytes (fail closed, not truncated).
MAX_INPUT_BYTES = 36_000
MAX_EVIDENCE_AGE_SECONDS = 24 * 3600  # same limit as the signed init document / F-03 approvals


class AcceptanceError(ValueError):
    """Stable, sanitized failure; `code` never echoes input content."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _need(ok: bool, code: str) -> None:
    if not ok:
        raise AcceptanceError(code)


def serialize_receipt(receipt: dict) -> bytes:
    """Deterministic exact bytes; the attested file is never re-serialized afterwards."""
    return (json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def build(*, lock_raw: bytes, baseline_raw: bytes, notes_raw: bytes, source_sha: str,
          disposition: str, run_id: int, run_attempt: int, now: str,
          actor: str, triggering_actor: str) -> tuple[bytes, bytes]:
    """Return (notes_bytes, receipt_bytes) or raise AcceptanceError."""
    try:
        _need(disposition == "accepted", "ACC_NOT_ACCEPTED")
        # Only the pinned repository owner may produce acceptance evidence.
        for who in (actor, triggering_actor):  # github.actor and github.triggering_actor (re-runs)
            _need(type(who) is str and who.lower() == c.REPOSITORY_OWNER.lower(), "ACC_ACTOR")
        _need(all(type(x) is bytes and len(x) <= MAX_INPUT_BYTES
                  for x in (lock_raw, baseline_raw, notes_raw)), "ACC_INPUT_TOO_LARGE")
        _need(type(run_id) is int and run_id >= 1 and type(run_attempt) is int and run_attempt >= 1,
              "ACC_RUN_IDENTITY")
        lock = c.verify_lock_bytes(lock_raw, expected_source=source_sha)
        _need(lock["version"] == c.INITIAL_RELEASE and lock["source_sha"] == source_sha,
              "ACC_LOCK_BINDING")
        baseline = c.parse_document(baseline_raw, max_bytes=c.MAX_BASELINE_BYTES)
        c.validate_baseline(baseline)
        digest = c.baseline_digest(baseline)
        binding = c.rollback_binding(lock)
        _need(binding[0] == c.TARGET_INITIAL, "ACC_TARGET_UNSUPPORTED")
        _need(binding[1] == digest, "ACC_BASELINE_BINDING")
        _need(baseline["release_version"] == lock["version"], "ACC_BASELINE_BINDING")
        # The receipt must be issued after owner acceptance (independent ordering).
        _need(type(now) is str and c.TIMESTAMP.fullmatch(now) is not None, "ACC_CLOCK")
        accepted = baseline["owner_acceptance"]["accepted_at"]
        _need(accepted < now, "ACC_ORDER")
        _need(c._epoch(now) - c._epoch(accepted) <= MAX_EVIDENCE_AGE_SECONDS, "ACC_STALE")
        _need(0 < len(notes_raw) <= MAX_NOTES_BYTES, "ACC_NOTES")
        try:
            notes = notes_raw.decode("utf-8")
        except UnicodeDecodeError:
            raise AcceptanceError("ACC_NOTES") from None
        lock_sha = hashlib.sha256(lock_raw).hexdigest()
        try:
            validate_notes(notes, source_sha, lock_sha, lock)
        except (ReleaseEvidenceError, KeyError, TypeError):
            raise AcceptanceError("ACC_NOTES") from None
        receipt = {
            "schema_version": c.RECEIPT_SCHEMA, "repository": c.REPOSITORY,
            "version": lock["version"], "source_sha": source_sha, "lock_sha256": lock_sha,
            "rollback_target": dict(lock["rollback"]), "baseline_manifest_sha256": digest,
            "disposition": "accepted",
            "authenticated_by": {"workflow": WORKFLOW, "run_id": run_id, "run_attempt": run_attempt},
            "issued_at": now,
        }
        raw = serialize_receipt(receipt)
        # Round-trip through the consumer-facing validator on the exact bytes to be attested.
        c.validate_receipt(c.parse_document(raw, max_bytes=c.MAX_RECEIPT_BYTES),
                           lock_raw=lock_raw, lock=lock, baseline_sha256=digest)
        return notes_raw, raw
    except AcceptanceError:
        raise
    except c.ContractError as exc:
        raise AcceptanceError("ACC_" + exc.code) from None
    except (ValueError, KeyError, TypeError, OSError):
        raise AcceptanceError("ACC_MALFORMED") from None


def _read(path: Path, limit: int) -> bytes:
    _need(path.is_file() and not path.is_symlink(), "ACC_INPUT_MISSING")
    raw = path.read_bytes()
    _need(len(raw) <= limit, "ACC_INPUT_TOO_LARGE")
    return raw


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lock", type=Path, required=True)
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--notes", type=Path, required=True)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--disposition", required=True)
    p.add_argument("--run-id", type=int, required=True)
    p.add_argument("--run-attempt", type=int, required=True)
    p.add_argument("--actor", required=True, help="github.actor of the dispatching run")
    p.add_argument("--triggering-actor", required=True, help="github.triggering_actor")
    p.add_argument("--now", required=True, help="UTC time from the runner clock, never from a document")
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        notes, receipt = build(
            lock_raw=_read(a.lock, c.MAX_LOCK_BYTES), baseline_raw=_read(a.baseline, c.MAX_BASELINE_BYTES),
            notes_raw=_read(a.notes, MAX_NOTES_BYTES), source_sha=a.source_sha,
            disposition=a.disposition, run_id=a.run_id, run_attempt=a.run_attempt, now=a.now, actor=a.actor,
            triggering_actor=a.triggering_actor)
        a.output.mkdir(parents=True, exist_ok=False)
        for name, data in ((NOTES_NAME, notes), (RECEIPT_NAME, receipt)):
            fd = os.open(a.output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
    except AcceptanceError as exc:
        print(f"acceptance rejected: {exc.code}", file=sys.stderr)
        return 1
    except OSError:
        print("acceptance rejected: ACC_OUTPUT", file=sys.stderr)
        return 1
    print("acceptance receipt produced: accepted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
