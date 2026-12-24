#!/usr/bin/env python3
"""Transport-side checks for the independent security-disposition submission.

The submission workflow only *transports* evidence that a human reviewer (and,
for CRITICAL NOT_AFFECTED, the owner) prepared and signed offline. This module
never creates a decision, never signs anything and never holds a private key.
It unpacks an externally prepared bundle byte-for-byte, validates its layout and
the submitting identity, and writes a non-secret receipt. All cryptographic and
finding-level verification is done by the unchanged shared verifier
(scripts/verify_security_dispositions.py), which the workflow runs exactly as
the independent review (B) will.

Bundle (JSON, strict): {"schema_version": 1, "files": {<path>: <base64>}} with
paths ``dispositions.json``, ``signatures.json`` and ``proofs/<slug>.json``.
Error messages are static and never echo evidence content.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import sys

try:  # run as ``python -m scripts.security_disposition_submission``
    from scripts import verify_security_dispositions as v
except ImportError:  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scripts import verify_security_dispositions as v

BUNDLE_SCHEMA = 1
RECEIPT_KIND = "foxden.security-disposition-submission.v1"
ARTIFACT_NAME = "security-disposition-submission-v1"
SUBMISSION_WORKFLOW = ".github/workflows/security-disposition-submission.yml"
REQUIRED_FILES = ("dispositions.json", "signatures.json")
# Owner-signed residual-risk authorization envelope: present exactly when a
# RESIDUAL_RISK record exists (the policy itself is never submitted; it is pinned).
RESIDUAL_FILE = "residual-risk-authorization.json"
MAX_BUNDLE_BYTES = 32 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
MAX_FILES = 4000
LOGIN = re.compile(r"[A-Za-z0-9-]{1,39}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")


class SubmissionError(ValueError):
    """The submission is malformed, unauthorized or inconsistent."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise SubmissionError(reason)


def _strict_json(raw: bytes) -> dict:
    try:
        return v.loads_json(raw)
    except v.DispositionError as exc:
        raise SubmissionError(str(exc)) from exc


def unpack(bundle_path: Path, expected_sha256: str, output: Path) -> dict:
    """Write the exact original bytes of every bundled file; nothing else."""
    require(bool(HEX.fullmatch(expected_sha256)), "Invalid bundle digest input")
    require(bundle_path.is_file() and not bundle_path.is_symlink(),
            "Missing or symlinked bundle")
    raw = bundle_path.read_bytes()
    require(0 < len(raw) <= MAX_BUNDLE_BYTES, "Empty or oversized bundle")
    actual = hashlib.sha256(raw).hexdigest()
    require(actual == expected_sha256, "Bundle digest mismatch")
    bundle = _strict_json(raw)
    require(set(bundle) == {"schema_version", "files"} and
            v.is_schema_version(bundle["schema_version"], BUNDLE_SCHEMA) and
            type(bundle["files"]) is dict, "Invalid bundle structure")
    files = bundle["files"]
    require(0 < len(files) <= MAX_FILES, "Invalid bundle file count")
    require(all(name in files for name in REQUIRED_FILES),
            "Bundle lacks the signed document or signatures")
    decoded: dict[str, bytes] = {}
    for name, encoded in files.items():
        require(type(name) is str and
                (name in REQUIRED_FILES or name == RESIDUAL_FILE or
                 bool(v.PROOF.fullmatch(name))),
                "Unexpected bundle path")
        require(type(encoded) is str, "Invalid bundle file encoding")
        try:
            data = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise SubmissionError("Invalid bundle file encoding") from exc
        require(base64.b64encode(data).decode("ascii") == encoded,
                "Non-canonical bundle file encoding")
        require(0 < len(data) <= MAX_FILE_BYTES, "Empty or oversized bundle file")
        decoded[name] = data
    require(not output.exists() or (output.is_dir() and not any(output.iterdir())),
            "Output directory must be new and empty")
    for name, data in decoded.items():
        target = output / name
        require(output.resolve() in target.resolve().parents, "Unsafe output path")
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    return {"bundle_sha256": "sha256:" + actual, "file_count": len(decoded)}


def _load(directory: Path, name: str) -> dict:
    path = directory / name
    require(path.is_file() and not path.is_symlink(), "Missing submission file")
    return _strict_json(path.read_bytes())


def validate(directory: Path, trust: dict, *, actor: str, triggering_actor: str,
             run_attempt: int, producer_actor: str, source_sha: str,
             r3_run_id: int, scan_run_id: int) -> dict:
    """Layout and submitter checks that the shared verifier does not make."""
    require(type(run_attempt) is int and run_attempt == 1,
            "Submission must be the first attempt of its run")
    require(bool(LOGIN.fullmatch(actor)) and actor == triggering_actor,
            "Submitting actor differs from the triggering actor")
    submitter = "github:" + actor
    require(bool(re.fullmatch(r"github:[A-Za-z0-9-]{1,39}", producer_actor)) and
            submitter != producer_actor,
            "The scan producer cannot submit the review")
    document = _load(directory, "dispositions.json")
    signatures = _load(directory, "signatures.json")
    require(bool(v.SHA.fullmatch(source_sha)) and
            document.get("source_sha") == source_sha and
            document.get("repository") == v.REPOSITORY and
            document.get("r3_run_id") == r3_run_id and
            document.get("scan_run_id") == scan_run_id and
            document.get("producer_actor") == producer_actor,
            "Document is not bound to the dispatched source and runs")
    records = document.get("records")
    require(type(records) is list, "Invalid disposition records")
    referenced = {r.get("proof_path") for r in records if type(r) is dict}
    require(len(referenced) == len(records) and
            all(type(p) is str and v.PROOF.fullmatch(p) for p in referenced),
            "Duplicate or unsafe proof reference")
    present = {p.relative_to(directory).as_posix()
               for p in directory.rglob("*") if p.is_file() or p.is_symlink()}
    require(all(not p.is_symlink() for p in directory.rglob("*")),
            "Symlink in submission")
    has_residual = any(type(r) is dict and r.get("status") == v.RESIDUAL_STATUS
                       for r in records)
    require((RESIDUAL_FILE in present) == has_residual,
            "Residual risk authorization must be present exactly when residual records exist")
    require(present - set(REQUIRED_FILES) - {RESIDUAL_FILE} == referenced,
            "Proof files do not exactly match the signed records")
    if has_residual:
        try:
            v.split_residual_envelope(_load(directory, RESIDUAL_FILE))
        except v.DispositionError as exc:
            raise SubmissionError(str(exc)) from exc
    try:
        reviewers, owner = v.validate_trust(trust)
    except v.DispositionError as exc:
        raise SubmissionError(str(exc)) from exc
    require(submitter in reviewers and submitter != owner["identity"],
            "Submitter is not an owner-trusted independent reviewer")
    entries = signatures.get("signatures")
    require(type(entries) is list and any(
        type(e) is dict and e.get("role") == "reviewer" and
        e.get("identity") == submitter for e in entries),
        "Submitter has not signed the document")
    require(all(type(r) is dict and r.get("reviewer_id") != producer_actor
                for r in records), "Producer cannot approve own findings")
    return {"submitter": submitter, "record_count": len(records),
            "proof_count": len(referenced)}


def receipt(directory: Path, *, bundle_sha256: str, source_sha: str,
            r3_run_id: int, scan_run_id: int, producer_actor: str, actor: str,
            run_id: int, run_attempt: int) -> dict:
    document = _load(directory, "dispositions.json")
    if (not isinstance(document, dict)
            or not isinstance(document.get("release_lock_sha256"), str)
            or not isinstance(document.get("records"), list)):
        raise SubmissionError("dispositions.json lacks release_lock_sha256 or records")
    digest = lambda name: "sha256:" + hashlib.sha256(  # noqa: E731
        (directory / name).read_bytes()).hexdigest()
    extra = {}
    if (directory / RESIDUAL_FILE).is_file():
        extra["residual_authorization_raw_sha256"] = digest(RESIDUAL_FILE)
    return {
        **extra,
        "schema_version": 1, "kind": RECEIPT_KIND,
        "repository": v.REPOSITORY, "workflow": SUBMISSION_WORKFLOW,
        "source_sha": source_sha, "r3_run_id": r3_run_id,
        "scan_run_id": scan_run_id, "producer_actor": producer_actor,
        "release_lock_sha256": document["release_lock_sha256"],
        "disposition_document_sha256": v.canonical_digest(document),
        "dispositions_raw_sha256": digest("dispositions.json"),
        "signatures_raw_sha256": digest("signatures.json"),
        "bundle_sha256": "sha256:" + bundle_sha256.removeprefix("sha256:"),
        "proof_count": len(document["records"]),
        "submission_run_id": run_id, "submission_run_attempt": run_attempt,
        "submitter": "github:" + actor,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("unpack")
    p.add_argument("--bundle", required=True)
    p.add_argument("--bundle-sha256", required=True)
    p.add_argument("--output", required=True)
    for name in ("validate", "receipt"):
        p = sub.add_parser(name)
        p.add_argument("--dir", required=True)
        p.add_argument("--actor", required=True)
        p.add_argument("--run-attempt", type=int, required=True)
        p.add_argument("--producer-actor", required=True)
        p.add_argument("--source-sha", required=True)
        p.add_argument("--r3-run-id", type=int, required=True)
        p.add_argument("--scan-run-id", type=int, required=True)
        if name == "validate":
            p.add_argument("--triggering-actor", required=True)
            p.add_argument("--trust", required=True)
        else:
            p.add_argument("--bundle-sha256", required=True)
            p.add_argument("--run-id", type=int, required=True)
            p.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "unpack":
            info = unpack(Path(args.bundle), args.bundle_sha256, Path(args.output))
            print("unpacked files=%d bundle=%s" % (info["file_count"],
                                                   info["bundle_sha256"]))
        elif args.command == "validate":
            info = validate(
                Path(args.dir), v.load_json(Path(args.trust)), actor=args.actor,
                triggering_actor=args.triggering_actor,
                run_attempt=args.run_attempt, producer_actor=args.producer_actor,
                source_sha=args.source_sha, r3_run_id=args.r3_run_id,
                scan_run_id=args.scan_run_id)
            print("validated records=%d proofs=%d" % (info["record_count"],
                                                      info["proof_count"]))
        else:
            out = Path(args.output)
            out.unlink(missing_ok=True)
            result = receipt(
                Path(args.dir), bundle_sha256=args.bundle_sha256,
                source_sha=args.source_sha, r3_run_id=args.r3_run_id,
                scan_run_id=args.scan_run_id, producer_actor=args.producer_actor,
                actor=args.actor, run_id=args.run_id, run_attempt=args.run_attempt)
            out.write_bytes(v.canonical(result) + b"\n")
            print("receipt written")
        return 0
    except (SubmissionError, v.DispositionError, OSError, ValueError) as exc:
        print("security disposition submission failed: " + str(exc),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
